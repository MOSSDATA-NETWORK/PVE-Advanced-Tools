//! Per-host installation of the panel's bundled QoS service.
use crate::api::qos_service::Error;
use crate::db::Host;
use crate::{crypto, deploy, jobs, qos_package, AppState};
use anyhow::{anyhow, ensure};
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::{Sqlite, SqlitePool, Transaction};
use std::sync::Arc;

pub const KIND: &str = "qos.install_service";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstallRequest {
    panel_url: String,
    pve_token: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct Delivery {
    panel_url: String,
    token: String,
    pve_token: Option<String>,
    host_binding: String,
    artifact_hash: String,
}

pub(crate) fn binding(host: &Host) -> String {
    crypto::sha256_hex(
        &json!([
            host.id,
            host.host,
            host.port,
            host.username,
            host.host_key_fingerprint,
            host.host_key_known_hosts
        ])
        .to_string(),
    )
}

pub(crate) fn target(host: &Host) -> Result<(), &'static str> {
    if host.host_key_status.as_deref() != Some("confirmed")
        || host
            .host_key_known_hosts
            .as_deref()
            .unwrap_or("")
            .trim()
            .is_empty()
        || host
            .host_key_fingerprint
            .as_deref()
            .unwrap_or("")
            .trim()
            .is_empty()
    {
        return Err("请先在主机详情中确认 SSH 指纹");
    }
    if ![&host.password_encrypted, &host.ssh_key_encrypted]
        .iter()
        .any(|s| s.as_deref().is_some_and(|v| !v.is_empty()))
    {
        return Err("请先在主机设置中保存 SSH 密码或私钥");
    }
    if !(1..=65535).contains(&host.port)
        || host.username.starts_with('-')
        || host.username.contains('@')
        || deploy::validate_ssh_target(&host.username).is_err()
        || host.host.starts_with('-')
        || host.host.contains('@')
        || (host.host.parse::<std::net::IpAddr>().is_err()
            && deploy::validate_ssh_target(&host.host).is_err())
    {
        return Err("请在主机设置中检查 SSH 地址、端口和用户名");
    }
    Ok(())
}

pub(crate) fn ssh_auth(state: &AppState, host: &Host) -> anyhow::Result<deploy::SshAuth> {
    deploy::SshAuth::from_host(
        host.password_encrypted.as_deref(),
        host.ssh_key_encrypted.as_deref(),
        &state.master_key,
    )
    .map_err(|_| anyhow!("无法读取已保存的 SSH 凭据，请在主机设置中重新保存"))
}

fn panel_origin(value: &str) -> Result<String, &'static str> {
    let url = crate::qos_policy::endpoint_url(value.trim())
        .map_err(|_| "面板地址须为节点可访问的 HTTPS 地址，本机可使用 HTTP")?;
    if url.path() != "/" || url.query().is_some() {
        return Err("请输入面板的访问地址，不含路径或查询参数");
    }
    Ok(url.origin().ascii_serialization())
}

fn scoped_token(raw: Option<&str>) -> Result<Option<String>, &'static str> {
    let Some(raw) = raw.filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let token = raw.strip_prefix("PVEAPIToken=").unwrap_or(raw);
    if token.len() > 512 || qos_package::validate_credential(token).is_err() {
        return Err("PVE API 令牌格式应为 user@realm!name=secret");
    }
    Ok(Some(token.to_owned()))
}

pub async fn enqueue(
    state: &Arc<AppState>,
    id: i64,
    actor: &str,
    body: InstallRequest,
) -> Result<(i64, bool), Error> {
    // A duplicate click can recover the same receipt even if this panel's package is now unavailable.
    if let Some(job_id) =
        crate::qos_lifecycle::active_receipt(&mut *state.db.acquire().await?, id, KIND).await?
    {
        return Ok((job_id, true));
    }
    let package_hash = tokio::task::spawn_blocking(|| {
        qos_package::artifact().map(|bin| qos_package::checksum(&bin))
    })
    .await
    .ok()
    .and_then(Result::ok)
    .ok_or(Error(
        StatusCode::SERVICE_UNAVAILABLE,
        "无法读取本版本随附的 QoS 节点程序，请检查面板安装包后重试",
    ))?;
    let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await?;
    if let Some(job_id) = crate::qos_lifecycle::active_receipt(&mut tx, id, KIND).await? {
        return Ok((job_id, true));
    }
    let host = sqlx::query_as::<_, Host>("SELECT * FROM hosts WHERE id=?")
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(Error(StatusCode::NOT_FOUND, "主机不存在"))?;
    target(&host).map_err(|msg| Error(StatusCode::CONFLICT, msg))?;
    let enabled: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM native_qos_nodes WHERE host_id=? AND enabled=1 AND needs_service_update=0)",
    )
    .bind(id)
    .fetch_one(&mut *tx)
    .await?;
    if enabled {
        return Err(Error(
            StatusCode::CONFLICT,
            "请先关闭这台主机的 QoS，再重新安装服务",
        ));
    }
    let delivery = Delivery {
        panel_url: panel_origin(&body.panel_url)
            .map_err(|msg| Error(StatusCode::BAD_REQUEST, msg))?,
        token: crypto::generate_token(),
        pve_token: scoped_token(body.pve_token.as_deref())
            .map_err(|msg| Error(StatusCode::BAD_REQUEST, msg))?,
        host_binding: binding(&host),
        artifact_hash: package_hash,
    };
    let encrypted = crypto::encrypt(&json!(delivery).to_string(), &state.master_key);
    let digest = crypto::sha256_hex(&encrypted);
    let steps = [
        ("检查主机环境", "preflight"),
        ("传输、校验并安装服务", "install"),
    ]
    .into_iter()
    .map(|(name, task)| jobs::StepSpec {
        name: name.to_owned(),
        command: format!("{task}:{digest}"),
        rollback_command: None,
        rerun_safe: false,
    })
    .collect();
    let spec = jobs::JobSpec {
        kind: KIND.to_owned(),
        failure_policy: jobs::POLICY_FAIL_CLOSED.to_owned(),
        steps,
        timeout_secs: 240,
        queue_ttl_secs: 900,
    };
    let (job, _) = jobs::insert_signed(&mut tx, &state.master_key, id, &spec, actor)
        .await
        .map_err(|_| {
            Error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "无法创建安装任务，请重试",
            )
        })?;
    sqlx::query("INSERT INTO qos_installations(host_id,job_id,host_binding,panel_url,payload_enc,pending_hash) VALUES(?,?,?,?,?,?)
        ON CONFLICT(host_id) DO UPDATE SET job_id=excluded.job_id,host_binding=excluded.host_binding,panel_url=excluded.panel_url,payload_enc=excluded.payload_enc,
        pending_hash=excluded.pending_hash,sent=0,confirmed_at=NULL")
        .bind(id).bind(job).bind(delivery.host_binding).bind(delivery.panel_url).bind(encrypted).bind(crypto::sha256_hex(&delivery.token)).execute(&mut *tx).await?;
    sqlx::query(
        "INSERT INTO audit_log(actor,action,target_type,target_id,detail) VALUES (?,?,'host',?,?)",
    )
    .bind(actor)
    .bind(KIND)
    .bind(id)
    .bind(format!("job_id={job}"))
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    jobs::resume_background(state.clone(), job);
    Ok((job, false))
}

pub async fn execute_step(
    state: &AppState,
    job: i64,
    id: i64,
    step: &jobs::JobStep,
) -> anyhow::Result<String> {
    let encrypted: String = sqlx::query_scalar("SELECT payload_enc FROM qos_installations WHERE host_id=? AND job_id=? AND payload_enc IS NOT NULL
        AND NOT EXISTS(SELECT 1 FROM native_qos_nodes WHERE host_id=? AND enabled=1 AND needs_service_update=0)")
        .bind(id).bind(job).bind(id).fetch_optional(&state.db).await?.ok_or_else(|| anyhow!("安装状态已变化，请重新打开节点接入页"))?;
    let (task, digest) = step
        .command
        .split_once(':')
        .ok_or_else(|| anyhow!("安装任务无效"))?;
    ensure!(
        crypto::sha256_hex(&encrypted) == digest,
        "安装任务校验失败，请重新安装"
    );
    let delivery: Delivery = serde_json::from_str(&crypto::decrypt(&encrypted, &state.master_key)?)
        .map_err(|_| anyhow!("安装配置校验失败"))?;
    let host = crate::db::get_host(&state.db, id).await?;
    target(&host).map_err(|msg| anyhow!(msg))?;
    ensure!(
        binding(&host) == delivery.host_binding,
        "主机连接信息或指纹已变更，请重新确认后重试"
    );
    let auth = ssh_auth(state, &host)?;
    match task {
        "preflight" => {
            deploy::ssh_provision(&host, &auth, &qos_package::preflight_command(), &[], 235)
                .await
                .map_err(remote_error)?;
            Ok("主机环境检查通过".into())
        }
        "install" => {
            let node_ip = host.host.clone();
            let data = tokio::task::spawn_blocking(move || -> anyhow::Result<Vec<u8>> {
                let binary = qos_package::artifact().map_err(|_| anyhow!("无法读取随附的 QoS 节点程序"))?;
                ensure!(qos_package::checksum(&binary) == delivery.artifact_hash, "面板安装包已更新，请重试");
                let config = json!({"panel_url":delivery.panel_url,"node_ip":node_ip,"token":delivery.token});
                qos_package::frame(&binary, &config, delivery.pve_token.as_deref()).map_err(|_| anyhow!("无法准备 QoS 服务安装包"))
            }).await??;
            let sent = sqlx::query("UPDATE qos_installations SET sent=1 WHERE host_id=? AND job_id=? AND confirmed_at IS NULL")
                .bind(id).bind(job).execute(&state.db).await?;
            ensure!(sent.rows_affected() == 1, "安装任务已变更");
            deploy::ssh_provision(&host, &auth, &qos_package::install_command(), &data, 235)
                .await
                .map_err(remote_error)?;
            Ok("服务已安装并启动".into())
        }
        _ => Err(anyhow!("未知安装步骤")),
    }
}

// Remote stderr is untrusted. Only fixed explanations enter the job log and the panel.
pub(crate) fn remote_error(error: anyhow::Error) -> anyhow::Error {
    let error = error.to_string();
    let cases = [
        ("QOS_CONTROL_CONFIG", "节点实际运行的服务配置或状态目录与安装记录不符，无法核实虚拟机限额，请检查服务配置后重试"),
        (
            "QOS_CONTROL_IDENTITY",
            "节点上的配对身份或服务文件与安装记录不一致，请核实这台主机的 QoS 安装",
        ),
        ("QOS_CONTROL_UPGRADE", crate::qos_lifecycle::UPGRADE_REASON),
        (
            "QOS_CONTROL_RESTORE",
            "未能核实所有虚拟机的原有限制已恢复。请检查节点的 PVE 权限、虚拟机锁和服务日志后重试",
        ),
        (
            "QOS_CONTROL_REMOVE",
            "未能确认卸载完成。请检查节点上的文件与服务状态后重试",
        ),
        (
            "QOS_CONTROL_SERVICE",
            "未能确认服务状态。请检查节点的 systemd 日志后重试",
        ),
        (
            "Host key verification failed",
            "SSH 主机指纹不匹配，请核实主机身份",
        ),
        ("sudo:", "安装需要 root 或免交互 sudo 权限，请检查 SSH 账户"),
        ("Permission denied", "SSH 认证失败，请检查已保存的主机凭据"),
        (
            "请先为主机配置 SSH 凭据",
            "请在主机设置中保存 SSH 密码或私钥",
        ),
        (
            "QOS_INSTALL_ARCH",
            "主机环境不受支持，请选择 Linux x86-64 的 Proxmox VE 节点",
        ),
        (
            "QOS_INSTALL_PRIV",
            "安装需要 root 或免交互 sudo 权限，请检查 SSH 账户",
        ),
        (
            "QOS_INSTALL_SYSTEMD",
            "请确认节点已安装 Python 3 且 systemd 可用，再重试",
        ),
        (
            "QOS_INSTALL_NO_RECEIPT",
            "节点未返回操作回执，请核实 SSH 连接与服务状态后重试",
        ),
        (
            "QOS_INSTALL_PACKAGE",
            "无法校验或写入节点程序，请检查安装包、磁盘和目标目录后重试",
        ),
        ("QOS_INSTALL_CHECKSUM", "传输校验失败，请重试"),
        (
            "QOS_INSTALL_CONFIG",
            "安装配置校验失败，请检查现有配置与面板地址",
        ),
        (
            "QOS_INSTALL_RECOVERY",
            "节点未能恢复原服务，请检查服务状态后重试",
        ),
        (
            "QOS_INSTALL_SERVICE",
            "节点服务启动失败，请检查服务日志后重试",
        ),
        (
            "Connection refused",
            "SSH 连接被拒绝，请检查地址、端口与 SSH 服务",
        ),
        ("timed out", "SSH 连接超时，请检查主机网络后重试"),
    ];
    anyhow!(cases
        .into_iter()
        .find(|(code, _)| error.contains(code))
        .map(|(_, msg)| msg)
        .unwrap_or("未能确认主机操作结果，请检查 SSH 连接、节点权限与服务状态后重试"))
}

pub async fn clear_finished(db: &SqlitePool, job: Option<i64>) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE qos_installations SET payload_enc=NULL,pending_hash=NULL
      WHERE (payload_enc IS NOT NULL OR pending_hash IS NOT NULL) AND (? IS NULL OR job_id=?)
      AND job_id IN (SELECT id FROM jobs WHERE status NOT IN ('queued','running'))",
    )
    .bind(job)
    .bind(job)
    .execute(db)
    .await?;
    Ok(())
}

/// Called in the same transaction that publishes the successful job. A heartbeat cannot enroll a host.
pub async fn activate_installed(
    tx: &mut Transaction<'_, Sqlite>,
    job: i64,
    id: i64,
) -> anyhow::Result<()> {
    let (pinned, hash): (String, String) = sqlx::query_as(
        "SELECT i.host_binding,i.pending_hash FROM qos_installations i JOIN jobs j ON j.id=i.job_id
         WHERE i.host_id=? AND j.id=? AND j.host_id=i.host_id AND j.kind=? AND j.status='running'
         AND i.sent=1 AND i.pending_hash IS NOT NULL AND i.payload_enc IS NOT NULL",
    )
    .bind(id)
    .bind(job)
    .bind(KIND)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or_else(|| anyhow!("安装凭据已变更，请在所选主机重新安装"))?;
    let host: Host = sqlx::query_as("SELECT * FROM hosts WHERE id=?")
        .bind(id)
        .fetch_one(&mut **tx)
        .await?;
    ensure!(
        host.host_key_status.as_deref() == Some("confirmed") && binding(&host) == pinned,
        "主机连接信息或指纹已变更，请重新确认后重试"
    );
    let updated = sqlx::query("INSERT INTO native_qos_nodes(host_id,token_hash,enabled,installed_at)
        VALUES (?,?,1,unixepoch()) ON CONFLICT(host_id) DO UPDATE SET token_hash=excluded.token_hash, enabled=1,
        installed_at=COALESCE(native_qos_nodes.installed_at,excluded.installed_at),ready=0,last_seen=NULL,legacy_running=NULL,
        service_job_id=CASE WHEN native_qos_nodes.needs_service_update=1 AND EXISTS
          (SELECT 1 FROM jobs WHERE id=native_qos_nodes.service_job_id AND kind IN ('qos.stop_service','qos.uninstall_service'))
          THEN native_qos_nodes.service_job_id END,needs_service_update=0
        WHERE native_qos_nodes.enabled=0 OR native_qos_nodes.needs_service_update=1")
        .bind(id).bind(hash).execute(&mut **tx).await?;
    ensure!(updated.rows_affected() == 1, "主机状态已变更，请刷新");
    sqlx::query("UPDATE qos_installations SET confirmed_at=NULL,pending_hash=NULL,payload_enc=NULL WHERE job_id=?")
        .bind(job).execute(&mut **tx).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::Method;

    #[test]
    fn provisioning_accepts_only_a_panel_origin_and_a_scoped_token() {
        assert_eq!(
            crate::auth::required_role(&Method::POST, "/qos/native/nodes/9/install"),
            crate::auth::Role::SuperAdmin
        );
        assert_eq!(
            panel_origin(" https://panel.example.test:8443/ ").unwrap(),
            "https://panel.example.test:8443"
        );
        assert_eq!(
            panel_origin("http://[::1]:8000").unwrap(),
            "http://[::1]:8000"
        );
        for bad in [
            "http://panel.example.test",
            "https://u:p@panel.example.test",
            "https://panel.example.test/inventory",
            "https://panel.example.test/?key=x",
        ] {
            assert!(panel_origin(bad).is_err());
        }
        assert!(scoped_token(None).unwrap().is_none());
        assert_eq!(
            scoped_token(Some("PVEAPIToken=svc@pve!limits=sample"))
                .unwrap()
                .as_deref(),
            Some("svc@pve!limits=sample")
        );
        for bad in [
            "secret",
            "!id=secret",
            "@realm!id=secret",
            "u@pve!=s",
            "u@pve!id=x\n",
        ] {
            assert!(scoped_token(Some(bad)).is_err());
        }
    }

    #[tokio::test]
    async fn only_a_successful_bound_install_changes_the_active_credential() {
        let db = crate::mfa_tests::memory_db().await;
        let id: i64 = sqlx::query_scalar(
            "INSERT INTO hosts(name,host,host_key_status,host_key_fingerprint,host_key_known_hosts)
            VALUES ('test','pve.example.test','confirmed','original','pinned') RETURNING id",
        )
        .fetch_one(&db)
        .await
        .unwrap();
        let host = crate::db::get_host(&db, id).await.unwrap();
        let job:i64=sqlx::query_scalar("INSERT INTO jobs(host_id,kind,payload,signature,seq,status) VALUES(?,?,'fixture','fixture',1,'running') RETURNING id")
            .bind(id).bind(KIND).fetch_one(&db).await.unwrap();
        sqlx::query("INSERT INTO native_qos_nodes(host_id,token_hash,enabled) VALUES(?,'old',0)")
            .bind(id)
            .execute(&db)
            .await
            .unwrap();
        sqlx::query("INSERT INTO qos_installations(host_id,job_id,host_binding,payload_enc,pending_hash,sent) VALUES(?,?,?,'private','next',1)")
            .bind(id).bind(job).bind(binding(&host)).execute(&db).await.unwrap();
        sqlx::query("UPDATE hosts SET host_key_fingerprint='reassigned'")
            .execute(&db)
            .await
            .unwrap();
        let mut tx = db.begin().await.unwrap();
        assert!(activate_installed(&mut tx, job, id).await.is_err());
        tx.rollback().await.unwrap();
        sqlx::query("UPDATE hosts SET host_key_fingerprint='original'")
            .execute(&db)
            .await
            .unwrap();
        let mut tx = db.begin().await.unwrap();
        activate_installed(&mut tx, job, id).await.unwrap();
        let enabled:(bool,bool,Option<i64>)=sqlx::query_as("SELECT enabled,installed_at IS NOT NULL,last_seen FROM native_qos_nodes WHERE token_hash='next'")
            .fetch_one(&mut *tx).await.unwrap();
        assert_eq!(enabled, (true, true, None));
        assert!(activate_installed(&mut tx, job, id).await.is_err());
        tx.rollback().await.unwrap();
        // Simulate losing the SSH acknowledgement before recording a successful job.
        crate::jobs::reconcile_on_boot(&db).await.unwrap();
        let state: (String, bool, Option<String>, Option<String>) = sqlx::query_as(
            "SELECT token_hash,enabled,payload_enc,pending_hash
            FROM native_qos_nodes JOIN qos_installations USING(host_id)",
        )
        .fetch_one(&db)
        .await
        .unwrap();
        assert_eq!(state, ("old".into(), false, None, None));
        let mut tx = db.begin().await.unwrap();
        assert!(activate_installed(&mut tx, job, id).await.is_err());
    }
}
