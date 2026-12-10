//! Signed, per-host service controls. The database records the new state only after the host replies.
use crate::api::qos_service::Error;
use crate::{crypto, db::Host, deploy, jobs, qos_install, qos_package, AppState};
use anyhow::{anyhow, ensure};
use axum::http::StatusCode;
use sqlx::{Sqlite, SqliteConnection, Transaction};
use std::sync::Arc;

const STEP_TIMEOUT_SECS: u64 = 600;
pub const UPGRADE_REASON: &str = "此节点程序不支持验证限速恢复。请更新节点程序，再重试本次操作";

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Start,
    Stop,
    Uninstall,
}

impl Action {
    pub fn from_kind(kind: &str) -> Option<Self> {
        match kind {
            "qos.start_service" => Some(Self::Start),
            "qos.stop_service" => Some(Self::Stop),
            "qos.uninstall_service" => Some(Self::Uninstall),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Start => "start",
            Self::Stop => "stop",
            Self::Uninstall => "uninstall",
        }
    }

    fn kind(self) -> &'static str {
        match self {
            Self::Start => "qos.start_service",
            Self::Stop => "qos.stop_service",
            Self::Uninstall => "qos.uninstall_service",
        }
    }

    fn step_name(self) -> &'static str {
        match self {
            Self::Start => "启动并验证 QoS 服务",
            Self::Stop => "停止并验证 QoS 服务",
            Self::Uninstall => "停止服务并移除程序和服务单元",
        }
    }
}

/// The caller takes a SQLite write lock before using this check to enqueue a new operation.
pub async fn active_receipt(
    conn: &mut SqliteConnection,
    id: i64,
    kind: &str,
) -> Result<Option<i64>, Error> {
    let active: Option<(i64, String)> = sqlx::query_as(
        "SELECT id,kind FROM jobs WHERE host_id=? AND status IN ('queued','running')
         AND kind IN ('qos.install_service','qos.start_service','qos.stop_service','qos.uninstall_service')
         ORDER BY id DESC LIMIT 1",
    ).bind(id).fetch_optional(conn).await?;
    match active {
        Some((job, active_kind)) if active_kind == kind => Ok(Some(job)),
        Some(_) => Err(Error(
            StatusCode::CONFLICT,
            "这台主机有 QoS 任务正在执行，请查看任务进度",
        )),
        None => Ok(None),
    }
}

// A re-pair, reassigned host, changed fingerprint or superseded receipt invalidates a queued action.
async fn target(conn: &mut SqliteConnection, id: i64) -> Result<(Host, String), Error> {
    let host: Host = sqlx::query_as("SELECT * FROM hosts WHERE id=?")
        .bind(id)
        .fetch_optional(&mut *conn)
        .await?
        .ok_or(Error(StatusCode::NOT_FOUND, "主机不存在"))?;
    let (token, installation): (String, Option<String>) = sqlx::query_as(
        "SELECT n.token_hash, i.host_binding FROM native_qos_nodes n
         LEFT JOIN qos_installations i ON i.host_id=n.host_id WHERE n.host_id=? AND n.installed_at IS NOT NULL",
    ).bind(id).fetch_optional(&mut *conn).await?.ok_or(Error(StatusCode::CONFLICT, "这台主机尚未安装 QoS"))?;
    qos_install::target(&host).map_err(|e| Error(StatusCode::CONFLICT, e))?;
    let binding = qos_install::binding(&host);
    if installation.is_some_and(|pinned| pinned != binding) {
        return Err(Error(
            StatusCode::CONFLICT,
            "当前主机与安装记录的 SSH 身份不一致，请核实主机信息",
        ));
    }
    Ok((host, token))
}

fn generation(host: &Host, token_hash: &str) -> String {
    crypto::sha256_hex(&format!("{}:{token_hash}", qos_install::binding(host)))
}

pub async fn enqueue(
    state: &Arc<AppState>,
    id: i64,
    actor: &str,
    action: Action,
) -> Result<(i64, bool), Error> {
    let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await?;
    if let Some(job) = active_receipt(&mut tx, id, action.kind()).await? {
        return Ok((job, true));
    }
    if action == Action::Uninstall {
        let done: Option<i64> = sqlx::query_scalar(
            "SELECT j.id FROM native_qos_nodes n JOIN jobs j ON j.id=n.service_job_id
             WHERE n.host_id=? AND n.installed_at IS NULL AND j.kind=? AND j.status='succeeded'",
        )
        .bind(id)
        .bind(action.kind())
        .fetch_optional(&mut *tx)
        .await?;
        if let Some(job) = done {
            return Ok((job, true));
        }
    }
    let (host, token_hash) = target(&mut tx, id).await?;
    let pin = generation(&host, &token_hash);
    let step = |name: &str, operation: &str| jobs::StepSpec {
        name: name.into(),
        command: format!("{operation}:{pin}"),
        rollback_command: None,
        rerun_safe: false,
    };
    let mut steps = Vec::new();
    if action != Action::Start {
        steps.push(step("恢复并核实虚拟机原有限制", "restore"));
    }
    steps.push(step(action.step_name(), action.name()));
    let spec = jobs::JobSpec {
        kind: action.kind().into(),
        failure_policy: jobs::POLICY_FAIL_CLOSED.into(),
        steps,
        timeout_secs: STEP_TIMEOUT_SECS as i64,
        queue_ttl_secs: 900,
    };
    let (job, _) = jobs::insert_signed(&mut tx, &state.master_key, id, &spec, actor)
        .await
        .map_err(|_| Error(StatusCode::INTERNAL_SERVER_ERROR, "无法创建 QoS 服务任务"))?;
    sqlx::query("UPDATE native_qos_nodes SET service_job_id=? WHERE host_id=?")
        .bind(job)
        .bind(id)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "INSERT INTO audit_log(actor,action,target_type,target_id,detail) VALUES(?,?,'host',?,?)",
    )
    .bind(actor)
    .bind(action.kind())
    .bind(id)
    .bind(format!("job_id={job}"))
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    jobs::resume_background(state.clone(), job);
    Ok((job, false))
}

async fn checked_target(
    conn: &mut SqliteConnection,
    job: &jobs::Job,
    pin: &str,
) -> anyhow::Result<(Host, String)> {
    let current: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM native_qos_nodes n
        JOIN jobs j ON j.id=n.service_job_id AND j.host_id=n.host_id WHERE n.host_id=? AND n.installed_at IS NOT NULL
        AND j.id=? AND j.kind=? AND j.status='running')")
        .bind(job.host_id).bind(job.id).bind(&job.kind).fetch_one(&mut *conn).await?;
    ensure!(current, "QoS 任务已被取代或中断，请刷新节点状态");
    let (host, token_hash) = target(conn, job.host_id).await.map_err(|e| anyhow!(e.1))?;
    ensure!(
        generation(&host, &token_hash) == pin,
        "主机或配对身份已变更，已取消本次操作"
    );
    Ok((host, token_hash))
}

pub async fn execute_step(
    state: &AppState,
    job: &jobs::Job,
    action: Action,
    step: &jobs::JobStep,
) -> anyhow::Result<String> {
    let (operation, pin) = step
        .command
        .split_once(':')
        .ok_or_else(|| anyhow!("服务任务格式无效"))?;
    ensure!(
        operation == action.name() || operation == "restore" && action != Action::Start,
        "未知服务操作"
    );
    let (host, token_hash) = checked_target(&mut *state.db.acquire().await?, job, pin).await?;
    let auth = qos_install::ssh_auth(state, &host)?;
    let command = qos_package::service_command(operation)?;
    if let Err(e) = deploy::ssh_provision(
        &host,
        &auth,
        &command,
        token_hash.as_bytes(),
        STEP_TIMEOUT_SECS - 5,
    )
    .await
    {
        let message = qos_install::remote_error(e);
        if message.to_string() == UPGRADE_REASON {
            sqlx::query("UPDATE native_qos_nodes SET needs_service_update=1 WHERE host_id=? AND service_job_id=?")
                .bind(job.host_id).bind(job.id).execute(&state.db).await?;
        }
        return Err(message);
    }
    Ok(if operation == "restore" {
        "已核实这台主机的 QoS 限制已解除"
    } else {
        "节点已确认服务操作完成"
    }
    .into())
}

pub async fn finish(
    tx: &mut Transaction<'_, Sqlite>,
    job: &jobs::Job,
    action: Action,
    last: &jobs::JobStep,
) -> anyhow::Result<()> {
    let (operation, pin) = last
        .command
        .split_once(':')
        .ok_or_else(|| anyhow!("服务任务缺少回执"))?;
    ensure!(operation == action.name(), "服务任务步骤不匹配");
    checked_target(tx, job, pin).await?;
    let completed: i64 =
        sqlx::query_scalar("SELECT count(*) FROM job_steps WHERE job_id=? AND status='succeeded'")
            .bind(job.id)
            .fetch_one(&mut **tx)
            .await?;
    ensure!(completed == last.seq, "服务操作缺少已验证的主机回执");
    if action == Action::Uninstall {
        sqlx::query("UPDATE native_qos_nodes SET enabled=0,installed_at=NULL,switched_at=NULL,token_hash='uninstalled:'||host_id,
            ready=0,last_seen=NULL,legacy_running=NULL,needs_service_update=0 WHERE host_id=?")
            .bind(job.host_id).execute(&mut **tx).await?;
        sqlx::query("DELETE FROM qos_installations WHERE host_id=?")
            .bind(job.host_id)
            .execute(&mut **tx)
            .await?;
    } else {
        sqlx::query("UPDATE native_qos_nodes SET enabled=?,ready=0 WHERE host_id=?")
            .bind(action == Action::Start)
            .bind(job.host_id)
            .execute(&mut **tx)
            .await?;
    }
    Ok(())
}
