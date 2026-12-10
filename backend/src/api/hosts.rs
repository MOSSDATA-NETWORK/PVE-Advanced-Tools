use axum::{extract::{Path, State}, Json};
use axum_extra::extract::CookieJar;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;
use crate::{AppState, db};

#[derive(Deserialize)]
pub struct ScanVmRequest {
    pub vmid: String,
    pub allow_running: Option<bool>,
}

#[derive(Deserialize)]
pub struct ReorderHostsRequest {
    pub ids: Vec<i64>,
}

pub async fn list(State(state): State<Arc<AppState>>) -> Json<Value> {
    match db::list_hosts(&state.db).await {
        Ok(hosts) => {
            let public: Vec<_> = hosts.iter().map(|h| h.to_public()).collect();
            Json(json!({"ok": true, "data": public}))
        }
        Err(e) => Json(json!({"ok": false, "error": e.to_string()})),
    }
}

/// 调整主机展示顺序（拖动排序）
pub async fn reorder(State(state): State<Arc<AppState>>, jar: CookieJar, Json(body): Json<ReorderHostsRequest>) -> Json<Value> {
    let actor = crate::audit::actor_from_cookie(&state.db, &jar).await;
    if let Err(e) = db::reorder_hosts(&state.db, &body.ids).await {
        return Json(json!({"ok": false, "error": e.to_string()}));
    }
    crate::audit::log(&state.db, &actor, "host.reorder", Some("host"), None,
        Some(&format!("count={}", body.ids.len())), None).await;
    match db::list_hosts(&state.db).await {
        Ok(hosts) => {
            let public: Vec<_> = hosts.iter().map(|h| h.to_public()).collect();
            Json(json!({"ok": true, "data": public}))
        }
        Err(e) => Json(json!({"ok": false, "error": e.to_string()})),
    }
}

pub async fn get(State(state): State<Arc<AppState>>, Path(id): Path<i64>) -> Json<Value> {
    match db::get_host(&state.db, id).await {
        Ok(host) => Json(json!({"ok": true, "data": host.to_public()})),
        Err(e) => Json(json!({"ok": false, "error": e.to_string()})),
    }
}

/// 主机组件安装状态（host_components ��细，主机详情页用）
pub async fn components(State(state): State<Arc<AppState>>, Path(id): Path<i64>) -> Json<Value> {
    let rows = sqlx::query_as::<_, (String, String, Option<String>, Option<String>)>(
        "SELECT component, status, detail, updated_at FROM host_components WHERE host_id=? ORDER BY component"
    ).bind(id).fetch_all(&state.db).await;
    match rows {
        Ok(r) => Json(json!({"ok": true, "data": r.iter().map(|(c, st, d, t)| json!({
            "component": c, "status": st, "detail": d, "updated_at": t
        })).collect::<Vec<_>>()})),
        Err(e) => Json(json!({"ok": false, "error": e.to_string()})),
    }
}

/// 添加主机：保存凭据后抓取 SSH 主机密钥指纹，待用户确认后才允许部署与执行任务
pub async fn create(State(state): State<Arc<AppState>>, jar: CookieJar, Json(body): Json<db::CreateHost>) -> Json<Value> {
    let actor = crate::audit::actor_from_cookie(&state.db, &jar).await;
    let host = match db::create_host(&state.db, body, &state.master_key).await {
        Ok(h) => h,
        Err(e) => return Json(json!({"ok": false, "error": e.to_string()})),
    };

    crate::audit::log(&state.db, &actor, "host.create", Some("host"), Some(host.id),
        Some(&format!("{} ({}:{})", host.name, host.host, host.port)), None).await;

    // 抓取主机密钥指纹（TOFU：首次接入需用户确认）
    match crate::hostkey::scan(&host.host, host.port as u16).await {
        Ok((line, fingerprint)) => {
            let _ = sqlx::query("UPDATE hosts SET host_key_fingerprint=?, host_key_known_hosts=?, host_key_status='pending' WHERE id=?")
                .bind(&fingerprint).bind(&line).bind(host.id)
                .execute(&state.db).await;
            let host = db::get_host(&state.db, host.id).await.unwrap_or(host);
            Json(json!({
                "ok": true,
                "data": host.to_public(),
                "message": "主机已添加。请核对并确认 SSH 指纹后再部署组件",
            }))
        }
        Err(e) => Json(json!({
            "ok": true,
            "data": host.to_public(),
            "warning": format!("主机已添加，但指纹抓取失败（可稍后重试）: {}", e),
        })),
    }
}

pub async fn update(State(state): State<Arc<AppState>>, jar: CookieJar, Path(id): Path<i64>, Json(body): Json<db::UpdateHost>) -> Json<Value> {
    let actor = crate::audit::actor_from_cookie(&state.db, &jar).await;
    // 地址/端口变更后原指纹失效，需要重新确认
    let addr_changed = body.host.is_some() || body.port.is_some();
    match db::update_host(&state.db, id, body, &state.master_key).await {
        Ok(host) => {
            if addr_changed {
                let _ = sqlx::query("UPDATE hosts SET host_key_status='pending' WHERE id=?")
                    .bind(id).execute(&state.db).await;
                let _ = crate::hostkey::write_known_hosts(&state.db, &state.known_hosts_path).await;
            }
            crate::audit::log(&state.db, &actor, "host.update", Some("host"), Some(id), None, None).await;
            Json(json!({"ok": true, "data": host.to_public()}))
        }
        Err(e) => Json(json!({"ok": false, "error": e.to_string()})),
    }
}

pub async fn delete(State(state): State<Arc<AppState>>, jar: CookieJar, Path(id): Path<i64>) -> Json<Value> {
    let actor = crate::audit::actor_from_cookie(&state.db, &jar).await;
    let name = db::get_host(&state.db, id).await.map(|h| h.name).unwrap_or_default();
    match db::delete_host(&state.db, id).await {
        Ok(_) => {
            crate::audit::log(&state.db, &actor, "host.delete", Some("host"), Some(id),
                Some(&name), None).await;
            let _ = crate::hostkey::write_known_hosts(&state.db, &state.known_hosts_path).await;
            Json(json!({"ok": true}))
        }
        Err(e) => Json(json!({"ok": false, "error": e.to_string()})),
    }
}

/// 抓取/刷新主机 SSH 指纹（地址变更或首次接入失败时重试）
pub async fn hostkey_scan(State(state): State<Arc<AppState>>, Path(id): Path<i64>) -> Json<Value> {
    let host = match db::get_host(&state.db, id).await {
        Ok(h) => h,
        Err(e) => return Json(json!({"ok": false, "error": e.to_string()})),
    };
    match crate::hostkey::scan(&host.host, host.port as u16).await {
        Ok((line, fingerprint)) => {
            // 已确认指纹与新抓取不一致 → 提示可能的中间人风险，需重新确认
            let changed = host.host_key_fingerprint.as_deref().map(|old| old != fingerprint).unwrap_or(false);
            let _ = sqlx::query("UPDATE hosts SET host_key_fingerprint=?, host_key_known_hosts=?, host_key_status='pending' WHERE id=?")
                .bind(&fingerprint).bind(&line).bind(id)
                .execute(&state.db).await;
            let _ = crate::hostkey::write_known_hosts(&state.db, &state.known_hosts_path).await;
            Json(json!({
                "ok": true,
                "data": {"fingerprint": fingerprint, "changed": changed},
                "warning": if changed { Some("指纹与已确认值不一致，请确认主机未被替换或劫持") } else { None::<&str> },
            }))
        }
        Err(e) => Json(json!({"ok": false, "error": format!("指纹抓取失败: {}", e)})),
    }
}

#[derive(Deserialize)]
pub struct HostkeyConfirmRequest {
    /// 用户在弹窗中核对过的指纹：条件确认，防并发重扫替换（TOCTOU）
    pub fingerprint: String,
}

/// 确认主机指纹：请求必须携带用户已核对的指纹，条件更新；随后自动部署检测脚本并探测能力
pub async fn hostkey_confirm(State(state): State<Arc<AppState>>, jar: CookieJar, Path(id): Path<i64>, Json(body): Json<HostkeyConfirmRequest>) -> Json<Value> {
    let actor = crate::audit::actor_from_cookie(&state.db, &jar).await;
    let host = match db::get_host(&state.db, id).await {
        Ok(h) => h,
        Err(e) => return Json(json!({"ok": false, "error": e.to_string()})),
    };
    if host.host_key_fingerprint.is_none() {
        return Json(json!({"ok": false, "error": "尚未抓取指纹，请先执行指纹扫描"}));
    }

    // 条件确认：只有当前库中指纹与用户核对值一致才生效
    let r = match sqlx::query("UPDATE hosts SET host_key_status='confirmed' WHERE id=? AND host_key_fingerprint=?")
        .bind(id).bind(&body.fingerprint).execute(&state.db).await {
        Ok(r) => r,
        Err(e) => return Json(json!({"ok": false, "error": e.to_string()})),
    };
    if r.rows_affected() == 0 {
        return Json(json!({"ok": false, "error": "指纹已变化（可能被重新扫描），请重新核对后再确认"}));
    }
    // 写入失败时回退为 pending，不留「已确认但 known_hosts 缺失」状态
    if let Err(e) = crate::hostkey::write_known_hosts(&state.db, &state.known_hosts_path).await {
        let _ = sqlx::query("UPDATE hosts SET host_key_status='pending' WHERE id=?")
            .bind(id).execute(&state.db).await;
        return Json(json!({"ok": false, "error": format!("known_hosts 写入失败，状态已回退为待确认: {}", e)}));
    }
    crate::audit::log(&state.db, &actor, "host.hostkey_confirm", Some("host"), Some(id),
        host.host_key_fingerprint.as_deref(), None).await;

    // 自动部署检测脚本（指纹固定连接）
    let auth = match make_ssh_auth(&host, &state.master_key) {
        Ok(a) => a,
        Err(e) => return Json(json!({"ok": false, "error": e.to_string()})),
    };
    let kh = Some(state.known_hosts_path.as_str());
    let deploy_msg = match crate::deploy::deploy_script_kh(&host.host, host.port as u16, &host.username, &auth, kh).await {
        Ok(_) => {
            let _ = db::update_host_agent_status(&state.db, id, true).await;
            let _ = db::update_host_status(&state.db, id, "online").await;
            "，检测脚本已部署".to_string()
        }
        Err(e) => format!("，但脚本部署失败: {}", e),
    };

    // 能力探测（PVE 版本/架构）
    let probe_msg = match crate::probe::probe_capabilities(&state, id).await {
        Ok(caps) => format!("，PVE 主版本: {}", caps.pve_major.map(|v| v.to_string()).unwrap_or_else(|| "未识别".into())),
        Err(_) => String::new(),
    };

    Json(json!({"ok": true, "message": format!("指纹已确认{}{}", deploy_msg, probe_msg)}))
}

/// 手动触发能力探测
pub async fn probe(State(state): State<Arc<AppState>>, Path(id): Path<i64>) -> Json<Value> {
    match crate::probe::probe_capabilities(&state, id).await {
        Ok(caps) => Json(json!({"ok": true, "data": caps})),
        Err(e) => Json(json!({"ok": false, "error": e.to_string()})),
    }
}

pub async fn test_connection(State(state): State<Arc<AppState>>, Path(id): Path<i64>) -> Json<Value> {
    let host = match db::get_host(&state.db, id).await {
        Ok(h) => h,
        Err(e) => return Json(json!({"ok": false, "error": e.to_string()})),
    };
    if host.host_key_status.as_deref() != Some("confirmed") {
        return Json(json!({"ok": false, "error": "请先确认 SSH 主机指纹"}));
    }

    let auth = match make_ssh_auth(&host, &state.master_key) {
        Ok(a) => a,
        Err(e) => return Json(json!({"ok": false, "error": e.to_string()})),
    };
    let kh = Some(state.known_hosts_path.as_str());
    match crate::deploy::deploy_script_kh(&host.host, host.port as u16, &host.username, &auth, kh).await {
        Ok(_) => {
            let _ = db::update_host_status(&state.db, id, "online").await;
            let _ = db::update_host_agent_status(&state.db, id, true).await;
            Json(json!({"ok": true, "message": "连接成功，检测脚本已部署"}))
        }
        Err(e) => {
            let _ = db::update_host_status(&state.db, id, "offline").await;
            Json(json!({"ok": false, "error": format!("连接失败: {}", e)}))
        }
    }
}

pub async fn deploy(State(state): State<Arc<AppState>>, jar: CookieJar, Path(id): Path<i64>) -> Json<Value> {
    let actor = crate::audit::actor_from_cookie(&state.db, &jar).await;
    let host = match db::get_host(&state.db, id).await {
        Ok(h) => h,
        Err(e) => return Json(json!({"ok": false, "error": e.to_string()})),
    };
    if host.host_key_status.as_deref() != Some("confirmed") {
        return Json(json!({"ok": false, "error": "请先确认 SSH 主机指纹"}));
    }

    let auth = match make_ssh_auth(&host, &state.master_key) {
        Ok(a) => a,
        Err(e) => return Json(json!({"ok": false, "error": e.to_string()})),
    };
    let kh = Some(state.known_hosts_path.as_str());
    match crate::deploy::deploy_script_kh(&host.host, host.port as u16, &host.username, &auth, kh).await {
        Ok(_) => {
            let _ = db::update_host_agent_status(&state.db, host.id, true).await;
            crate::audit::log(&state.db, &actor, "host.deploy_agent", Some("host"), Some(id), None, None).await;
            Json(json!({"ok": true, "message": "检测脚本已部署"}))
        }
        Err(e) => Json(json!({"ok": false, "error": format!("部署失败: {}", e)})),
    }
}

pub async fn scan_vm(State(state): State<Arc<AppState>>, jar: CookieJar, Path(id): Path<i64>, Json(body): Json<ScanVmRequest>) -> Json<Value> {
    let actor = crate::audit::actor_from_cookie(&state.db, &jar).await;
    // VMID 必须为纯数字（会拼入远程命令）
    if let Err(e) = crate::deploy::validate_vmid(&body.vmid) {
        return Json(json!({"ok": false, "error": e.to_string()}));
    }
    let host = match db::get_host(&state.db, id).await {
        Ok(h) => h,
        Err(e) => return Json(json!({"ok": false, "error": e.to_string()})),
    };
    match scan_one_vm(&state, &host, &body.vmid, body.allow_running.unwrap_or(true), Some(&actor)).await {
        Ok(message) => Json(json!({"ok": true, "message": message})),
        Err(error) => Json(json!({"ok": false, "error": error})),
    }
}

/// 扫描一台 VM 的磁盘并更新结果（单台与批量共用）。Ok = 说明，Err = 失败原因。
/// 同一台主机一次只扫一块盘；audit_actor 为 None 时不逐台写审计（批量只记开始和结束）
pub(crate) async fn scan_one_vm(state: &AppState, host: &db::Host, vmid: &str, allow_running: bool, audit_actor: Option<&str>) -> Result<String, String> {
    crate::deploy::validate_vmid(vmid).map_err(|e| e.to_string())?;
    if host.host_key_status.as_deref() != Some("confirmed") {
        return Err("请先确认 SSH 主机指纹".to_string());
    }
    let auth = make_ssh_auth(host, &state.master_key).map_err(|e| e.to_string())?;

    let lock = state.job_locks.get(host.id);
    let _guard = lock.lock().await;
    let output = crate::deploy::run_disk_scan_opts(
        &host.host,
        host.port as u16,
        &host.username,
        &auth,
        vmid,
        Some(&state.known_hosts_path),
        allow_running,
        true,
    )
    .await
    .map_err(|e| format!("扫描失败: {}", e))?;
    if let Some(actor) = audit_actor {
        crate::audit::log(&state.db, actor, "host.scan_vm", Some("host"), Some(host.id), Some(&format!("vmid={}", vmid)), None).await;
    }
    let result = crate::detect::parse_output(&output).ok()
        .and_then(|o| o.results.into_iter().find(|r| r.vmid == vmid));
    let Some(result) = result else {
        return Err("扫描超时或中断，没有得到结果".to_string());
    };
    // 没查成时不改动已保存的结果
    if result.status == "error" {
        return Err(disk_error(&result.evidence).to_string());
    }
    match crate::detect::apply_result(&state.db, 0, host.id, &result).await {
        Ok((Some(_), _)) => Ok(format!("VM {} 磁盘扫描完成，结果已更新", vmid)),
        Ok((None, _)) => Ok(format!("VM {} 的磁盘里没有发现。原来的结果是在运行中的 VM 里查到的，开机后重新扫描才会更新", vmid)),
        Err(e) => Err(e.to_string()),
    }
}

/// 磁盘扫描没查成的原因
fn disk_error(code: &str) -> &'static str {
    match code {
        "no_config" => "主机上没有这台 VM",
        "vm_not_stopped" => "只能扫描已关机的 VM 的磁盘",
        "vm_locked" => "VM 正在备份、迁移或处于其他锁定状态，请稍后再试",
        "vm_started" => "扫描期间 VM 开机了，结果已作废",
        "host_busy" => "主机负载高或可用内存不足 2 GB，请稍后再试",
        "io_pressure" => "主机磁盘 IO 正处于高峰窗口，为避免加重 IO 风暴已跳过，请稍后再扫",
        "no_disk" => "VM 没有磁盘",
        "disk_unavailable" => "读不到 VM 的磁盘：LVM 卷在关机后未激活，或不支持这种存储",
        "no_linux_root" => "没有找到 Linux 系统：可能是 Windows、加密磁盘或不支持的文件系统",
        "encrypted_disk" => "磁盘已加密（LUKS / BitLocker），无法只读检查：需引导客户安装 Guest Agent，或人工确认客户系统",
        "routeros_vm" => "RouterOS / MikroTik 网络设备系统，不能按 Linux 检查：请人工确认客户用途（常见于代理 / 流量转发）",
        "check_incomplete" => "没有发现，但有目录没查完或没能挂载，不能确认没有问题",
        _ => "扫描失败：主机上无法启动用于检查的临时虚拟机",
    }
}

fn make_ssh_auth(host: &db::Host, master_key: &[u8]) -> anyhow::Result<crate::deploy::SshAuth> {
    crate::deploy::SshAuth::from_host(
        host.password_encrypted.as_deref(),
        host.ssh_key_encrypted.as_deref(),
        master_key,
    )
}
