//! M4 ARP 降噪 API：运行模式（passive/static）、灰度白名单、static 映射表
//! 全部变更经任务框架下发；ARP 类任务一律 fail-open（不断网优先）
use axum::{extract::{Path, State}, Json};
use axum_extra::extract::CookieJar;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;
use crate::AppState;

fn valid_ipv4(s: &str) -> bool {
    s.split('.').count() == 4
        && s.split('.').all(|p| p.parse::<u8>().is_ok())
}

/// PVE VMID 合法范围
fn valid_vmid(v: i64) -> bool {
    (1..=999_999_999).contains(&v)
}

/// 网卡序号范围（PVE net0-net31）
fn valid_nic(n: i64) -> bool {
    (0..=31).contains(&n)
}

// ---- 导入节点正在用的集群共享名单 ----

/// 手工安装版（PVE-shell）和旧版平台都读 /etc/pve 下的共享名单。节点有了自己的 /etc/pve-arpfilter 就不再导入。
/// /etc/pve/local 不存在 = 集群文件系统没挂上，当作读取失败
const NODE_LISTS_CMD: &str = "[ -e /etc/pve/local ] || { echo '/etc/pve 未挂载' >&2; exit 1; }; D=/etc/pve-arpfilter; \
    [ -d $D ] || cat /etc/pve/arpfilter.whitelist 2>/dev/null; echo; echo ==; [ -d $D ] || grep -H '' /etc/pve/arpfilter/*.ips 2>/dev/null; true";

/// 每次下发名单前调用，返回给操作者看的说明（没导入则为空）。
/// 节点原来只过滤部分 VM 时，不导入白名单就会变成全部过滤
async fn import_node_lists(state: &Arc<AppState>, host_id: i64) -> anyhow::Result<String> {
    let host = crate::db::get_host(&state.db, host_id).await?;
    if host.host_key_status.as_deref() != Some("confirmed") {
        return Err(anyhow::anyhow!("主机密钥指纹未确认"));
    }
    let auth = crate::deploy::SshAuth::from_host(
        host.password_encrypted.as_deref(), host.ssh_key_encrypted.as_deref(), &state.master_key,
    )?;
    let out = crate::deploy::ssh_exec_kh(
        &host.host, host.port as u16, &host.username, &auth, NODE_LISTS_CMD, Some(&state.known_hosts_path),
    ).await?;
    Ok(match save_node_lists(&state.db, host_id, &out).await? {
        (0, 0) => String::new(),
        (vmids, maps) => format!("已导入节点上原来在用的白名单 {} 条、映射 {} 条，请在「白名单/映射」里核对", vmids, maps),
    })
}

/// 解析规则与 PVE-shell 脚本一致；平台里已有这台主机的数据时，那一张表不导入。返回导入的（白名单, 映射）条数。
/// 不按本机 VM 过滤：白名单只列了别的节点的 VM 时，含义是本机一台都不过滤，导成空表就反了
pub(crate) async fn save_node_lists(pool: &sqlx::SqlitePool, host_id: i64, out: &str) -> anyhow::Result<(u64, u64)> {
    let (whitelist, maps) = out.split_once("\n==\n").ok_or_else(|| anyhow::anyhow!("节点名单输出不完整"))?;

    let lines: Vec<&str> = whitelist.lines().filter(|l| !l.trim().is_empty() && !l.starts_with('#')).collect();
    let vmids: Vec<i64> = lines.iter().filter_map(|l| l.trim().parse().ok()).filter(|v| valid_vmid(*v)).collect();
    if vmids.is_empty() && !lines.is_empty() {
        return Err(anyhow::anyhow!("节点上的 /etc/pve/arpfilter.whitelist 有内容但没有有效的 VMID（每行只能写一个数字），请先改正或删除"));
    }

    // 有一行无效就整个文件作废
    let mut files: std::collections::BTreeMap<&str, Option<Vec<&str>>> = Default::default();
    for (name, line) in maps.lines().filter_map(|l| l.strip_prefix("/etc/pve/arpfilter/")?.split_once(".ips:")) {
        let ip = line.split('#').next().unwrap_or("").trim();
        let file = files.entry(name).or_insert_with(|| Some(vec![]));
        if !ip.is_empty() && !valid_ipv4(ip) {
            *file = None;
        } else if let (Some(ips), false) = (file, ip.is_empty()) {
            ips.push(ip);
        }
    }

    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let (mut added_vmids, mut added_maps) = (0, 0);
    let has: (bool, bool) = sqlx::query_as(
        "SELECT EXISTS(SELECT 1 FROM arp_whitelist WHERE host_id = ?1), EXISTS(SELECT 1 FROM arp_maps WHERE host_id = ?1)"
    ).bind(host_id).fetch_one(&mut *tx).await?;
    if !has.0 {
        for vmid in vmids {
            added_vmids += sqlx::query("INSERT OR IGNORE INTO arp_whitelist (host_id, vmid) VALUES (?, ?)")
                .bind(host_id).bind(vmid).execute(&mut *tx).await?.rows_affected();
        }
    }
    if !has.1 {
        for (name, ips) in files {
            let Some((Ok(vmid), Ok(nic))) = name.split_once('.').map(|(v, n)| (v.parse::<i64>(), n.parse::<i64>())) else { continue };
            if !valid_vmid(vmid) || !valid_nic(nic) {
                continue;
            }
            for ip in ips.unwrap_or_default() {
                added_maps += sqlx::query("INSERT OR IGNORE INTO arp_maps (host_id, vmid, nic, ip) VALUES (?, ?, ?, ?)")
                    .bind(host_id).bind(vmid).bind(nic).bind(ip).execute(&mut *tx).await?.rows_affected();
            }
        }
    }
    tx.commit().await?;
    Ok((added_vmids, added_maps))
}

// ---- 模式管理 ----

pub async fn list_modes(State(state): State<Arc<AppState>>) -> Json<Value> {
    let r = sqlx::query_as::<_, (i64, String, Option<chrono::NaiveDateTime>, Option<String>)>(
        "SELECT m.host_id, m.mode, m.updated_at, c.detail \
         FROM arp_mode m \
         LEFT JOIN host_components c ON c.host_id = m.host_id AND c.component = 'arpfilter'"
    ).fetch_all(&state.db).await;
    match r {
        Ok(rows) => Json(json!({"ok": true, "data": rows.iter().map(|r| json!({
            "host_id": r.0, "mode": r.1, "updated_at": r.2, "detail": r.3
        })).collect::<Vec<_>>()})),
        Err(e) => Json(json!({"ok": false, "error": e.to_string()})),
    }
}

/// 检测全部主机是否已部署 ARP 降噪（含接入面板前的已有部署），并回写 arp_mode 与组件表
pub async fn detect_all(State(state): State<Arc<AppState>>, jar: CookieJar) -> Json<Value> {
    let actor = crate::audit::actor_from_cookie(&state.db, &jar).await;
    match crate::probe::detect_arp_all(&state).await {
        Ok(results) => {
            let passive = results.iter().filter(|r| r.ok && r.mode.as_deref() == Some("passive")).count();
            let stat = results.iter().filter(|r| r.ok && r.mode.as_deref() == Some("static")).count();
            let external = results.iter().filter(|r| r.ok && r.source == "external").count();
            let failed = results.iter().filter(|r| !r.ok).count();
            let detail = format!("扫描 {} 台：被动 {} / 静态 {}（外部已有 {}），失败 {}", results.len(), passive, stat, external, failed);
            crate::audit::log(&state.db, &actor, "arp.detect", Some("host"), None, Some(&detail), None).await;
            Json(json!({
                "ok": true,
                "data": results,
                "summary": {"total": results.len(), "passive": passive, "static": stat, "external": external, "failed": failed},
            }))
        }
        Err(e) => Json(json!({"ok": false, "error": e.to_string()})),
    }
}

/// 检测单台主机是否已部署 ARP 降噪
pub async fn detect_host(State(state): State<Arc<AppState>>, jar: CookieJar, Path(host_id): Path<i64>) -> Json<Value> {
    let actor = crate::audit::actor_from_cookie(&state.db, &jar).await;
    let r = crate::probe::detect_arp_host(&state, host_id).await;
    let detail = if r.ok { r.detail.clone() } else { r.error.clone().unwrap_or_default() };
    crate::audit::log(&state.db, &actor, "arp.detect", Some("host"), Some(host_id), Some(&detail), None).await;
    Json(json!({"ok": r.ok, "data": r, "error": r.error}))
}

#[derive(Deserialize)]
pub struct ModeRequest {
    pub mode: String,
}

/// 安装或切换模式（生成对应任务）
pub async fn set_mode(
    State(state): State<Arc<AppState>>,
    jar: CookieJar,
    Path(host_id): Path<i64>,
    Json(body): Json<ModeRequest>,
) -> Json<Value> {
    let actor = crate::audit::actor_from_cookie(&state.db, &jar).await;
    if body.mode != "passive" && body.mode != "static" {
        return Json(json!({"ok": false, "error": "模式必须为 passive 或 static"}));
    }

    let current: Option<(String,)> = sqlx::query_as("SELECT mode FROM arp_mode WHERE host_id = ?")
        .bind(host_id).fetch_optional(&state.db).await.unwrap_or(None);
    if current.as_ref().is_some_and(|(m,)| *m == body.mode) {
        return Json(json!({"ok": true, "message": "该模式已在运行"}));
    }
    let note = match import_node_lists(&state, host_id).await {
        Ok(note) => note,
        Err(e) => return Json(json!({"ok": false, "error": format!("读取节点现有名单失败，未下发: {}", e)})),
    };

    // 已装另一模式 → 单任务原子切换（先卸旧再装新，避免两任务竞争主机锁）
    if let Some((m,)) = current {
        match crate::tasks::arpfilter_switch(&state, host_id, &m, &body.mode).await {
            Ok(spec) => {
                return match crate::jobs::create_and_enqueue(&state, host_id, spec, &actor).await {
                    Ok(id) => {
                        crate::audit::log(&state.db, &actor, "arp.switch_mode", Some("host"), Some(host_id),
                            Some(format!("{} → {} {}", m, body.mode, note).trim()), None).await;
                        Json(json!({"ok": true, "job_id": id, "note": note}))
                    }
                    Err(e) => Json(json!({"ok": false, "error": e.to_string()})),
                };
            }
            Err(e) => return Json(json!({"ok": false, "error": e.to_string()})),
        }
    }

    match crate::tasks::arpfilter_install(&state, host_id, &body.mode).await {
        Ok(spec) => match crate::jobs::create_and_enqueue(&state, host_id, spec, &actor).await {
            Ok(id) => {
                crate::audit::log(&state.db, &actor, "arp.set_mode", Some("host"), Some(host_id),
                    Some(format!("{} {}", body.mode, note).trim()), None).await;
                Json(json!({"ok": true, "job_id": id, "note": note}))
            }
            Err(e) => Json(json!({"ok": false, "error": e.to_string()})),
        },
        Err(e) => Json(json!({"ok": false, "error": e.to_string()})),
    }
}

/// 卸载（停用降噪）
pub async fn uninstall(State(state): State<Arc<AppState>>, jar: CookieJar, Path(host_id): Path<i64>) -> Json<Value> {
    let actor = crate::audit::actor_from_cookie(&state.db, &jar).await;
    let current: Option<(String,)> = sqlx::query_as("SELECT mode FROM arp_mode WHERE host_id = ?")
        .bind(host_id).fetch_optional(&state.db).await.unwrap_or(None);
    let Some((mode,)) = current else {
        return Json(json!({"ok": false, "error": "该主机未安装 arpfilter"}));
    };
    let spec = crate::tasks::arpfilter_uninstall(&mode);
    match crate::jobs::create_and_enqueue(&state, host_id, spec, &actor).await {
        Ok(id) => {
            crate::audit::log(&state.db, &actor, "arp.uninstall", Some("host"), Some(host_id), None, None).await;
            Json(json!({"ok": true, "job_id": id}))
        }
        Err(e) => Json(json!({"ok": false, "error": e.to_string()})),
    }
}

// ---- 灰度白名单 ----

#[derive(Deserialize)]
pub struct WhitelistEntry {
    pub host_id: i64,
    pub vmid: i64,
}

pub async fn whitelist_add(State(state): State<Arc<AppState>>, Json(body): Json<WhitelistEntry>) -> Json<Value> {
    if !valid_vmid(body.vmid) {
        return Json(json!({"ok": false, "error": "VMID 无效"}));
    }
    let r = sqlx::query("INSERT OR IGNORE INTO arp_whitelist (host_id, vmid) VALUES (?, ?)")
        .bind(body.host_id).bind(body.vmid).execute(&state.db).await;
    match r {
        Ok(_) => Json(json!({"ok": true})),
        Err(e) => Json(json!({"ok": false, "error": e.to_string()})),
    }
}

pub async fn whitelist_del(State(state): State<Arc<AppState>>, Path(id): Path<i64>) -> Json<Value> {
    let r = sqlx::query("DELETE FROM arp_whitelist WHERE id = ?").bind(id).execute(&state.db).await;
    match r {
        Ok(_) => Json(json!({"ok": true})),
        Err(e) => Json(json!({"ok": false, "error": e.to_string()})),
    }
}

pub async fn whitelist_list(State(state): State<Arc<AppState>>, Path(host_id): Path<i64>) -> Json<Value> {
    let r = sqlx::query_as::<_, (i64, i64)>("SELECT id, vmid FROM arp_whitelist WHERE host_id = ? ORDER BY vmid")
        .bind(host_id).fetch_all(&state.db).await;
    match r {
        Ok(rows) => Json(json!({"ok": true, "data": rows.iter().map(|r| json!({"id": r.0, "vmid": r.1})).collect::<Vec<_>>()})),
        Err(e) => Json(json!({"ok": false, "error": e.to_string()})),
    }
}

// ---- static 映射表 ----

#[derive(Deserialize)]
pub struct MapEntry {
    pub host_id: i64,
    pub vmid: i64,
    pub nic: Option<i64>,
    pub ip: String,
}

pub async fn map_add(State(state): State<Arc<AppState>>, Json(body): Json<MapEntry>) -> Json<Value> {
    if !valid_ipv4(&body.ip) {
        return Json(json!({"ok": false, "error": "IPv4 格式无效"}));
    }
    if !valid_vmid(body.vmid) {
        return Json(json!({"ok": false, "error": "VMID 无效"}));
    }
    let nic = body.nic.unwrap_or(0);
    if !valid_nic(nic) {
        return Json(json!({"ok": false, "error": "网卡序号须在 0-31 之间"}));
    }
    let r = sqlx::query("INSERT OR IGNORE INTO arp_maps (host_id, vmid, nic, ip) VALUES (?, ?, ?, ?)")
        .bind(body.host_id).bind(body.vmid).bind(nic).bind(&body.ip).execute(&state.db).await;
    match r {
        Ok(_) => Json(json!({"ok": true})),
        Err(e) => Json(json!({"ok": false, "error": e.to_string()})),
    }
}

#[derive(Deserialize)]
pub struct MapBatch {
    pub host_id: i64,
    /// 每行: vmid,ip 或 vmid,nic,ip
    pub text: String,
}

pub async fn map_import(State(state): State<Arc<AppState>>, Json(body): Json<MapBatch>) -> Json<Value> {
    if body.text.len() > 256 * 1024 || body.text.lines().count() > 5000 {
        return Json(json!({"ok": false, "error": "批量导入过大（限 256KB / 5000 行）"}));
    }
    let mut added = 0;
    let mut skipped = 0;
    for line in body.text.lines() {
        let parts: Vec<&str> = line.split([',', ' ', '\t']).filter(|s| !s.is_empty()).collect();
        let (vmid, nic, ip) = match parts.as_slice() {
            [v, ip] => (v.parse::<i64>(), Ok(0i64), ip.to_string()),
            [v, n, ip] => (v.parse::<i64>(), n.parse::<i64>(), ip.to_string()),
            _ => { skipped += 1; continue; }
        };
        match (vmid, nic) {
            (Ok(v), Ok(n)) if valid_ipv4(&ip) && valid_vmid(v) && valid_nic(n) => {
                match sqlx::query("INSERT OR IGNORE INTO arp_maps (host_id, vmid, nic, ip) VALUES (?, ?, ?, ?)")
                    .bind(body.host_id).bind(v).bind(n).bind(&ip).execute(&state.db).await {
                    Ok(r) if r.rows_affected() > 0 => added += 1,
                    _ => skipped += 1,
                }
            }
            _ => skipped += 1,
        }
    }
    Json(json!({"ok": true, "added": added, "skipped": skipped}))
}

pub async fn map_del(State(state): State<Arc<AppState>>, Path(id): Path<i64>) -> Json<Value> {
    let r = sqlx::query("DELETE FROM arp_maps WHERE id = ?").bind(id).execute(&state.db).await;
    match r {
        Ok(_) => Json(json!({"ok": true})),
        Err(e) => Json(json!({"ok": false, "error": e.to_string()})),
    }
}

pub async fn map_list(State(state): State<Arc<AppState>>, Path(host_id): Path<i64>) -> Json<Value> {
    let r = sqlx::query_as::<_, (i64, i64, i64, String)>(
        "SELECT id, vmid, nic, ip FROM arp_maps WHERE host_id = ? ORDER BY vmid, nic, ip"
    ).bind(host_id).fetch_all(&state.db).await;
    match r {
        Ok(rows) => Json(json!({"ok": true, "data": rows.iter().map(|r| json!({
            "id": r.0, "vmid": r.1, "nic": r.2, "ip": r.3
        })).collect::<Vec<_>>()})),
        Err(e) => Json(json!({"ok": false, "error": e.to_string()})),
    }
}

/// 数据同步（白名单 + 映射 + 触发调和）
pub async fn sync(State(state): State<Arc<AppState>>, jar: CookieJar, Path(host_id): Path<i64>) -> Json<Value> {
    let actor = crate::audit::actor_from_cookie(&state.db, &jar).await;
    let current: Option<(String,)> = sqlx::query_as("SELECT mode FROM arp_mode WHERE host_id = ?")
        .bind(host_id).fetch_optional(&state.db).await.unwrap_or(None);
    let Some((mode,)) = current else {
        return Json(json!({"ok": false, "error": "该主机未安装 arpfilter"}));
    };
    let note = match import_node_lists(&state, host_id).await {
        Ok(note) => note,
        Err(e) => return Json(json!({"ok": false, "error": format!("读取节点现有名单失败，未下发: {}", e)})),
    };
    match crate::tasks::arpfilter_sync(&state, host_id, &mode).await {
        Ok(spec) => match crate::jobs::create_and_enqueue(&state, host_id, spec, &actor).await {
            Ok(id) => {
                crate::audit::log(&state.db, &actor, "arp.sync", Some("host"), Some(host_id), Some(note.as_str()), None).await;
                Json(json!({"ok": true, "job_id": id, "note": note}))
            }
            Err(e) => Json(json!({"ok": false, "error": e.to_string()})),
        },
        Err(e) => Json(json!({"ok": false, "error": e.to_string()})),
    }
}

/// 触发指定主机的效果统计采集（异步任务，回采后自动入库）
pub async fn stats_collect(State(state): State<Arc<AppState>>, jar: CookieJar, Path(host_id): Path<i64>) -> Json<Value> {
    let actor = crate::audit::actor_from_cookie(&state.db, &jar).await;
    let mode: Option<(String,)> = sqlx::query_as("SELECT mode FROM arp_mode WHERE host_id=?")
        .bind(host_id).fetch_optional(&state.db).await.unwrap_or(None);
    let Some((mode,)) = mode else {
        return Json(json!({"ok": false, "error": "该主机未安装 arpfilter"}));
    };
    match crate::jobs::create_and_enqueue(&state, host_id, crate::tasks::arpfilter_stats(&mode), &actor).await {
        Ok(id) => Json(json!({"ok": true, "job_id": id})),
        Err(e) => Json(json!({"ok": false, "error": e.to_string()})),
    }
}

/// 统计样本查询（默认每主机最近 20 条）
pub async fn stats_list(State(state): State<Arc<AppState>>, Path(host_id): Path<i64>) -> Json<Value> {
    let rows = sqlx::query_as::<_, (i64, String, i64, Option<String>)>(
        "SELECT id, vm_drops, bpdu_drops, collected_at FROM arp_stats WHERE host_id=? ORDER BY id DESC LIMIT 20"
    ).bind(host_id).fetch_all(&state.db).await;
    match rows {
        Ok(r) => Json(json!({"ok": true, "data": r.iter().map(|(id, vm, bpdu, at)| json!({
            "id": id, "vm_drops": serde_json::from_str::<Value>(vm).unwrap_or(json!({})),
            "bpdu_drops": bpdu, "collected_at": at
        })).collect::<Vec<_>>()})),
        Err(e) => Json(json!({"ok": false, "error": e.to_string()})),
    }
}
