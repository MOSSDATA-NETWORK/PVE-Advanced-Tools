//! Node protocol compatibility for hosts still running vmqos.
use serde_json::{json, Value};
use sqlx::SqlitePool;
use std::sync::Arc;

use crate::{crypto::sha256_hex, AppState};

/// 事件去重窗口（秒）
pub const DEDUP_WINDOW_SECS: i64 = 120;

/// 校验 token：active 与 retiring（轮换重叠期）均接受；命中更新 last_used_at
pub async fn verify_token(pool: &SqlitePool, purpose: &str, token: &str) -> Option<i64> {
    if token.is_empty() {
        return None;
    }
    let row: Option<(i64, i64)> = sqlx::query_as(
        "SELECT host_id, id FROM qos_tokens WHERE token_hash=? AND purpose=? AND status IN ('active','retiring') \
         AND NOT EXISTS (SELECT 1 FROM native_qos_nodes n WHERE n.host_id=qos_tokens.host_id AND (n.installed_at IS NOT NULL OR n.token_hash LIKE 'uninstalled:%'))"
    )
    .bind(sha256_hex(token)).bind(purpose)
    .fetch_optional(pool).await.ok()?;
    let (host_id, token_id) = row?;
    let _ = sqlx::query("UPDATE qos_tokens SET last_used_at=CURRENT_TIMESTAMP WHERE id=?")
        .bind(token_id).execute(pool).await;
    Some(host_id)
}

/// 撤销 retiring 状态的 token（配置下发成功后调用）
pub async fn revoke_retiring(pool: &SqlitePool, host_id: i64) -> anyhow::Result<()> {
    sqlx::query("UPDATE qos_tokens SET status='revoked' WHERE host_id=? AND status='retiring'")
        .bind(host_id).execute(pool).await?;
    Ok(())
}

/// 取 GitHub 镜像 token 明文（私有仓库 release 下载代理用；未配置返回 None）
pub async fn github_mirror_token(state: &AppState) -> Option<String> {
    let v: Option<String> = sqlx::query_scalar("SELECT value FROM settings WHERE key='github_mirror_token'")
        .fetch_optional(&state.db).await.ok().flatten();
    let v = v.filter(|x| !x.is_empty())?;
    // 兼容早期明文写入
    crate::crypto::decrypt(&v, &state.master_key).ok().or(Some(v))
}

/// IPv4 规范化比较：host.host 可能是主机名；node_ip 必须是合法 IPv4 且与主机地址一致
pub fn node_ip_matches(host_addr: &str, node_ip: &str) -> bool {
    let Ok(ip) = node_ip.trim().parse::<std::net::Ipv4Addr>() else { return false };
    if ip.is_loopback() || ip.is_unspecified() {
        return false;
    }
    match host_addr.trim().parse::<std::net::Ipv4Addr>() {
        Ok(h) => h == ip,
        Err(_) => host_addr.trim() == node_ip.trim(),
    }
}

/// 按契约 §2.2 生成 schema v2 快照
pub async fn build_snapshot(state: &Arc<AppState>, host: &crate::db::Host) -> anyhow::Result<Value> {
    let policies = sqlx::query_as::<_, (i64, String, String, i64, Option<i64>, Option<f64>, Option<f64>, Option<f64>, Option<f64>, Option<f64>)>(
        "SELECT id, vmid, origin, initial_mbps, net2_mbps, cpu_cores, mbps_rd, mbps_wr, iops_rd, iops_wr FROM qos_policies WHERE host_id=? AND enabled=1 ORDER BY id"
    )
    .bind(host.id).fetch_all(&state.db).await?;

    let cluster_id: i64 = sqlx::query_scalar("SELECT COALESCE(cluster_id, 1) FROM hosts WHERE id=?")
        .bind(host.id).fetch_one(&state.db).await?;

    let mut domestic: Vec<Value> = Vec::new();
    let mut intl: Vec<Value> = Vec::new();
    for (pid, vmid, origin, mbps, net2, cpu_cores, mbps_rd, mbps_wr, iops_rd, iops_wr) in policies {
        let Ok(vmid_num) = vmid.parse::<u32>() else { continue };
        let mut ports = vec![json!({"name": "net0", "initial_mbps": mbps, "mac": Value::Null})];
        // net2 为国内专线最终值（契约 §2.2）
        if origin == "domestic" {
            if let Some(n2) = net2 {
                ports.push(json!({"name": "net2", "initial_mbps": n2, "mac": Value::Null}));
            }
        }
        let mut svc = json!({
            "service_id": pid,
            "vmid": vmid_num,
            "cluster_id": cluster_id,
            "node": host.name,
            "origin": origin,
            "report_target": if origin == "domestic" {
                json!({"type": "domestic"})
            } else {
                json!({"type": "international", "cluster_id": cluster_id})
            },
            "ports": ports,
        });
        if let Some(cores) = cpu_cores.filter(|v| v.is_finite() && *v > 0.0) {
            svc["cpu"] = json!({"cores": cores});
        }
        if let (Some(rd), Some(wr), Some(ird), Some(iwr)) = (mbps_rd, mbps_wr, iops_rd, iops_wr) {
            if [rd, wr, ird, iwr].iter().all(|v| v.is_finite() && *v > 0.0) {
                svc["disk"] = json!({"mbps_rd": rd, "mbps_wr": wr, "iops_rd": ird, "iops_wr": iwr});
            }
        }
        if origin == "domestic" { domestic.push(svc) } else { intl.push(svc) }
    }

    let src = |services: Vec<Value>, intl: bool| {
        if intl && services.is_empty() {
            // 国际站关闭形状（契约 §2.2）
            json!({
                "status": "disabled", "complete": true,
                "counts": {"services": 0, "skipped": {"cluster_mismatch": 0, "below_min_vmid": 0, "high_traffic": 0, "vmid_whitelist": 0}},
                "services": []
            })
        } else {
            let skipped = if intl {
                json!({"cluster_mismatch": 0, "below_min_vmid": 0, "high_traffic": 0, "vmid_whitelist": 0})
            } else {
                json!({"cluster_mismatch": 0, "below_min_vmid": 0, "flows_zero": 0, "vmid_whitelist": 0})
            };
            json!({
                "status": "ok", "complete": true,
                "counts": {"services": services.len(), "skipped": skipped},
                "services": services
            })
        }
    };

    Ok(json!({
        "schema_version": 2,
        "snapshot_id": uuid::Uuid::new_v4().simple().to_string(),
        "generated_at": chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
        "complete": true,
        "node_ip": host.host,
        "clusters": [cluster_id],
        "sources": {
            "domestic": src(domestic, false),
            "international": src(intl, true),
        }
    }))
}

/// 记录限速事件：内容哈希 + 时间窗去重（vmqos 上报无序号，无法严格一次）。
/// 返回是否真正写入（false = 窗口内重复）。
pub async fn record_event(
    state: &Arc<AppState>,
    host_id: i64,
    origin: &str,
    vmid: &str,
    stage: i64,
    limit_mbps: Option<f64>,
) -> anyhow::Result<bool> {
    let dedup = sha256_hex(&format!("{}|{}|{}|{}|{:.2}", host_id, origin, vmid, stage, limit_mbps.unwrap_or(0.0)));
    // BEGIN IMMEDIATE 立即取写锁：查重+写入同一事务，并发上报不会产生重复行
    let mut conn = state.db.acquire().await?;
    sqlx::query("BEGIN IMMEDIATE").execute(&mut *conn).await?;
    let dup: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM qos_events WHERE dedup_hash=? AND reported_at > datetime('now', ?)"
    )
    .bind(&dedup).bind(format!("-{} seconds", DEDUP_WINDOW_SECS))
    .fetch_one(&mut *conn).await?;
    if dup > 0 {
        let _ = sqlx::query("ROLLBACK").execute(&mut *conn).await;
        touch_report(&state.db, host_id).await;
        return Ok(false);
    }
    sqlx::query("INSERT INTO qos_events (host_id, origin, vmid, stage, limit_mbps, dedup_hash) VALUES (?, ?, ?, ?, ?, ?)")
        .bind(host_id).bind(origin).bind(vmid).bind(stage).bind(limit_mbps).bind(&dedup)
        .execute(&mut *conn).await?;
    if let Err(e) = sqlx::query("COMMIT").execute(&mut *conn).await {
        let _ = sqlx::query("ROLLBACK").execute(&mut *conn).await;
        return Err(e.into());
    }
    // stage=0 为删除语义：档位归零但保留状态行（核验端点按 active:false 回应）
    sqlx::query(
        "INSERT INTO qos_vm_state (host_id, origin, vmid, current_stage, current_limit, updated_at) VALUES (?, ?, ?, ?, ?, CURRENT_TIMESTAMP) \
         ON CONFLICT(host_id, vmid, origin) DO UPDATE SET current_stage=excluded.current_stage, current_limit=excluded.current_limit, updated_at=CURRENT_TIMESTAMP"
    )
    .bind(host_id).bind(origin).bind(vmid).bind(stage).bind(limit_mbps)
    .execute(&state.db).await?;
    touch_report(&state.db, host_id).await;
    Ok(true)
}

async fn touch_report(pool: &SqlitePool, host_id: i64) {
    let _ = sqlx::query(
        "INSERT INTO qos_node_status (host_id, last_report_at) VALUES (?, CURRENT_TIMESTAMP) \
         ON CONFLICT(host_id) DO UPDATE SET last_report_at=CURRENT_TIMESTAMP"
    ).bind(host_id).execute(pool).await;
}

/// 快照拉取回写（节点心跳证据）+ 归档最新快照
pub async fn record_snapshot_pull(pool: &SqlitePool, host_id: i64, snapshot: &Value) {
    let _ = sqlx::query(
        "INSERT INTO qos_node_status (host_id, last_snapshot_at) VALUES (?, CURRENT_TIMESTAMP) \
         ON CONFLICT(host_id) DO UPDATE SET last_snapshot_at=CURRENT_TIMESTAMP, last_error=NULL"
    ).bind(host_id).execute(pool).await;
    let sid = snapshot.get("snapshot_id").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let _ = sqlx::query(
        "INSERT INTO qos_snapshots (host_id, snapshot_id, pulled_at, raw_json) VALUES (?, ?, CURRENT_TIMESTAMP, ?) \
         ON CONFLICT(host_id) DO UPDATE SET snapshot_id=excluded.snapshot_id, pulled_at=CURRENT_TIMESTAMP, raw_json=excluded.raw_json"
    ).bind(host_id).bind(sid).bind(snapshot.to_string()).execute(pool).await;
}

/// 节点鉴权/地址异常记录（degraded 推断证据）
pub async fn record_node_error(pool: &SqlitePool, host_id: i64, msg: &str) {
    let _ = sqlx::query(
        "INSERT INTO qos_node_status (host_id, last_error) VALUES (?, ?) \
         ON CONFLICT(host_id) DO UPDATE SET last_error=excluded.last_error"
    ).bind(host_id).bind(msg).execute(pool).await;
}

/// 节点状态推断：fresh = 快照拉取在阈值内且无近期错误；degraded = 在拉但有错误；stale = 超阈值未拉取
pub fn infer_node_status(last_snapshot: Option<chrono::NaiveDateTime>, last_error: &Option<String>) -> &'static str {
    match last_snapshot {
        Some(t) if (chrono::Utc::now().naive_utc() - t).num_seconds() <= 300 => {
            if last_error.is_some() { "degraded" } else { "fresh" }
        }
        _ => "stale",
    }
}
