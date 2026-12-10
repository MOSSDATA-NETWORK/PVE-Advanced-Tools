use axum::{extract::{Path, Query, State}, Extension, Json};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;
use crate::{AppState, auth::CurrentUser, db, detect::ignore};

#[derive(Deserialize)]
pub struct ListParams {
    pub host_id: Option<i64>,
    pub status: Option<String>,
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

pub async fn list(State(state): State<Arc<AppState>>, Query(params): Query<ListParams>) -> Json<Value> {
    let limit = params.limit.unwrap_or(20).min(100);
    let offset = params.offset.unwrap_or(0);
    let status_ref = params.status.as_deref();

    let results = db::list_results(&state.db, params.host_id, status_ref, limit, offset).await;
    let total = db::count_results(&state.db, params.host_id, status_ref).await;

    match (results, total) {
        (Ok(results), Ok(total)) => Json(json!({
            "ok": true,
            "data": results,
            "total": total,
            "limit": limit,
            "offset": offset,
        })),
        (Err(e), _) | (_, Err(e)) => Json(json!({"ok": false, "error": e.to_string()})),
    }
}

pub async fn history(State(state): State<Arc<AppState>>, Path(id): Path<i64>) -> Json<Value> {
    match db::list_result_history(&state.db, id).await {
        Ok(rows) => Json(json!({"ok": true, "data": rows})),
        Err(e) => Json(json!({"ok": false, "error": e.to_string()})),
    }
}

pub async fn stats(State(state): State<Arc<AppState>>) -> Json<Value> {
    let total_hosts: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM hosts")
        .fetch_one(&state.db).await.unwrap_or(0);
    let online_hosts: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM hosts WHERE status='online'")
        .fetch_one(&state.db).await.unwrap_or(0);
    let total_scans: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM scans")
        .fetch_one(&state.db).await.unwrap_or(0);
    let active_threats: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM results WHERE status IN ('detected','confirmed')")
        .fetch_one(&state.db).await.unwrap_or(0);
    // 已扫描 VM 数 = results 表行数（每台实际检测过的 VM 一行，与检测结果页 total 一致）
    let total_vms_scanned: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM results")
        .fetch_one(&state.db).await.unwrap_or(0);

    Json(json!({
        "ok": true,
        "data": {
            "total_hosts": total_hosts,
            "online_hosts": online_hosts,
            "total_scans": total_scans,
            "active_threats": active_threats,
            "total_vms_scanned": total_vms_scanned,
        }
    }))
}

#[derive(Deserialize)]
pub struct FalsePositiveReq {
    /// 要标记为误报的规则代码；为空 = 这条结果里全部可标记的规则
    #[serde(default)]
    pub tokens: Vec<String>,
}

/// 把一条结果里的规则标记为误报：写入白名单，并立刻更新这条结果。
/// 白名单按 主机+VMID+UUID+规则+明细 精确匹配，明细或命中数量变化会重新告警
pub async fn mark_false_positive(
    State(state): State<Arc<AppState>>,
    Extension(me): Extension<CurrentUser>,
    Path(id): Path<i64>,
    Json(body): Json<FalsePositiveReq>,
) -> Json<Value> {
    let row: Option<db::Result> = sqlx::query_as("SELECT * FROM results WHERE id = ?")
        .bind(id).fetch_optional(&state.db).await.ok().flatten();
    let Some(row) = row else { return Json(json!({"ok": false, "error": "结果不存在"})) };
    let Some(host_id) = row.host_id else { return Json(json!({"ok": false, "error": "结果没有对应主机"})) };
    if row.status != "detected" && row.status != "confirmed" {
        return Json(json!({"ok": false, "error": "只有「新发现」或「持续存在」的结果可以标记误报"}));
    }
    // 没有 UUID（旧版本记录）无法确认是同一台 VM，不允许加白名单
    // UUID 为空串（读不到 UUID）同样无法区分 VMID 被复用后的另一台 VM
    let uuid = match row.vm_uuid.as_deref() {
        Some(u) if !u.is_empty() => u,
        _ => return Json(json!({"ok": false, "error": "这台 VM 读不到 UUID（或是旧版本写入的记录），无法确认是同一台 VM，不能加白名单"})),
    };
    let evidence = row.evidence.clone().unwrap_or_default();
    let findings: Vec<ignore::Finding> = ignore::parse_findings(&evidence)
        .into_iter()
        .filter(|f| ignore::is_ignorable(&f.token) && (body.tokens.is_empty() || body.tokens.contains(&f.token)))
        .collect();
    if findings.is_empty() {
        return Json(json!({"ok": false, "error": "没有可标记的规则"}));
    }
    for f in &findings {
        if let Err(e) = sqlx::query(
            "INSERT OR IGNORE INTO result_ignores (host_id, vmid, vm_uuid, token, detail, created_by) VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(host_id).bind(&row.vmid).bind(uuid).bind(&f.token).bind(&f.detail).bind(&me.username)
        .execute(&state.db).await
        {
            return Json(json!({"ok": false, "error": e.to_string()}));
        }
    }
    // 立刻更新这条结果：剩余证据里没有发现就变回「正常」
    let drop: Vec<&str> = findings.iter().map(|f| f.token.as_str()).collect();
    let rest = ignore::strip_tokens(&evidence, &drop);
    let upd = if ignore::has_finding(&rest) {
        sqlx::query("UPDATE results SET evidence = ? WHERE id = ?").bind(&rest).bind(id).execute(&state.db).await
    } else {
        sqlx::query("UPDATE results SET status = 'clean', evidence = '' WHERE id = ?").bind(id).execute(&state.db).await
    };
    if let Err(e) = upd {
        return Json(json!({"ok": false, "error": e.to_string()}));
    }
    crate::audit::log(
        &state.db, &me.username, "result.false_positive", Some("result"), Some(id),
        Some(&format!("host_id={} vmid={} rules={}", host_id, row.vmid, drop.join(","))), None,
    ).await;
    Json(json!({"ok": true, "message": format!("已标记 {} 条规则为误报", findings.len())}))
}

pub async fn list_ignores(State(state): State<Arc<AppState>>) -> Json<Value> {
    let rows: Result<Vec<(i64, i64, Option<String>, String, String, String, String, Option<String>)>, _> = sqlx::query_as(
        "SELECT i.id, i.host_id, h.name, i.vmid, i.token, i.detail, i.created_by, CAST(i.created_at AS TEXT) \
         FROM result_ignores i LEFT JOIN hosts h ON h.id = i.host_id ORDER BY i.id DESC LIMIT 500",
    ).fetch_all(&state.db).await;
    match rows {
        Ok(rows) => Json(json!({"ok": true, "data": rows.into_iter().map(|(id, host_id, host_name, vmid, token, detail, created_by, created_at)|
            json!({"id": id, "host_id": host_id, "host_name": host_name, "vmid": vmid, "token": token, "detail": detail, "created_by": created_by, "created_at": created_at})
        ).collect::<Vec<_>>()})),
        Err(e) => Json(json!({"ok": false, "error": e.to_string()})),
    }
}

/// 撤销误报：下次扫描起重新按原规则判断
pub async fn delete_ignore(State(state): State<Arc<AppState>>, Extension(me): Extension<CurrentUser>, Path(id): Path<i64>) -> Json<Value> {
    match sqlx::query("DELETE FROM result_ignores WHERE id = ?").bind(id).execute(&state.db).await {
        Ok(r) if r.rows_affected() > 0 => {
            crate::audit::log(&state.db, &me.username, "result.false_positive_revoke", Some("result_ignore"), Some(id), None, None).await;
            Json(json!({"ok": true}))
        }
        Ok(_) => Json(json!({"ok": false, "error": "记录不存在"})),
        Err(e) => Json(json!({"ok": false, "error": e.to_string()})),
    }
}

#[derive(Deserialize)]
pub struct DiskBatchReq {
    pub host_id: Option<i64>,
}

/// 批量磁盘扫描：对「待检测」的 VM 在服务器后台逐台扫描，关闭页面不中断
pub async fn disk_batch_start(State(state): State<Arc<AppState>>, Extension(me): Extension<CurrentUser>, Json(body): Json<DiskBatchReq>) -> Json<Value> {
    match crate::disk_batch::start(state, body.host_id, me.username).await {
        Ok(total) => Json(json!({"ok": true, "total": total})),
        Err(e) => Json(json!({"ok": false, "error": e})),
    }
}

pub async fn disk_batch_status() -> Json<Value> {
    Json(json!({"ok": true, "data": crate::disk_batch::status()}))
}

pub async fn disk_batch_stop() -> Json<Value> {
    if crate::disk_batch::request_stop() {
        Json(json!({"ok": true, "message": "正在停止，当前这几台扫完后结束"}))
    } else {
        Json(json!({"ok": false, "error": "没有正在运行的批量磁盘扫描"}))
    }
}
