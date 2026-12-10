use axum::{extract::{Query, State}, Json};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;
use crate::AppState;

#[derive(Debug, Deserialize)]
pub struct AuditQuery {
    pub limit: Option<i64>,
    pub offset: Option<i64>,
    pub action: Option<String>,
    pub actor: Option<String>,
    pub exclude_system: Option<bool>,
}

/// 审计日志查询（分页 + 按操作/操作者过滤，并补充主机名称便于阅读）
pub async fn list(State(state): State<Arc<AppState>>, Query(q): Query<AuditQuery>) -> Json<Value> {
    let limit = q.limit.unwrap_or(50).clamp(1, 500);
    let offset = q.offset.unwrap_or(0).max(0);

    let mut sql = String::from("SELECT id, actor, action, target_type, target_id, detail, ip, created_at FROM audit_log WHERE 1=1");
    let mut count_sql = String::from("SELECT COUNT(*) FROM audit_log WHERE 1=1");
    let mut binds: Vec<String> = vec![];

    if let Some(a) = &q.action {
        if !a.is_empty() {
            // 转义 LIKE 通配符，前缀匹配
            let escaped = a.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_");
            binds.push(format!("{}%", escaped));
            let mut predicate = format!("action LIKE ${} ESCAPE '\\'", binds.len());
            if a.starts_with("qos.") || "qos.".starts_with(a.as_str()) {
                // Previously recorded service actions appear under the current QoS label.
                predicate.push_str(&format!(" OR (action GLOB 'native_qos.*' AND substr(action,8) LIKE ${} ESCAPE '\\')", binds.len()));
            }
            let filter = format!(" AND ({predicate})");
            sql.push_str(&filter);
            count_sql.push_str(&filter);
        }
    }
    if let Some(a) = &q.actor {
        if !a.is_empty() {
            binds.push(a.clone());
            sql.push_str(&format!(" AND actor = ${}", binds.len()));
            count_sql.push_str(&format!(" AND actor = ${}", binds.len()));
        }
    }
    if q.exclude_system.unwrap_or(false) {
        sql.push_str(" AND actor != 'system'");
        count_sql.push_str(" AND actor != 'system'");
    }
    sql.push_str(" ORDER BY id DESC");
    binds.push(limit.to_string());
    sql.push_str(&format!(" LIMIT ${}", binds.len()));
    binds.push(offset.to_string());
    sql.push_str(&format!(" OFFSET ${}", binds.len()));

    let mut query = sqlx::query_as::<_, (i64, String, String, Option<String>, Option<String>, Option<String>, Option<String>, Option<chrono::NaiveDateTime>)>(&sql);
    let mut count_q = sqlx::query_scalar::<_, i64>(&count_sql);
    for b in &binds {
        query = query.bind(b);
    }
    // count 查询只用过滤参数（不含 limit/offset）
    let filter_count = binds.len() - 2;
    for b in binds.iter().take(filter_count) {
        count_q = count_q.bind(b);
    }

    let host_names: HashMap<String, String> = sqlx::query_as::<_, (i64, String)>("SELECT id, name FROM hosts")
        .fetch_all(&state.db)
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|(id, name)| (id.to_string(), name))
        .collect();

    match (query.fetch_all(&state.db).await, count_q.fetch_one(&state.db).await) {
        (Ok(rows), Ok(total)) => {
            let data: Vec<Value> = rows.into_iter().map(|r| {
                let target_name = match (r.3.as_deref(), r.4.as_deref()) {
                    (Some("host"), Some(tid)) => host_names.get(tid).cloned(),
                    _ => None,
                };
                json!({
                    "id": r.0, "actor": r.1, "action": r.2, "target_type": r.3,
                    "target_id": r.4, "target_name": target_name, "detail": r.5, "ip": r.6, "created_at": r.7,
                })
            }).collect();
            Json(json!({"ok": true, "data": data, "total": total}))
        }
        (Err(e), _) | (_, Err(e)) => Json(json!({"ok": false, "error": e.to_string()})),
    }
}
