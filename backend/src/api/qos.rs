//! Read-only access to historical vmqos configuration and events.
use axum::{extract::{Path, Query, State}, Json};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;
use crate::AppState;

pub async fn list_templates(State(state): State<Arc<AppState>>) -> Json<Value> {
    let rows = sqlx::query_as::<_, (i64, String, String, i64, Option<String>)>(
        "SELECT id, name, config_json, builtin, created_at FROM qos_templates ORDER BY id"
    ).fetch_all(&state.db).await;
    match rows {
        Ok(r) => Json(json!({"ok": true, "data": r.iter().map(|(id, name, cfg, builtin, at)| json!({
            "id": id, "name": name, "config": serde_json::from_str::<Value>(cfg).unwrap_or(Value::Null),
            "builtin": *builtin == 1, "created_at": at
        })).collect::<Vec<_>>()})),
        Err(e) => Json(json!({"ok": false, "error": e.to_string()})),
    }
}

#[derive(Deserialize)]
pub struct PolicyQuery {
    pub host_id: Option<i64>,
    pub enabled: Option<bool>,
}

#[derive(sqlx::FromRow, serde::Serialize)]
pub(super) struct Policy {
    pub id: i64,
    pub host_id: i64,
    host_name: String,
    vm_uuid: Option<String>,
    pub vmid: String,
    vm_name: Option<String>,
    pub origin: String,
    initial_mbps: i64,
    net2_mbps: Option<i64>,
    pub enabled: bool,
    cpu_cores: Option<f64>,
    mbps_rd: Option<f64>,
    mbps_wr: Option<f64>,
    iops_rd: Option<f64>,
    iops_wr: Option<f64>,
}

const POLICY_SELECT: &str =
    "SELECT p.id,p.host_id,h.name AS host_name,p.vm_uuid,p.vmid,v.name AS vm_name,p.origin,
            p.initial_mbps,p.net2_mbps,p.enabled=1 AS enabled,p.cpu_cores,p.mbps_rd,p.mbps_wr,p.iops_rd,p.iops_wr
     FROM qos_policies p JOIN hosts h ON h.id=p.host_id
     LEFT JOIN vms v ON v.host_id=p.host_id AND v.vmid=CAST(p.vmid AS INTEGER)
        AND CAST(v.vmid AS TEXT)=p.vmid AND v.status='active'";

pub(super) async fn policy_by_id(
    conn: &mut sqlx::SqliteConnection,
    id: i64,
) -> Result<Policy, super::qos_service::Error> {
    sqlx::query_as(&format!("{POLICY_SELECT} WHERE p.id=?"))
        .bind(id)
        .fetch_optional(conn)
        .await?
        .ok_or(super::qos_service::Error(
            axum::http::StatusCode::NOT_FOUND,
            "策略不存在",
        ))
}

pub async fn list_policies(
    State(state): State<Arc<AppState>>,
    Query(q): Query<PolicyQuery>,
) -> Result<Json<Value>, super::qos_service::Error> {
    let mut query = sqlx::QueryBuilder::<sqlx::Sqlite>::new(POLICY_SELECT);
    query.push(" WHERE 1=1");
    if let Some(host_id) = q.host_id {
        query.push(" AND p.host_id=").push_bind(host_id);
    }
    if let Some(enabled) = q.enabled {
        query.push(" AND p.enabled=").push_bind(enabled);
    }
    query.push(" ORDER BY p.host_id,CAST(p.vmid AS INTEGER),p.origin");
    let rows = query
        .build_query_as::<Policy>()
        .fetch_all(&state.db)
        .await?;
    Ok(Json(json!({"ok":true, "data":rows})))
}

#[derive(Deserialize)]
pub struct EventQuery {
    pub host_id: Option<i64>,
    pub vmid: Option<String>,
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

pub async fn list_events(State(state): State<Arc<AppState>>, Query(q): Query<EventQuery>) -> Json<Value> {
    let limit = q.limit.unwrap_or(100).clamp(1, 500);
    let offset = q.offset.unwrap_or(0);
    let mut sql = String::from(
        "SELECT e.id, e.host_id, h.name, e.origin, e.vmid, e.stage, e.limit_mbps, e.reported_at \
         FROM qos_events e JOIN hosts h ON h.id=e.host_id WHERE 1=1"
    );
    if q.host_id.is_some() { sql.push_str(" AND e.host_id=?"); }
    if q.vmid.is_some() { sql.push_str(" AND e.vmid=?"); }
    sql.push_str(" ORDER BY e.id DESC LIMIT ? OFFSET ?");
    let mut query = sqlx::query_as::<_, (i64, i64, String, String, String, i64, Option<f64>, Option<String>)>(&sql);
    if let Some(h) = q.host_id { query = query.bind(h); }
    if let Some(v) = &q.vmid { query = query.bind(v); }
    match query.bind(limit).bind(offset).fetch_all(&state.db).await {
        Ok(r) => Json(json!({"ok": true, "data": r.iter().map(|(id, hid, hname, origin, vmid, stage, limit, at)| json!({
            "id": id, "host_id": hid, "host": hname, "origin": origin, "vmid": vmid,
            "stage": stage, "limit_mbps": limit, "reported_at": at
        })).collect::<Vec<_>>()})),
        Err(e) => Json(json!({"ok": false, "error": e.to_string()})),
    }
}

pub async fn list_nodes(State(state): State<Arc<AppState>>) -> Json<Value> {
    let rows = sqlx::query_as::<_, (i64, String, String, Option<String>, Option<String>, Option<String>, Option<i64>, Option<String>, Option<String>)>(
        "SELECT h.id, h.name, h.host, h.host_key_status, s.last_snapshot_at, s.last_report_at, h.qos_template_id, t.name, s.last_error \
         FROM hosts h LEFT JOIN qos_node_status s ON s.host_id=h.id LEFT JOIN qos_templates t ON t.id=h.qos_template_id \
         WHERE EXISTS (SELECT 1 FROM host_components c WHERE c.host_id=h.id AND c.component='vmqos') \
            OR EXISTS (SELECT 1 FROM qos_tokens tk WHERE tk.host_id=h.id AND tk.status != 'revoked') \
         ORDER BY h.sort_order ASC, h.id DESC"
    ).fetch_all(&state.db).await;
    match rows {
        Ok(r) => Json(json!({"ok": true, "data": r.iter().map(|(id, name, addr, ks, snap, report, tid, tname, err)| {
            let last_snap = snap.as_deref().and_then(|s| chrono::NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%S").ok());
            json!({
                "host_id": id, "name": name, "host": addr, "host_key_status": ks,
                "status": crate::qos::infer_node_status(last_snap, err),
                "last_snapshot_at": snap, "last_report_at": report,
                "template_id": tid, "template_name": tname, "last_error": err
            })
        }).collect::<Vec<_>>()})),
        Err(e) => Json(json!({"ok": false, "error": e.to_string()})),
    }
}

pub async fn list_tokens(State(state): State<Arc<AppState>>, Path(host_id): Path<i64>) -> Json<Value> {
    let rows = sqlx::query_as::<_, (i64, String, String, Option<String>, Option<String>)>(
        "SELECT id, purpose, status, created_at, last_used_at FROM qos_tokens WHERE host_id=? AND status != 'revoked' ORDER BY purpose, id"
    ).bind(host_id).fetch_all(&state.db).await;
    match rows {
        Ok(r) => Json(json!({"ok": true, "data": r.iter().map(|(id, p, s, c, u)| json!({
            "id": id, "purpose": p, "status": s, "created_at": c, "last_used_at": u
        })).collect::<Vec<_>>()})),
        Err(e) => Json(json!({"ok": false, "error": e.to_string()})),
    }
}

pub async fn list_clusters(State(state): State<Arc<AppState>>) -> Json<Value> {
    let rows = sqlx::query_as::<_, (i64, String)>("SELECT id, name FROM clusters ORDER BY id")
        .fetch_all(&state.db).await;
    match rows {
        Ok(r) => Json(json!({"ok": true, "data": r.iter().map(|(id, n)| json!({"id": id, "name": n})).collect::<Vec<_>>()})),
        Err(e) => Json(json!({"ok": false, "error": e.to_string()})),
    }
}
