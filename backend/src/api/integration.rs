//! 外部 IDC 集成 API v1 路由与处理器（/api/integration/v1/*）
//! 所有端点均经 integration::auth_middleware 认证（绝不接受管理员 Cookie）。

use axum::{
    body::Bytes,
    extract::{FromRequest, FromRequestParts, Path, Query, Request, State},
    http::{request::Parts, HeaderMap, StatusCode},
    middleware,
    routing::{get, post, put},
    Extension, Json, Router,
};
use serde::{de::DeserializeOwned, Deserialize};
use serde_json::{json, Value};
use sqlx::{QueryBuilder, Row, Sqlite};
use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};

use crate::{
    api::{
        netguard::{select_host_action, NetguardHostAction},
        qos_inventory::{self, PolicyInput},
        qos_service,
    },
    audit, db,
    integration::{
        self, IntegrationCaller, IntegrationError, IntegrationResponse, VmPowerAction,
        VmPowerRequest,
    },
    jobs, tasks, version, AppState,
};

type ApiResult = Result<IntegrationResponse, IntegrationError>;

// ======================== 自定义统一 JSON 提取器（L1） ========================

struct ApiPath<T>(T);

impl<S, T> FromRequestParts<S> for ApiPath<T>
where
    Path<T>: FromRequestParts<S>,
    S: Send + Sync,
{
    type Rejection = IntegrationError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        match Path::<T>::from_request_parts(parts, state).await {
            Ok(Path(v)) => Ok(Self(v)),
            Err(_) => Err(IntegrationError::invalid_param("请求路径参数无效")),
        }
    }
}

struct ApiQuery<T>(T);

impl<S, T> FromRequestParts<S> for ApiQuery<T>
where
    Query<T>: FromRequestParts<S>,
    S: Send + Sync,
{
    type Rejection = IntegrationError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        match Query::<T>::from_request_parts(parts, state).await {
            Ok(Query(v)) => Ok(Self(v)),
            Err(_) => Err(IntegrationError::invalid_param("请求查询参数格式无效")),
        }
    }
}

struct ApiJson<T>(T);

impl<S, T> FromRequest<S> for ApiJson<T>
where
    Json<T>: FromRequest<S>,
    S: Send + Sync,
{
    type Rejection = IntegrationError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        match Json::<T>::from_request(req, state).await {
            Ok(Json(v)) => Ok(Self(v)),
            Err(_) => Err(IntegrationError::invalid_param("请求体 JSON 格式无效")),
        }
    }
}

/// 可选 JSON 请求体：允许空体（使用 Default），但若提供非空体则必须为合法 JSON
struct OptApiJson<T>(T);

impl<S, T> FromRequest<S> for OptApiJson<T>
where
    T: DeserializeOwned + Default,
    S: Send + Sync,
{
    type Rejection = IntegrationError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        let bytes = Bytes::from_request(req, state)
            .await
            .map_err(|_| IntegrationError::invalid_param("读取请求体失败"))?;
        if bytes.iter().all(|b| b.is_ascii_whitespace()) {
            return Ok(Self(T::default()));
        }
        serde_json::from_slice::<T>(&bytes)
            .map(Self)
            .map_err(|_| IntegrationError::invalid_param("请求体 JSON 格式无效"))
    }
}

fn map_qos_err(e: qos_service::Error) -> IntegrationError {
    if e.0.is_server_error() {
        tracing::error!("Integration QoS 操作失败: {}", e.1);
        IntegrationError::internal("QoS 数据操作失败")
    } else {
        IntegrationError::new(e.0, "INVALID_PARAM", e.1)
    }
}

/// 从已签名 vm.power 任务载荷中解析目标 VMID（用于 allowed_vmids 隔离）
fn extract_vm_power_vmid(payload: &str) -> Option<String> {
    let val: Value = serde_json::from_str(payload).ok()?;
    let step0 = val.get("steps")?.as_array()?.first()?;
    if let Some(name) = step0.get("name").and_then(|v| v.as_str()) {
        let mut parts = name.split_whitespace();
        if parts.next() == Some("VM") {
            if let Some(raw_vmid) = parts.next() {
                if let Ok(n) = integration::validate_vmid(raw_vmid) {
                    return Some(n.to_string());
                }
            }
        }
    }
    if let Some(cmd) = step0.get("command").and_then(|v| v.as_str()) {
        for kw in ["qm config ", "qm status ", "qm reboot ", "qm start ", "qm stop ", "qm shutdown "] {
            if let Some(pos) = cmd.find(kw) {
                let rest = &cmd[pos + kw.len()..];
                let tok = rest.split_whitespace().next().unwrap_or("");
                if let Ok(n) = integration::validate_vmid(tok) {
                    return Some(n.to_string());
                }
            }
        }
    }
    None
}

pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/hosts", get(list_hosts))
        .route("/hosts/{host_id}/vms", get(list_host_vms))
        .route("/abuse/results", get(list_abuse_results))
        .route("/abuse/results/{id}/history", get(abuse_result_history))
        .route("/abuse/stats", get(abuse_stats))
        .route("/abuse/scans", post(create_abuse_scan))
        .route("/abuse/scans/{id}", get(get_abuse_scan))
        .route("/hosts/{host_id}/vms/{vmid}/power", post(vm_power))
        .route("/hosts/{host_id}/vms/{vmid}/stop", post(vm_stop))
        .route("/jobs/{job_id}", get(get_job))
        .route("/qos/nodes", get(list_qos_nodes))
        .route("/qos/policies", get(list_qos_policies))
        .route("/qos/hosts/{host_id}/policies", put(replace_qos_policies))
        .route(
            "/qos/hosts/{host_id}/vms/{vmid}/policy",
            put(upsert_qos_vm_policy).delete(delete_qos_vm_policy),
        )
        .route("/qos/vm-states", get(list_qos_vm_states))
        .route("/netguard/status", get(netguard_status))
        .route(
            "/netguard/whitelist",
            get(list_netguard_whitelist).post(add_netguard_whitelist),
        )
        .route(
            "/netguard/whitelist/{id}",
            axum::routing::delete(delete_netguard_whitelist),
        )
        .route("/netguard/deploy", post(deploy_netguard))
        .route("/alerts/history", get(list_alerts_history))
        .method_not_allowed_fallback(method_not_allowed)
        .fallback(not_found)
        .with_state(state.clone())
        .layer(middleware::from_fn_with_state(
            state,
            integration::auth_middleware,
        ))
}

async fn not_found() -> IntegrationError {
    IntegrationError::not_found("集成 API 接口不存在")
}

async fn method_not_allowed() -> IntegrationError {
    IntegrationError::new(
        StatusCode::METHOD_NOT_ALLOWED,
        "METHOD_NOT_ALLOWED",
        "不支持的请求方法",
    )
}

fn push_in_i64(qb: &mut QueryBuilder<'_, Sqlite>, col: &str, ids: &std::collections::BTreeSet<i64>) {
    qb.push(" AND ");
    qb.push(col);
    qb.push(" IN (");
    let mut sep = qb.separated(", ");
    for &id in ids {
        sep.push_bind(id);
    }
    qb.push(")");
}

fn push_in_vmids(
    qb: &mut QueryBuilder<'_, Sqlite>,
    col: &str,
    vmids: &std::collections::BTreeSet<String>,
) {
    qb.push(" AND CAST(");
    qb.push(col);
    qb.push(" AS INTEGER) IN (");
    let mut sep = qb.separated(", ");
    for v in vmids {
        if let Ok(n) = v.parse::<i64>() {
            sep.push_bind(n);
        } else {
            sep.push_bind(-1i64);
        }
    }
    qb.push(")");
}

fn deserialize_vmid_i64<'de, D>(deserializer: D) -> Result<i64, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let val = Value::deserialize(deserializer)?;
    match val {
        Value::Number(n) => n
            .as_i64()
            .ok_or_else(|| serde::de::Error::custom("vmid 必须为整数")),
        Value::String(s) => s
            .trim()
            .parse::<i64>()
            .map_err(|_| serde::de::Error::custom("vmid 必须为正整数")),
        _ => Err(serde::de::Error::custom("vmid 必须为正整数")),
    }
}

// ======================== 1. GET /health ========================

async fn health(Extension(caller): Extension<IntegrationCaller>) -> ApiResult {
    let scopes: Vec<&String> = caller.scopes.iter().collect();
    let allowed_host_ids: Vec<i64> = caller
        .allowed_host_ids
        .as_ref()
        .map(|s| s.iter().copied().collect())
        .unwrap_or_default();
    let allowed_vmids: Vec<&String> = caller
        .allowed_vmids
        .as_ref()
        .map(|s| s.iter().collect())
        .unwrap_or_default();
    Ok(IntegrationResponse::ok(json!({
        "api_version": "v1",
        "panel_version": version::VERSION,
        "key": {
            "id": caller.id,
            "name": caller.name,
            "key_prefix": caller.key_prefix,
            "scopes": scopes,
            "allowed_host_ids": allowed_host_ids,
            "allowed_vmids": allowed_vmids,
            "stop_requires_abuse": caller.stop_requires_abuse,
            "rate_limit_per_min": caller.rate_limit_per_min,
        }
    })))
}

// ======================== 2. GET /hosts ========================

async fn list_hosts(
    State(state): State<Arc<AppState>>,
    Extension(caller): Extension<IntegrationCaller>,
) -> ApiResult {
    caller.require_scope("hosts:read")?;
    let hosts = db::list_hosts(&state.db).await.map_err(|e| {
        tracing::error!("Integration list_hosts 查询失败: {}", e);
        IntegrationError::internal("查询宿主机列表失败")
    })?;

    let comp_rows = sqlx::query_as::<_, (i64, String, String, Option<String>, Option<String>)>(
        "SELECT host_id, component, status, detail, CAST(updated_at AS TEXT) FROM host_components ORDER BY component",
    )
    .fetch_all(&state.db)
    .await?;
    let mut comp_map: HashMap<i64, Vec<Value>> = HashMap::new();
    for (hid, comp, st, detail, updated_at) in comp_rows {
        comp_map.entry(hid).or_default().push(json!({
            "component": comp,
            "status": st,
            "detail": detail,
            "updated_at": updated_at,
        }));
    }

    let data: Vec<Value> = hosts
        .into_iter()
        .filter(|h| caller.host_allowed(h.id))
        .map(|h| {
            let comps = comp_map.remove(&h.id).unwrap_or_default();
            json!({
                "id": h.id,
                "name": h.name,
                "host": h.host,
                "status": h.status,
                "agent_deployed": h.agent_deployed,
                "last_check": h.last_check,
                "host_key_status": h.host_key_status,
                "pve_version": h.pve_version,
                "sort_order": h.sort_order,
                "components": comps,
            })
        })
        .collect();
    Ok(IntegrationResponse::ok(Value::Array(data)))
}

// ======================== 3. GET /hosts/{host_id}/vms ========================

#[derive(Debug, Deserialize)]
struct ListVmsQuery {
    status: Option<String>,
    vmid: Option<String>,
}

async fn list_host_vms(
    State(state): State<Arc<AppState>>,
    Extension(caller): Extension<IntegrationCaller>,
    ApiPath(host_id): ApiPath<i64>,
    ApiQuery(q): ApiQuery<ListVmsQuery>,
) -> ApiResult {
    caller.require_scope("vms:read")?;
    caller.check_host_scope(host_id)?;

    let exists: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM hosts WHERE id = ?)")
        .bind(host_id)
        .fetch_one(&state.db)
        .await?;
    if !exists {
        return Err(IntegrationError::not_found(format!("主机 {} 不存在", host_id)));
    }

    let status_filter = q.status.as_deref().unwrap_or("active").trim();
    if !matches!(status_filter, "active" | "deleted" | "stale" | "all") {
        return Err(IntegrationError::invalid_param(
            "status 仅支持 active、deleted、stale 或 all",
        ));
    }

    let vmid_filter = match q.vmid.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => {
            let n = integration::validate_vmid(raw)?;
            let s = n.to_string();
            caller.check_vm_scope(&s)?;
            Some(n as i64)
        }
        None => None,
    };

    let mut qb = QueryBuilder::<Sqlite>::new("SELECT * FROM vms WHERE host_id = ");
    qb.push_bind(host_id);
    if status_filter != "all" {
        qb.push(" AND status = ");
        qb.push_bind(status_filter);
    }
    if let Some(v) = vmid_filter {
        qb.push(" AND vmid = ");
        qb.push_bind(v);
    }
    if let Some(vmids) = &caller.allowed_vmids {
        push_in_vmids(&mut qb, "vmid", vmids);
    }
    qb.push(" ORDER BY vmid ASC, id DESC");

    let vms: Vec<crate::vms::Vm> = qb.build_query_as().fetch_all(&state.db).await?;
    Ok(IntegrationResponse::ok(json!(vms)))
}

// ======================== 4. GET /abuse/results ========================

#[derive(Debug, Deserialize)]
struct AbuseResultsQuery {
    host_id: Option<i64>,
    vmid: Option<String>,
    vm_uuid: Option<String>,
    status: Option<String>,
    updated_after: Option<String>,
    limit: Option<i64>,
    offset: Option<i64>,
}

async fn list_abuse_results(
    State(state): State<Arc<AppState>>,
    Extension(caller): Extension<IntegrationCaller>,
    ApiQuery(q): ApiQuery<AbuseResultsQuery>,
) -> ApiResult {
    caller.require_scope("abuse:read")?;

    if let Some(hid) = q.host_id {
        caller.check_host_scope(hid)?;
    }
    let vmid_norm = match q.vmid.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => {
            let n = integration::validate_vmid(raw)?;
            let s = n.to_string();
            caller.check_vm_scope(&s)?;
            Some(n as i64)
        }
        None => None,
    };

    let statuses: Vec<String> = q
        .status
        .as_deref()
        .map(|s| {
            s.split(',')
                .map(|part| part.trim().to_string())
                .filter(|part| !part.is_empty())
                .collect()
        })
        .unwrap_or_default();

    let limit = q.limit.unwrap_or(50).clamp(1, 200);
    let offset = q.offset.unwrap_or(0).max(0);

    let build_where = |qb: &mut QueryBuilder<'_, Sqlite>| {
        qb.push(" WHERE 1=1");
        if let Some(hid) = q.host_id {
            qb.push(" AND r.host_id = ");
            qb.push_bind(hid);
        }
        if let Some(ids) = &caller.allowed_host_ids {
            push_in_i64(qb, "r.host_id", ids);
        }
        if let Some(v) = vmid_norm {
            qb.push(" AND CAST(r.vmid AS INTEGER) = ");
            qb.push_bind(v);
        }
        if let Some(vmids) = &caller.allowed_vmids {
            push_in_vmids(qb, "r.vmid", vmids);
        }
        if let Some(uuid) = q.vm_uuid.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            qb.push(" AND LOWER(COALESCE(r.vm_uuid, '')) = ");
            qb.push_bind(uuid.to_ascii_lowercase());
        }
        if !statuses.is_empty() {
            qb.push(" AND r.status IN (");
            let mut sep = qb.separated(", ");
            for st in &statuses {
                sep.push_bind(st.clone());
            }
            qb.push(")");
        }
        if let Some(after) = q
            .updated_after
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            qb.push(" AND r.last_seen >= ");
            qb.push_bind(after.to_string());
        }
    };

    let mut count_qb = QueryBuilder::<Sqlite>::new("SELECT COUNT(*) FROM results r");
    build_where(&mut count_qb);
    let total: i64 = count_qb.build_query_scalar().fetch_one(&state.db).await?;

    let mut data_qb = QueryBuilder::<Sqlite>::new(
        "SELECT r.id, r.scan_id, r.host_id, h.name AS host_name, r.vmid, r.vm_uuid, \
         r.status, r.method, r.evidence, CAST(r.first_seen AS TEXT) AS first_seen, \
         CAST(r.last_seen AS TEXT) AS last_seen, CAST(r.created_at AS TEXT) AS created_at \
         FROM results r LEFT JOIN hosts h ON h.id = r.host_id",
    );
    build_where(&mut data_qb);
    data_qb.push(" ORDER BY r.last_seen DESC, r.id DESC LIMIT ");
    data_qb.push_bind(limit);
    data_qb.push(" OFFSET ");
    data_qb.push_bind(offset);

    let rows = data_qb.build().fetch_all(&state.db).await?;
    let data: Vec<Value> = rows
        .iter()
        .map(|r| {
            json!({
                "id": r.get::<i64, _>("id"),
                "scan_id": r.get::<Option<i64>, _>("scan_id"),
                "host_id": r.get::<Option<i64>, _>("host_id"),
                "host_name": r.get::<Option<String>, _>("host_name"),
                "vmid": r.get::<String, _>("vmid"),
                "vm_uuid": r.get::<Option<String>, _>("vm_uuid"),
                "status": r.get::<String, _>("status"),
                "method": r.get::<Option<String>, _>("method"),
                "evidence": r.get::<Option<String>, _>("evidence"),
                "first_seen": r.get::<Option<String>, _>("first_seen"),
                "last_seen": r.get::<Option<String>, _>("last_seen"),
                "created_at": r.get::<Option<String>, _>("created_at"),
            })
        })
        .collect();

    Ok(IntegrationResponse::raw(
        StatusCode::OK,
        json!({
            "ok": true,
            "data": data,
            "total": total,
            "limit": limit,
            "offset": offset,
        }),
    ))
}

// ======================== 5. GET /abuse/results/{id}/history ========================

async fn abuse_result_history(
    State(state): State<Arc<AppState>>,
    Extension(caller): Extension<IntegrationCaller>,
    ApiPath(id): ApiPath<i64>,
) -> ApiResult {
    caller.require_scope("abuse:read")?;

    let row: Option<(Option<i64>, String)> =
        sqlx::query_as("SELECT host_id, vmid FROM results WHERE id = ?")
            .bind(id)
            .fetch_optional(&state.db)
            .await?;
    let Some((host_id, vmid)) = row else {
        return Err(IntegrationError::not_found("检测结果不存在"));
    };
    match host_id {
        Some(hid) => caller.check_host_scope(hid)?,
        None if caller.has_host_restriction() => {
            return Err(IntegrationError::new(
                StatusCode::FORBIDDEN,
                "HOST_OUT_OF_SCOPE",
                "该结果未关联主机，不在当前 API Key 作用域内",
            ))
        }
        None => {}
    }
    caller.check_vm_scope(&vmid)?;

    let history = db::list_result_history(&state.db, id).await.map_err(|e| {
        tracing::error!(result_id = id, "Integration list_result_history 失败: {}", e);
        IntegrationError::internal("查询结果历史失败")
    })?;
    Ok(IntegrationResponse::ok(json!(history)))
}

// ======================== 6. GET /abuse/stats ========================

async fn abuse_stats(
    State(state): State<Arc<AppState>>,
    Extension(caller): Extension<IntegrationCaller>,
) -> ApiResult {
    caller.require_scope("abuse:read")?;

    let mut host_qb = QueryBuilder::<Sqlite>::new("SELECT COUNT(*) FROM hosts WHERE 1=1");
    if let Some(ids) = &caller.allowed_host_ids {
        push_in_i64(&mut host_qb, "id", ids);
    }
    let total_hosts: i64 = host_qb.build_query_scalar().fetch_one(&state.db).await?;

    let mut online_qb =
        QueryBuilder::<Sqlite>::new("SELECT COUNT(*) FROM hosts WHERE status = 'online'");
    if let Some(ids) = &caller.allowed_host_ids {
        push_in_i64(&mut online_qb, "id", ids);
    }
    let online_hosts: i64 = online_qb.build_query_scalar().fetch_one(&state.db).await?;

    let mut scans_qb = QueryBuilder::<Sqlite>::new("SELECT COUNT(*) FROM scans WHERE 1=1");
    if let Some(ids) = &caller.allowed_host_ids {
        push_in_i64(&mut scans_qb, "host_id", ids);
    }
    let total_scans: i64 = scans_qb.build_query_scalar().fetch_one(&state.db).await?;

    let mut res_qb = QueryBuilder::<Sqlite>::new(
        "SELECT \
         COUNT(*) AS total_vms_scanned, \
         COALESCE(SUM(CASE WHEN status IN ('detected','confirmed') THEN 1 ELSE 0 END), 0) AS active_threats, \
         COALESCE(SUM(CASE WHEN status = 'detected' THEN 1 ELSE 0 END), 0) AS detected, \
         COALESCE(SUM(CASE WHEN status = 'confirmed' THEN 1 ELSE 0 END), 0) AS confirmed, \
         COALESCE(SUM(CASE WHEN status = 'cleaned' THEN 1 ELSE 0 END), 0) AS cleaned \
         FROM results WHERE 1=1",
    );
    if let Some(ids) = &caller.allowed_host_ids {
        push_in_i64(&mut res_qb, "host_id", ids);
    }
    if let Some(vmids) = &caller.allowed_vmids {
        push_in_vmids(&mut res_qb, "vmid", vmids);
    }
    let row = res_qb.build().fetch_one(&state.db).await?;

    Ok(IntegrationResponse::ok(json!({
        "total_hosts": total_hosts,
        "online_hosts": online_hosts,
        "total_scans": total_scans,
        "total_vms_scanned": row.get::<i64, _>("total_vms_scanned"),
        "active_threats": row.get::<i64, _>("active_threats"),
        "detected": row.get::<i64, _>("detected"),
        "confirmed": row.get::<i64, _>("confirmed"),
        "cleaned": row.get::<i64, _>("cleaned"),
    })))
}

// ======================== 7. POST /abuse/scans ========================

#[derive(Debug, Default, Deserialize)]
struct CreateScanBody {
    host_id: Option<i64>,
    #[serde(default)]
    disk_fallback: bool,
}

async fn create_abuse_scan(
    State(state): State<Arc<AppState>>,
    Extension(caller): Extension<IntegrationCaller>,
    headers: HeaderMap,
    OptApiJson(body): OptApiJson<CreateScanBody>,
) -> ApiResult {
    caller.require_scope("abuse:write")?;

    if caller.has_vm_restriction() {
        return Err(IntegrationError::new(
            StatusCode::FORBIDDEN,
            "VM_OUT_OF_SCOPE",
            "配置了 allowed_vmids 白名单的 API Key 不允许触发整机扫描",
        ));
    }
    match body.host_id {
        Some(hid) => {
            caller.check_host_scope(hid)?;
            let exists: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM hosts WHERE id = ?)")
                .bind(hid)
                .fetch_one(&state.db)
                .await?;
            if !exists {
                return Err(IntegrationError::not_found(format!("主机 {} 不存在", hid)));
            }
        }
        None if caller.has_host_restriction() => {
            return Err(IntegrationError::new(
                StatusCode::FORBIDDEN,
                "HOST_OUT_OF_SCOPE",
                "配置了 allowed_host_ids 白名单的 API Key 必须显式指定 host_id",
            ));
        }
        None => {}
    }

    let idem_key = integration::extract_idempotency_key(&headers, false)?;
    let idem_path = "/api/integration/v1/abuse/scans";
    let req_hash = integration::hash_idempotent_request(
        "POST",
        idem_path,
        &json!({
            "host_id": body.host_id,
            "disk_fallback": body.disk_fallback,
        }),
    );

    let actor = caller.actor();
    let detail = json!({
        "host_id": body.host_id,
        "disk_fallback": body.disk_fallback,
    })
    .to_string();

    let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await?;
    if let Some(ref ik) = idem_key {
        if let Some(replayed) =
            integration::lookup_idempotency(&mut tx, caller.id, ik, &req_hash).await?
        {
            tx.rollback().await?;
            return Ok(replayed);
        }
    }

    let scan_id = sqlx::query("INSERT INTO scans (host_id, status) VALUES (?, 'pending')")
        .bind(body.host_id)
        .execute(&mut *tx)
        .await?
        .last_insert_rowid();
    let scan = sqlx::query_as::<_, db::Scan>("SELECT * FROM scans WHERE id = ?")
        .bind(scan_id)
        .fetch_one(&mut *tx)
        .await?;

    audit::log_strict_tx(
        &mut tx,
        &actor,
        "integration.abuse.scan",
        body.host_id.map(|_| "host"),
        body.host_id.or(Some(scan.id)),
        Some(&detail),
        caller.client_ip.as_deref(),
    )
    .await
    .map_err(|e| {
        tracing::error!(scan_id = scan.id, "写入扫描严格审计日志失败: {}", e);
        IntegrationError::internal("审计日志写入失败，已阻断操作")
    })?;

    let resp_body = json!({
        "ok": true,
        "data": scan,
    });

    if let Some(ref ik) = idem_key {
        integration::save_idempotency(
            &mut tx,
            caller.id,
            ik,
            "POST",
            idem_path,
            &req_hash,
            StatusCode::ACCEPTED,
            &resp_body,
        )
        .await?;
    }

    tx.commit().await?;

    let state_clone = state.clone();
    let host_id = body.host_id;
    let disk_fallback = body.disk_fallback;
    tokio::spawn(async move {
        if let Err(e) =
            crate::detect::run_scan_with_options(state_clone, scan_id, host_id, disk_fallback)
                .await
        {
            tracing::error!("Integration scan {} failed: {}", scan_id, e);
        }
    });

    Ok(IntegrationResponse::raw(StatusCode::ACCEPTED, resp_body))
}

// ======================== 8. GET /abuse/scans/{id} ========================

async fn get_abuse_scan(
    State(state): State<Arc<AppState>>,
    Extension(caller): Extension<IntegrationCaller>,
    ApiPath(id): ApiPath<i64>,
) -> ApiResult {
    caller.require_scope("abuse:read")?;

    let scan = sqlx::query_as::<_, db::Scan>("SELECT * FROM scans WHERE id = ?")
        .bind(id)
        .fetch_optional(&state.db)
        .await?;
    let Some(scan) = scan else {
        return Err(IntegrationError::not_found("扫描任务不存在"));
    };
    match scan.host_id {
        Some(hid) => caller.check_host_scope(hid)?,
        None if caller.has_host_restriction() || caller.has_vm_restriction() => {
            return Err(IntegrationError::new(
                StatusCode::FORBIDDEN,
                "HOST_OUT_OF_SCOPE",
                "全局扫描任务不对设置了主机或 VM 作用域限制的 API Key 开放",
            ));
        }
        None => {}
    }
    let mut findings_map = db::list_scan_findings_map(&state.db, &[scan.id])
        .await
        .map_err(|e| {
            tracing::error!(scan_id = scan.id, "查询扫描命中明细失败: {}", e);
            IntegrationError::internal("查询扫描命中明细失败")
        })?;
    let found_items: Vec<db::ScanFindingItem> = findings_map
        .remove(&scan.id)
        .unwrap_or_default()
        .into_iter()
        .filter(|item| caller.host_allowed(item.host_id) && caller.vm_allowed(&item.vmid))
        .collect();

    let mut val = serde_json::to_value(&scan).unwrap_or_else(|_| json!({}));
    if let Some(obj) = val.as_object_mut() {
        obj.insert("found_items".into(), json!(found_items));
    }
    Ok(IntegrationResponse::ok(val))
}

// ======================== 9 & 10. VM 电源控制 /power & /stop ========================

#[derive(Debug, Deserialize)]
struct VmPowerBody {
    action: String,
    expected_vm_uuid: Option<String>,
    timeout_secs: Option<i64>,
    reason: Option<String>,
}

async fn vm_power(
    State(state): State<Arc<AppState>>,
    Extension(caller): Extension<IntegrationCaller>,
    headers: HeaderMap,
    ApiPath((host_id, vmid)): ApiPath<(i64, String)>,
    ApiJson(body): ApiJson<VmPowerBody>,
) -> ApiResult {
    let idem_key = integration::extract_idempotency_key(&headers, true)?
        .expect("required idempotency key");
    let action = VmPowerAction::parse(body.action.trim()).ok_or_else(|| {
        IntegrationError::invalid_param("action 仅支持 shutdown、stop、start 或 reboot")
    })?;
    integration::enqueue_vm_power(
        &state,
        &caller,
        VmPowerRequest {
            host_id,
            vmid_raw: vmid,
            action,
            expected_vm_uuid: body.expected_vm_uuid,
            timeout_secs: body.timeout_secs,
            reason: body.reason,
            idempotency_key: idem_key,
            endpoint_suffix: "power",
        },
    )
    .await
}

#[derive(Debug, Default, Deserialize)]
struct VmStopBody {
    #[serde(default)]
    force: bool,
    expected_vm_uuid: Option<String>,
    timeout_secs: Option<i64>,
    reason: Option<String>,
}

async fn vm_stop(
    State(state): State<Arc<AppState>>,
    Extension(caller): Extension<IntegrationCaller>,
    headers: HeaderMap,
    ApiPath((host_id, vmid)): ApiPath<(i64, String)>,
    OptApiJson(body): OptApiJson<VmStopBody>,
) -> ApiResult {
    let idem_key = integration::extract_idempotency_key(&headers, true)?
        .expect("required idempotency key");
    let action = if body.force {
        VmPowerAction::Stop
    } else {
        VmPowerAction::Shutdown
    };
    integration::enqueue_vm_power(
        &state,
        &caller,
        VmPowerRequest {
            host_id,
            vmid_raw: vmid,
            action,
            expected_vm_uuid: body.expected_vm_uuid,
            timeout_secs: body.timeout_secs,
            reason: body.reason,
            idempotency_key: idem_key,
            endpoint_suffix: "stop",
        },
    )
    .await
}

// ======================== 11. GET /jobs/{job_id} ========================

async fn get_job(
    State(state): State<Arc<AppState>>,
    Extension(caller): Extension<IntegrationCaller>,
    ApiPath(job_id): ApiPath<i64>,
) -> ApiResult {
    caller.require_scope("jobs:read")?;

    let (job, steps) = jobs::get_job_with_steps(&state.db, job_id)
        .await
        .map_err(|_| IntegrationError::not_found("任务不存在"))?;
    caller.check_host_scope(job.host_id)?;

    // 仅允许查询调用方自己创建的任务，或集成白名单类型（vm.power / netguard.install / netguard.uninstall）
    let caller_actor = caller.actor();
    let is_own = job.created_by.as_deref() == Some(caller_actor.as_str());
    let is_allowed_kind = matches!(
        job.kind.as_str(),
        "vm.power" | "netguard.install" | "netguard.uninstall"
    );
    if !is_own && !is_allowed_kind {
        return Err(IntegrationError::new(
            StatusCode::FORBIDDEN,
            "FORBIDDEN",
            "该内部任务不对外部集成 API 开放查询",
        ));
    }

    // 对 vm.power 任务校验 allowed_vmids 隔离
    if job.kind == "vm.power" {
        match extract_vm_power_vmid(&job.payload) {
            Some(target_vmid) => caller.check_vm_scope(&target_vmid)?,
            None if caller.has_vm_restriction() => {
                return Err(IntegrationError::new(
                    StatusCode::FORBIDDEN,
                    "VM_OUT_OF_SCOPE",
                    "无法确定电源任务目标 VM，已按作用域策略拒绝访问",
                ));
            }
            None => {}
        }
    }

    let redact_qos = job.kind.starts_with("qos.");
    let safe_error = if redact_qos {
        job.error.map(|_| "[redacted]".to_string())
    } else {
        job.error
    };
    let safe_steps: Vec<Value> = steps
        .into_iter()
        .map(|st| {
            let output = if redact_qos {
                st.output.map(|_| "[redacted]".to_string())
            } else {
                st.output
            };
            json!({
                "id": st.id,
                "seq": st.seq,
                "name": st.name,
                "rerun_safe": st.rerun_safe,
                "status": st.status,
                "output": output,
                "exit_code": st.exit_code,
                "started_at": st.started_at,
                "finished_at": st.finished_at,
            })
        })
        .collect();

    Ok(IntegrationResponse::ok(json!({
        "job": {
            "id": job.id,
            "host_id": job.host_id,
            "kind": job.kind,
            "seq": job.seq,
            "status": job.status,
            "failure_policy": job.failure_policy,
            "checkpoint_step": job.checkpoint_step,
            "timeout_secs": job.timeout_secs,
            "queue_ttl_secs": job.queue_ttl_secs,
            "error": safe_error,
            "created_by": job.created_by,
            "created_at": job.created_at,
            "started_at": job.started_at,
            "finished_at": job.finished_at,
        },
        "steps": safe_steps,
    })))
}

// ======================== 12. GET /qos/nodes ========================

async fn list_qos_nodes(
    State(state): State<Arc<AppState>>,
    Extension(caller): Extension<IntegrationCaller>,
) -> ApiResult {
    caller.require_scope("qos:read")?;

    let now = chrono::Utc::now().timestamp();
    let fresh_cutoff = now - 180;
    let rows = sqlx::query(
        "SELECT h.id AS host_id, h.name, h.host, \
         COALESCE(n.enabled, 0) AS enabled, \
         (n.installed_at IS NOT NULL) AS managed, \
         COALESCE(n.ready, 0) AS ready, \
         n.legacy_running, n.last_seen, n.reported_at, \
         COALESCE(n.resource_net, 1) AS resource_net, \
         COALESCE(n.resource_cpu, 1) AS resource_cpu, \
         COALESCE(n.resource_disk, 1) AS resource_disk, \
         (SELECT COUNT(*) FROM native_qos_vm_states s WHERE s.host_id = h.id AND s.max_stage > 0 AND s.updated_at >= ?) AS throttled_vms, \
         (SELECT COUNT(*) FROM native_qos_vm_states s WHERE s.host_id = h.id) AS tracked_vms, \
         (SELECT MAX(s.updated_at) FROM native_qos_vm_states s WHERE s.host_id = h.id) AS state_updated_at \
         FROM hosts h LEFT JOIN native_qos_nodes n ON n.host_id = h.id \
         ORDER BY h.sort_order ASC, h.id ASC",
    )
    .bind(fresh_cutoff)
    .fetch_all(&state.db)
    .await?;

    let data: Vec<Value> = rows
        .iter()
        .filter(|r| caller.host_allowed(r.get::<i64, _>("host_id")))
        .map(|r| {
            let managed: bool = r.get("managed");
            let enabled: bool = r.get("enabled");
            let ready: bool = r.get("ready");
            let legacy_running: Option<bool> = r.get("legacy_running");
            let last_seen: Option<i64> = r.get("last_seen");
            let reported_at: Option<i64> = r.get("reported_at");
            let state_updated_at: Option<i64> = r.get("state_updated_at");
            let telemetry_updated_at = state_updated_at.or(reported_at);

            let health = if !managed || !enabled {
                "disabled"
            } else if last_seen.is_none_or(|ts| now - ts > 180) {
                "stale"
            } else if !ready || legacy_running == Some(true) {
                "degraded"
            } else {
                "fresh"
            };

            json!({
                "host_id": r.get::<i64, _>("host_id"),
                "name": r.get::<String, _>("name"),
                "host": r.get::<String, _>("host"),
                "managed": managed,
                "enabled": enabled,
                "ready": ready,
                "legacy_running": legacy_running,
                "health": health,
                "last_seen": last_seen,
                "telemetry_updated_at": telemetry_updated_at,
                "throttled_vms": r.get::<i64, _>("throttled_vms"),
                "tracked_vms": r.get::<i64, _>("tracked_vms"),
                "resources": {
                    "net": r.get::<bool, _>("resource_net"),
                    "cpu": r.get::<bool, _>("resource_cpu"),
                    "disk": r.get::<bool, _>("resource_disk"),
                }
            })
        })
        .collect();

    Ok(IntegrationResponse::ok(Value::Array(data)))
}

// ======================== 13. GET /qos/policies ========================

#[derive(Debug, Deserialize)]
struct QosPoliciesQuery {
    host_id: Option<i64>,
    vmid: Option<String>,
    origin: Option<String>,
    enabled: Option<bool>,
}

async fn list_qos_policies(
    State(state): State<Arc<AppState>>,
    Extension(caller): Extension<IntegrationCaller>,
    ApiQuery(q): ApiQuery<QosPoliciesQuery>,
) -> ApiResult {
    caller.require_scope("qos:read")?;

    if let Some(hid) = q.host_id {
        caller.check_host_scope(hid)?;
    }
    let vmid_norm = match q.vmid.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => {
            let n = integration::validate_vmid(raw)?;
            let s = n.to_string();
            caller.check_vm_scope(&s)?;
            Some(n as i64)
        }
        None => None,
    };
    if let Some(origin) = q.origin.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        if !matches!(origin, "domestic" | "international") {
            return Err(IntegrationError::invalid_param(
                "origin 仅支持 domestic 或 international",
            ));
        }
    }

    let mut qb = QueryBuilder::<Sqlite>::new(
        "SELECT p.id, p.host_id, h.name AS host_name, p.vmid, p.origin, p.initial_mbps, \
         p.net2_mbps, p.enabled, p.cpu_cores, p.mbps_rd, p.mbps_wr, p.iops_rd, p.iops_wr \
         FROM qos_policies p LEFT JOIN hosts h ON h.id = p.host_id WHERE 1=1",
    );
    if let Some(hid) = q.host_id {
        qb.push(" AND p.host_id = ");
        qb.push_bind(hid);
    }
    if let Some(ids) = &caller.allowed_host_ids {
        push_in_i64(&mut qb, "p.host_id", ids);
    }
    if let Some(v) = vmid_norm {
        qb.push(" AND CAST(p.vmid AS INTEGER) = ");
        qb.push_bind(v);
    }
    if let Some(vmids) = &caller.allowed_vmids {
        push_in_vmids(&mut qb, "p.vmid", vmids);
    }
    if let Some(origin) = q.origin.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        qb.push(" AND p.origin = ");
        qb.push_bind(origin.to_string());
    }
    if let Some(en) = q.enabled {
        qb.push(" AND p.enabled = ");
        qb.push_bind(if en { 1i64 } else { 0i64 });
    }
    qb.push(" ORDER BY p.host_id ASC, CAST(p.vmid AS INTEGER) ASC, p.origin ASC");

    let rows = qb.build().fetch_all(&state.db).await?;
    let data: Vec<Value> = rows
        .iter()
        .map(|r| {
            let id: i64 = r.get("id");
            json!({
                "id": id,
                "service_id": id,
                "host_id": r.get::<i64, _>("host_id"),
                "host_name": r.get::<Option<String>, _>("host_name"),
                "vmid": r.get::<String, _>("vmid"),
                "origin": r.get::<String, _>("origin"),
                "initial_mbps": r.get::<i64, _>("initial_mbps"),
                "net2_mbps": r.get::<Option<i64>, _>("net2_mbps"),
                "enabled": r.get::<i64, _>("enabled") != 0,
                "cpu_cores": r.get::<Option<f64>, _>("cpu_cores"),
                "mbps_rd": r.get::<Option<f64>, _>("mbps_rd"),
                "mbps_wr": r.get::<Option<f64>, _>("mbps_wr"),
                "iops_rd": r.get::<Option<f64>, _>("iops_rd"),
                "iops_wr": r.get::<Option<f64>, _>("iops_wr"),
            })
        })
        .collect();

    Ok(IntegrationResponse::ok(Value::Array(data)))
}

// ======================== 14. PUT /qos/hosts/{host_id}/policies ========================

#[derive(Debug, Deserialize)]
struct ReplaceQosPoliciesBody {
    policies: Vec<PolicyInput>,
}

async fn replace_qos_policies(
    State(state): State<Arc<AppState>>,
    Extension(caller): Extension<IntegrationCaller>,
    headers: HeaderMap,
    ApiPath(host_id): ApiPath<i64>,
    ApiJson(body): ApiJson<ReplaceQosPoliciesBody>,
) -> ApiResult {
    caller.require_scope("qos:write")?;
    caller.check_host_scope(host_id)?;
    if caller.has_vm_restriction() {
        return Err(IntegrationError::new(
            StatusCode::FORBIDDEN,
            "VM_OUT_OF_SCOPE",
            "配置了 allowed_vmids 白名单的 API Key 不允许整机全量替换 QoS 策略，请使用单 VM 策略接口",
        ));
    }

    let exists: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM hosts WHERE id = ?)")
        .bind(host_id)
        .fetch_one(&state.db)
        .await?;
    if !exists {
        return Err(IntegrationError::not_found(format!("主机 {} 不存在", host_id)));
    }

    let idem_key = integration::extract_idempotency_key(&headers, false)?;
    let idem_path = format!("/api/integration/v1/qos/hosts/{}/policies", host_id);
    let canonical = json!({
        "host_id": host_id,
        "policies": body.policies.iter().map(|p| json!({
            "host_id": p.host_id,
            "vmid": p.vmid,
            "origin": p.origin,
            "initial_mbps": p.initial_mbps,
            "net2_mbps": p.net2_mbps,
            "enabled": p.enabled,
            "cpu_cores": p.cpu_cores,
            "mbps_rd": p.mbps_rd,
            "mbps_wr": p.mbps_wr,
            "iops_rd": p.iops_rd,
            "iops_wr": p.iops_wr,
        })).collect::<Vec<_>>(),
    });
    let req_hash = integration::hash_idempotent_request("PUT", &idem_path, &canonical);

    // 预先校验再开写锁，避免明显无效请求争抢事务锁
    for input in &body.policies {
        if input.host_id.is_some_and(|id| id != host_id) {
            return Err(IntegrationError::invalid_param(
                "策略中的主机 ID 与路径 host_id 不一致",
            ));
        }
        qos_inventory::validate_input(input).map_err(map_qos_err)?;
    }

    let actor = caller.actor();
    let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await?;
    if let Some(ref ik) = idem_key {
        if let Some(replayed) =
            integration::lookup_idempotency(&mut tx, caller.id, ik, &req_hash).await?
        {
            tx.rollback().await?;
            return Ok(replayed);
        }
    }

    let count = qos_inventory::replace_host_policies_tx(&mut tx, host_id, &body.policies)
        .await
        .map_err(map_qos_err)?;

    audit::log_strict_tx(
        &mut tx,
        &actor,
        "integration.qos.policies.replace",
        Some("host"),
        Some(host_id),
        Some(&json!({"policies": count}).to_string()),
        caller.client_ip.as_deref(),
    )
    .await
    .map_err(|e| {
        tracing::error!(host_id, "写入 QoS 全量替换严格审计日志失败: {}", e);
        IntegrationError::internal("审计日志写入失败，已阻断操作")
    })?;

    let resp_body = json!({
        "ok": true,
        "data": {
            "host_id": host_id,
            "policies": count,
        }
    });
    if let Some(ref ik) = idem_key {
        integration::save_idempotency(
            &mut tx,
            caller.id,
            ik,
            "PUT",
            &idem_path,
            &req_hash,
            StatusCode::OK,
            &resp_body,
        )
        .await?;
    }
    tx.commit().await?;
    Ok(IntegrationResponse::raw(StatusCode::OK, resp_body))
}

// ======================== 15. PUT /qos/hosts/{host_id}/vms/{vmid}/policy ========================

fn default_true() -> bool {
    true
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SingleVmPolicyBody {
    origin: Option<String>,
    initial_mbps: i64,
    net2_mbps: Option<i64>,
    #[serde(default = "default_true")]
    enabled: bool,
    cpu_cores: Option<f64>,
    mbps_rd: Option<f64>,
    mbps_wr: Option<f64>,
    iops_rd: Option<f64>,
    iops_wr: Option<f64>,
}

async fn upsert_qos_vm_policy(
    State(state): State<Arc<AppState>>,
    Extension(caller): Extension<IntegrationCaller>,
    headers: HeaderMap,
    ApiPath((host_id, vmid_raw)): ApiPath<(i64, String)>,
    ApiJson(body): ApiJson<SingleVmPolicyBody>,
) -> ApiResult {
    caller.require_scope("qos:write")?;
    caller.check_host_scope(host_id)?;
    let vmid = integration::validate_vmid(&vmid_raw)?;
    let vmid_str = vmid.to_string();
    caller.check_vm_scope(&vmid_str)?;

    let exists: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM hosts WHERE id = ?)")
        .bind(host_id)
        .fetch_one(&state.db)
        .await?;
    if !exists {
        return Err(IntegrationError::not_found(format!("主机 {} 不存在", host_id)));
    }

    let input = PolicyInput {
        host_id: Some(host_id),
        vmid: vmid_str.clone(),
        origin: body.origin.clone(),
        initial_mbps: body.initial_mbps,
        net2_mbps: body.net2_mbps,
        enabled: body.enabled,
        cpu_cores: body.cpu_cores,
        mbps_rd: body.mbps_rd,
        mbps_wr: body.mbps_wr,
        iops_rd: body.iops_rd,
        iops_wr: body.iops_wr,
    };
    let (_, origin) = qos_inventory::validate_input(&input).map_err(map_qos_err)?;

    let idem_key = integration::extract_idempotency_key(&headers, false)?;
    let idem_path = format!("/api/integration/v1/qos/hosts/{}/vms/{}/policy", host_id, vmid_str);
    let canonical = json!({
        "host_id": host_id,
        "vmid": vmid_str,
        "origin": origin,
        "initial_mbps": body.initial_mbps,
        "net2_mbps": body.net2_mbps,
        "enabled": body.enabled,
        "cpu_cores": body.cpu_cores,
        "mbps_rd": body.mbps_rd,
        "mbps_wr": body.mbps_wr,
        "iops_rd": body.iops_rd,
        "iops_wr": body.iops_wr,
    });
    let req_hash = integration::hash_idempotent_request("PUT", &idem_path, &canonical);

    let actor = caller.actor();
    let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await?;
    if let Some(ref ik) = idem_key {
        if let Some(replayed) =
            integration::lookup_idempotency(&mut tx, caller.id, ik, &req_hash).await?
        {
            tx.rollback().await?;
            return Ok(replayed);
        }
    }

    let id = qos_inventory::upsert_single_policy_tx(&mut tx, host_id, &input)
        .await
        .map_err(map_qos_err)?;

    audit::log_strict_tx(
        &mut tx,
        &actor,
        "integration.qos.policy.upsert",
        Some("host"),
        Some(host_id),
        Some(&canonical.to_string()),
        caller.client_ip.as_deref(),
    )
    .await
    .map_err(|e| {
        tracing::error!(host_id, vmid = %vmid_str, "写入单 VM QoS 策略严格审计日志失败: {}", e);
        IntegrationError::internal("审计日志写入失败，已阻断操作")
    })?;

    let resp_body = json!({
        "ok": true,
        "data": {
            "id": id,
            "service_id": id,
            "host_id": host_id,
            "vmid": vmid_str,
            "origin": origin,
            "initial_mbps": body.initial_mbps,
            "net2_mbps": body.net2_mbps,
            "enabled": body.enabled,
            "cpu_cores": body.cpu_cores,
            "mbps_rd": body.mbps_rd,
            "mbps_wr": body.mbps_wr,
            "iops_rd": body.iops_rd,
            "iops_wr": body.iops_wr,
        }
    });
    if let Some(ref ik) = idem_key {
        integration::save_idempotency(
            &mut tx,
            caller.id,
            ik,
            "PUT",
            &idem_path,
            &req_hash,
            StatusCode::OK,
            &resp_body,
        )
        .await?;
    }
    tx.commit().await?;
    Ok(IntegrationResponse::raw(StatusCode::OK, resp_body))
}

// ======================== 16. DELETE /qos/hosts/{host_id}/vms/{vmid}/policy ========================

#[derive(Debug, Deserialize)]
struct DeletePolicyQuery {
    origin: Option<String>,
}

async fn delete_qos_vm_policy(
    State(state): State<Arc<AppState>>,
    Extension(caller): Extension<IntegrationCaller>,
    ApiPath((host_id, vmid_raw)): ApiPath<(i64, String)>,
    ApiQuery(q): ApiQuery<DeletePolicyQuery>,
) -> ApiResult {
    caller.require_scope("qos:write")?;
    caller.check_host_scope(host_id)?;
    let vmid = integration::validate_vmid(&vmid_raw)?;
    let vmid_str = vmid.to_string();
    caller.check_vm_scope(&vmid_str)?;

    let origin = match q.origin.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(o) if matches!(o, "domestic" | "international") => Some(o.to_string()),
        Some(_) => {
            return Err(IntegrationError::invalid_param(
                "origin 仅支持 domestic 或 international",
            ))
        }
        None => None,
    };

    let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await?;
    let existing_ids: Vec<i64> = if let Some(ref o) = origin {
        sqlx::query_scalar(
            "SELECT id FROM qos_policies WHERE host_id = ? AND CAST(vmid AS INTEGER) = ? AND origin = ?",
        )
        .bind(host_id)
        .bind(vmid as i64)
        .bind(o)
        .fetch_all(&mut *tx)
        .await?
    } else {
        sqlx::query_scalar(
            "SELECT id FROM qos_policies WHERE host_id = ? AND CAST(vmid AS INTEGER) = ?",
        )
        .bind(host_id)
        .bind(vmid as i64)
        .fetch_all(&mut *tx)
        .await?
    };

    if existing_ids.is_empty() {
        return Err(IntegrationError::not_found("未找到该 VM 的 QoS 策略"));
    }

    let mut deleted = 0usize;
    for id in &existing_ids {
        let r = sqlx::query("DELETE FROM qos_policies WHERE id = ?")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        deleted += r.rows_affected() as usize;
    }

    let actor = caller.actor();
    audit::log_strict_tx(
        &mut tx,
        &actor,
        "integration.qos.policy.delete",
        Some("host"),
        Some(host_id),
        Some(&json!({"vmid": vmid_str, "origin": origin, "count": deleted}).to_string()),
        caller.client_ip.as_deref(),
    )
    .await
    .map_err(|e| {
        tracing::error!(host_id, vmid = %vmid_str, "写入删除 QoS 策略严格审计日志失败: {}", e);
        IntegrationError::internal("审计日志写入失败，已阻断操作")
    })?;

    tx.commit().await?;

    Ok(IntegrationResponse::ok(json!({
        "host_id": host_id,
        "vmid": vmid_str,
        "origin": origin,
        "deleted": deleted,
    })))
}

// ======================== 17. GET /qos/vm-states ========================

#[derive(Debug, Deserialize)]
struct QosVmStatesQuery {
    host_id: Option<i64>,
    vmid: Option<String>,
    min_stage: Option<i64>,
    limit: Option<i64>,
    offset: Option<i64>,
}

async fn list_qos_vm_states(
    State(state): State<Arc<AppState>>,
    Extension(caller): Extension<IntegrationCaller>,
    ApiQuery(q): ApiQuery<QosVmStatesQuery>,
) -> ApiResult {
    caller.require_scope("qos:read")?;

    if let Some(hid) = q.host_id {
        caller.check_host_scope(hid)?;
    }
    let vmid_norm = match q.vmid.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => {
            let n = integration::validate_vmid(raw)?;
            let s = n.to_string();
            caller.check_vm_scope(&s)?;
            Some(n as i64)
        }
        None => None,
    };
    if let Some(ms) = q.min_stage {
        if !(0..=3).contains(&ms) {
            return Err(IntegrationError::invalid_param("min_stage 须在 0-3 之间"));
        }
    }

    let limit = q.limit.unwrap_or(50).clamp(1, 200);
    let offset = q.offset.unwrap_or(0).max(0);
    let now = chrono::Utc::now().timestamp();

    let build_where = |qb: &mut QueryBuilder<'_, Sqlite>| {
        qb.push(" WHERE 1=1");
        if let Some(hid) = q.host_id {
            qb.push(" AND s.host_id = ");
            qb.push_bind(hid);
        }
        if let Some(ids) = &caller.allowed_host_ids {
            push_in_i64(qb, "s.host_id", ids);
        }
        if let Some(v) = vmid_norm {
            qb.push(" AND CAST(s.vmid AS INTEGER) = ");
            qb.push_bind(v);
        }
        if let Some(vmids) = &caller.allowed_vmids {
            push_in_vmids(qb, "s.vmid", vmids);
        }
        if let Some(ms) = q.min_stage {
            qb.push(" AND s.max_stage >= ");
            qb.push_bind(ms);
        }
    };

    let mut count_qb = QueryBuilder::<Sqlite>::new("SELECT COUNT(*) FROM native_qos_vm_states s");
    build_where(&mut count_qb);
    let total: i64 = count_qb.build_query_scalar().fetch_one(&state.db).await?;

    let mut data_qb = QueryBuilder::<Sqlite>::new(
        "SELECT s.host_id, h.name AS host_name, s.vmid, s.service_id, s.origin, \
         s.net_json, s.cpu_stage, s.cpu_points, s.cpu_limit_cores, s.cpu_base_cores, \
         s.disk_stage, s.disk_points, s.disk_limit_json, s.disk_base_json, \
         s.max_stage, s.updated_at \
         FROM native_qos_vm_states s LEFT JOIN hosts h ON h.id = s.host_id",
    );
    build_where(&mut data_qb);
    data_qb.push(" ORDER BY s.max_stage DESC, s.host_id ASC, CAST(s.vmid AS INTEGER) ASC LIMIT ");
    data_qb.push_bind(limit);
    data_qb.push(" OFFSET ");
    data_qb.push_bind(offset);

    let rows = data_qb.build().fetch_all(&state.db).await?;
    let data: Vec<Value> = rows
        .iter()
        .map(|r| {
            let max_stage: i64 = r.get("max_stage");
            let updated_at: i64 = r.get("updated_at");
            let net_json: String = r.get("net_json");
            let network: Value = serde_json::from_str(&net_json).unwrap_or_else(|_| json!({}));

            let cpu_stage: Option<i64> = r.get("cpu_stage");
            let cpu = cpu_stage.map(|stage| {
                json!({
                    "stage": stage,
                    "points": r.get::<Option<f64>, _>("cpu_points"),
                    "limit_cores": r.get::<Option<f64>, _>("cpu_limit_cores"),
                    "base_cores": r.get::<Option<f64>, _>("cpu_base_cores"),
                })
            });

            let disk_stage: Option<i64> = r.get("disk_stage");
            let disk = disk_stage.map(|stage| {
                let limit_v = r
                    .get::<Option<String>, _>("disk_limit_json")
                    .and_then(|s| serde_json::from_str::<Value>(&s).ok())
                    .unwrap_or(Value::Null);
                let base_v = r
                    .get::<Option<String>, _>("disk_base_json")
                    .and_then(|s| serde_json::from_str::<Value>(&s).ok())
                    .unwrap_or(Value::Null);
                json!({
                    "stage": stage,
                    "points": r.get::<Option<f64>, _>("disk_points"),
                    "limit": limit_v,
                    "base": base_v,
                })
            });

            json!({
                "host_id": r.get::<i64, _>("host_id"),
                "host_name": r.get::<Option<String>, _>("host_name"),
                "vmid": r.get::<String, _>("vmid"),
                "service_id": r.get::<Option<i64>, _>("service_id"),
                "origin": r.get::<String, _>("origin"),
                "max_stage": max_stage,
                "throttled": max_stage > 0,
                "network": network,
                "cpu": cpu,
                "disk": disk,
                "updated_at": updated_at,
                "stale": now - updated_at > 180,
            })
        })
        .collect();

    Ok(IntegrationResponse::raw(
        StatusCode::OK,
        json!({
            "ok": true,
            "data": data,
            "total": total,
            "limit": limit,
            "offset": offset,
        }),
    ))
}

// ======================== 18. GET /netguard/status ========================

async fn netguard_status(
    State(state): State<Arc<AppState>>,
    Extension(caller): Extension<IntegrationCaller>,
) -> ApiResult {
    caller.require_scope("netguard:read")?;

    let hosts = db::list_hosts(&state.db).await.map_err(|e| {
        tracing::error!("Integration netguard_status 查询宿主机失败: {}", e);
        IntegrationError::internal("查询出网管控状态失败")
    })?;
    let scope_map: HashMap<i64, bool> =
        sqlx::query_as::<_, (i64, bool)>("SELECT host_id, enabled FROM netguard_scope")
            .fetch_all(&state.db)
            .await?
            .into_iter()
            .collect();
    let comp_map: HashMap<i64, (String, Option<String>, Option<String>)> = sqlx::query_as::<_, (i64, String, Option<String>, Option<String>)>(
        "SELECT host_id, status, detail, CAST(updated_at AS TEXT) FROM host_components WHERE component = 'netguard'",
    )
    .fetch_all(&state.db)
    .await?
    .into_iter()
    .map(|(hid, st, det, at)| (hid, (st, det, at)))
    .collect();

    let enabled_ports_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM netguard_ports WHERE enabled = 1")
            .fetch_one(&state.db)
            .await?;
    let enabled_domains_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM netguard_domains WHERE enabled = 1")
            .fetch_one(&state.db)
            .await?;

    let host_items: Vec<Value> = hosts
        .into_iter()
        .filter(|h| caller.host_allowed(h.id))
        .map(|h| {
            let scope_enabled = scope_map.get(&h.id).copied().unwrap_or(false);
            let comp = comp_map.get(&h.id);
            json!({
                "host_id": h.id,
                "host_name": h.name,
                "host": h.host,
                "scope_enabled": scope_enabled,
                "installed": comp.is_some(),
                "component_status": comp.map(|c| c.0.clone()),
                "component_detail": comp.and_then(|c| c.1.clone()),
                "updated_at": comp.and_then(|c| c.2.clone()),
            })
        })
        .collect();

    Ok(IntegrationResponse::ok(json!({
        "enabled_ports_count": enabled_ports_count,
        "enabled_domains_count": enabled_domains_count,
        "hosts": host_items,
    })))
}

// ======================== 19. GET /netguard/whitelist ========================

#[derive(Debug, Deserialize)]
struct WhitelistQuery {
    host_id: Option<i64>,
    vmid: Option<String>,
}

async fn list_netguard_whitelist(
    State(state): State<Arc<AppState>>,
    Extension(caller): Extension<IntegrationCaller>,
    ApiQuery(q): ApiQuery<WhitelistQuery>,
) -> ApiResult {
    caller.require_scope("netguard:read")?;

    if let Some(hid) = q.host_id {
        caller.check_host_scope(hid)?;
    }
    let vmid_norm = match q.vmid.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => {
            let n = integration::validate_vmid(raw)?;
            let s = n.to_string();
            caller.check_vm_scope(&s)?;
            Some(n as i64)
        }
        None => None,
    };

    let mut qb = QueryBuilder::<Sqlite>::new(
        "SELECT w.id, w.host_id, h.name AS host_name, w.vmid, w.note, CAST(w.created_at AS TEXT) AS created_at \
         FROM netguard_whitelist w LEFT JOIN hosts h ON h.id = w.host_id WHERE 1=1",
    );
    if let Some(hid) = q.host_id {
        qb.push(" AND w.host_id = ");
        qb.push_bind(hid);
    }
    if let Some(ids) = &caller.allowed_host_ids {
        push_in_i64(&mut qb, "w.host_id", ids);
    }
    if let Some(v) = vmid_norm {
        qb.push(" AND w.vmid = ");
        qb.push_bind(v);
    }
    if let Some(vmids) = &caller.allowed_vmids {
        push_in_vmids(&mut qb, "w.vmid", vmids);
    }
    qb.push(" ORDER BY w.host_id ASC, w.vmid ASC");

    let rows = qb.build().fetch_all(&state.db).await?;
    let data: Vec<Value> = rows
        .iter()
        .map(|r| {
            json!({
                "id": r.get::<i64, _>("id"),
                "host_id": r.get::<i64, _>("host_id"),
                "host_name": r.get::<Option<String>, _>("host_name"),
                "vmid": r.get::<i64, _>("vmid"),
                "note": r.get::<Option<String>, _>("note"),
                "created_at": r.get::<Option<String>, _>("created_at"),
            })
        })
        .collect();
    Ok(IntegrationResponse::ok(Value::Array(data)))
}

// ======================== 20. POST /netguard/whitelist ========================

#[derive(Debug, Deserialize)]
struct AddWhitelistBody {
    host_id: i64,
    #[serde(deserialize_with = "deserialize_vmid_i64")]
    vmid: i64,
    note: Option<String>,
    #[serde(default)]
    deploy: bool,
}

async fn add_netguard_whitelist(
    State(state): State<Arc<AppState>>,
    Extension(caller): Extension<IntegrationCaller>,
    ApiJson(body): ApiJson<AddWhitelistBody>,
) -> ApiResult {
    caller.require_scope("netguard:write")?;
    caller.check_host_scope(body.host_id)?;
    if !(1..=999_999_999).contains(&body.vmid) {
        return Err(IntegrationError::invalid_param(
            "VMID 必须为 1-999999999 之间的正整数",
        ));
    }
    let vmid_str = body.vmid.to_string();
    caller.check_vm_scope(&vmid_str)?;

    let exists: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM hosts WHERE id = ?)")
        .bind(body.host_id)
        .fetch_one(&state.db)
        .await?;
    if !exists {
        return Err(IntegrationError::not_found(format!("主机 {} 不存在", body.host_id)));
    }

    let note = body
        .note
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.chars().take(256).collect::<String>());

    let actor = caller.actor();
    let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await?;
    sqlx::query(
        "INSERT INTO netguard_whitelist (host_id, vmid, note) VALUES (?, ?, ?) \
         ON CONFLICT(host_id, vmid) DO UPDATE SET note = COALESCE(excluded.note, netguard_whitelist.note)",
    )
    .bind(body.host_id)
    .bind(body.vmid)
    .bind(&note)
    .execute(&mut *tx)
    .await?;

    let row_id: i64 = sqlx::query_scalar(
        "SELECT id FROM netguard_whitelist WHERE host_id = ? AND vmid = ?",
    )
    .bind(body.host_id)
    .bind(body.vmid)
    .fetch_one(&mut *tx)
    .await?;

    let mut job_id: Option<i64> = None;
    if body.deploy {
        let spec = tasks::netguard_install_conn(&mut tx, body.host_id)
            .await
            .map_err(|e| {
                tracing::error!(host_id = body.host_id, "生成出网管控下发任务失败: {}", e);
                IntegrationError::internal("生成下发任务失败")
            })?;
        let (jid, _seq) = jobs::insert_signed(&mut tx, &state.master_key, body.host_id, &spec, &actor)
            .await
            .map_err(|e| {
                tracing::error!(host_id = body.host_id, "入队出网管控下发任务失败: {}", e);
                IntegrationError::internal("入队下发任务失败")
            })?;
        job_id = Some(jid);
    }

    audit::log_strict_tx(
        &mut tx,
        &actor,
        "integration.netguard.whitelist_add",
        Some("host"),
        Some(body.host_id),
        Some(&json!({"id": row_id, "vmid": body.vmid, "note": note, "deploy": body.deploy, "job_id": job_id}).to_string()),
        caller.client_ip.as_deref(),
    )
    .await
    .map_err(|e| {
        tracing::error!(host_id = body.host_id, "写入白名单添加严格审计失败: {}", e);
        IntegrationError::internal("审计日志写入失败，已阻断操作")
    })?;
    tx.commit().await?;

    if let Some(jid) = job_id {
        jobs::resume_background(state.clone(), jid);
    }

    Ok(IntegrationResponse::ok(json!({
        "id": row_id,
        "host_id": body.host_id,
        "vmid": body.vmid,
        "note": note,
        "job_id": job_id,
    })))
}

// ======================== 21. DELETE /netguard/whitelist/{id} ========================

#[derive(Debug, Default, Deserialize)]
struct DeleteWhitelistQuery {
    #[serde(default)]
    deploy: bool,
}

async fn delete_netguard_whitelist(
    State(state): State<Arc<AppState>>,
    Extension(caller): Extension<IntegrationCaller>,
    ApiPath(id): ApiPath<i64>,
    ApiQuery(q): ApiQuery<DeleteWhitelistQuery>,
) -> ApiResult {
    caller.require_scope("netguard:write")?;

    let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await?;
    let row: Option<(i64, i64)> =
        sqlx::query_as("SELECT host_id, vmid FROM netguard_whitelist WHERE id = ?")
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?;
    let Some((host_id, vmid)) = row else {
        return Err(IntegrationError::not_found("白名单记录不存在"));
    };
    caller.check_host_scope(host_id)?;
    caller.check_vm_scope(&vmid.to_string())?;

    sqlx::query("DELETE FROM netguard_whitelist WHERE id = ?")
        .bind(id)
        .execute(&mut *tx)
        .await?;

    let actor = caller.actor();
    let mut job_id: Option<i64> = None;
    if q.deploy {
        let spec = tasks::netguard_install_conn(&mut tx, host_id)
            .await
            .map_err(|e| {
                tracing::error!(host_id, "生成出网管控下发任务失败: {}", e);
                IntegrationError::internal("生成下发任务失败")
            })?;
        let (jid, _seq) = jobs::insert_signed(&mut tx, &state.master_key, host_id, &spec, &actor)
            .await
            .map_err(|e| {
                tracing::error!(host_id, "入队出网管控下发任务失败: {}", e);
                IntegrationError::internal("入队下发任务失败")
            })?;
        job_id = Some(jid);
    }

    audit::log_strict_tx(
        &mut tx,
        &actor,
        "integration.netguard.whitelist_del",
        Some("host"),
        Some(host_id),
        Some(&json!({"id": id, "vmid": vmid, "deploy": q.deploy, "job_id": job_id}).to_string()),
        caller.client_ip.as_deref(),
    )
    .await
    .map_err(|e| {
        tracing::error!(host_id, id, "写入白名单删除严格审计失败: {}", e);
        IntegrationError::internal("审计日志写入失败，已阻断操作")
    })?;
    tx.commit().await?;

    if let Some(jid) = job_id {
        jobs::resume_background(state.clone(), jid);
    }

    Ok(IntegrationResponse::ok(json!({
        "id": id,
        "host_id": host_id,
        "vmid": vmid,
        "job_id": job_id,
    })))
}

// ======================== 22. POST /netguard/deploy ========================

#[derive(Debug, Default, Deserialize)]
struct DeployNetguardBody {
    host_id: Option<i64>,
}

async fn deploy_netguard(
    State(state): State<Arc<AppState>>,
    Extension(caller): Extension<IntegrationCaller>,
    headers: HeaderMap,
    OptApiJson(body): OptApiJson<DeployNetguardBody>,
) -> ApiResult {
    caller.require_scope("netguard:write")?;

    if let Some(hid) = body.host_id {
        caller.check_host_scope(hid)?;
        let exists: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM hosts WHERE id = ?)")
            .bind(hid)
            .fetch_one(&state.db)
            .await?;
        if !exists {
            return Err(IntegrationError::not_found(format!("主机 {} 不存在", hid)));
        }
    }

    let idem_key = integration::extract_idempotency_key(&headers, false)?;
    let idem_path = "/api/integration/v1/netguard/deploy";
    let req_hash =
        integration::hash_idempotent_request("POST", idem_path, &json!({ "host_id": body.host_id }));

    // 先在事务外快速查一次幂等，减少冗余的任务模板构造
    if let Some(ref ik) = idem_key {
        let mut conn = state.db.acquire().await?;
        if let Some(replayed) =
            integration::lookup_idempotency(&mut conn, caller.id, ik, &req_hash).await?
        {
            return Ok(replayed);
        }
    }

    let hosts: Vec<db::Host> = match body.host_id {
        Some(hid) => vec![db::get_host(&state.db, hid)
            .await
            .map_err(|_| IntegrationError::not_found(format!("主机 {} 不存在", hid)))?],
        None => db::list_hosts(&state.db)
            .await
            .map_err(|e| {
                tracing::error!("Integration deploy_netguard 查询宿主机失败: {}", e);
                IntegrationError::internal("查询宿主机列表失败")
            })?
            .into_iter()
            .filter(|h| caller.host_allowed(h.id))
            .collect(),
    };

    let scope: HashMap<i64, bool> =
        sqlx::query_as::<_, (i64, bool)>("SELECT host_id, enabled FROM netguard_scope")
            .fetch_all(&state.db)
            .await?
            .into_iter()
            .collect();
    let installed: HashSet<i64> = sqlx::query_as::<_, (i64,)>(
        "SELECT host_id FROM host_components WHERE component = 'netguard'",
    )
    .fetch_all(&state.db)
    .await?
    .into_iter()
    .map(|r| r.0)
    .collect();

    // 事务外准备好各主机的 JobSpec，确保写事务最小化且原子无竞态
    let mut prepared: Vec<(i64, String, NetguardHostAction, Result<jobs::JobSpec, String>)> =
        Vec::new();
    for host in &hosts {
        let Some(action) = select_host_action(&scope, &installed, host.id) else {
            continue;
        };
        let spec = match action {
            NetguardHostAction::Apply => tasks::netguard_install(&state, host.id)
                .await
                .map_err(|e| {
                    tracing::error!(host_id = host.id, "生成出网管控安装任务失败: {}", e);
                    "生成下发任务失败".to_string()
                }),
            NetguardHostAction::Uninstall => Ok(tasks::netguard_uninstall()),
        };
        prepared.push((host.id, host.name.clone(), action, spec));
    }

    let actor = caller.actor();
    let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await?;
    if let Some(ref ik) = idem_key {
        if let Some(replayed) =
            integration::lookup_idempotency(&mut tx, caller.id, ik, &req_hash).await?
        {
            tx.rollback().await?;
            return Ok(replayed);
        }
    }

    let mut jobs_created: Vec<Value> = Vec::new();
    let mut enqueued_ids: Vec<i64> = Vec::new();
    for (hid, hname, action, spec_res) in prepared {
        match spec_res {
            Ok(spec) => match jobs::insert_signed(&mut tx, &state.master_key, hid, &spec, &actor).await {
                Ok((jid, _seq)) => {
                    enqueued_ids.push(jid);
                    jobs_created.push(json!({
                        "host_id": hid,
                        "host": hname,
                        "action": action.as_str(),
                        "job_id": jid,
                    }));
                }
                Err(e) => {
                    tracing::error!(host_id = hid, "写入出网管控签名任务失败: {}", e);
                    jobs_created.push(json!({
                        "host_id": hid,
                        "host": hname,
                        "action": action.as_str(),
                        "error": "创建任务失败",
                    }));
                }
            },
            Err(err_msg) => {
                jobs_created.push(json!({
                    "host_id": hid,
                    "host": hname,
                    "action": action.as_str(),
                    "error": err_msg,
                }));
            }
        }
    }

    audit::log_strict_tx(
        &mut tx,
        &actor,
        "integration.netguard.deploy",
        body.host_id.map(|_| "host"),
        body.host_id,
        Some(&json!({"target_hosts": hosts.len(), "jobs": enqueued_ids.len()}).to_string()),
        caller.client_ip.as_deref(),
    )
    .await
    .map_err(|e| {
        tracing::error!("写入出网管控下发严格审计失败: {}", e);
        IntegrationError::internal("审计日志写入失败，已阻断操作")
    })?;

    let resp_body = json!({
        "ok": true,
        "data": {
            "jobs": jobs_created,
        }
    });
    if let Some(ref ik) = idem_key {
        integration::save_idempotency(
            &mut tx,
            caller.id,
            ik,
            "POST",
            idem_path,
            &req_hash,
            StatusCode::ACCEPTED,
            &resp_body,
        )
        .await?;
    }

    tx.commit().await?;

    for jid in enqueued_ids {
        jobs::resume_background(state.clone(), jid);
    }

    Ok(IntegrationResponse::raw(StatusCode::ACCEPTED, resp_body))
}

// ======================== 23. GET /alerts/history ========================

#[derive(Debug, Deserialize)]
struct AlertsHistoryQuery {
    host_id: Option<i64>,
    level: Option<String>,
    limit: Option<i64>,
    offset: Option<i64>,
}

async fn list_alerts_history(
    State(state): State<Arc<AppState>>,
    Extension(caller): Extension<IntegrationCaller>,
    ApiQuery(q): ApiQuery<AlertsHistoryQuery>,
) -> ApiResult {
    caller.require_scope("alerts:read")?;

    if let Some(hid) = q.host_id {
        caller.check_host_scope(hid)?;
    }
    let limit = q.limit.unwrap_or(50).clamp(1, 200);
    let offset = q.offset.unwrap_or(0).max(0);

    let build_where = |qb: &mut QueryBuilder<'_, Sqlite>| {
        qb.push(" WHERE 1=1");
        if let Some(hid) = q.host_id {
            qb.push(" AND a.host_id = ");
            qb.push_bind(hid);
        }
        if let Some(ids) = &caller.allowed_host_ids {
            // 限定 allowed_host_ids 时不返回 host_id IS NULL 的全局告警
            push_in_i64(qb, "a.host_id", ids);
        }
        if let Some(level) = q.level.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            qb.push(" AND a.level = ");
            qb.push_bind(level.to_string());
        }
    };

    let mut count_qb = QueryBuilder::<Sqlite>::new("SELECT COUNT(*) FROM alert_history a");
    build_where(&mut count_qb);
    let total: i64 = count_qb.build_query_scalar().fetch_one(&state.db).await?;

    let mut data_qb = QueryBuilder::<Sqlite>::new(
        "SELECT a.id, a.rule_id, a.level, a.title, a.message, a.host_id, h.name AS host_name, \
         a.notified, CAST(a.created_at AS TEXT) AS created_at \
         FROM alert_history a LEFT JOIN hosts h ON h.id = a.host_id",
    );
    build_where(&mut data_qb);
    data_qb.push(" ORDER BY a.id DESC LIMIT ");
    data_qb.push_bind(limit);
    data_qb.push(" OFFSET ");
    data_qb.push_bind(offset);

    let rows = data_qb.build().fetch_all(&state.db).await?;
    let data: Vec<Value> = rows
        .iter()
        .map(|r| {
            json!({
                "id": r.get::<i64, _>("id"),
                "rule_id": r.get::<Option<i64>, _>("rule_id"),
                "level": r.get::<String, _>("level"),
                "title": r.get::<String, _>("title"),
                "message": r.get::<Option<String>, _>("message"),
                "host_id": r.get::<Option<i64>, _>("host_id"),
                "host_name": r.get::<Option<String>, _>("host_name"),
                "notified": r.get::<bool, _>("notified"),
                "created_at": r.get::<Option<String>, _>("created_at"),
            })
        })
        .collect();

    Ok(IntegrationResponse::raw(
        StatusCode::OK,
        json!({
            "ok": true,
            "data": data,
            "total": total,
            "limit": limit,
            "offset": offset,
        }),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{required_role, Role};
    use axum::{
        body::{self, Body},
        extract::ConnectInfo,
        http::{header, Method, Request},
    };
    use std::net::SocketAddr;
    use tower::ServiceExt;

    async fn test_env() -> (Router, Arc<AppState>) {
        let pool = crate::mfa_tests::memory_db().await;
        let state = Arc::new(AppState {
            db: pool,
            master_key: vec![42u8; 32],
            tls_enabled: false,
            login_limiter: crate::ratelimit::RateLimiter::new(50, 300),
            static_dir: "static".into(),
            known_hosts_path: "data/known_hosts".into(),
            job_locks: crate::jobs::HostLocks::default(),
            ai: crate::ai::AiRuntime::new(),
            integration_limiter: crate::integration::KeyRateLimiter::default(),
        });
        let app = crate::api::routes(state.clone());
        (app, state)
    }

    async fn create_session_with_role(pool: &sqlx::SqlitePool, username: &str, role: &str) -> String {
        let hash = crate::crypto::hash_password("Password123!");
        let uid = sqlx::query(
            "INSERT INTO users (username, password_hash, role, enabled) VALUES (?, ?, ?, 1)",
        )
        .bind(username)
        .bind(&hash)
        .bind(role)
        .execute(pool)
        .await
        .unwrap()
        .last_insert_rowid();
        crate::auth::create_session(pool, uid, true, Some("127.0.0.1"))
            .await
            .unwrap()
    }

    async fn seed_host(state: &AppState, id: i64, name: &str, ip: &str, confirmed: bool) {
        let pwd = crate::crypto::encrypt("secret-ssh-pass", &state.master_key);
        let status = if confirmed { "confirmed" } else { "pending" };
        sqlx::query(
            "INSERT INTO hosts (id, name, host, port, username, auth_type, password_encrypted, status, host_key_status) \
             VALUES (?, ?, ?, 22, 'root', 'password', ?, 'online', ?)",
        )
        .bind(id)
        .bind(name)
        .bind(ip)
        .bind(pwd)
        .bind(status)
        .execute(&state.db)
        .await
        .unwrap();
    }

    async fn send_req(
        app: &Router,
        method: Method,
        uri: &str,
        body: Option<Value>,
        extra_headers: &[(&str, &str)],
        peer: Option<SocketAddr>,
    ) -> (StatusCode, HeaderMap, Value) {
        let mut builder = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/json");
        for (k, v) in extra_headers {
            builder = builder.header(*k, *v);
        }
        let body_bytes = match body {
            Some(v) => Body::from(v.to_string()),
            None => Body::empty(),
        };
        let mut req = builder.body(body_bytes).unwrap();
        if let Some(addr) = peer {
            req.extensions_mut().insert(ConnectInfo(addr));
        }
        let resp = app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let headers = resp.headers().clone();
        let bytes = body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let json: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, headers, json)
    }

    async fn create_key_via_admin(
        app: &Router,
        cookie: &str,
        payload: Value,
    ) -> (i64, String, Value) {
        let cookie_hdr = format!("session={}", cookie);
        let (st, hdrs, json) = send_req(
            app,
            Method::POST,
            "/integration-keys",
            Some(payload),
            &[("cookie", &cookie_hdr)],
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "create key failed: {}", json);
        assert_eq!(hdrs.get(header::CACHE_CONTROL).unwrap(), "no-store");
        let id = json["data"]["key"]["id"].as_i64().unwrap();
        let api_key = json["data"]["api_key"].as_str().unwrap().to_string();
        (id, api_key, json)
    }

    #[tokio::test]
    async fn rbac_and_key_lifecycle_crud_rotate_revoke() {
        // 1. 静态 RBAC 规则必须全部收紧为 SuperAdmin
        for method in [Method::GET, Method::POST, Method::PUT, Method::DELETE] {
            assert_eq!(required_role(&method, "/integration-keys"), Role::SuperAdmin);
            assert_eq!(required_role(&method, "/integration-keys/1"), Role::SuperAdmin);
            assert_eq!(required_role(&method, "/integration-keys/1/rotate"), Role::SuperAdmin);
        }

        let (app, state) = test_env().await;
        let super_cookie = create_session_with_role(&state.db, "boss", "super_admin").await;
        let admin_cookie = create_session_with_role(&state.db, "mgr", "admin").await;
        let op_cookie = create_session_with_role(&state.db, "ops", "operator").await;

        // 2. 非超管被 403 拒绝
        for ck in [&admin_cookie, &op_cookie] {
            let hdr = format!("session={}", ck);
            let (st, _, body) = send_req(&app, Method::GET, "/integration-keys", None, &[("cookie", &hdr)], None).await;
            assert_eq!(st, StatusCode::FORBIDDEN);
            assert_eq!(body["code"], "FORBIDDEN");
        }

        // 3. 超管创建密钥，明文仅本次返回
        let (key_id, api_key, created) = create_key_via_admin(
            &app,
            &super_cookie,
            json!({
                "name": "主站 IDC 面板",
                "description": "测试密钥",
                "scopes": ["hosts:read", "abuse:read"],
                "allowed_host_ids": [1],
                "allowed_vmids": ["101"],
                "allowed_cidrs": ["203.0.113.10/32"],
                "stop_requires_abuse": true,
                "rate_limit_per_min": 60,
                "expires_in_days": 30
            }),
        )
        .await;
        assert!(api_key.starts_with("pveat_live_"));
        assert_eq!(created["data"]["key"]["key_prefix"].as_str().unwrap().len(), 19);

        // 4. 列表不含明文或 key_hash，包含 11 个 scopes 和 4 个 presets
        let super_hdr = format!("session={}", super_cookie);
        let (st, hdrs, list_body) = send_req(
            &app,
            Method::GET,
            "/integration-keys",
            None,
            &[("cookie", &super_hdr)],
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(hdrs.get(header::CACHE_CONTROL).unwrap(), "no-store");
        assert!(!list_body.to_string().contains(&api_key));
        assert!(list_body["data"]["keys"][0].get("key_hash").is_none());
        assert_eq!(list_body["data"]["available_scopes"].as_array().unwrap().len(), 11);
        assert_eq!(list_body["data"]["presets"].as_array().unwrap().len(), 4);

        // 5. 编辑密钥（去掉 CIDR 方便测试认证）
        let (st, _, upd_body) = send_req(
            &app,
            Method::PUT,
            &format!("/integration-keys/{}", key_id),
            Some(json!({
                "name": "主站 IDC 面板-v2",
                "allowed_cidrs": [],
                "clear_expiry": true
            })),
            &[("cookie", &super_hdr)],
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(upd_body["data"]["name"], "主站 IDC 面板-v2");
        assert!(upd_body["data"]["expires_at"].is_null());

        // 6. 轮换密钥：旧 Key 立即 401，新 Key 立刻 200
        let (st, _, rot_body) = send_req(
            &app,
            Method::POST,
            &format!("/integration-keys/{}/rotate", key_id),
            None,
            &[("cookie", &super_hdr)],
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let new_key = rot_body["data"]["api_key"].as_str().unwrap().to_string();
        assert_ne!(new_key, api_key);

        let old_auth = format!("Bearer {}", api_key);
        let (st, _, _) = send_req(&app, Method::GET, "/integration/v1/health", None, &[("authorization", &old_auth)], None).await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);

        let new_auth = format!("Bearer {}", new_key);
        let (st, hdrs, health) = send_req(&app, Method::GET, "/integration/v1/health", None, &[("authorization", &new_auth)], None).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(hdrs.get(header::CACHE_CONTROL).unwrap(), "no-store");
        assert_eq!(health["data"]["key"]["name"], "主站 IDC 面板-v2");

        // 7. 吊销后不可使用、不可编辑、不可轮换
        let (st, _, rev_body) = send_req(
            &app,
            Method::DELETE,
            &format!("/integration-keys/{}", key_id),
            None,
            &[("cookie", &super_hdr)],
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(rev_body["data"]["enabled"], false);
        assert!(rev_body["data"]["revoked_at"].is_string());

        let (st, _, _) = send_req(&app, Method::GET, "/integration/v1/health", None, &[("authorization", &new_auth)], None).await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);

        let (st, _, _) = send_req(
            &app,
            Method::PUT,
            &format!("/integration-keys/{}", key_id),
            Some(json!({"name": "retry"})),
            &[("cookie", &super_hdr)],
            None,
        )
        .await;
        assert_eq!(st, StatusCode::CONFLICT);

        let (st, _, _) = send_req(
            &app,
            Method::POST,
            &format!("/integration-keys/{}/rotate", key_id),
            None,
            &[("cookie", &super_hdr)],
            None,
        )
        .await;
        assert_eq!(st, StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn auth_isolation_expiry_cidr_spoofing_and_rate_limit() {
        let (app, state) = test_env().await;
        let super_cookie = create_session_with_role(&state.db, "boss", "super_admin").await;
        let super_hdr = format!("session={}", super_cookie);

        // 1. Cookie session 绝对不能访问 /integration/v1/*
        let (st, _, body) = send_req(
            &app,
            Method::GET,
            "/integration/v1/health",
            None,
            &[("cookie", &super_hdr)],
            None,
        )
        .await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);
        assert_eq!(body["code"], "UNAUTHORIZED");

        // 2. 创建带 IPv4 + IPv6 CIDR 与低限流值的 Key
        let (key_id, api_key, _) = create_key_via_admin(
            &app,
            &super_cookie,
            json!({
                "name": "CIDR+限流测试",
                "scopes": ["hosts:read"],
                "allowed_cidrs": ["203.0.113.0/24", "2001:db8:abcd::/48"],
                "rate_limit_per_min": 2
            }),
        )
        .await;

        // 2a. 未注入 ConnectInfo 且无转发头 -> 无法解析 IP -> 必须拒绝 403 IP_NOT_ALLOWED
        let (st, _, body) = send_req(
            &app,
            Method::GET,
            "/integration/v1/health",
            None,
            &[("x-api-key", &api_key)],
            None,
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        assert_eq!(body["code"], "IP_NOT_ALLOWED");

        // 2b. 非 loopback 直连即使伪造 CF-Connecting-IP / X-Forwarded-For 也必须拒绝
        let spoof_peer: SocketAddr = "198.51.100.77:54321".parse().unwrap();
        let (st, _, body) = send_req(
            &app,
            Method::GET,
            "/integration/v1/health",
            None,
            &[
                ("x-api-key", &api_key),
                ("cf-connecting-ip", "203.0.113.10"),
                ("x-forwarded-for", "203.0.113.10"),
            ],
            Some(spoof_peer),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        assert_eq!(body["code"], "IP_NOT_ALLOWED");

        // 2b-bis (H1). 本机 loopback 反代下攻击者伪造 CF-Connecting-IP + Nginx 真实 X-Real-IP
        // 默认不设置 TRUST_CF_CONNECTING_IP，必须忽略伪造 CF 头并按 X-Real-IP 拒绝 403
        let lo_peer: SocketAddr = "127.0.0.1:40000".parse().unwrap();
        let (st, _, body) = send_req(
            &app,
            Method::GET,
            "/integration/v1/health",
            None,
            &[
                ("x-api-key", &api_key),
                ("cf-connecting-ip", "203.0.113.10"),
                ("x-real-ip", "198.51.100.99"),
            ],
            Some(lo_peer),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        assert_eq!(body["code"], "IP_NOT_ALLOWED");

        // 2c. 经 loopback 反代且携带白名单内 IPv4/IPv6（X-Real-IP / X-Forwarded-For）-> 允许（前 2 次成功，第 3 次触发 429 限流）
        let (st1, _, _) = send_req(
            &app,
            Method::GET,
            "/integration/v1/health",
            None,
            &[("x-api-key", &api_key), ("x-real-ip", "203.0.113.42")],
            Some(lo_peer),
        )
        .await;
        assert_eq!(st1, StatusCode::OK);

        let (st2, _, _) = send_req(
            &app,
            Method::GET,
            "/integration/v1/health",
            None,
            &[("x-api-key", &api_key), ("x-forwarded-for", "1.1.1.1, 2001:db8:abcd:1::9, 127.0.0.1")],
            Some(lo_peer),
        )
        .await;
        assert_eq!(st2, StatusCode::OK);

        let (st3, hdr3, body3) = send_req(
            &app,
            Method::GET,
            "/integration/v1/health",
            None,
            &[("x-api-key", &api_key), ("x-real-ip", "203.0.113.99")],
            Some(lo_peer),
        )
        .await;
        assert_eq!(st3, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(body3["code"], "RATE_LIMITED");
        assert!(hdr3.get(header::RETRY_AFTER).is_some());

        // 3. 缺权限校验（只有 hosts:read，访问 abuse:read 返回 403 INSUFFICIENT_SCOPE）
        state.integration_limiter.clear_key(key_id);
        let (st, _, body) = send_req(
            &app,
            Method::GET,
            "/integration/v1/abuse/results",
            None,
            &[("x-api-key", &api_key), ("x-real-ip", "203.0.113.10")],
            Some(lo_peer),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        assert_eq!(body["code"], "INSUFFICIENT_SCOPE");

        // 4. 过期 Key 与停用 Key 校验
        sqlx::query("UPDATE integration_api_keys SET expires_at = datetime('now', '-1 minute') WHERE id = ?")
            .bind(key_id)
            .execute(&state.db)
            .await
            .unwrap();
        let (st, _, _) = send_req(
            &app,
            Method::GET,
            "/integration/v1/health",
            None,
            &[("x-api-key", &api_key), ("x-real-ip", "203.0.113.10")],
            Some(lo_peer),
        )
        .await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);

        sqlx::query("UPDATE integration_api_keys SET expires_at = NULL, enabled = 0 WHERE id = ?")
            .bind(key_id)
            .execute(&state.db)
            .await
            .unwrap();
        let (st, _, _) = send_req(
            &app,
            Method::GET,
            "/integration/v1/health",
            None,
            &[("x-api-key", &api_key), ("x-real-ip", "203.0.113.10")],
            Some(lo_peer),
        )
        .await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn host_and_vm_scoping_blocks_and_filters_lists() {
        let (app, state) = test_env().await;
        let super_cookie = create_session_with_role(&state.db, "boss", "super_admin").await;
        seed_host(&state, 1, "node-a", "10.0.0.1", true).await;
        seed_host(&state, 2, "node-b", "10.0.0.2", true).await;

        sqlx::query("INSERT INTO vms (host_id, vmid, smbios_uuid, name, status) VALUES (1, 101, '11111111-1111-1111-1111-111111111111', 'vm-101', 'active'), (1, 102, '22222222-2222-2222-2222-222222222222', 'vm-102', 'active'), (2, 101, '33333333-3333-3333-3333-333333333333', 'vm-b101', 'active')")
            .execute(&state.db).await.unwrap();

        let scan_id = db::create_scan(&state.db, None).await.unwrap().id;
        db::save_result(&state.db, scan_id, 1, "101", Some("11111111-1111-1111-1111-111111111111"), "detected", "ga", "lxd").await.unwrap();
        db::save_result(&state.db, scan_id, 1, "102", Some("22222222-2222-2222-2222-222222222222"), "confirmed", "ga", "incus").await.unwrap();
        db::save_result(&state.db, scan_id, 2, "101", Some("33333333-3333-3333-3333-333333333333"), "detected", "ga", "lxd").await.unwrap();

        sqlx::query("INSERT INTO alert_history (level, title, message, host_id) VALUES ('warn', 'h1', 'm1', 1), ('warn', 'h2', 'm2', 2), ('warn', 'global', 'mg', NULL)")
            .execute(&state.db).await.unwrap();

        let (_, scoped_key, _) = create_key_via_admin(
            &app,
            &super_cookie,
            json!({
                "name": "单主机单VM Key",
                "scopes": ["hosts:read", "vms:read", "abuse:read", "abuse:write", "alerts:read"],
                "allowed_host_ids": [1],
                "allowed_vmids": ["101"]
            }),
        )
        .await;
        let auth = format!("Bearer {}", scoped_key);

        // /hosts 只返回 host 1 且不含 SSH 凭据字段
        let (st, _, body) = send_req(&app, Method::GET, "/integration/v1/hosts", None, &[("authorization", &auth)], None).await;
        assert_eq!(st, StatusCode::OK);
        let hosts = body["data"].as_array().unwrap();
        assert_eq!(hosts.len(), 1);
        assert_eq!(hosts[0]["id"], 1);
        assert!(hosts[0].get("password_encrypted").is_none());
        assert!(hosts[0].get("username").is_none());

        // /hosts/2/vms 越权 403；/hosts/1/vms 只返回 101
        let (st, _, b) = send_req(&app, Method::GET, "/integration/v1/hosts/2/vms", None, &[("authorization", &auth)], None).await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        assert_eq!(b["code"], "HOST_OUT_OF_SCOPE");

        let (st, _, b) = send_req(&app, Method::GET, "/integration/v1/hosts/1/vms", None, &[("authorization", &auth)], None).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(b["data"].as_array().unwrap().len(), 1);
        assert_eq!(b["data"][0]["vmid"], 101);

        // /abuse/results 只返回 (1, 101)
        let (st, _, b) = send_req(&app, Method::GET, "/integration/v1/abuse/results?status=detected,confirmed", None, &[("authorization", &auth)], None).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(b["total"], 1);
        assert_eq!(b["data"][0]["host_name"], "node-a");
        assert_eq!(b["data"][0]["vmid"], "101");

        // 越权查询参数被阻断
        let (st, _, b) = send_req(&app, Method::GET, "/integration/v1/abuse/results?host_id=2", None, &[("authorization", &auth)], None).await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        assert_eq!(b["code"], "HOST_OUT_OF_SCOPE");
        let (st, _, b) = send_req(&app, Method::GET, "/integration/v1/abuse/results?vmid=102", None, &[("authorization", &auth)], None).await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        assert_eq!(b["code"], "VM_OUT_OF_SCOPE");

        // M4: 受限 Key 查询全局扫描（host_id IS NULL）必须拒绝 403 HOST_OUT_OF_SCOPE
        let (st, _, b) = send_req(&app, Method::GET, &format!("/integration/v1/abuse/scans/{}", scan_id), None, &[("authorization", &auth)], None).await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        assert_eq!(b["code"], "HOST_OUT_OF_SCOPE");

        // 单主机扫描（host_id = 1）在作用域内允许读取，且过滤 found_items 只保留 VM 101
        let host1_scan = db::create_scan(&state.db, Some(1)).await.unwrap().id;
        db::save_result(&state.db, host1_scan, 1, "101", Some("11111111-1111-1111-1111-111111111111"), "detected", "ga", "lxd").await.unwrap();
        db::save_result(&state.db, host1_scan, 1, "102", Some("22222222-2222-2222-2222-222222222222"), "confirmed", "ga", "incus").await.unwrap();
        let (st, _, b) = send_req(&app, Method::GET, &format!("/integration/v1/abuse/scans/{}", host1_scan), None, &[("authorization", &auth)], None).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(b["data"]["found_items"].as_array().unwrap().len(), 1);
        assert_eq!(b["data"]["found_items"][0]["vmid"], "101");

        // POST /abuse/scans 因 allowed_vmids 限制被拒
        let (st, _, b) = send_req(&app, Method::POST, "/integration/v1/abuse/scans", Some(json!({"host_id": 1})), &[("authorization", &auth)], None).await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        assert_eq!(b["code"], "VM_OUT_OF_SCOPE");

        // /alerts/history 排除 host 2 和 host_id IS NULL 的全局告警
        let (st, _, b) = send_req(&app, Method::GET, "/integration/v1/alerts/history", None, &[("authorization", &auth)], None).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(b["total"], 1);
        assert_eq!(b["data"][0]["title"], "h1");
    }

    #[tokio::test]
    async fn vm_power_idempotency_abuse_guard_uuid_and_job_redaction() {
        let (app, state) = test_env().await;
        let super_cookie = create_session_with_role(&state.db, "boss", "super_admin").await;
        seed_host(&state, 1, "node-a", "10.0.0.1", true).await;
        seed_host(&state, 2, "node-b", "10.0.0.2", true).await;

        // 持有主机 1 的任务锁，防止后台任务真正尝试 SSH 连接
        let host_lock = state.job_locks.get(1);
        let _guard = host_lock.lock().await;

        let vm_uuid = "550e8400-e29b-41d4-a716-446655440000";
        sqlx::query("INSERT INTO vms (host_id, vmid, smbios_uuid, name, status) VALUES (1, 200, ?, 'abusive-vm', 'active'), (1, 201, '660e8400-e29b-41d4-a716-446655440000', 'clean-vm', 'active')")
            .bind(vm_uuid)
            .execute(&state.db)
            .await
            .unwrap();
        db::save_result(&state.db, 0, 1, "200", Some(vm_uuid), "detected", "ga", "lxd").await.unwrap();

        let (_, guarded_key, _) = create_key_via_admin(
            &app,
            &super_cookie,
            json!({
                "name": "滥用停机 Key",
                "scopes": ["vms:power", "jobs:read"],
                "allowed_host_ids": [1],
                "stop_requires_abuse": true
            }),
        )
        .await;
        let g_auth = format!("Bearer {}", guarded_key);

        // 1. 缺少 Idempotency-Key -> 400 IDEMPOTENCY_KEY_REQUIRED
        let (st, _, b) = send_req(
            &app,
            Method::POST,
            "/integration/v1/hosts/1/vms/200/stop",
            Some(json!({"force": false})),
            &[("authorization", &g_auth)],
            None,
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        assert_eq!(b["code"], "IDEMPOTENCY_KEY_REQUIRED");

        // 2. 开启滥用护栏：禁止 start/reboot，禁止停无滥用记录的 VM 201
        let (st, _, b) = send_req(
            &app,
            Method::POST,
            "/integration/v1/hosts/1/vms/200/power",
            Some(json!({"action": "start"})),
            &[("authorization", &g_auth), ("idempotency-key", "k-start-1")],
            None,
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        assert_eq!(b["code"], "ABUSE_GUARD_BLOCKED");

        let (st, _, b) = send_req(
            &app,
            Method::POST,
            "/integration/v1/hosts/1/vms/201/stop",
            Some(json!({"force": false})),
            &[("authorization", &g_auth), ("idempotency-key", "k-stop-201")],
            None,
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        assert_eq!(b["code"], "ABUSE_GUARD_BLOCKED");

        // 3. expected_vm_uuid 不匹配 -> 409 UUID_MISMATCH
        let (st, _, b) = send_req(
            &app,
            Method::POST,
            "/integration/v1/hosts/1/vms/200/stop",
            Some(json!({
                "force": false,
                "expected_vm_uuid": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
            })),
            &[("authorization", &g_auth), ("idempotency-key", "k-uuid-bad")],
            None,
        )
        .await;
        assert_eq!(st, StatusCode::CONFLICT);
        assert_eq!(b["code"], "UUID_MISMATCH");

        // 4. 正常受控停机 -> 202 Accepted + 幂等重放 + 参数冲突 409
        let (st, hdrs, b1) = send_req(
            &app,
            Method::POST,
            "/integration/v1/hosts/1/vms/200/stop",
            Some(json!({
                "force": false,
                "expected_vm_uuid": vm_uuid,
                "timeout_secs": 45,
                "reason": "IDC 滥用处置"
            })),
            &[("authorization", &g_auth), ("idempotency-key", "k-stop-200")],
            None,
        )
        .await;
        assert_eq!(st, StatusCode::ACCEPTED);
        assert!(hdrs.get("x-idempotency-replayed").is_none());
        let job_id = b1["data"]["job_id"].as_i64().unwrap();
        assert_eq!(b1["data"]["action"], "shutdown");

        // 同幂等键同参数 -> 202 重放且不新增任务
        let (st, hdrs2, b2) = send_req(
            &app,
            Method::POST,
            "/integration/v1/hosts/1/vms/200/stop",
            Some(json!({
                "force": false,
                "expected_vm_uuid": vm_uuid,
                "timeout_secs": 45,
                "reason": "IDC 滥用处置"
            })),
            &[("authorization", &g_auth), ("idempotency-key", "k-stop-200")],
            None,
        )
        .await;
        assert_eq!(st, StatusCode::ACCEPTED);
        assert_eq!(hdrs2.get("x-idempotency-replayed").unwrap(), "true");
        assert_eq!(b2["data"]["job_id"], job_id);
        let jobs_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM jobs WHERE kind = 'vm.power'")
            .fetch_one(&state.db)
            .await
            .unwrap();
        assert_eq!(jobs_count, 1);

        // 同幂等键不同参数 -> 409 IDEMPOTENCY_CONFLICT
        let (st, _, b3) = send_req(
            &app,
            Method::POST,
            "/integration/v1/hosts/1/vms/200/stop",
            Some(json!({
                "force": true,
                "expected_vm_uuid": vm_uuid
            })),
            &[("authorization", &g_auth), ("idempotency-key", "k-stop-200")],
            None,
        )
        .await;
        assert_eq!(st, StatusCode::CONFLICT);
        assert_eq!(b3["code"], "IDEMPOTENCY_CONFLICT");

        // 5. 审计日志已落库，actor 格式 apikey:<name>#<id>
        let audit_actor: String = sqlx::query_scalar(
            "SELECT actor FROM audit_log WHERE action = 'integration.vm.power' ORDER BY id DESC LIMIT 1",
        )
        .fetch_one(&state.db)
        .await
        .unwrap();
        assert!(audit_actor.starts_with("apikey:滥用停机 Key#"));

        // 6. GET /jobs/{job_id} 脱敏（不含 payload/signature/command/rollback_command）
        let (st, _, job_resp) = send_req(
            &app,
            Method::GET,
            &format!("/integration/v1/jobs/{}", job_id),
            None,
            &[("authorization", &g_auth)],
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert!(job_resp["data"]["job"].get("payload").is_none());
        assert!(job_resp["data"]["job"].get("signature").is_none());
        assert!(job_resp["data"]["steps"][0].get("command").is_none());
        assert!(job_resp["data"]["steps"][0].get("rollback_command").is_none());

        // M3: 非调用方创建的 qos.install 内部任务拒绝 403 FORBIDDEN；
        // 若调用方自己创建的 qos.* 任务可查，则其 error 与 steps[*].output 均脱敏为 "[redacted]"
        let internal_qos_job_id = sqlx::query(
            "INSERT INTO jobs (host_id, kind, payload, signature, seq, status, error, created_by) \
             VALUES (1, 'qos.install', 'secret', 'sig', 98, 'failed', 'Bearer secret-err', 'admin')",
        )
        .execute(&state.db)
        .await
        .unwrap()
        .last_insert_rowid();
        let (st, _, b) = send_req(
            &app,
            Method::GET,
            &format!("/integration/v1/jobs/{}", internal_qos_job_id),
            None,
            &[("authorization", &g_auth)],
            None,
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        assert_eq!(b["code"], "FORBIDDEN");

        let qos_job_id = sqlx::query(
            "INSERT INTO jobs (host_id, kind, payload, signature, seq, status, error, created_by) \
             VALUES (1, 'qos.install', 'secret', 'sig', 99, 'failed', 'Bearer secret-err', ?)",
        )
        .bind(&audit_actor)
        .execute(&state.db)
        .await
        .unwrap()
        .last_insert_rowid();
        sqlx::query(
            "INSERT INTO job_steps (job_id, seq, name, command, status, output) VALUES (?, 1, 'step1', 'echo token', 'succeeded', 'Bearer secret-node-token')",
        )
        .bind(qos_job_id)
        .execute(&state.db)
        .await
        .unwrap();
        let (st, _, qos_job_resp) = send_req(
            &app,
            Method::GET,
            &format!("/integration/v1/jobs/{}", qos_job_id),
            None,
            &[("authorization", &g_auth)],
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(qos_job_resp["data"]["job"]["error"], "[redacted]");
        assert_eq!(qos_job_resp["data"]["steps"][0]["output"], "[redacted]");

        let host2_job_id = sqlx::query(
            "INSERT INTO jobs (host_id, kind, payload, signature, seq, status) VALUES (2, 'vm.power', '{}', 'sig', 1, 'queued')",
        )
        .execute(&state.db)
        .await
        .unwrap()
        .last_insert_rowid();
        let (st, _, b) = send_req(
            &app,
            Method::GET,
            &format!("/integration/v1/jobs/{}", host2_job_id),
            None,
            &[("authorization", &g_auth)],
            None,
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        assert_eq!(b["code"], "HOST_OUT_OF_SCOPE");

        // 7. 关闭 stop_requires_abuse 允许对无滥用记录的 VM 201 执行 start/shutdown
        let (_, free_key, _) = create_key_via_admin(
            &app,
            &super_cookie,
            json!({
                "name": "全电源 Key",
                "scopes": ["vms:power"],
                "stop_requires_abuse": false
            }),
        )
        .await;
        let f_auth = format!("Bearer {}", free_key);
        let (st, _, b) = send_req(
            &app,
            Method::POST,
            "/integration/v1/hosts/1/vms/201/power",
            Some(json!({"action": "start"})),
            &[("authorization", &f_auth), ("idempotency-key", "k-start-201")],
            None,
        )
        .await;
        assert_eq!(st, StatusCode::ACCEPTED);
        assert_eq!(b["data"]["action"], "start");
    }

    #[tokio::test]
    async fn qos_telemetry_vm_states_and_policy_management_e2e() {
        let (app, state) = test_env().await;
        let super_cookie = create_session_with_role(&state.db, "boss", "super_admin").await;
        seed_host(&state, 1, "node-qos-1", "10.0.1.1", true).await;
        seed_host(&state, 2, "node-qos-2", "10.0.1.2", true).await;

        let node_token = "node-secret-token-1";
        sqlx::query(
            "INSERT INTO native_qos_nodes (host_id, token_hash, enabled, installed_at, ready, last_seen) \
             VALUES (1, ?, 1, unixepoch(), 1, unixepoch())",
        )
        .bind(crate::crypto::sha256_hex(node_token))
        .execute(&state.db)
        .await
        .unwrap();

        // 1. 节点上报实时积分/档位到 POST /api/v1/native-qos/telemetry
        let node_auth = format!("Bearer {}", node_token);
        let (st, _, body) = send_req(
            &app,
            Method::POST,
            "/v1/native-qos/telemetry",
            Some(json!({
                "reported_at": 1798822700,
                "vms": [
                    {
                        "vmid": 200,
                        "service_id": 11,
                        "origin": "domestic",
                        "network": {
                            "net0": { "stage": 2, "points": -5.5, "limit_mbps": 200.0, "base_mbps": 1000.0 }
                        },
                        "cpu": { "stage": 0, "points": 99.0, "limit_cores": 4.0, "base_cores": 4.0 },
                        "disk": {
                            "stage": 1,
                            "points": -1.0,
                            "limit": { "mbps_rd": 160.0, "mbps_wr": 160.0, "iops_rd": 2000.0, "iops_wr": 2000.0 },
                            "base": { "mbps_rd": 400.0, "mbps_wr": 400.0, "iops_rd": 5000.0, "iops_wr": 5000.0 }
                        }
                    },
                    {
                        "vmid": 201,
                        "service_id": 12,
                        "origin": "international",
                        "network": {
                            "net0": { "stage": 0, "points": 100.0, "limit_mbps": 500.0, "base_mbps": 500.0 }
                        }
                    }
                ]
            })),
            &[("authorization", &node_auth)],
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "telemetry failed: {}", body);
        assert_eq!(body["data"]["vms"], 2);

        // 将 VM 201 的 updated_at 人为置旧，测试 stale=true 判定
        sqlx::query("UPDATE native_qos_vm_states SET updated_at = unixepoch() - 300 WHERE host_id = 1 AND vmid = '201'")
            .execute(&state.db)
            .await
            .unwrap();

        let (_, qos_key, _) = create_key_via_admin(
            &app,
            &super_cookie,
            json!({
                "name": "QoS 同步 Key",
                "scopes": ["qos:read", "qos:write"],
                "allowed_host_ids": [1]
            }),
        )
        .await;
        let q_auth = format!("Bearer {}", qos_key);

        // 2. GET /qos/nodes 返回健康度 fresh 与 throttled_vms = 1
        let (st, _, nodes_resp) = send_req(&app, Method::GET, "/integration/v1/qos/nodes", None, &[("authorization", &q_auth)], None).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(nodes_resp["data"].as_array().unwrap().len(), 1);
        assert_eq!(nodes_resp["data"][0]["health"], "fresh");
        assert_eq!(nodes_resp["data"][0]["throttled_vms"], 1);

        // 3. GET /qos/vm-states（全量 + min_stage 过滤 + stale 判定）
        let (st, _, all_states) = send_req(&app, Method::GET, "/integration/v1/qos/vm-states", None, &[("authorization", &q_auth)], None).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(all_states["total"], 2);
        assert_eq!(all_states["data"][0]["vmid"], "200");
        assert_eq!(all_states["data"][0]["max_stage"], 2);
        assert_eq!(all_states["data"][0]["throttled"], true);
        assert_eq!(all_states["data"][0]["stale"], false);
        assert_eq!(all_states["data"][1]["vmid"], "201");
        assert_eq!(all_states["data"][1]["stale"], true);

        let (st, _, throttled) = send_req(&app, Method::GET, "/integration/v1/qos/vm-states?min_stage=1", None, &[("authorization", &q_auth)], None).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(throttled["total"], 1);
        assert_eq!(throttled["data"][0]["vmid"], "200");

        // 越权主机查询拒绝
        let (st, _, b) = send_req(&app, Method::GET, "/integration/v1/qos/vm-states?host_id=2", None, &[("authorization", &q_auth)], None).await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        assert_eq!(b["code"], "HOST_OUT_OF_SCOPE");

        // 4. 单 VM 策略 upsert 保留 service_id + 全量替换保留未删 VM 的 service_id + DELETE
        let (st, _, p1) = send_req(
            &app,
            Method::PUT,
            "/integration/v1/qos/hosts/1/vms/200/policy",
            Some(json!({
                "origin": "domestic",
                "initial_mbps": 1000,
                "enabled": true,
                "cpu_cores": 4.0,
                "mbps_rd": 200.0,
                "mbps_wr": 200.0,
                "iops_rd": 4000.0,
                "iops_wr": 4000.0
            })),
            &[("authorization", &q_auth), ("idempotency-key", "qos-p1")],
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let svc_id = p1["data"]["service_id"].as_i64().unwrap();

        let (st, _, p2) = send_req(
            &app,
            Method::PUT,
            "/integration/v1/qos/hosts/1/vms/200/policy",
            Some(json!({
                "origin": "domestic",
                "initial_mbps": 2000,
                "enabled": true,
                "cpu_cores": 8.0
            })),
            &[("authorization", &q_auth)],
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(p2["data"]["service_id"], svc_id);

        // 全量替换：保留 200 的 service_id，新增 202
        let (st, _, rep) = send_req(
            &app,
            Method::PUT,
            "/integration/v1/qos/hosts/1/policies",
            Some(json!({
                "policies": [
                    { "vmid": "200", "origin": "domestic", "initial_mbps": 1500, "enabled": true },
                    { "vmid": "202", "origin": "domestic", "initial_mbps": 500, "enabled": true }
                ]
            })),
            &[("authorization", &q_auth)],
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(rep["data"]["policies"], 2);

        let (st, _, list_p) = send_req(&app, Method::GET, "/integration/v1/qos/policies?host_id=1", None, &[("authorization", &q_auth)], None).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(list_p["data"][0]["service_id"], svc_id);
        assert_eq!(list_p["data"][0]["initial_mbps"], 1500);

        // 删除 202 策略
        let (st, _, del_p) = send_req(&app, Method::DELETE, "/integration/v1/qos/hosts/1/vms/202/policy?origin=domestic", None, &[("authorization", &q_auth)], None).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(del_p["data"]["deleted"], 1);
    }

    #[tokio::test]
    async fn netguard_whitelist_scoping_and_deploy() {
        let (app, state) = test_env().await;
        let super_cookie = create_session_with_role(&state.db, "boss", "super_admin").await;
        seed_host(&state, 1, "ng-host-1", "10.0.2.1", true).await;
        seed_host(&state, 2, "ng-host-2", "10.0.2.2", true).await;

        let lock1 = state.job_locks.get(1);
        let _guard1 = lock1.lock().await;

        let (_, ng_key, _) = create_key_via_admin(
            &app,
            &super_cookie,
            json!({
                "name": "Netguard Key",
                "scopes": ["netguard:read", "netguard:write"],
                "allowed_host_ids": [1],
                "allowed_vmids": ["300"]
            }),
        )
        .await;
        let auth = format!("Bearer {}", ng_key);

        // 越权 VM 拒绝
        let (st, _, b) = send_req(
            &app,
            Method::POST,
            "/integration/v1/netguard/whitelist",
            Some(json!({"host_id": 1, "vmid": 301, "note": "bad"})),
            &[("authorization", &auth)],
            None,
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        assert_eq!(b["code"], "VM_OUT_OF_SCOPE");

        // 作用域内添加白名单并同步下发
        let (st, _, added) = send_req(
            &app,
            Method::POST,
            "/integration/v1/netguard/whitelist",
            Some(json!({"host_id": 1, "vmid": 300, "note": "工单 #1024", "deploy": true})),
            &[("authorization", &auth)],
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "add whitelist failed: {}", added);
        let wl_id = added["data"]["id"].as_i64().unwrap();
        assert!(added["data"]["job_id"].as_i64().is_some());

        // 插入一条域外白名单验证 DELETE 越权阻断与列表过滤
        let other_id = sqlx::query("INSERT INTO netguard_whitelist (host_id, vmid, note) VALUES (2, 300, 'other')")
            .execute(&state.db)
            .await
            .unwrap()
            .last_insert_rowid();

        let (st, _, list_wl) = send_req(&app, Method::GET, "/integration/v1/netguard/whitelist", None, &[("authorization", &auth)], None).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(list_wl["data"].as_array().unwrap().len(), 1);
        assert_eq!(list_wl["data"][0]["id"], wl_id);

        let (st, _, b) = send_req(&app, Method::DELETE, &format!("/integration/v1/netguard/whitelist/{}", other_id), None, &[("authorization", &auth)], None).await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        assert_eq!(b["code"], "HOST_OUT_OF_SCOPE");

        let (st, _, _) = send_req(&app, Method::DELETE, &format!("/integration/v1/netguard/whitelist/{}", wl_id), None, &[("authorization", &auth)], None).await;
        assert_eq!(st, StatusCode::OK);
    }

    #[tokio::test]
    async fn abuse_guard_auto_binds_uuid_and_fails_closed_when_missing() {
        let (app, state) = test_env().await;
        let super_cookie = create_session_with_role(&state.db, "boss", "super_admin").await;
        seed_host(&state, 1, "node-h2", "10.0.10.1", true).await;
        let lock1 = state.job_locks.get(1);
        let _guard1 = lock1.lock().await;

        let (_, guarded_key, _) = create_key_via_admin(
            &app,
            &super_cookie,
            json!({
                "name": "H2 护栏 Key",
                "scopes": ["vms:power"],
                "stop_requires_abuse": true
            }),
        )
        .await;
        let auth = format!("Bearer {}", guarded_key);

        let uuid_a = "aaaaaaaa-1111-2222-3333-444444444444";
        let uuid_b = "bbbbbbbb-1111-2222-3333-444444444444";

        // 场景 1：results 为 uuid_a，vms active 已变为 uuid_b（VMID 复用），省略 expected_vm_uuid 必须返回 409 且零任务入队
        db::save_result(&state.db, 0, 1, "200", Some(uuid_a), "detected", "ga", "lxd").await.unwrap();
        sqlx::query("INSERT INTO vms (host_id, vmid, smbios_uuid, name, status) VALUES (1, 200, ?, 'reused-clean-vm', 'active')")
            .bind(uuid_b)
            .execute(&state.db)
            .await
            .unwrap();

        let (st, _, body) = send_req(
            &app,
            Method::POST,
            "/integration/v1/hosts/1/vms/200/stop",
            Some(json!({"force": false})),
            &[("authorization", &auth), ("idempotency-key", "h2-case1")],
            None,
        )
        .await;
        assert_eq!(st, StatusCode::CONFLICT);
        assert_eq!(body["code"], "UUID_MISMATCH");
        let jobs_cnt: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM jobs")
            .fetch_one(&state.db)
            .await
            .unwrap();
        assert_eq!(jobs_cnt, 0);

        // 场景 2：results 与 vms 均为 uuid_a，省略 expected_vm_uuid 允许入队，但命令必须强制嵌入 uuid_a 的宿主机 qm config 复核
        sqlx::query("UPDATE vms SET smbios_uuid = ? WHERE host_id = 1 AND vmid = 200")
            .bind(uuid_a)
            .execute(&state.db)
            .await
            .unwrap();
        let (st, _, body) = send_req(
            &app,
            Method::POST,
            "/integration/v1/hosts/1/vms/200/stop",
            Some(json!({"force": false})),
            &[("authorization", &auth), ("idempotency-key", "h2-case2")],
            None,
        )
        .await;
        assert_eq!(st, StatusCode::ACCEPTED, "unexpected: {}", body);
        let jid = body["data"]["job_id"].as_i64().unwrap();
        let cmd: String = sqlx::query_scalar("SELECT command FROM job_steps WHERE job_id = ?")
            .bind(jid)
            .fetch_one(&state.db)
            .await
            .unwrap();
        assert!(cmd.contains("qm config 200"), "command missing qm config check: {}", cmd);
        assert!(cmd.contains(uuid_a), "command missing bound uuid: {}", cmd);

        // 场景 3：results 缺少 vm_uuid（NULL）且省略 expected_vm_uuid -> 失败关闭返回 409 UUID_MISMATCH
        db::save_result(&state.db, 0, 1, "201", None, "detected", "ga", "lxd").await.unwrap();
        let (st, _, body) = send_req(
            &app,
            Method::POST,
            "/integration/v1/hosts/1/vms/201/stop",
            Some(json!({"force": true})),
            &[("authorization", &auth), ("idempotency-key", "h2-case3")],
            None,
        )
        .await;
        assert_eq!(st, StatusCode::CONFLICT);
        assert_eq!(body["code"], "UUID_MISMATCH");
    }

    #[tokio::test]
    async fn vm_power_rejects_missing_or_blank_ssh_credentials() {
        let (app, state) = test_env().await;
        let super_cookie = create_session_with_role(&state.db, "boss", "super_admin").await;

        // 主机 10：已确认指纹但无密码无私钥（SshAuth::None）
        sqlx::query("INSERT INTO hosts (id, name, host, port, username, auth_type, status, host_key_status) VALUES (10, 'no-cred', '10.0.10.10', 22, 'root', 'password', 'online', 'confirmed')")
            .execute(&state.db)
            .await
            .unwrap();
        // 主机 11：已确认指纹但密码为空白字符串
        let blank_pwd = crate::crypto::encrypt("   \t  ", &state.master_key);
        sqlx::query("INSERT INTO hosts (id, name, host, port, username, auth_type, password_encrypted, status, host_key_status) VALUES (11, 'blank-cred', '10.0.10.11', 22, 'root', 'password', ?, 'online', 'confirmed')")
            .bind(blank_pwd)
            .execute(&state.db)
            .await
            .unwrap();

        let (_, key, _) = create_key_via_admin(
            &app,
            &super_cookie,
            json!({
                "name": "M6 凭据检查 Key",
                "scopes": ["vms:power"],
                "stop_requires_abuse": false
            }),
        )
        .await;
        let auth = format!("Bearer {}", key);

        for (hid, ik) in [(10, "m6-none"), (11, "m6-blank")] {
            let (st, _, b) = send_req(
                &app,
                Method::POST,
                &format!("/integration/v1/hosts/{}/vms/100/power", hid),
                Some(json!({"action": "start"})),
                &[("authorization", &auth), ("idempotency-key", ik)],
                None,
            )
            .await;
            assert_eq!(st, StatusCode::CONFLICT, "host {} should fail: {}", hid, b);
            assert_eq!(b["code"], "CONFLICT");
        }
        let jobs_cnt: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM jobs")
            .fetch_one(&state.db)
            .await
            .unwrap();
        assert_eq!(jobs_cnt, 0);
    }

    #[tokio::test]
    async fn concurrent_idempotency_on_optional_write_endpoints_and_cross_path_conflict() {
        let (app, state) = test_env().await;
        let super_cookie = create_session_with_role(&state.db, "boss", "super_admin").await;
        seed_host(&state, 1, "node-idem", "10.0.11.1", true).await;
        let lock1 = state.job_locks.get(1);
        let _guard1 = lock1.lock().await;

        sqlx::query("INSERT INTO netguard_scope (host_id, enabled) VALUES (1, 1)")
            .execute(&state.db)
            .await
            .unwrap();

        let (_, key, _) = create_key_via_admin(
            &app,
            &super_cookie,
            json!({
                "name": "M1M2 幂等并发 Key",
                "scopes": ["abuse:write", "qos:write", "netguard:write", "vms:power"],
                "stop_requires_abuse": false
            }),
        )
        .await;
        let auth = format!("Bearer {}", key);

        // 1. 并发 POST /abuse/scans 同幂等键：零 500、仅创建 1 条 scan、无孤儿扫描
        let h_scan = [("authorization", auth.as_str()), ("idempotency-key", "conc-scan-1")];
        let (r1, r2) = tokio::join!(
            send_req(
                &app,
                Method::POST,
                "/integration/v1/abuse/scans",
                Some(json!({"host_id": 1, "disk_fallback": false})),
                &h_scan,
                None,
            ),
            send_req(
                &app,
                Method::POST,
                "/integration/v1/abuse/scans",
                Some(json!({"host_id": 1, "disk_fallback": false})),
                &h_scan,
                None,
            )
        );
        assert_eq!(r1.0, StatusCode::ACCEPTED);
        assert_eq!(r2.0, StatusCode::ACCEPTED);
        assert_eq!(r1.2["data"]["id"], r2.2["data"]["id"]);
        let replayed_count = [r1.1.get("x-idempotency-replayed").is_some(), r2.1.get("x-idempotency-replayed").is_some()]
            .into_iter()
            .filter(|&b| b)
            .count();
        assert_eq!(replayed_count, 1);
        let scan_cnt: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM scans").fetch_one(&state.db).await.unwrap();
        assert_eq!(scan_cnt, 1);
        // 异体冲突 -> 409
        let (st, _, b) = send_req(
            &app,
            Method::POST,
            "/integration/v1/abuse/scans",
            Some(json!({"host_id": 1, "disk_fallback": true})),
            &h_scan,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::CONFLICT);
        assert_eq!(b["code"], "IDEMPOTENCY_CONFLICT");

        // 2. 并发 PUT /qos/hosts/1/policies 与单 VM policy
        let h_qos_batch = [("authorization", auth.as_str()), ("idempotency-key", "conc-qos-batch")];
        let (q1, q2) = tokio::join!(
            send_req(
                &app,
                Method::PUT,
                "/integration/v1/qos/hosts/1/policies",
                Some(json!({"policies": [{"vmid": "200", "origin": "domestic", "initial_mbps": 1000, "enabled": true}]})),
                &h_qos_batch,
                None,
            ),
            send_req(
                &app,
                Method::PUT,
                "/integration/v1/qos/hosts/1/policies",
                Some(json!({"policies": [{"vmid": "200", "origin": "domestic", "initial_mbps": 1000, "enabled": true}]})),
                &h_qos_batch,
                None,
            )
        );
        assert_eq!(q1.0, StatusCode::OK);
        assert_eq!(q2.0, StatusCode::OK);

        let h_qos_vm = [("authorization", auth.as_str()), ("idempotency-key", "conc-qos-vm")];
        let (v1, v2) = tokio::join!(
            send_req(
                &app,
                Method::PUT,
                "/integration/v1/qos/hosts/1/vms/201/policy",
                Some(json!({"origin": "domestic", "initial_mbps": 500, "enabled": true})),
                &h_qos_vm,
                None,
            ),
            send_req(
                &app,
                Method::PUT,
                "/integration/v1/qos/hosts/1/vms/201/policy",
                Some(json!({"origin": "domestic", "initial_mbps": 500, "enabled": true})),
                &h_qos_vm,
                None,
            )
        );
        assert_eq!(v1.0, StatusCode::OK);
        assert_eq!(v2.0, StatusCode::OK);
        assert_eq!(v1.2["data"]["service_id"], v2.2["data"]["service_id"]);

        // 3. 并发 POST /netguard/deploy：仅入队 1 条 netguard.install 任务
        let h_ng = [("authorization", auth.as_str()), ("idempotency-key", "conc-ng-deploy")];
        let (n1, n2) = tokio::join!(
            send_req(
                &app,
                Method::POST,
                "/integration/v1/netguard/deploy",
                Some(json!({"host_id": 1})),
                &h_ng,
                None,
            ),
            send_req(
                &app,
                Method::POST,
                "/integration/v1/netguard/deploy",
                Some(json!({"host_id": 1})),
                &h_ng,
                None,
            )
        );
        assert_eq!(n1.0, StatusCode::ACCEPTED);
        assert_eq!(n2.0, StatusCode::ACCEPTED);
        assert_eq!(n1.2["data"]["jobs"][0]["job_id"], n2.2["data"]["jobs"][0]["job_id"]);
        let ng_jobs: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM jobs WHERE kind = 'netguard.install'")
            .fetch_one(&state.db)
            .await
            .unwrap();
        assert_eq!(ng_jobs, 1);

        // 4. M2: /vms/0200/power 与 /vms/200/power 规范化路径等价 -> 重放；
        //    跨 VMID（/vms/201/power）或跨端点（/vms/200/stop）复用同 Key -> 409 IDEMPOTENCY_CONFLICT
        let (p1, _, b1) = send_req(
            &app,
            Method::POST,
            "/integration/v1/hosts/1/vms/0200/power",
            Some(json!({"action": "start"})),
            &[("authorization", &auth), ("idempotency-key", "m2-alias-key")],
            None,
        )
        .await;
        assert_eq!(p1, StatusCode::ACCEPTED);
        let jid = b1["data"]["job_id"].as_i64().unwrap();

        let (p2, h2, b2) = send_req(
            &app,
            Method::POST,
            "/integration/v1/hosts/1/vms/200/power",
            Some(json!({"action": "start"})),
            &[("authorization", &auth), ("idempotency-key", "m2-alias-key")],
            None,
        )
        .await;
        assert_eq!(p2, StatusCode::ACCEPTED);
        assert_eq!(h2.get("x-idempotency-replayed").unwrap(), "true");
        assert_eq!(b2["data"]["job_id"], jid);

        let (p3, _, b3) = send_req(
            &app,
            Method::POST,
            "/integration/v1/hosts/1/vms/201/power",
            Some(json!({"action": "start"})),
            &[("authorization", &auth), ("idempotency-key", "m2-alias-key")],
            None,
        )
        .await;
        assert_eq!(p3, StatusCode::CONFLICT);
        assert_eq!(b3["code"], "IDEMPOTENCY_CONFLICT");

        let (p4, _, b4) = send_req(
            &app,
            Method::POST,
            "/integration/v1/hosts/1/vms/200/stop",
            Some(json!({"force": false})),
            &[("authorization", &auth), ("idempotency-key", "m2-alias-key")],
            None,
        )
        .await;
        assert_eq!(p4, StatusCode::CONFLICT);
        assert_eq!(b4["code"], "IDEMPOTENCY_CONFLICT");
    }

    #[tokio::test]
    async fn jobs_isolation_blocks_internal_jobs_and_other_vmids() {
        let (app, state) = test_env().await;
        let super_cookie = create_session_with_role(&state.db, "boss", "super_admin").await;
        seed_host(&state, 1, "node-m3", "10.0.12.1", true).await;
        let lock1 = state.job_locks.get(1);
        let _guard1 = lock1.lock().await;

        let (_, vm101_key, _) = create_key_via_admin(
            &app,
            &super_cookie,
            json!({
                "name": "VM101 专属 Key",
                "scopes": ["vms:power", "jobs:read"],
                "allowed_host_ids": [1],
                "allowed_vmids": ["101"],
                "stop_requires_abuse": false
            }),
        )
        .await;
        let (_, all_key, _) = create_key_via_admin(
            &app,
            &super_cookie,
            json!({
                "name": "全量 Key",
                "scopes": ["vms:power", "jobs:read"],
                "stop_requires_abuse": false
            }),
        )
        .await;
        let vm101_auth = format!("Bearer {}", vm101_key);
        let all_auth = format!("Bearer {}", all_key);

        // 分别创建 VM 101 与 VM 102 的 vm.power 任务
        let (st, _, b101) = send_req(
            &app,
            Method::POST,
            "/integration/v1/hosts/1/vms/101/power",
            Some(json!({"action": "start"})),
            &[("authorization", &all_auth), ("idempotency-key", "m3-101")],
            None,
        )
        .await;
        assert_eq!(st, StatusCode::ACCEPTED);
        let j101 = b101["data"]["job_id"].as_i64().unwrap();

        let (st, _, b102) = send_req(
            &app,
            Method::POST,
            "/integration/v1/hosts/1/vms/102/power",
            Some(json!({"action": "start"})),
            &[("authorization", &all_auth), ("idempotency-key", "m3-102")],
            None,
        )
        .await;
        assert_eq!(st, StatusCode::ACCEPTED);
        let j102 = b102["data"]["job_id"].as_i64().unwrap();

        // allowed_vmids=["101"] 可查 j101，禁止查 j102（403 VM_OUT_OF_SCOPE）
        let (st, _, _) = send_req(&app, Method::GET, &format!("/integration/v1/jobs/{}", j101), None, &[("authorization", &vm101_auth)], None).await;
        assert_eq!(st, StatusCode::OK);
        let (st, _, b) = send_req(&app, Method::GET, &format!("/integration/v1/jobs/{}", j102), None, &[("authorization", &vm101_auth)], None).await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        assert_eq!(b["code"], "VM_OUT_OF_SCOPE");

        // 插入管理员自定义 shell 任务与 AI 任务，外部 Key 均禁止查询（403 FORBIDDEN）
        let custom_job = sqlx::query("INSERT INTO jobs (host_id, kind, payload, signature, seq, status, created_by) VALUES (1, 'custom.shell', '{}', 'sig', 50, 'succeeded', 'admin')")
            .execute(&state.db)
            .await
            .unwrap()
            .last_insert_rowid();
        let ai_job = sqlx::query("INSERT INTO jobs (host_id, kind, payload, signature, seq, status, created_by) VALUES (1, 'ai.exec', '{}', 'sig', 51, 'succeeded', 'ai-assistant')")
            .execute(&state.db)
            .await
            .unwrap()
            .last_insert_rowid();
        for jid in [custom_job, ai_job] {
            let (st, _, b) = send_req(&app, Method::GET, &format!("/integration/v1/jobs/{}", jid), None, &[("authorization", &all_auth)], None).await;
            assert_eq!(st, StatusCode::FORBIDDEN);
            assert_eq!(b["code"], "FORBIDDEN");
        }
    }

    #[tokio::test]
    async fn no_store_on_all_key_admin_branches_and_extractor_405_json_and_idempotent_revoke() {
        let (app, state) = test_env().await;
        let super_cookie = create_session_with_role(&state.db, "boss", "super_admin").await;
        let admin_cookie = create_session_with_role(&state.db, "mgr", "admin").await;
        let super_hdr = format!("session={}", super_cookie);
        let admin_hdr = format!("session={}", admin_cookie);

        // M5: /integration-keys 401 / 403 / 422 / 400 / 404 / 405 全分支必须带 Cache-Control: no-store
        let (st, h, _) = send_req(&app, Method::GET, "/integration-keys", None, &[], None).await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);
        assert_eq!(h.get(header::CACHE_CONTROL).unwrap(), "no-store");

        let (st, h, _) = send_req(&app, Method::GET, "/integration-keys", None, &[("cookie", &admin_hdr)], None).await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        assert_eq!(h.get(header::CACHE_CONTROL).unwrap(), "no-store");

        // 缺必填字段 -> 422 Unprocessable Entity
        let (st, h, _) = send_req(&app, Method::POST, "/integration-keys", Some(json!({})), &[("cookie", &super_hdr)], None).await;
        assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(h.get(header::CACHE_CONTROL).unwrap(), "no-store");

        // 非法 path id -> 400 Bad Request
        let (st, h, _) = send_req(&app, Method::DELETE, "/integration-keys/not-a-number", None, &[("cookie", &super_hdr)], None).await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        assert_eq!(h.get(header::CACHE_CONTROL).unwrap(), "no-store");

        // 不存在 id -> 404 Not Found
        let (st, h, _) = send_req(&app, Method::DELETE, "/integration-keys/99999", None, &[("cookie", &super_hdr)], None).await;
        assert_eq!(st, StatusCode::NOT_FOUND);
        assert_eq!(h.get(header::CACHE_CONTROL).unwrap(), "no-store");

        // 不支持方法 -> 405 Method Not Allowed
        let (st, h, _) = send_req(&app, Method::PATCH, "/integration-keys", None, &[("cookie", &super_hdr)], None).await;
        assert_eq!(st, StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(h.get(header::CACHE_CONTROL).unwrap(), "no-store");

        // L2: create 审计带 target_id；revoke 重复调用幂等且仅写 1 条审计
        let (kid, api_key, _) = create_key_via_admin(
            &app,
            &super_cookie,
            json!({"name": "L1L2 测试 Key", "scopes": ["hosts:read", "vms:read", "qos:read", "abuse:write"]}),
        )
        .await;
        let create_target: Option<String> = sqlx::query_scalar(
            "SELECT target_id FROM audit_log WHERE action = 'integration_key.create' ORDER BY id DESC LIMIT 1",
        )
        .fetch_one(&state.db)
        .await
        .unwrap();
        assert_eq!(create_target.as_deref(), Some(kid.to_string().as_str()));

        // L1: 集成 v1 提取器拒绝统一返回 400 INVALID_PARAM JSON + no-store；405 返回 METHOD_NOT_ALLOWED JSON + no-store
        let auth = format!("Bearer {}", api_key);
        let (st, h, b) = send_req(&app, Method::GET, "/integration/v1/hosts/not-an-id/vms", None, &[("authorization", &auth)], None).await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        assert_eq!(h.get(header::CACHE_CONTROL).unwrap(), "no-store");
        assert_eq!(b["ok"], false);
        assert_eq!(b["code"], "INVALID_PARAM");

        let (st, h, b) = send_req(&app, Method::GET, "/integration/v1/qos/vm-states?min_stage=abc", None, &[("authorization", &auth)], None).await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        assert_eq!(h.get(header::CACHE_CONTROL).unwrap(), "no-store");
        assert_eq!(b["code"], "INVALID_PARAM");

        // OptApiJson 收到畸形 JSON 返回 400 INVALID_PARAM，而非静默默认
        let req_bad_json = Request::builder()
            .method(Method::POST)
            .uri("/integration/v1/abuse/scans")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::AUTHORIZATION, &auth)
            .body(Body::from("{broken-json"))
            .unwrap();
        let resp = app.clone().oneshot(req_bad_json).await.unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        assert_eq!(resp.headers().get(header::CACHE_CONTROL).unwrap(), "no-store");
        let body_bytes = body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let b: Value = serde_json::from_slice(&body_bytes).unwrap();
        assert_eq!(b["code"], "INVALID_PARAM");

        let (st, h, b) = send_req(&app, Method::DELETE, "/integration/v1/health", None, &[("authorization", &auth)], None).await;
        assert_eq!(st, StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(h.get(header::CACHE_CONTROL).unwrap(), "no-store");
        assert_eq!(b["ok"], false);
        assert_eq!(b["code"], "METHOD_NOT_ALLOWED");

        // 连续两次吊销：第二次幂等且只写 1 条 revoke 审计
        let (st1, _, _) = send_req(&app, Method::DELETE, &format!("/integration-keys/{}", kid), None, &[("cookie", &super_hdr)], None).await;
        let (st2, _, _) = send_req(&app, Method::DELETE, &format!("/integration-keys/{}", kid), None, &[("cookie", &super_hdr)], None).await;
        assert_eq!(st1, StatusCode::OK);
        assert_eq!(st2, StatusCode::OK);
        let rev_audits: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM audit_log WHERE action = 'integration_key.revoke' AND target_id = ?",
        )
        .bind(kid.to_string())
        .fetch_one(&state.db)
        .await
        .unwrap();
        assert_eq!(rev_audits, 1);
    }

    #[tokio::test]
    async fn qos_nodes_throttled_vms_excludes_stale_rows() {
        let (app, state) = test_env().await;
        let super_cookie = create_session_with_role(&state.db, "boss", "super_admin").await;
        seed_host(&state, 1, "node-m7", "10.0.13.1", true).await;
        sqlx::query("INSERT INTO native_qos_nodes (host_id, token_hash, enabled, installed_at, ready, last_seen) VALUES (1, 'hash-m7', 1, unixepoch(), 1, unixepoch())")
            .execute(&state.db)
            .await
            .unwrap();
        // VM 200 新鲜受限（计入 throttled_vms），VM 201 超过 180s 过期受限（排除）
        sqlx::query("INSERT INTO native_qos_vm_states (host_id, vmid, origin, net_json, max_stage, updated_at) VALUES (1, '200', 'domestic', '{}', 2, unixepoch()), (1, '201', 'domestic', '{}', 3, unixepoch() - 300)")
            .execute(&state.db)
            .await
            .unwrap();

        let (_, key, _) = create_key_via_admin(
            &app,
            &super_cookie,
            json!({"name": "M7 Key", "scopes": ["qos:read"]}),
        )
        .await;
        let auth = format!("Bearer {}", key);
        let (st, _, resp) = send_req(&app, Method::GET, "/integration/v1/qos/nodes", None, &[("authorization", &auth)], None).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(resp["data"][0]["throttled_vms"], 1);
        assert_eq!(resp["data"][0]["tracked_vms"], 2);
    }

    #[tokio::test]
    async fn r1_malicious_db_vm_uuid_fails_closed_without_enqueueing() {
        let (app, state) = test_env().await;
        let super_cookie = create_session_with_role(&state.db, "boss", "super_admin").await;
        seed_host(&state, 1, "node-r1", "10.0.20.1", true).await;
        let lock1 = state.job_locks.get(1);
        let _guard1 = lock1.lock().await;

        let (_, key, _) = create_key_via_admin(
            &app,
            &super_cookie,
            json!({
                "name": "R1 注入防线 Key",
                "scopes": ["vms:power"],
                "stop_requires_abuse": true
            }),
        )
        .await;
        let auth = format!("Bearer {}", key);

        // 向 results 直接写入恶意 vm_uuid（且 vms 表无对应 active 行）
        for (idx, (vmid, bad_uuid)) in [
            ("210", "\"; id; #"),
            ("211", "$(whoami)"),
        ]
        .into_iter()
        .enumerate()
        {
            db::save_result(&state.db, 0, 1, vmid, Some(bad_uuid), "detected", "ga", "lxd")
                .await
                .unwrap();
            let ik = format!("r1-bad-uuid-{}", idx);
            let (st, _, body) = send_req(
                &app,
                Method::POST,
                &format!("/integration/v1/hosts/1/vms/{}/stop", vmid),
                Some(json!({"force": true})),
                &[("authorization", &auth), ("idempotency-key", &ik)],
                None,
            )
            .await;
            assert_eq!(st, StatusCode::CONFLICT, "vmid {} should reject: {}", vmid, body);
            assert_eq!(body["code"], "UUID_MISMATCH");
        }

        let jobs_cnt: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM jobs")
            .fetch_one(&state.db)
            .await
            .unwrap();
        assert_eq!(jobs_cnt, 0);
    }

    #[tokio::test]
    async fn r2_nested_api_unknown_paths_never_fall_through_to_spa_html() {
        let (_inner, state) = test_env().await;
        let super_cookie = create_session_with_role(&state.db, "boss", "super_admin").await;
        // 构造与 main.rs 生产完全同构的外层 Router：.nest("/api", api::routes) + SPA 200 HTML fallback
        let prod_app = Router::new()
            .nest("/api", crate::api::routes(state.clone()))
            .fallback_service(tower::service_fn(|_req: Request<Body>| async {
                Ok::<_, std::convert::Infallible>(
                    axum::response::Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
                        .body(Body::from("<!doctype html><html><body>SPA</body></html>"))
                        .unwrap(),
                )
            }));

        let super_hdr = format!("session={}", super_cookie);
        let (st, _, created) = send_req(
            &prod_app,
            Method::POST,
            "/api/integration-keys",
            Some(json!({"name": "R2 Key", "scopes": ["hosts:read"]})),
            &[("cookie", &super_hdr)],
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "create key under /api failed: {}", created);
        let api_key = created["data"]["api_key"].as_str().unwrap().to_string();
        let auth = format!("Bearer {}", api_key);

        // 1. 无 Key 访问 /api/integration/v1/nonexistent -> 必须走 auth_middleware 返回 401 JSON + no-store
        let (st, h, body) = send_req(
            &prod_app,
            Method::GET,
            "/api/integration/v1/nonexistent",
            None,
            &[],
            None,
        )
        .await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);
        assert_eq!(h.get(header::CACHE_CONTROL).unwrap(), "no-store");
        assert_eq!(body["ok"], false);
        assert_eq!(body["code"], "UNAUTHORIZED");

        // 2. 有效 Key 访问 /api/integration/v1/nonexistent -> 404 JSON (code=NOT_FOUND) + no-store
        let (st, h, body) = send_req(
            &prod_app,
            Method::GET,
            "/api/integration/v1/nonexistent",
            None,
            &[("authorization", &auth)],
            None,
        )
        .await;
        assert_eq!(st, StatusCode::NOT_FOUND);
        assert_eq!(h.get(header::CACHE_CONTROL).unwrap(), "no-store");
        assert_eq!(body["ok"], false);
        assert_eq!(body["code"], "NOT_FOUND");

        // 3. 访问 /api/integration-keys/1/nonexistent -> 404 JSON + no-store（绝不落入 SPA 200 HTML）
        let (st, h, body) = send_req(
            &prod_app,
            Method::GET,
            "/api/integration-keys/1/nonexistent",
            None,
            &[("cookie", &super_hdr)],
            None,
        )
        .await;
        assert_eq!(st, StatusCode::NOT_FOUND);
        assert_eq!(h.get(header::CACHE_CONTROL).unwrap(), "no-store");
        assert_eq!(body["ok"], false);
        assert_eq!(body["code"], "NOT_FOUND");

        // 4. 非 /api 路径仍然正常落入 SPA fallback 返回 200 HTML
        let spa_req = Request::builder()
            .method(Method::GET)
            .uri("/settings")
            .body(Body::empty())
            .unwrap();
        let spa_resp = prod_app.clone().oneshot(spa_req).await.unwrap();
        assert_eq!(spa_resp.status(), StatusCode::OK);
    }
}
