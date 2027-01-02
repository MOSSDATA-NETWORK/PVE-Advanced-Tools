use super::{qos::policy_by_id, qos_service::Error};
use crate::{audit, auth::CurrentUser, crypto, AppState};
use axum::{
    extract::{rejection::JsonRejection, FromRequest, Path, Query, Request, State},
    http::{header::CACHE_CONTROL, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Extension, Json,
};
use axum_extra::extract::cookie::CookieJar;
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

fn bad(message: &'static str) -> Error {
    Error(StatusCode::BAD_REQUEST, message)
}

fn unauthorized() -> Error {
    Error(StatusCode::UNAUTHORIZED, "清单凭据或节点地址无效")
}

fn validate_origin(origin: &str) -> Result<(), Error> {
    if !matches!(origin, "domestic" | "international") {
        return Err(bad("来源只支持 domestic 或 international"));
    }
    Ok(())
}

pub(crate) fn validate_input<H>(input: &PolicyInput<H>) -> Result<(String, String), Error> {
    let vmid = input
        .vmid
        .parse::<u32>()
        .map_err(|_| bad("VMID 必须是正整数"))?;
    if vmid == 0 {
        return Err(bad("VMID 必须是正整数"));
    }
    let origin = input.origin.as_deref().unwrap_or("domestic");
    validate_origin(origin)?;
    if !(0..=u32::MAX as i64).contains(&input.initial_mbps)
        || input
            .net2_mbps
            .is_some_and(|v| !(0..=u32::MAX as i64).contains(&v))
    {
        return Err(bad("带宽额度超出允许范围"));
    }
    if origin != "domestic" && input.net2_mbps.is_some() {
        return Err(bad("net2 仅支持 domestic 来源"));
    }
    if input
        .cpu_cores
        .is_some_and(|v| !v.is_finite() || v <= 0.0 || v.fract() != 0.0)
    {
        return Err(bad("CPU 核数必须是正整数"));
    }
    let disk = [input.mbps_rd, input.mbps_wr, input.iops_rd, input.iops_wr];
    let present = disk.iter().filter(|v| v.is_some()).count();
    if present != 0
        && (present != 4
            || disk
                .iter()
                .any(|v| v.is_some_and(|n| !n.is_finite() || n <= 0.0)))
    {
        return Err(bad("磁盘四项额度必须全部为正数或全部留空"));
    }
    Ok((vmid.to_string(), origin.to_string()))
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyInput<H = Option<i64>> {
    pub host_id: H,
    pub vmid: String,
    pub origin: Option<String>,
    pub initial_mbps: i64,
    pub net2_mbps: Option<i64>,
    pub enabled: bool,
    pub cpu_cores: Option<f64>,
    pub mbps_rd: Option<f64>,
    pub mbps_wr: Option<f64>,
    pub iops_rd: Option<f64>,
    pub iops_wr: Option<f64>,
}

// 批量导入从外层取得主机 ID，单条写入必须在请求体中指定。
pub type UpsertPolicyRequest = PolicyInput<i64>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetPolicyEnabledRequest {
    enabled: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddWhitelistRequest {
    host_id: i64,
    vmids: Vec<String>,
    origin: Option<String>,
}

pub struct PolicyJson<T>(T);

impl<S: Send + Sync, T> FromRequest<S> for PolicyJson<T>
where
    Json<T>: FromRequest<S, Rejection = JsonRejection>,
{
    type Rejection = Error;

    async fn from_request(req: Request, state: &S) -> Result<Self, Error> {
        Json::<T>::from_request(req, state)
            .await
            .map(|Json(body)| Self(body))
            .map_err(|e| match e.status() {
                StatusCode::PAYLOAD_TOO_LARGE => Error(e.status(), "请求体过大"),
                _ => bad("策略请求体格式或字段无效"),
            })
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImportRequest {
    pub host_id: i64,
    pub policies: Vec<PolicyInput>,
}

#[derive(Deserialize)]
pub struct InventoryQuery {
    pub node_ip: String,
}

/// 在调用方事务内原子替换指定主机的全量 QoS 策略，保留未删 VM 的 id（即 service_id）
pub(crate) async fn replace_host_policies_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    host_id: i64,
    policies: &[PolicyInput],
) -> Result<usize, Error> {
    if policies.len() > 2000 {
        return Err(bad("单次最多导入 2000 条 VM 策略"));
    }
    let exists: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM hosts WHERE id=?)")
        .bind(host_id)
        .fetch_one(&mut **tx)
        .await?;
    if !exists {
        return Err(bad("主机不存在"));
    }
    let mut keys = BTreeSet::new();
    for input in policies {
        if input.host_id.is_some_and(|id| id != host_id) {
            return Err(bad("策略中的主机 ID 与导入目标不一致"));
        }
        let key = validate_input(input)?;
        if !keys.insert(key) {
            return Err(bad("同一主机、VMID 和来源不能重复"));
        }
    }

    let existing = sqlx::query_as::<_, (i64, String, String)>(
        "SELECT id,vmid,origin FROM qos_policies WHERE host_id=?",
    )
    .bind(host_id)
    .fetch_all(&mut **tx)
    .await?;
    let mut by_key = BTreeMap::<(u32, String), Vec<(i64, String)>>::new();
    for (id, vmid, origin) in &existing {
        if let Ok(number) = vmid.parse::<u32>() {
            by_key
                .entry((number, origin.clone()))
                .or_default()
                .push((*id, vmid.clone()));
        }
    }
    for input in policies {
        let (vmid, origin) = validate_input(input)?;
        let number = vmid.parse::<u32>().expect("validated VMID");
        let matches = by_key
            .get(&(number, origin.clone()))
            .cloned()
            .unwrap_or_default();
        if matches.len() > 1 {
            return Err(bad("旧策略存在同数值 VMID 别名，无法安全合并"));
        }
        if let Some((id, _)) = matches.first() {
            sqlx::query(
                "UPDATE qos_policies SET vmid=?,origin=?,initial_mbps=?,net2_mbps=?,enabled=?,
                 cpu_cores=?,mbps_rd=?,mbps_wr=?,iops_rd=?,iops_wr=?,updated_at=CURRENT_TIMESTAMP WHERE id=?",
            )
            .bind(vmid)
            .bind(origin)
            .bind(input.initial_mbps)
            .bind(input.net2_mbps)
            .bind(input.enabled)
            .bind(input.cpu_cores)
            .bind(input.mbps_rd)
            .bind(input.mbps_wr)
            .bind(input.iops_rd)
            .bind(input.iops_wr)
            .bind(id)
            .execute(&mut **tx)
            .await?;
        } else {
            sqlx::query(
                "INSERT INTO qos_policies(host_id,vmid,origin,initial_mbps,net2_mbps,enabled,cpu_cores,mbps_rd,mbps_wr,iops_rd,iops_wr)
                 VALUES(?,?,?,?,?,?,?,?,?,?,?)
                 ON CONFLICT(host_id,vmid,origin) DO UPDATE SET initial_mbps=excluded.initial_mbps,
                 net2_mbps=excluded.net2_mbps,enabled=excluded.enabled,cpu_cores=excluded.cpu_cores,
                 mbps_rd=excluded.mbps_rd,mbps_wr=excluded.mbps_wr,iops_rd=excluded.iops_rd,iops_wr=excluded.iops_wr,
                 updated_at=CURRENT_TIMESTAMP",
            )
            .bind(host_id)
            .bind(vmid)
            .bind(origin)
            .bind(input.initial_mbps)
            .bind(input.net2_mbps)
            .bind(input.enabled)
            .bind(input.cpu_cores)
            .bind(input.mbps_rd)
            .bind(input.mbps_wr)
            .bind(input.iops_rd)
            .bind(input.iops_wr)
            .execute(&mut **tx)
            .await?;
        }
    }
    for (id, vmid, origin) in existing {
        let number = vmid.parse::<u32>().unwrap_or(0);
        if !keys.contains(&(number.to_string(), origin.clone())) {
            sqlx::query("DELETE FROM qos_policies WHERE id=?")
                .bind(id)
                .execute(&mut **tx)
                .await?;
        }
    }
    Ok(policies.len())
}

/// 在调用方事务内执行单台 VM 额度 upsert，保留已有行的 id（即 service_id）
pub(crate) async fn upsert_single_policy_tx<H>(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    host_id: i64,
    input: &PolicyInput<H>,
) -> Result<i64, Error> {
    let (vmid, origin) = validate_input(input)?;
    let number = vmid.parse::<u32>().expect("validated VMID");
    let existing = sqlx::query_as::<_, (i64, String)>(
        "SELECT id, vmid FROM qos_policies WHERE host_id=? AND origin=?",
    )
    .bind(host_id)
    .bind(&origin)
    .fetch_all(&mut **tx)
    .await?;
    let matches: Vec<i64> = existing
        .into_iter()
        .filter(|(_, existing_vmid)| existing_vmid.parse::<u32>().ok() == Some(number))
        .map(|(id, _)| id)
        .collect();
    if matches.len() > 1 {
        return Err(bad("旧策略存在同数值 VMID 别名，无法安全合并"));
    }
    let id = if let Some(&existing_id) = matches.first() {
        sqlx::query(
            "UPDATE qos_policies SET vmid=?,origin=?,initial_mbps=?,net2_mbps=?,enabled=?,
             cpu_cores=?,mbps_rd=?,mbps_wr=?,iops_rd=?,iops_wr=?,updated_at=CURRENT_TIMESTAMP WHERE id=?",
        )
        .bind(&vmid)
        .bind(&origin)
        .bind(input.initial_mbps)
        .bind(input.net2_mbps)
        .bind(input.enabled)
        .bind(input.cpu_cores)
        .bind(input.mbps_rd)
        .bind(input.mbps_wr)
        .bind(input.iops_rd)
        .bind(input.iops_wr)
        .bind(existing_id)
        .execute(&mut **tx)
        .await?;
        existing_id
    } else {
        sqlx::query(
            "INSERT INTO qos_policies(host_id,vmid,origin,initial_mbps,net2_mbps,enabled,cpu_cores,mbps_rd,mbps_wr,iops_rd,iops_wr)
             VALUES(?,?,?,?,?,?,?,?,?,?,?)",
        )
        .bind(host_id)
        .bind(&vmid)
        .bind(&origin)
        .bind(input.initial_mbps)
        .bind(input.net2_mbps)
        .bind(input.enabled)
        .bind(input.cpu_cores)
        .bind(input.mbps_rd)
        .bind(input.mbps_wr)
        .bind(input.iops_rd)
        .bind(input.iops_wr)
        .execute(&mut **tx)
        .await?
        .last_insert_rowid()
    };
    Ok(id)
}

async fn require_host(tx: &mut sqlx::SqliteConnection, host_id: i64) -> Result<(), Error> {
    let exists: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM hosts WHERE id=?)")
        .bind(host_id)
        .fetch_one(tx)
        .await?;
    if !exists {
        return Err(Error(StatusCode::NOT_FOUND, "主机不存在"));
    }
    Ok(())
}

fn policy_vmid(raw: &str) -> Result<u32, Error> {
    if raw.trim() != raw {
        return Err(bad("VMID 必须是正整数"));
    }
    crate::integration::validate_vmid(raw).map_err(|_| bad("VMID 必须为 1-999999999 之间的正整数"))
}

async fn commit_policy_change(
    mut tx: sqlx::Transaction<'_, sqlx::Sqlite>,
    actor: &str,
    action: &str,
    host_id: i64,
    detail: Value,
) -> Result<(), Error> {
    audit::log_strict_tx(
        &mut tx,
        actor,
        action,
        Some("host"),
        Some(host_id),
        Some(&detail.to_string()),
        None,
    )
    .await
    .map_err(|e| {
        tracing::error!(host_id, action, "QoS 策略审计失败: {e}");
        Error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "审计日志写入失败，已阻断操作",
        )
    })?;
    tx.commit().await?;
    Ok(())
}

pub async fn import(
    State(state): State<Arc<AppState>>,
    jar: CookieJar,
    Json(request): Json<ImportRequest>,
) -> Result<Json<Value>, Error> {
    let actor = audit::actor_from_cookie(&state.db, &jar).await;
    let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await?;
    let count = replace_host_policies_tx(&mut tx, request.host_id, &request.policies).await?;
    commit_policy_change(
        tx,
        &actor,
        "qos.inventory.import",
        request.host_id,
        json!({"policies": count}),
    )
    .await?;
    Ok(Json(
        json!({"ok": true, "data": {"host_id": request.host_id, "policies": count}}),
    ))
}

pub async fn upsert_item(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<CurrentUser>,
    PolicyJson(input): PolicyJson<UpsertPolicyRequest>,
) -> Result<Json<Value>, Error> {
    let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await?;
    require_host(&mut tx, input.host_id).await?;
    policy_vmid(&input.vmid)?;
    let id = upsert_single_policy_tx(&mut tx, input.host_id, &input).await?;
    let policy = policy_by_id(&mut tx, id).await?;
    commit_policy_change(
        tx,
        &actor.username,
        "qos.policy.upsert",
        input.host_id,
        json!(policy),
    )
    .await?;
    Ok(Json(json!({"ok":true, "data":policy})))
}

pub async fn set_enabled(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<CurrentUser>,
    Path(id): Path<i64>,
    PolicyJson(input): PolicyJson<SetPolicyEnabledRequest>,
) -> Result<Json<Value>, Error> {
    let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await?;
    let mut policy = policy_by_id(&mut tx, id).await?;
    sqlx::query("UPDATE qos_policies SET enabled=?,updated_at=CURRENT_TIMESTAMP WHERE id=?")
        .bind(input.enabled)
        .bind(id)
        .execute(&mut *tx)
        .await?;
    policy.enabled = input.enabled;
    let action = if input.enabled {
        "qos.policy.enable"
    } else {
        "qos.policy.whitelist"
    };
    commit_policy_change(tx, &actor.username, action, policy.host_id, json!(policy)).await?;
    Ok(Json(json!({"ok":true, "data":policy})))
}

pub async fn delete_item(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<CurrentUser>,
    Path(id): Path<i64>,
) -> Result<Json<Value>, Error> {
    let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await?;
    let policy = policy_by_id(&mut tx, id).await?;
    sqlx::query("DELETE FROM qos_policies WHERE id=?")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    let data =
        json!({"id":id, "host_id":policy.host_id, "vmid":policy.vmid, "origin":policy.origin});
    commit_policy_change(
        tx,
        &actor.username,
        "qos.policy.delete",
        policy.host_id,
        data.clone(),
    )
    .await?;
    Ok(Json(json!({"ok":true, "data":data})))
}

pub async fn add_whitelist(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<CurrentUser>,
    PolicyJson(input): PolicyJson<AddWhitelistRequest>,
) -> Result<Json<Value>, Error> {
    let host_id = input.host_id;
    if !(1..=200).contains(&input.vmids.len()) {
        return Err(bad("白名单每次须提交 1 到 200 个 VMID"));
    }
    if let Some(origin) = input.origin.as_deref() {
        validate_origin(origin)?;
    }
    let mut seen = BTreeSet::new();
    let mut numbers = Vec::new();
    for raw in &input.vmids {
        let number = policy_vmid(raw)?;
        if seen.insert(number) {
            numbers.push(number);
        }
    }

    let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await?;
    require_host(&mut tx, host_id).await?;
    let rows = sqlx::query_as::<_, (i64, String, String)>(
        "SELECT id,vmid,origin FROM qos_policies WHERE host_id=?",
    )
    .bind(host_id)
    .fetch_all(&mut *tx)
    .await?;
    let mut existing = BTreeMap::new();
    for (id, vmid, origin) in &rows {
        if let Ok(number) = vmid.parse::<u32>() {
            if existing.insert((number, origin.as_str()), *id).is_some() {
                return Err(bad("旧策略存在同数值 VMID 别名，无法安全合并"));
            }
        }
    }

    // updated 按匹配的策略行计数，同一 VM 的两条线路各计一次。
    let mut updated = 0;
    let mut inserted = 0;
    let mut vmids = Vec::with_capacity(numbers.len());
    for number in numbers {
        let vmid = number.to_string();
        let mut matched = false;
        for origin in ["domestic", "international"] {
            if input
                .origin
                .as_deref()
                .is_some_and(|wanted| wanted != origin)
            {
                continue;
            }
            if let Some(id) = existing.get(&(number, origin)) {
                sqlx::query("UPDATE qos_policies SET vmid=?,enabled=0,updated_at=CURRENT_TIMESTAMP WHERE id=?")
                    .bind(&vmid)
                    .bind(id)
                    .execute(&mut *tx)
                    .await?;
                matched = true;
                updated += 1;
            }
        }
        if !matched {
            sqlx::query("INSERT INTO qos_policies(host_id,vmid,origin,initial_mbps,enabled) VALUES(?,?,?,0,0)")
                .bind(host_id)
                .bind(&vmid)
                .bind(input.origin.as_deref().unwrap_or("domestic"))
                .execute(&mut *tx)
                .await?;
            inserted += 1;
        }
        vmids.push(vmid);
    }
    commit_policy_change(
        tx,
        &actor.username,
        "qos.policy.whitelist_add",
        host_id,
        json!({"vmids_count":vmids.len(), "vmids_sample":&vmids[..vmids.len().min(10)],
               "origin":input.origin, "updated":updated, "inserted":inserted}),
    )
    .await?;
    Ok(Json(
        json!({"ok":true, "data":{"host_id":host_id, "updated":updated, "inserted":inserted, "vmids":vmids}}),
    ))
}

#[derive(Deserialize)]
struct TokenSettings {
    bearer_token_encrypted: Option<String>,
}

pub struct InventoryResponse(pub Value);
impl std::fmt::Debug for InventoryResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("InventoryResponse(..)")
    }
}
impl IntoResponse for InventoryResponse {
    fn into_response(self) -> Response {
        ([(CACHE_CONTROL, "no-store")], Json(self.0)).into_response()
    }
}

fn inventory_token(headers: &HeaderMap) -> Result<String, Error> {
    headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .filter(|value| {
            !value.is_empty()
                && value.len() <= 4096
                && value.bytes().all(|byte| byte.is_ascii_graphic())
        })
        .map(crypto::sha256_hex)
        .ok_or_else(unauthorized)
}

pub async fn inventory(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<InventoryQuery>,
) -> Result<InventoryResponse, Error> {
    let hash = inventory_token(&headers)?;
    let raw: Option<String> =
        sqlx::query_scalar("SELECT value FROM settings WHERE key='native_qos_policy'")
            .fetch_optional(&state.db)
            .await?;
    let stored: TokenSettings = match raw {
        Some(raw) => serde_json::from_str(&raw).map_err(|_| unauthorized())?,
        None => return Err(unauthorized()),
    };
    let encrypted = stored.bearer_token_encrypted.ok_or_else(unauthorized)?;
    let expected = crypto::decrypt(&encrypted, &state.master_key).map_err(|_| unauthorized())?;
    if crypto::sha256_hex(&expected) != hash {
        return Err(unauthorized());
    }
    let hosts = sqlx::query_as::<_, crate::db::Host>(
        "SELECT * FROM hosts WHERE host=? AND host_key_status='confirmed'
         AND EXISTS(SELECT 1 FROM native_qos_nodes WHERE host_id=hosts.id AND installed_at IS NOT NULL)",
    )
    .bind(&query.node_ip)
    .fetch_all(&state.db)
    .await?;
    if hosts.len() != 1 {
        tracing::warn!(
            matches = hosts.len(),
            "QoS inventory host lookup is not unique"
        );
        return Err(unauthorized());
    }
    let host = hosts.into_iter().next().expect("one inventory host");
    let snapshot = crate::qos::build_snapshot(&state, &host)
        .await
        .map_err(|_| Error(StatusCode::INTERNAL_SERVER_ERROR, "无法生成虚拟机清单"))?;
    Ok(InventoryResponse(snapshot))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{required_role, Role};
    use axum::body::{to_bytes, Body};
    use axum::http::{header::AUTHORIZATION, HeaderValue, Method};
    use axum::response::IntoResponse;
    use tower::ServiceExt;

    fn state(db: &sqlx::SqlitePool) -> Arc<AppState> {
        Arc::new(AppState {
            db: db.clone(),
            master_key: vec![0; 32],
            tls_enabled: false,
            login_limiter: crate::ratelimit::RateLimiter::new(5, 300),
            static_dir: String::new(),
            known_hosts_path: String::new(),
            job_locks: Default::default(),
            ai: crate::ai::AiRuntime::new(),
            integration_limiter: crate::integration::KeyRateLimiter::default(),
        })
    }

    async fn host_at(db: &sqlx::SqlitePool, id: i64, name: &str, address: &str) {
        sqlx::query("INSERT INTO hosts(id,name,host,host_key_status) VALUES(?,?,?,'confirmed')")
            .bind(id)
            .bind(name)
            .bind(address)
            .execute(db)
            .await
            .unwrap();
        sqlx::query("INSERT INTO native_qos_nodes(host_id,token_hash,enabled,installed_at) VALUES(?,? ,1,unixepoch())")
            .bind(id).bind(format!("x{id}")).execute(db).await.unwrap();
        let stored = json!({
            "endpoint": "http://127.0.0.1:3210/api/v1/native-qos/inventory",
            "bearer_token_encrypted": crypto::encrypt("secret", &[0; 32]),
        });
        sqlx::query("INSERT OR REPLACE INTO settings(key,value) VALUES('native_qos_policy',?)")
            .bind(stored.to_string())
            .execute(db)
            .await
            .unwrap();
    }

    async fn host(db: &sqlx::SqlitePool) {
        host_at(db, 1, "LAX1-SRV23", "64.178.127.254").await;
    }

    fn input(vmid: &str) -> PolicyInput {
        PolicyInput {
            host_id: None,
            vmid: vmid.into(),
            origin: Some("domestic".into()),
            initial_mbps: 1000,
            net2_mbps: None,
            enabled: true,
            cpu_cores: Some(4.0),
            mbps_rd: Some(100.0),
            mbps_wr: Some(80.0),
            iops_rd: Some(2000.0),
            iops_wr: Some(1000.0),
        }
    }

    struct Panel {
        app: axum::Router,
        session: String,
    }

    impl Panel {
        async fn new(db: &sqlx::SqlitePool, role: Role) -> Self {
            let user_id = sqlx::query(
                "INSERT INTO users(username,password_hash,role,enabled) VALUES(?,'fixture',?,1)",
            )
            .bind(role.as_str())
            .bind(role.as_str())
            .execute(db)
            .await
            .unwrap()
            .last_insert_rowid();
            Self {
                app: axum::Router::new().nest("/api", crate::api::routes(state(db))),
                session: crate::auth::create_session(db, user_id, true, None)
                    .await
                    .unwrap(),
            }
        }

        async fn request(
            &self,
            method: Method,
            path: &str,
            body: Value,
            expected: StatusCode,
        ) -> Value {
            let req = Request::builder()
                .method(method)
                .uri(format!("/api/qos/policies{path}"))
                .header("cookie", format!("session={}", self.session))
                .header("content-type", "application/json")
                .body(if body.is_null() {
                    Body::empty()
                } else {
                    Body::from(body.to_string())
                })
                .unwrap();
            let response = self.app.clone().oneshot(req).await.unwrap();
            assert_eq!(response.status(), expected, "{path}");
            assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
            let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
            let mut json: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(json["ok"], expected.is_success(), "{path}");
            json["data"].take()
        }

        async fn list(&self, filter: &str) -> Value {
            self.request(Method::GET, filter, Value::Null, StatusCode::OK)
                .await
        }

        async fn services(&self) -> Value {
            let req = Request::builder()
                .uri("/api/v1/native-qos/inventory?node_ip=64.178.127.254")
                .header(AUTHORIZATION, "Bearer secret")
                .body(Body::empty())
                .unwrap();
            let response = self.app.clone().oneshot(req).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
            let mut snapshot: Value = serde_json::from_slice(&bytes).unwrap();
            snapshot["sources"]["domestic"]["services"].take()
        }
    }

    fn item() -> Value {
        json!({
            "host_id":1, "vmid":"00200", "initial_mbps":1000, "net2_mbps":200, "enabled":true,
            "cpu_cores":4, "mbps_rd":100, "mbps_wr":80, "iops_rd":2000, "iops_wr":1000
        })
    }

    #[tokio::test]
    async fn policy_list_filters_active_names_and_orders_vmids_numerically() {
        let db = crate::mfa_tests::memory_db().await;
        host(&db).await;
        host_at(&db, 2, "node2", "10.0.0.2").await;
        sqlx::raw_sql(
            "INSERT INTO vms(host_id,vmid,name,status) VALUES
                (1,200,'old','deleted'),(1,200,'web','active'),(2,200,'other','active');
             INSERT INTO qos_policies(host_id,vmid,origin,initial_mbps,enabled) VALUES
                (2,'200','domestic',400,0),(1,'1000','domestic',0,0),
                (1,'200','international',300,1),(1,'200','domestic',100,1);",
        )
        .execute(&db)
        .await
        .unwrap();
        let op = Panel::new(&db, Role::Operator).await;
        let rows = op.list("").await;
        assert_eq!(rows.as_array().unwrap().len(), 4);
        assert_eq!(rows[0]["host_name"], "LAX1-SRV23");
        assert_eq!(rows[0]["vm_name"], "web");
        assert_eq!(rows[0]["vmid"], "200");
        assert_eq!(rows[0]["origin"], "domestic");
        assert_eq!(rows[1]["origin"], "international");
        assert_eq!(rows[2]["vmid"], "1000");
        assert_eq!(rows[2]["vm_name"], Value::Null);
        assert_eq!(rows[3]["vm_name"], "other");
        assert_eq!(op.list("?enabled=true").await, json!([rows[0], rows[1]]));
        assert_eq!(op.list("?enabled=false").await, json!([rows[2], rows[3]]));
        assert_eq!(op.list("?host_id=2&enabled=false").await, json!([rows[3]]));
    }

    #[tokio::test]
    async fn policy_writes_require_super_admin_before_mutation_or_audit() {
        let db = crate::mfa_tests::memory_db().await;
        host(&db).await;
        assert_eq!(required_role(&Method::GET, "/qos/policies"), Role::Operator);
        for role in [Role::Operator, Role::Admin] {
            let panel = Panel::new(&db, role).await;
            for (method, path, body) in [
                (Method::PUT, "/item", item()),
                (Method::PUT, "/1/enabled", json!({"enabled":false})),
                (
                    Method::POST,
                    "/whitelist",
                    json!({"host_id":1,"vmids":["200"]}),
                ),
                (Method::DELETE, "/1", Value::Null),
            ] {
                assert_eq!(
                    required_role(&method, &format!("/qos/policies{path}")),
                    Role::SuperAdmin
                );
                panel
                    .request(method, path, body, StatusCode::FORBIDDEN)
                    .await;
            }
            assert_eq!(panel.list("").await, json!([]));
        }
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_log")
            .fetch_one(&db)
            .await
            .unwrap();
        assert_eq!(count, 0);
    }

    #[tokio::test]
    async fn policy_item_toggle_and_delete_preserve_service_identity_and_audit() {
        let db = crate::mfa_tests::memory_db().await;
        host(&db).await;
        sqlx::query("INSERT INTO vms(host_id,vmid,name) VALUES(1,200,'web')")
            .execute(&db)
            .await
            .unwrap();
        let panel = Panel::new(&db, Role::SuperAdmin).await;
        let created = panel
            .request(Method::PUT, "/item", item(), StatusCode::OK)
            .await;
        let id = created["id"].as_i64().unwrap();
        assert_eq!(created["vmid"], "200");
        assert_eq!(created["origin"], "domestic");
        assert_eq!(created["host_name"], "LAX1-SRV23");
        assert_eq!(created["vm_name"], "web");
        let mut body = item();
        body["vmid"] = json!("200");
        body["initial_mbps"] = json!(750);
        let updated = panel
            .request(Method::PUT, "/item", body, StatusCode::OK)
            .await;
        assert_eq!(updated["id"], id);
        assert_eq!(updated["initial_mbps"], 750);
        assert_eq!(panel.list("").await, json!([updated]));
        let services = panel.services().await;
        assert_eq!(services[0]["service_id"], id);
        assert_eq!(services[0]["ports"][0]["initial_mbps"], 750);
        assert_eq!(services[0]["ports"][1]["initial_mbps"], 200);
        assert_eq!(services[0]["cpu"]["cores"], 4.0);
        assert_eq!(services[0]["disk"]["iops_wr"], 1000.0);
        let toggle = format!("/{id}/enabled");
        let mut disabled = panel
            .request(
                Method::PUT,
                &toggle,
                json!({"enabled":false}),
                StatusCode::OK,
            )
            .await;
        assert_eq!(disabled["enabled"], false);
        disabled["enabled"] = json!(true);
        assert_eq!(disabled, updated);
        assert_eq!(panel.services().await, json!([]));
        let restored = panel
            .request(
                Method::PUT,
                &toggle,
                json!({"enabled":true}),
                StatusCode::OK,
            )
            .await;
        assert_eq!(restored, updated);
        assert_eq!(panel.services().await, services);
        let path = format!("/{id}");
        let deleted = panel
            .request(Method::DELETE, &path, Value::Null, StatusCode::OK)
            .await;
        assert_eq!(
            deleted,
            json!({"id":id,"host_id":1,"vmid":"200","origin":"domestic"})
        );
        assert_eq!(panel.list("").await, json!([]));
        panel
            .request(Method::DELETE, &path, Value::Null, StatusCode::NOT_FOUND)
            .await;
        panel
            .request(
                Method::PUT,
                &toggle,
                json!({"enabled":true}),
                StatusCode::NOT_FOUND,
            )
            .await;
        let actions: Vec<String> = sqlx::query_scalar(
            "SELECT action FROM audit_log WHERE actor='super_admin' AND target_type='host' AND target_id='1' ORDER BY id",
        ).fetch_all(&db).await.unwrap();
        assert_eq!(
            actions,
            [
                "qos.policy.upsert",
                "qos.policy.upsert",
                "qos.policy.whitelist",
                "qos.policy.enable",
                "qos.policy.delete"
            ]
        );
    }

    #[tokio::test]
    async fn whitelist_canonicalizes_all_origins_preserves_quotas_and_adds_placeholders() {
        let db = crate::mfa_tests::memory_db().await;
        host(&db).await;
        host_at(&db, 2, "node2", "10.0.0.2").await;
        sqlx::raw_sql(
            "INSERT INTO qos_policies(id,host_id,vmid,vm_uuid,origin,initial_mbps,net2_mbps,
                cpu_cores,mbps_rd,mbps_wr,iops_rd,iops_wr,enabled) VALUES
             (31,1,'0200','uuid1','domestic',1000,200,4,100,80,2000,1000,1),
             (32,1,'200','uuid2','international',500,NULL,2,50,40,900,800,1),
             (33,2,'200',NULL,'domestic',300,NULL,NULL,NULL,NULL,NULL,NULL,1);",
        )
        .execute(&db)
        .await
        .unwrap();
        let panel = Panel::new(&db, Role::SuperAdmin).await;
        let mut before = panel.list("").await;
        let result = panel
            .request(
                Method::POST,
                "/whitelist",
                json!({"host_id":1,"vmids":["0200","200","00301","301"]}),
                StatusCode::OK,
            )
            .await;
        assert_eq!(
            result,
            json!({"host_id":1,"updated":2,"inserted":1,"vmids":["200","301"]})
        );
        let after = panel.list("").await;
        before[0]["vmid"] = json!("200");
        for idx in [0, 1] {
            before[idx]["enabled"] = json!(false);
            assert_eq!(after[idx], before[idx]);
        }
        assert_eq!(after[2]["vmid"], "301");
        assert_eq!(after[2]["origin"], "domestic");
        assert_eq!(after[2]["initial_mbps"], 0);
        assert_eq!(after[2]["enabled"], false);
        assert_eq!(after[3], before[2]);
        let detail: String = sqlx::query_scalar(
            "SELECT detail FROM audit_log WHERE action='qos.policy.whitelist_add'
             AND actor='super_admin' AND target_type='host' AND target_id='1'",
        )
        .fetch_one(&db)
        .await
        .unwrap();
        let detail: Value = serde_json::from_str(&detail).unwrap();
        assert_eq!(detail["vmids_count"], 2);
        assert_eq!(detail["vmids_sample"], json!(["200", "301"]));
    }

    #[tokio::test]
    async fn whitelist_with_origin_does_not_exempt_the_other_line() {
        let db = crate::mfa_tests::memory_db().await;
        host(&db).await;
        let panel = Panel::new(&db, Role::SuperAdmin).await;
        let domestic = panel
            .request(Method::PUT, "/item", item(), StatusCode::OK)
            .await;
        let body = json!({"host_id":1,"vmids":["200"],"origin":"international"});
        let first = panel
            .request(Method::POST, "/whitelist", body.clone(), StatusCode::OK)
            .await;
        assert_eq!(first["inserted"], 1);
        let second = panel
            .request(Method::POST, "/whitelist", body, StatusCode::OK)
            .await;
        assert_eq!(second["inserted"], 0);
        assert_eq!(second["updated"], 1);
        assert_eq!(panel.list("?enabled=true").await, json!([domestic]));
        let exempt = panel.list("?enabled=false").await;
        assert_eq!(exempt.as_array().unwrap().len(), 1);
        assert_eq!(exempt[0]["origin"], "international");
        assert_eq!(exempt[0]["initial_mbps"], 0);
    }

    #[tokio::test]
    async fn invalid_policy_requests_and_missing_hosts_leave_no_changes() {
        let db = crate::mfa_tests::memory_db().await;
        host(&db).await;
        let panel = Panel::new(&db, Role::SuperAdmin).await;
        for (field, value) in [
            ("vmid", json!("0")),
            ("vmid", json!("+200")),
            ("vmid", json!("1000000000")),
            ("initial_mbps", json!(-1)),
            ("cpu_cores", json!(1.5)),
            ("mbps_rd", Value::Null),
            ("origin", json!("international")),
            ("origin", json!("other")),
            ("extra", json!(true)),
            ("host_id", Value::Null),
        ] {
            let mut invalid = item();
            invalid[field] = value;
            panel
                .request(Method::PUT, "/item", invalid, StatusCode::BAD_REQUEST)
                .await;
        }
        panel
            .request(
                Method::PUT,
                "/item",
                json!({"vmid":"200","initial_mbps":20,"enabled":true}),
                StatusCode::BAD_REQUEST,
            )
            .await;
        panel
            .request(
                Method::PUT,
                "/1/enabled",
                json!({"enabled":true,"extra":1}),
                StatusCode::BAD_REQUEST,
            )
            .await;
        for vmids in [
            json!([]),
            json!(vec!["1"; 201]),
            json!(["200", "0"]),
            json!(["-1"]),
            json!(["1.5"]),
            json!([" 2"]),
            json!(["+3"]),
            json!(["1000000000"]),
            json!([1]),
        ] {
            panel
                .request(
                    Method::POST,
                    "/whitelist",
                    json!({"host_id":1,"vmids":vmids}),
                    StatusCode::BAD_REQUEST,
                )
                .await;
        }
        for body in [
            json!({"host_id":1,"vmids":["200"],"origin":"other"}),
            json!({"host_id":1,"vmids":["200"],"unexpected":1}),
        ] {
            panel
                .request(Method::POST, "/whitelist", body, StatusCode::BAD_REQUEST)
                .await;
        }
        let mut missing = item();
        missing["host_id"] = json!(999);
        panel
            .request(Method::PUT, "/item", missing, StatusCode::NOT_FOUND)
            .await;
        panel
            .request(
                Method::POST,
                "/whitelist",
                json!({"host_id":999,"vmids":["200"]}),
                StatusCode::NOT_FOUND,
            )
            .await;
        assert_eq!(panel.list("").await, json!([]));
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_log")
            .fetch_one(&db)
            .await
            .unwrap();
        assert_eq!(count, 0);
    }

    #[tokio::test]
    async fn legacy_policy_aliases_block_whole_whitelist_and_ambiguous_upsert() {
        let db = crate::mfa_tests::memory_db().await;
        host(&db).await;
        sqlx::query(
            "INSERT INTO qos_policies(host_id,vmid,origin,initial_mbps) VALUES
            (1,'200','domestic',300),(1,'00200','domestic',100)",
        )
        .execute(&db)
        .await
        .unwrap();
        let panel = Panel::new(&db, Role::SuperAdmin).await;
        let before = panel.list("").await;
        panel
            .request(
                Method::POST,
                "/whitelist",
                json!({"host_id":1,"vmids":["301","200"]}),
                StatusCode::BAD_REQUEST,
            )
            .await;
        panel
            .request(Method::PUT, "/item", item(), StatusCode::BAD_REQUEST)
            .await;
        assert_eq!(panel.list("").await, before);
    }

    #[tokio::test]
    async fn policy_writes_and_import_roll_back_if_strict_audit_fails() {
        let db = crate::mfa_tests::memory_db().await;
        host(&db).await;
        sqlx::raw_sql(
            "INSERT INTO qos_policies(id,host_id,vmid,origin,initial_mbps)
             VALUES(1,1,'200','domestic',500);
             CREATE TRIGGER fail_policy_audit BEFORE INSERT ON audit_log
             BEGIN SELECT RAISE(ABORT,'audit failed'); END;",
        )
        .execute(&db)
        .await
        .unwrap();
        let panel = Panel::new(&db, Role::SuperAdmin).await;
        let before = panel.list("").await;
        for (method, path, body) in [
            (Method::PUT, "/item", item()),
            (Method::PUT, "/1/enabled", json!({"enabled":false})),
            (
                Method::POST,
                "/whitelist",
                json!({"host_id":1,"vmids":["301","200"]}),
            ),
            (Method::DELETE, "/1", Value::Null),
            (Method::POST, "/import", json!({"host_id":1,"policies":[]})),
        ] {
            panel
                .request(method, path, body, StatusCode::INTERNAL_SERVER_ERROR)
                .await;
            assert_eq!(panel.list("").await, before, "{path}");
        }
    }

    #[tokio::test]
    async fn builtin_inventory_includes_allocations_and_omits_disabled() {
        let db = crate::mfa_tests::memory_db().await;
        let state = state(&db);
        host(&db).await;
        let mut exempt = input("248");
        exempt.enabled = false;
        let _ = import(
            State(state.clone()),
            CookieJar::new(),
            Json(ImportRequest {
                host_id: 1,
                policies: vec![input("200"), exempt],
            }),
        )
        .await
        .unwrap();

        let mut headers = HeaderMap::new();
        headers.insert(AUTHORIZATION, HeaderValue::from_static("Bearer secret"));
        let response = inventory(
            State(state),
            headers,
            Query(InventoryQuery {
                node_ip: "64.178.127.254".into(),
            }),
        )
        .await
        .unwrap()
        .0;
        assert_eq!(response["schema_version"], 2);
        assert_eq!(response["node_ip"], "64.178.127.254");
        let services = response["sources"]["domestic"]["services"]
            .as_array()
            .unwrap();
        assert_eq!(services.len(), 1);
        assert_eq!(services[0]["vmid"], 200);
        assert_eq!(services[0]["cpu"]["cores"], 4.0);
        assert_eq!(services[0]["disk"]["mbps_rd"], 100.0);
        assert_eq!(services[0]["disk"]["mbps_wr"], 80.0);
        assert_eq!(services[0]["disk"]["iops_rd"], 2000.0);
        assert_eq!(services[0]["disk"]["iops_wr"], 1000.0);
        assert_eq!(services[0]["ports"][0]["initial_mbps"], 1000);
        assert!(response["sources"]["international"]["services"]
            .as_array()
            .unwrap()
            .is_empty());
    }

    #[tokio::test]
    async fn import_rejects_incomplete_disk_without_replacing() {
        let db = crate::mfa_tests::memory_db().await;
        let state = state(&db);
        host(&db).await;
        sqlx::query("INSERT INTO qos_policies(host_id,vmid,origin,initial_mbps,enabled) VALUES(1,'900','domestic',100,1)")
            .execute(&db).await.unwrap();
        let mut invalid = input("200");
        invalid.iops_wr = None;
        let result = import(
            State(state),
            CookieJar::new(),
            Json(ImportRequest {
                host_id: 1,
                policies: vec![invalid],
            }),
        )
        .await;
        assert!(result.is_err());
        assert_eq!(
            sqlx::query_scalar::<_, i64>(
                "SELECT count(*) FROM qos_policies WHERE host_id=1 AND vmid='900'"
            )
            .fetch_one(&db)
            .await
            .unwrap(),
            1
        );
        assert_eq!(
            sqlx::query_scalar::<_, i64>(
                "SELECT count(*) FROM qos_policies WHERE host_id=1 AND vmid='200'"
            )
            .fetch_one(&db)
            .await
            .unwrap(),
            0
        );
    }

    #[tokio::test]
    async fn import_preserves_service_identity() {
        let db = crate::mfa_tests::memory_db().await;
        let state = state(&db);
        host(&db).await;
        let _ = import(
            State(state.clone()),
            CookieJar::new(),
            Json(ImportRequest {
                host_id: 1,
                policies: vec![input("200")],
            }),
        )
        .await
        .unwrap();
        let id = sqlx::query_scalar::<_, i64>(
            "SELECT id FROM qos_policies WHERE host_id=1 AND vmid='200'",
        )
        .fetch_one(&db)
        .await
        .unwrap();
        let mut changed = input("200");
        changed.initial_mbps = 500;
        let _ = import(
            State(state),
            CookieJar::new(),
            Json(ImportRequest {
                host_id: 1,
                policies: vec![changed],
            }),
        )
        .await
        .unwrap();
        let (actual_id, mbps) = sqlx::query_as::<_, (i64, i64)>(
            "SELECT id,initial_mbps FROM qos_policies WHERE host_id=1 AND vmid='200'",
        )
        .fetch_one(&db)
        .await
        .unwrap();
        assert_eq!(actual_id, id);
        assert_eq!(mbps, 500);
    }

    #[tokio::test]
    async fn inventory_rejects_invalid_bearer() {
        let db = crate::mfa_tests::memory_db().await;
        let state = state(&db);
        host(&db).await;
        let mut headers = HeaderMap::new();
        headers.insert(AUTHORIZATION, HeaderValue::from_static("Bearer wrong"));
        let error = inventory(
            State(state),
            headers,
            Query(InventoryQuery {
                node_ip: "64.178.127.254".into(),
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(error.into_response().status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn inventory_accepts_hostname_and_ipv6() {
        for address in ["lax1.example", "2001:db8::10"] {
            let db = crate::mfa_tests::memory_db().await;
            let state = state(&db);
            host_at(&db, 1, "LAX1-SRV23", address).await;
            let _ = import(
                State(state.clone()),
                CookieJar::new(),
                Json(ImportRequest {
                    host_id: 1,
                    policies: vec![input("200")],
                }),
            )
            .await
            .unwrap();
            let mut headers = HeaderMap::new();
            headers.insert(AUTHORIZATION, HeaderValue::from_static("Bearer secret"));
            let response = inventory(
                State(state),
                headers,
                Query(InventoryQuery {
                    node_ip: address.into(),
                }),
            )
            .await
            .unwrap()
            .0;
            assert_eq!(response["node_ip"], address);
            assert_eq!(response["sources"]["domestic"]["services"][0]["vmid"], 200);
        }
    }

    #[tokio::test]
    async fn inventory_rejects_duplicate_host_addresses() {
        let db = crate::mfa_tests::memory_db().await;
        let state = state(&db);
        host(&db).await;
        host_at(&db, 2, "LAX1-ALT", "64.178.127.254").await;
        let mut headers = HeaderMap::new();
        headers.insert(AUTHORIZATION, HeaderValue::from_static("Bearer secret"));
        let error = inventory(
            State(state),
            headers,
            Query(InventoryQuery {
                node_ip: "64.178.127.254".into(),
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(error.into_response().status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn inventory_token_length_boundaries() {
        for (length, accepted) in [(256, true), (257, true), (4096, true), (4097, false)] {
            let db = crate::mfa_tests::memory_db().await;
            let state = state(&db);
            host(&db).await;
            let token = "x".repeat(length);
            let stored = json!({
                "endpoint": "http://127.0.0.1:3210/api/v1/native-qos/inventory",
                "bearer_token_encrypted": crypto::encrypt(&token, &[0; 32]),
            });
            sqlx::query("UPDATE settings SET value=? WHERE key='native_qos_policy'")
                .bind(stored.to_string())
                .execute(&db)
                .await
                .unwrap();
            let mut headers = HeaderMap::new();
            headers.insert(
                AUTHORIZATION,
                HeaderValue::from_str(&format!("Bearer {token}")).unwrap(),
            );
            let result = inventory(
                State(state),
                headers,
                Query(InventoryQuery {
                    node_ip: "64.178.127.254".into(),
                }),
            )
            .await;
            assert_eq!(result.is_ok(), accepted, "token length {length}");
        }
    }

    #[tokio::test]
    async fn import_preserves_zero_padded_service_identity() {
        let db = crate::mfa_tests::memory_db().await;
        let state = state(&db);
        host(&db).await;
        sqlx::query("INSERT INTO qos_policies(id,host_id,vmid,origin,initial_mbps,enabled) VALUES(42,1,'0200','domestic',100,1)")
            .execute(&db).await.unwrap();
        let _ = import(
            State(state.clone()),
            CookieJar::new(),
            Json(ImportRequest {
                host_id: 1,
                policies: vec![input("200")],
            }),
        )
        .await
        .unwrap();
        let (id, vmid) = sqlx::query_as::<_, (i64, String)>(
            "SELECT id,vmid FROM qos_policies WHERE host_id=1 AND vmid='200'",
        )
        .fetch_one(&db)
        .await
        .unwrap();
        assert_eq!(id, 42);
        assert_eq!(vmid, "200");
    }

    #[tokio::test]
    async fn import_rejects_duplicate_legacy_aliases() {
        let db = crate::mfa_tests::memory_db().await;
        let state = state(&db);
        host(&db).await;
        sqlx::query("INSERT INTO qos_policies(host_id,vmid,origin,initial_mbps,enabled) VALUES(1,'200','domestic',100,1),(1,'0200','domestic',200,1)")
            .execute(&db).await.unwrap();
        let result = import(
            State(state),
            CookieJar::new(),
            Json(ImportRequest {
                host_id: 1,
                policies: vec![input("200")],
            }),
        )
        .await;
        assert!(result.is_err());
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM qos_policies WHERE host_id=1")
                .fetch_one(&db)
                .await
                .unwrap(),
            2
        );
    }

    #[test]
    fn import_rejects_unknown_fields() {
        let error = serde_json::from_value::<ImportRequest>(json!({
            "host_id": 1,
            "policies": [{"vmid": "200", "initial_mbps": 100, "enabled": true, "cpu_core": 4}]
        }))
        .unwrap_err();
        assert!(error.to_string().contains("unknown field"));
    }

    #[tokio::test]
    async fn empty_import_clears_inventory() {
        let db = crate::mfa_tests::memory_db().await;
        let state = state(&db);
        host(&db).await;
        let _ = import(
            State(state.clone()),
            CookieJar::new(),
            Json(ImportRequest {
                host_id: 1,
                policies: vec![input("200")],
            }),
        )
        .await
        .unwrap();
        let _ = import(
            State(state),
            CookieJar::new(),
            Json(ImportRequest {
                host_id: 1,
                policies: vec![],
            }),
        )
        .await
        .unwrap();
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM qos_policies WHERE host_id=1")
                .fetch_one(&db)
                .await
                .unwrap(),
            0
        );
    }

    #[tokio::test]
    async fn inventory_rejects_non_graphic_tokens() {
        for token in ["has space", "has\ttab"] {
            let db = crate::mfa_tests::memory_db().await;
            let state = state(&db);
            host(&db).await;
            let stored = json!({
                "endpoint": "http://127.0.0.1:3210/api/v1/native-qos/inventory",
                "bearer_token_encrypted": crypto::encrypt(token, &[0; 32]),
            });
            sqlx::query("UPDATE settings SET value=? WHERE key='native_qos_policy'")
                .bind(stored.to_string())
                .execute(&db)
                .await
                .unwrap();
            let mut headers = HeaderMap::new();
            headers.insert(
                AUTHORIZATION,
                HeaderValue::from_str(&format!("Bearer {token}")).unwrap(),
            );
            let result = inventory(
                State(state),
                headers,
                Query(InventoryQuery {
                    node_ip: "64.178.127.254".into(),
                }),
            )
            .await;
            assert!(result.is_err(), "token {token:?}");
        }
        let db = crate::mfa_tests::memory_db().await;
        let state = state(&db);
        host(&db).await;
        let mut headers = HeaderMap::new();
        headers.insert(AUTHORIZATION, HeaderValue::from_str("Bearer é").unwrap());
        let result = inventory(
            State(state),
            headers,
            Query(InventoryQuery {
                node_ip: "64.178.127.254".into(),
            }),
        )
        .await;
        assert!(result.is_err());
    }

    #[test]
    fn inventory_response_is_no_store() {
        let response = InventoryResponse(json!({})).into_response();
        assert_eq!(response.headers().get(CACHE_CONTROL).unwrap(), "no-store");
    }

    #[test]
    fn policy_import_requires_super_admin() {
        assert_eq!(
            required_role(&Method::POST, "/qos/policies/import"),
            Role::SuperAdmin
        );
    }
}
