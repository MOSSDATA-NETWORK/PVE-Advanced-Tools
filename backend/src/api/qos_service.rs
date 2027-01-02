use crate::qos_policy::{Policy, ResourceSwitches, Rule};
use crate::{audit, crypto, AppState};
use axum::{
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use axum_extra::extract::cookie::CookieJar;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::{Row, SqliteConnection};
use std::sync::Arc;

const POLICY_KEY: &str = "native_qos_policy";
type Data = Result<QosReply, Error>;
pub struct QosReply(Value);
impl std::fmt::Debug for QosReply {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("QosReply(..)")
    }
}
impl IntoResponse for QosReply {
    fn into_response(self) -> Response {
        (
            [(axum::http::header::CACHE_CONTROL, "no-store")],
            Json(self.0),
        )
            .into_response()
    }
}
#[derive(Debug)]
pub struct Error(pub(crate) StatusCode, pub(crate) &'static str);
impl IntoResponse for Error {
    fn into_response(self) -> Response {
        (self.0, Json(json!({"ok":false,"error":self.1}))).into_response()
    }
}
impl From<sqlx::Error> for Error {
    fn from(e: sqlx::Error) -> Self {
        tracing::error!("QoS database: {e}");
        Self(StatusCode::INTERNAL_SERVER_ERROR, "无法访问 QoS 数据")
    }
}
fn bad(message: &'static str) -> Error {
    Error(StatusCode::BAD_REQUEST, message)
}
fn ok(data: Value) -> Data {
    Ok(QosReply(json!({"ok":true,"data":data})))
}
fn unauthorized() -> Error {
    Error(StatusCode::UNAUTHORIZED, "节点凭据无效或主机未确认")
}
fn resource_switches(row: &sqlx::sqlite::SqliteRow) -> ResourceSwitches {
    ResourceSwitches {
        net: row.get("resource_net"),
        cpu: row.get("resource_cpu"),
        disk: row.get("resource_disk"),
    }
}
pub async fn not_found() -> Error {
    Error(StatusCode::NOT_FOUND, "QoS 接口不存在")
}
pub(crate) fn token(headers: &HeaderMap) -> Result<String, Error> {
    headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .filter(|v| !v.is_empty() && v.len() <= 256)
        .map(crypto::sha256_hex)
        .ok_or_else(unauthorized)
}

// One record keeps a credential with its URL, including when an older panel replaces the rule.
#[derive(Default, Deserialize, Serialize)]
struct StoredPolicy {
    #[serde(flatten)]
    policy: Policy,
    #[serde(skip_serializing_if = "Option::is_none")]
    bearer_token_encrypted: Option<String>,
}

async fn global_value(conn: &mut SqliteConnection) -> Result<Option<String>, sqlx::Error> {
    sqlx::query_scalar("SELECT value FROM settings WHERE key=?")
        .bind(POLICY_KEY)
        .fetch_optional(conn)
        .await
}

fn decode_policy(value: Option<String>) -> Result<StoredPolicy, Error> {
    match value {
        None => Ok(StoredPolicy::default()),
        Some(v) => {
            let p: StoredPolicy = serde_json::from_str(&v)
                .map_err(|_| Error(StatusCode::INTERNAL_SERVER_ERROR, "规则不可读取"))?;
            p.policy
                .validate()
                .map_err(|_| Error(StatusCode::INTERNAL_SERVER_ERROR, "已保存的规则无效"))?;
            Ok(p)
        }
    }
}

/// Both layers are read in one SQLite snapshot, including the panel-wide VM list URL.
async fn effective_policy(
    conn: &mut SqliteConnection,
    host_id: i64,
) -> Result<(StoredPolicy, bool), Error> {
    let (global, custom): (Option<String>, Option<String>) = sqlx::query_as(
        "SELECT (SELECT value FROM settings WHERE key=?), n.rule_json
         FROM hosts h LEFT JOIN native_qos_nodes n ON n.host_id=h.id WHERE h.id=?",
    )
    .bind(POLICY_KEY)
    .bind(host_id)
    .fetch_optional(conn)
    .await?
    .ok_or(Error(StatusCode::NOT_FOUND, "主机不存在"))?;
    let mut stored = decode_policy(global)?;
    if let Some(value) = custom {
        stored.policy.rule = serde_json::from_str(&value)
            .map_err(|_| Error(StatusCode::INTERNAL_SERVER_ERROR, "机器规则不可读取"))?;
        stored
            .policy
            .rule
            .validate()
            .map_err(|_| Error(StatusCode::INTERNAL_SERVER_ERROR, "已保存的机器规则无效"))?;
        return Ok((stored, true));
    }
    Ok((stored, false))
}

fn rule_reply(host_id: i64, (stored, custom): (StoredPolicy, bool)) -> Data {
    ok(
        json!({"host_id":host_id, "source": if custom {"node"} else {"global"}, "rule":stored.policy.rule}),
    )
}

// Persisted rules may omit fields introduced later. A replacement from the editor must be complete.
fn replacement(value: Value) -> Result<Rule, Error> {
    let template = json!(Rule::default());
    let fields = template.as_object().expect("rule serializes as an object");
    let input = value
        .as_object()
        .ok_or_else(|| bad("请提交完整的资源规则"))?;
    if ["initial_mbps", "net2_mbps", "cores", "disk"]
        .iter()
        .any(|key| input.contains_key(*key))
    {
        return Err(bad(
            "每台 VM 的资源额度由清单网站提供。请刷新面板后保存阈值和档位。",
        ));
    }
    if input.len() != fields.len() || fields.keys().any(|key| !input.contains_key(key)) {
        return Err(bad(
            "请按规则格式提交全部字段，监控 VM 列表地址仅在全局设置中配置",
        ));
    }
    let sustained = value["sustained_percent"].as_object();
    if !sustained.is_some_and(|s| {
        s.len() == 3
            && ["network", "cpu", "disk"]
                .iter()
                .all(|key| s.contains_key(*key))
    }) {
        return Err(bad("请提供网络、CPU 和磁盘的持续使用阈值"));
    }
    let rule: Rule = serde_json::from_value(value).map_err(|_| bad("资源规则字段格式错误"))?;
    rule.validate().map_err(bad)?;
    Ok(rule)
}

pub async fn node_rule(State(s): State<Arc<AppState>>, Path(id): Path<i64>) -> Data {
    rule_reply(id, effective_policy(&mut *s.db.acquire().await?, id).await?)
}

pub async fn save_node_rule(
    State(s): State<Arc<AppState>>,
    Path(id): Path<i64>,
    jar: CookieJar,
    Json(value): Json<Value>,
) -> Data {
    update_node_rule(&s, id, &jar, Some(replacement(value)?)).await
}

pub async fn inherit_rule(
    State(s): State<Arc<AppState>>,
    Path(id): Path<i64>,
    jar: CookieJar,
) -> Data {
    update_node_rule(&s, id, &jar, None).await
}

async fn update_node_rule(s: &AppState, id: i64, jar: &CookieJar, custom: Option<Rule>) -> Data {
    let actor = audit::actor_from_cookie(&s.db, jar).await;
    let mut tx = s.db.begin_with("BEGIN IMMEDIATE").await?;
    let updated = sqlx::query(
        "UPDATE native_qos_nodes SET rule_json=? WHERE host_id=? AND installed_at IS NOT NULL",
    )
    .bind(custom.as_ref().map(|rule| json!(rule).to_string()))
    .bind(id)
    .execute(&mut *tx)
    .await?;
    if updated.rows_affected() != 1 {
        return Err(Error(StatusCode::CONFLICT, "请先在所选主机上安装 QoS"));
    }
    let action = if custom.is_some() {
        "qos.rule.save"
    } else {
        "qos.rule.inherit"
    };
    sqlx::query("INSERT INTO audit_log(actor,action,target_type,target_id) VALUES (?,?,'host',?)")
        .bind(actor)
        .bind(action)
        .bind(id)
        .execute(&mut *tx)
        .await?;
    let effective = effective_policy(&mut tx, id).await?;
    tx.commit().await?;
    rule_reply(id, effective)
}

pub async fn settings(State(s): State<Arc<AppState>>) -> Data {
    let stored = decode_policy(global_value(&mut *s.db.acquire().await?).await?)?;
    settings_reply(&stored)
}

fn settings_reply(stored: &StoredPolicy) -> Data {
    let mut data = json!(stored.policy);
    data["bearer_token_set"] = json!(stored.bearer_token_encrypted.is_some());
    ok(data)
}

pub async fn save_settings(
    State(s): State<Arc<AppState>>,
    jar: CookieJar,
    Json(mut value): Json<Value>,
) -> Data {
    let object = value
        .as_object_mut()
        .ok_or_else(|| bad("请提交完整的全局设置"))?;
    let endpoint = object
        .remove("endpoint")
        .and_then(|v| v.as_str().map(|url| url.trim().to_owned()))
        .ok_or_else(|| bad("请提供监控 VM 列表地址，可留空"))?;
    object.remove("bearer_token_set"); // A read-back flag, never a credential update.
    let bearer = match object.remove("bearer_token") {
        None => None,
        Some(Value::String(t)) if t.len() <= 4096 && t.bytes().all(|b| b.is_ascii_graphic()) => {
            Some(t)
        }
        _ => {
            return Err(bad(
                "Bearer 令牌须为不含空白的可见 ASCII 字符，最长 4096 字节",
            ))
        }
    };
    let policy = Policy {
        endpoint,
        rule: replacement(value)?,
    };
    policy.validate().map_err(bad)?;
    let actor = audit::actor_from_cookie(&s.db, &jar).await;
    let mut tx = s.db.begin_with("BEGIN IMMEDIATE").await?;
    if retired_list(&mut tx, &policy.endpoint).await? {
        return Err(bad("请填写外部网站的 VM 列表地址，或留空"));
    }
    let bearer_token_encrypted = match bearer.as_deref() {
        Some("") => None,
        Some(token) => Some(crypto::encrypt(token, &s.master_key)),
        None => global_value(&mut tx)
            .await?
            .and_then(|raw| serde_json::from_str::<StoredPolicy>(&raw).ok())
            .filter(|old| old.policy.endpoint.is_empty() || old.policy.endpoint == policy.endpoint)
            .and_then(|old| old.bearer_token_encrypted),
    };
    let stored = StoredPolicy {
        policy,
        bearer_token_encrypted,
    };
    sqlx::query("INSERT INTO settings (key,value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=CURRENT_TIMESTAMP")
        .bind(POLICY_KEY).bind(json!(stored).to_string()).execute(&mut *tx).await?;
    sqlx::query("INSERT INTO audit_log(actor,action) VALUES (?,'qos.policy.save')")
        .bind(actor)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    settings_reply(&stored)
}

async fn retired_list(conn: &mut SqliteConnection, endpoint: &str) -> Result<bool, sqlx::Error> {
    if !endpoint.ends_with("/api/v1/native-qos/snapshot") {
        return Ok(false);
    }
    sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM qos_installations WHERE rtrim(panel_url,'/') || '/api/v1/native-qos/snapshot' = ?)")
        .bind(endpoint).fetch_one(conn).await
}

pub async fn set_resource(
    State(s): State<Arc<AppState>>,
    Path((id, resource)): Path<(i64, String)>,
    jar: CookieJar,
    Json(request): Json<Enabled>,
) -> Data {
    let column = match resource.as_str() {
        "net" => "resource_net",
        "cpu" => "resource_cpu",
        "disk" => "resource_disk",
        _ => return Err(bad("未知的 QoS 资源类型")),
    };
    let actor = audit::actor_from_cookie(&s.db, &jar).await;
    let mut tx = s.db.begin_with("BEGIN IMMEDIATE").await?;
    let sql = format!(
        "UPDATE native_qos_nodes SET {column}=? WHERE host_id=? AND installed_at IS NOT NULL
         RETURNING resource_net,resource_cpu,resource_disk"
    );
    let row = sqlx::query(&sql)
        .bind(request.enabled)
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(Error(StatusCode::CONFLICT, "请先在所选主机上安装 QoS"))?;
    sqlx::query("INSERT INTO audit_log(actor,action,target_type,target_id,detail) VALUES (?,'qos.resource.set','host',?,?)")
        .bind(actor).bind(id).bind(json!({"resource":resource,"enabled":request.enabled}).to_string()).execute(&mut *tx).await?;
    tx.commit().await?;
    ok(json!({"resources":resource_switches(&row)}))
}

pub async fn nodes(State(s): State<Arc<AppState>>) -> Data {
    let rows = sqlx::query("SELECT h.id,h.name,h.host,COALESCE(h.host_key_status='confirmed',0) AS confirmed,COALESCE(n.token_hash NOT LIKE 'uninstalled:%',0) AS paired,
        COALESCE(n.enabled,0) AS enabled,n.installed_at IS NOT NULL AS managed, n.rule_json IS NOT NULL AS custom_rule,n.legacy_running,COALESCE(n.ready,0) AS ready,n.last_seen,
        (COALESCE(h.ssh_key_encrypted,'')<>'' OR COALESCE(h.password_encrypted,'')<>'') AS ssh_available,
        COALESCE(n.resource_net,1) AS resource_net,COALESCE(n.resource_cpu,1) AS resource_cpu,COALESCE(n.resource_disk,1) AS resource_disk,
        i.job_id,i.sent,i.panel_url,i.confirmed_at IS NOT NULL AS installed_confirmed,j.status AS install_status,j.error AS install_error,
        (SELECT name FROM job_steps WHERE job_id=i.job_id ORDER BY CASE status WHEN 'failed' THEN 0 WHEN 'interrupted' THEN 1
            WHEN 'running' THEN 2 WHEN 'pending' THEN 3 ELSE 4 END, CASE WHEN status='succeeded' THEN -seq ELSE seq END LIMIT 1) AS install_step,
        sj.id AS service_job,sj.kind AS service_kind,sj.status AS service_status,sj.error AS service_error,n.needs_service_update,
        (SELECT name FROM job_steps WHERE job_id=sj.id ORDER BY CASE status WHEN 'failed' THEN 0 WHEN 'interrupted' THEN 1
            WHEN 'running' THEN 2 WHEN 'pending' THEN 3 ELSE 4 END, CASE WHEN status='succeeded' THEN -seq ELSE seq END LIMIT 1) AS service_step
        FROM hosts h LEFT JOIN native_qos_nodes n ON n.host_id=h.id LEFT JOIN qos_installations i ON i.host_id=h.id
        LEFT JOIN jobs j ON j.id=i.job_id LEFT JOIN jobs sj ON sj.id=n.service_job_id AND sj.host_id=h.id ORDER BY h.sort_order,h.id").fetch_all(&s.db).await?;
    ok(Value::Array(rows.iter().map(|r|json!({
        "host_id":r.get::<i64,_>("id"),"name":r.get::<String,_>("name"),"host":r.get::<String,_>("host"),
        "confirmed":r.get::<bool,_>("confirmed"),"paired":r.get::<bool,_>("paired"),"enabled":r.get::<bool,_>("enabled"),
        "resources":resource_switches(r),"managed":r.get::<bool,_>("managed"),"rule_source":if r.get::<bool,_>("custom_rule") {"node"} else {"global"},"legacy_running":r.get::<Option<bool>,_>("legacy_running"),
        "ready":r.get::<bool,_>("ready"),"last_seen":r.get::<Option<i64>,_>("last_seen"),
        "ssh_available":r.get::<bool,_>("ssh_available"),
        "service_operation":r.get::<Option<String>,_>("service_kind").and_then(|kind| crate::qos_lifecycle::Action::from_kind(&kind)).map(|action| {
            let upgrade_required=r.get::<bool,_>("needs_service_update");
            let error=r.get::<Option<String>,_>("service_error").map(|text| {
                if text==crate::qos_lifecycle::UPGRADE_REASON && !upgrade_required {
                    "节点程序已更新，请重试本次服务操作".to_string()
                } else {text}
            });
            json!({"job_id":r.get::<i64,_>("service_job"),"action":action.name(),"status":r.get::<String,_>("service_status"),
                "step":r.get::<Option<String>,_>("service_step"),"upgrade_required":upgrade_required,"error":error})
        }),
        "installation":r.get::<Option<i64>,_>("job_id").map(|id| json!({"job_id":id,"status":r.get::<String,_>("install_status"),
            "sent":r.get::<bool,_>("sent"),"confirmed":r.get::<bool,_>("installed_confirmed"),
            "panel_url":r.get::<Option<String>,_>("panel_url"),
            "step":r.get::<Option<String>,_>("install_step"),"error":r.get::<Option<String>,_>("install_error")}))
    })).collect()))
}

#[derive(Deserialize)]
pub struct VmStatesQuery {
    host_id: Option<i64>,
    search: Option<String>,
    filter: Option<String>,
    sort: Option<String>,
    limit: Option<i64>,
    offset: Option<i64>,
}

#[derive(Default, Serialize)]
struct VmStatesSummary {
    total_vms: usize,
    throttled_vms: usize,
    deducted_vms: usize,
    stale_vms: usize,
    latest_reported_at: Option<i64>,
}

// Use the active VM index for the numeric join and require an exact text ID match.
const VM_STATES_SELECT: &str =
    "SELECT s.*, h.name AS host_name, v.name AS vm_name, CAST(s.vmid AS INTEGER) AS vmid_number
     FROM native_qos_vm_states s JOIN hosts h ON h.id = s.host_id
     LEFT JOIN vms v ON v.host_id = s.host_id AND v.vmid = CAST(s.vmid AS INTEGER)
        AND CAST(v.vmid AS TEXT) = s.vmid AND v.status = 'active'";

#[derive(Serialize)]
struct VmState {
    host_id: i64,
    host_name: String,
    vmid: String,
    #[serde(skip)]
    vmid_number: i64,
    vm_name: Option<String>,
    service_id: Option<i64>,
    origin: String,
    max_stage: i64,
    throttled: bool,
    min_points: f64,
    network: Value,
    cpu: Option<Value>,
    disk: Option<Value>,
    updated_at: i64,
    stale: bool,
}

impl VmState {
    fn from_row(row: &sqlx::sqlite::SqliteRow, now: i64) -> Self {
        let network: Value =
            serde_json::from_str(row.get("net_json")).unwrap_or_else(|_| json!({}));
        let cpu = row.get::<Option<i64>, _>("cpu_stage").map(|stage| {
            json!({
                "stage": stage,
                "points": row.get::<Option<f64>, _>("cpu_points"),
                "limit_cores": row.get::<Option<f64>, _>("cpu_limit_cores"),
                "base_cores": row.get::<Option<f64>, _>("cpu_base_cores"),
            })
        });
        let disk = row.get::<Option<i64>, _>("disk_stage").map(|stage| {
            let rates = |column: &str| {
                row.get::<Option<&str>, _>(column)
                    .and_then(|text| serde_json::from_str::<Value>(text).ok())
            };
            json!({
                "stage": stage,
                "points": row.get::<Option<f64>, _>("disk_points"),
                "limit": rates("disk_limit_json"),
                "base": rates("disk_base_json"),
            })
        });
        let min_points = network
            .as_object()
            .into_iter()
            .flat_map(|ports| ports.values())
            .chain(cpu.iter())
            .chain(disk.iter())
            .filter_map(|metric| metric.get("points")?.as_f64())
            .filter(|points| points.is_finite())
            .reduce(f64::min)
            .unwrap_or(100.0);
        let max_stage = row.get("max_stage");
        let updated_at = row.get("updated_at");
        Self {
            host_id: row.get("host_id"),
            host_name: row.get("host_name"),
            vmid: row.get("vmid"),
            vmid_number: row.get("vmid_number"),
            vm_name: row.get("vm_name"),
            service_id: row.get("service_id"),
            origin: row.get("origin"),
            max_stage,
            throttled: max_stage > 0,
            min_points,
            network,
            cpu,
            disk,
            updated_at,
            stale: now.saturating_sub(updated_at) > 180,
        }
    }

    fn deducted(&self) -> bool {
        self.throttled || self.min_points < 99.995
    }

    fn vmid_order(&self, other: &Self) -> std::cmp::Ordering {
        (self.host_id, self.vmid_number).cmp(&(other.host_id, other.vmid_number))
    }
}

pub async fn vm_states(State(s): State<Arc<AppState>>, Query(q): Query<VmStatesQuery>) -> Data {
    let filter: fn(&VmState) -> bool = match q.filter.as_deref().unwrap_or("all") {
        "all" => |_| true,
        "throttled" => |vm| vm.throttled,
        "deducted" => VmState::deducted,
        _ => return Err(bad("filter 仅支持 all、throttled 或 deducted")),
    };
    let sort: fn(&VmState, &VmState) -> std::cmp::Ordering =
        match q.sort.as_deref().unwrap_or("lowest_points") {
            "lowest_points" => |a, b| {
                b.max_stage
                    .cmp(&a.max_stage)
                    .then_with(|| a.min_points.total_cmp(&b.min_points))
                    .then_with(|| a.vmid_order(b))
            },
            "vmid" => VmState::vmid_order,
            "updated" => |a, b| {
                b.updated_at
                    .cmp(&a.updated_at)
                    .then_with(|| a.vmid_number.cmp(&b.vmid_number))
                    .then_with(|| a.host_id.cmp(&b.host_id))
            },
            _ => return Err(bad("sort 仅支持 lowest_points、vmid 或 updated")),
        };
    let search = q
        .search
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_lowercase);
    let limit = q.limit.unwrap_or(200).clamp(1, 2000);
    let offset = q.offset.unwrap_or(0).max(0);

    let mut query = sqlx::QueryBuilder::<sqlx::Sqlite>::new(VM_STATES_SELECT);
    if let Some(host_id) = q.host_id {
        query.push(" WHERE s.host_id = ").push_bind(host_id);
    }
    let rows = query.build().fetch_all(&s.db).await?;
    let now = chrono::Utc::now().timestamp();
    let mut summary = VmStatesSummary::default();
    let mut items = Vec::new();
    for row in rows {
        let vm = VmState::from_row(&row, now);
        summary.total_vms += 1;
        summary.latest_reported_at = summary.latest_reported_at.max(Some(vm.updated_at));
        if vm.stale {
            summary.stale_vms += 1;
        } else {
            summary.throttled_vms += usize::from(vm.throttled);
            summary.deducted_vms += usize::from(vm.deducted());
        }
        if filter(&vm)
            && search.as_ref().is_none_or(|term| {
                vm.vmid.contains(term)
                    || vm
                        .vm_name
                        .as_ref()
                        .is_some_and(|name| name.to_lowercase().contains(term))
            })
        {
            items.push(vm);
        }
    }
    if summary.total_vms == 0 {
        summary.latest_reported_at = sqlx::query_scalar(
            "SELECT MAX(reported_at) FROM native_qos_nodes WHERE ?1 IS NULL OR host_id = ?1",
        )
        .bind(q.host_id)
        .fetch_one(&s.db)
        .await?;
    }
    items.sort_by(sort);
    let total = items.len();
    let items: Vec<_> = items
        .into_iter()
        .skip(offset as usize)
        .take(limit as usize)
        .collect();
    ok(json!({
        "summary": summary, "items": items, "total": total, "limit": limit, "offset": offset,
    }))
}

pub async fn install(
    State(s): State<Arc<AppState>>,
    Path(id): Path<i64>,
    jar: CookieJar,
    Json(body): Json<crate::qos_install::InstallRequest>,
) -> Data {
    let actor = audit::actor_from_cookie(&s.db, &jar).await;
    let (job_id, reused) = crate::qos_install::enqueue(&s, id, &actor, body).await?;
    ok(json!({"job_id":job_id,"reused":reused}))
}

#[derive(Deserialize)]
pub struct Enabled {
    enabled: bool,
}

pub async fn set_enabled(
    State(s): State<Arc<AppState>>,
    Path(id): Path<i64>,
    jar: CookieJar,
    Json(body): Json<Enabled>,
) -> Data {
    use crate::qos_lifecycle::Action;
    service_operation(
        &s,
        id,
        &jar,
        if body.enabled {
            Action::Start
        } else {
            Action::Stop
        },
    )
    .await
}

pub async fn uninstall(
    State(s): State<Arc<AppState>>,
    Path(id): Path<i64>,
    jar: CookieJar,
) -> Data {
    service_operation(&s, id, &jar, crate::qos_lifecycle::Action::Uninstall).await
}

async fn service_operation(
    s: &Arc<AppState>,
    id: i64,
    jar: &CookieJar,
    action: crate::qos_lifecycle::Action,
) -> Data {
    let actor = audit::actor_from_cookie(&s.db, jar).await;
    let (job_id, reused) = crate::qos_lifecycle::enqueue(s, id, &actor, action).await?;
    ok(json!({"job_id":job_id, "reused":reused}))
}

#[derive(Deserialize)]
pub struct CheckIn {
    ready: bool,
    legacy_running: bool,
    #[serde(default)]
    resource_controls: bool,
}
pub async fn control(
    State(s): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<CheckIn>,
) -> Data {
    let hash = token(&headers)?;
    let mut tx = s.db.begin_with("BEGIN IMMEDIATE").await?;
    let row = sqlx::query(
        "UPDATE native_qos_nodes SET last_seen=unixepoch(),ready=?,legacy_running=? WHERE token_hash=?
         AND EXISTS(SELECT 1 FROM hosts WHERE id=host_id AND host_key_status='confirmed')
         RETURNING host_id,enabled AND (service_job_id IS NULL OR EXISTS
           (SELECT 1 FROM jobs WHERE id=service_job_id AND host_id=native_qos_nodes.host_id
            AND kind='qos.start_service' AND status='succeeded')) AS enabled,
           installed_at IS NOT NULL AS managed,resource_net,resource_cpu,resource_disk"
    ).bind(q.ready).bind(q.legacy_running).bind(&hash).fetch_optional(&mut *tx).await?.ok_or_else(unauthorized)?;
    let host_id: i64 = row.get("host_id");
    let enabled: bool = row.get("enabled");
    let managed: bool = row.get("managed");
    let resources = resource_switches(&row);
    sqlx::query("UPDATE qos_installations SET confirmed_at=unixepoch() WHERE host_id=? AND confirmed_at IS NULL
        AND job_id IN (SELECT id FROM jobs WHERE status='succeeded') AND pending_hash IS NULL")
        .bind(host_id).execute(&mut *tx).await?;
    let (stored, _) = effective_policy(&mut tx, host_id).await?;
    let mut settings = stored.policy;
    if retired_list(&mut tx, &settings.endpoint).await? {
        settings.endpoint.clear();
    }
    let mut data = json!({"host_id":host_id,"enabled":enabled,"managed":managed,"settings":settings,"resources":resources});
    if !q.resource_controls {
        // Older nodes honor a zero network override and separate CPU/disk gates.
        // Omitting the override lets them use each website port's own allocation.
        let reply = &mut data["settings"];
        if !resources.net {
            reply["initial_mbps"] = json!(0);
            reply["net2_mbps"] = json!(0);
        }
        reply["cpu_enabled"] = json!(resources.cpu);
        reply["disk_enabled"] = json!(resources.disk);
    }
    if enabled && managed && !q.legacy_running && !settings.endpoint.is_empty() {
        if let Some(encrypted) = stored.bearer_token_encrypted {
            let bearer = crypto::decrypt(&encrypted, &s.master_key)
                .map_err(|_| Error(StatusCode::INTERNAL_SERVER_ERROR, "清单令牌无法解密"))?;
            data["bearer_token"] = Value::String(bearer);
        }
    }
    tx.commit().await?;
    ok(data)
}

#[derive(Debug, Deserialize)]
pub struct TelemetryRequest {
    #[allow(dead_code)]
    pub reported_at: Option<i64>,
    #[serde(default)]
    pub vms: Vec<TelemetryVmPayload>,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct TelemetryNetPort {
    pub stage: u8,
    pub points: f64,
    pub limit_mbps: f64,
    pub base_mbps: f64,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct TelemetryCpu {
    pub stage: u8,
    pub points: f64,
    pub limit_cores: f64,
    pub base_cores: f64,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct TelemetryDiskRates {
    pub mbps_rd: f64,
    pub mbps_wr: f64,
    pub iops_rd: f64,
    pub iops_wr: f64,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct TelemetryDisk {
    pub stage: u8,
    pub points: f64,
    pub limit: TelemetryDiskRates,
    pub base: TelemetryDiskRates,
}

#[derive(Debug, Deserialize)]
pub struct TelemetryVmPayload {
    pub vmid: u32,
    pub service_id: Option<i64>,
    pub origin: String,
    #[serde(default)]
    pub network: std::collections::BTreeMap<String, TelemetryNetPort>,
    pub cpu: Option<TelemetryCpu>,
    pub disk: Option<TelemetryDisk>,
}

fn valid_non_neg_finite(v: f64) -> bool {
    v.is_finite() && v >= 0.0
}

fn validate_telemetry_vm(vm: &TelemetryVmPayload) -> Result<i64, Error> {
    if vm.vmid == 0 {
        return Err(bad("VMID 必须为正整数"));
    }
    if !matches!(vm.origin.as_str(), "domestic" | "international") {
        return Err(bad("origin 仅支持 domestic 或 international"));
    }
    if vm.network.len() > 16 {
        return Err(bad("单台 VM 网卡数量超出上限"));
    }
    let mut max_stage: i64 = 0;
    for (port_name, port) in &vm.network {
        if port_name.is_empty()
            || port_name.len() > 32
            || !port_name.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(bad("网卡名称无效"));
        }
        if port.stage > 3
            || !port.points.is_finite()
            || !valid_non_neg_finite(port.limit_mbps)
            || !valid_non_neg_finite(port.base_mbps)
        {
            return Err(bad("网络遥测数据格式无效"));
        }
        max_stage = max_stage.max(i64::from(port.stage));
    }
    if let Some(cpu) = &vm.cpu {
        if cpu.stage > 3
            || !cpu.points.is_finite()
            || !valid_non_neg_finite(cpu.limit_cores)
            || !valid_non_neg_finite(cpu.base_cores)
        {
            return Err(bad("CPU 遥测数据格式无效"));
        }
        max_stage = max_stage.max(i64::from(cpu.stage));
    }
    if let Some(disk) = &vm.disk {
        let rates = [
            disk.limit.mbps_rd,
            disk.limit.mbps_wr,
            disk.limit.iops_rd,
            disk.limit.iops_wr,
            disk.base.mbps_rd,
            disk.base.mbps_wr,
            disk.base.iops_rd,
            disk.base.iops_wr,
        ];
        if disk.stage > 3
            || !disk.points.is_finite()
            || !rates.iter().all(|&v| valid_non_neg_finite(v))
        {
            return Err(bad("磁盘遥测数据格式无效"));
        }
        max_stage = max_stage.max(i64::from(disk.stage));
    }
    Ok(max_stage)
}

/// POST /api/v1/native-qos/telemetry — 节点程序上报每台 VM 实时积分与限速档位
/// 认证先行：先校验节点令牌，防止未认证请求触发 JSON 反序列化与业务校验（请求体大小由 2MB DefaultBodyLimit 约束）
pub async fn telemetry(
    State(s): State<Arc<AppState>>,
    headers: HeaderMap,
    raw_body: axum::body::Bytes,
) -> Data {
    let hash = token(&headers)?;
    let host_id: i64 = sqlx::query_scalar(
        "SELECT n.host_id FROM native_qos_nodes n \
         JOIN hosts h ON h.id = n.host_id \
         WHERE n.token_hash = ? AND h.host_key_status = 'confirmed'",
    )
    .bind(&hash)
    .fetch_optional(&s.db)
    .await?
    .ok_or_else(unauthorized)?;

    let body: TelemetryRequest =
        serde_json::from_slice(&raw_body).map_err(|_| bad("遥测载荷 JSON 格式无效"))?;

    if body.vms.len() > 5000 {
        return Err(bad("单次最多上报 5000 台 VM 状态"));
    }

    let mut seen_vmids = std::collections::HashSet::with_capacity(body.vms.len());
    let mut validated: Vec<(&TelemetryVmPayload, i64)> = Vec::with_capacity(body.vms.len());
    for vm in &body.vms {
        let max_stage = validate_telemetry_vm(vm)?;
        if !seen_vmids.insert(vm.vmid.to_string()) {
            return Err(bad("同一批次中存在重复 VMID"));
        }
        validated.push((vm, max_stage));
    }

    let mut tx = s.db.begin_with("BEGIN IMMEDIATE").await?;
    let confirmed_host: Option<i64> = sqlx::query_scalar(
        "SELECT n.host_id FROM native_qos_nodes n \
         JOIN hosts h ON h.id = n.host_id \
         WHERE n.host_id = ? AND n.token_hash = ? AND h.host_key_status = 'confirmed'",
    )
    .bind(host_id)
    .bind(&hash)
    .fetch_optional(&mut *tx)
    .await?;
    if confirmed_host.is_none() {
        return Err(unauthorized());
    }

    let existing_vmids: Vec<String> =
        sqlx::query_scalar("SELECT vmid FROM native_qos_vm_states WHERE host_id = ?")
            .bind(host_id)
            .fetch_all(&mut *tx)
            .await?;

    let now = chrono::Utc::now().timestamp();
    for (vm, max_stage) in &validated {
        let vmid_str = vm.vmid.to_string();
        let net_json = serde_json::to_string(&vm.network).unwrap_or_else(|_| "{}".to_string());
        let (cpu_stage, cpu_points, cpu_limit_cores, cpu_base_cores) = match &vm.cpu {
            Some(c) => (
                Some(i64::from(c.stage)),
                Some(c.points),
                Some(c.limit_cores),
                Some(c.base_cores),
            ),
            None => (None, None, None, None),
        };
        let (disk_stage, disk_points, disk_limit_json, disk_base_json) = match &vm.disk {
            Some(d) => (
                Some(i64::from(d.stage)),
                Some(d.points),
                serde_json::to_string(&d.limit).ok(),
                serde_json::to_string(&d.base).ok(),
            ),
            None => (None, None, None, None),
        };

        sqlx::query(
            "INSERT INTO native_qos_vm_states \
             (host_id, vmid, service_id, origin, net_json, cpu_stage, cpu_points, cpu_limit_cores, cpu_base_cores, \
              disk_stage, disk_points, disk_limit_json, disk_base_json, max_stage, updated_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
             ON CONFLICT(host_id, vmid) DO UPDATE SET \
               service_id = excluded.service_id, \
               origin = excluded.origin, \
               net_json = excluded.net_json, \
               cpu_stage = excluded.cpu_stage, \
               cpu_points = excluded.cpu_points, \
               cpu_limit_cores = excluded.cpu_limit_cores, \
               cpu_base_cores = excluded.cpu_base_cores, \
               disk_stage = excluded.disk_stage, \
               disk_points = excluded.disk_points, \
               disk_limit_json = excluded.disk_limit_json, \
               disk_base_json = excluded.disk_base_json, \
               max_stage = excluded.max_stage, \
               updated_at = excluded.updated_at",
        )
        .bind(host_id)
        .bind(&vmid_str)
        .bind(vm.service_id)
        .bind(&vm.origin)
        .bind(&net_json)
        .bind(cpu_stage)
        .bind(cpu_points)
        .bind(cpu_limit_cores)
        .bind(cpu_base_cores)
        .bind(disk_stage)
        .bind(disk_points)
        .bind(&disk_limit_json)
        .bind(&disk_base_json)
        .bind(*max_stage)
        .bind(now)
        .execute(&mut *tx)
        .await?;
    }

    for old_vmid in existing_vmids {
        if !seen_vmids.contains(&old_vmid) {
            sqlx::query("DELETE FROM native_qos_vm_states WHERE host_id = ? AND vmid = ?")
                .bind(host_id)
                .bind(&old_vmid)
                .execute(&mut *tx)
                .await?;
        }
    }

    sqlx::query("UPDATE native_qos_nodes SET reported_at = unixepoch() WHERE host_id = ?")
        .bind(host_id)
        .execute(&mut *tx)
        .await?;

    tx.commit().await?;
    ok(json!({ "host_id": host_id, "vms": validated.len() }))
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{required_role, Role};
    use axum::http::{header::AUTHORIZATION, HeaderValue, Method};

    fn test_state(db: &sqlx::SqlitePool) -> Arc<AppState> {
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

    #[tokio::test]
    async fn vm_states_is_a_protected_read_only_operator_route() {
        use axum::{body::Body, http::Request, Router};
        use tower::ServiceExt;

        assert_eq!(
            required_role(&Method::GET, "/qos/native/vm-states"),
            Role::Operator
        );
        let db = crate::mfa_tests::memory_db().await;
        let user = sqlx::query(
            "INSERT INTO users(username,password_hash,role,enabled) VALUES('op','fixture','operator',1)",
        )
        .execute(&db)
        .await
        .unwrap()
        .last_insert_rowid();
        let session = crate::auth::create_session(&db, user, true, None)
            .await
            .unwrap();
        let app = Router::new().nest("/api", crate::api::routes(test_state(&db)));
        let request = |method, query: &str, signed_in| {
            let mut req = Request::builder()
                .method(method)
                .uri(format!("/api/qos/native/vm-states{query}"));
            if signed_in {
                req = req.header("cookie", format!("session={session}"));
            }
            app.clone().oneshot(req.body(Body::empty()).unwrap())
        };
        let anonymous = request(Method::GET, "", false).await.unwrap();
        assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);
        let response = request(Method::GET, "", true).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()["cache-control"], "no-store");
        let write = request(Method::POST, "", true).await.unwrap();
        assert_eq!(write.status(), StatusCode::METHOD_NOT_ALLOWED);
        for query in ["?filter=unknown", "?sort=unknown", "?filter=", "?sort="] {
            let invalid = request(Method::GET, query, true).await.unwrap();
            assert_eq!(invalid.status(), StatusCode::BAD_REQUEST, "{query}");
        }
    }

    #[tokio::test]
    async fn vm_states_empty_scope_uses_only_its_nodes_last_report() {
        let db = crate::mfa_tests::memory_db().await;
        let state = test_state(&db);
        let empty = states_data(&state, "").await;
        assert_eq!(
            empty,
            json!({
                "summary": {
                    "total_vms": 0, "throttled_vms": 0, "deducted_vms": 0,
                    "stale_vms": 0, "latest_reported_at": null
                },
                "items": [], "total": 0, "limit": 200, "offset": 0
            })
        );
        sqlx::raw_sql(
            "INSERT INTO hosts(id,name,host) VALUES (1,'node1','host1'),(2,'node2','host2');
             INSERT INTO native_qos_nodes(host_id,token_hash,reported_at)
             VALUES (1,'node-1',101),(2,'node-2',202);",
        )
        .execute(&db)
        .await
        .unwrap();
        for (params, expected) in [
            ("", json!(202)),
            ("host_id=1", json!(101)),
            ("host_id=3", Value::Null),
        ] {
            let data = states_data(&state, params).await;
            assert_eq!(data["summary"]["latest_reported_at"], expected);
            assert_eq!(data["total"], 0);
        }
    }

    async fn states_data(state: &Arc<AppState>, params: &str) -> Value {
        let uri = format!("/qos/native/vm-states?{params}").parse().unwrap();
        let query = Query::<VmStatesQuery>::try_from_uri(&uri).unwrap();
        let mut reply = vm_states(State(state.clone()), query).await.unwrap().0;
        assert_eq!(reply["ok"], true);
        reply["data"].take()
    }

    async fn vm_states_fixture() -> (Arc<AppState>, i64) {
        let db = crate::mfa_tests::memory_db().await;
        sqlx::raw_sql(
            "INSERT INTO hosts(id,name,host) VALUES (1,'洛杉矶A1','host1'),(2,'node2','host2');
             INSERT INTO native_qos_nodes(host_id,token_hash,reported_at)
             VALUES (1,'node-1',unixepoch()),(2,'node-2',unixepoch());
             INSERT INTO vms(host_id,vmid,name,status) VALUES
             (1,254,'Web-01','active'),(1,254,'old-name','deleted'),(2,254,'old-name','deleted');",
        )
        .execute(&db)
        .await
        .unwrap();
        let now = chrono::Utc::now().timestamp();
        sqlx::query(
            r#"INSERT INTO native_qos_vm_states
               (host_id,vmid,service_id,origin,net_json,cpu_stage,cpu_points,cpu_limit_cores,cpu_base_cores,
                disk_stage,disk_points,disk_limit_json,disk_base_json,max_stage,updated_at)
               VALUES (1,'254',36,'domestic',
                '{"net0":{"stage":0,"points":99.9,"limit_mbps":1000,"base_mbps":1000},
                  "net2":{"stage":0,"points":94.25,"limit_mbps":500,"base_mbps":500}}',
                0,99.51,4,4,0,98.5,'{"mbps_rd":400}','{"iops_wr":5000}',0,?1-30)"#,
        )
        .bind(now)
        .execute(&db)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO native_qos_vm_states
             (host_id,vmid,cpu_stage,cpu_points,disk_stage,disk_points,max_stage,updated_at)
             VALUES (1,'999',0,97,0,96,0,?1-15), (1,'1000',0,99.995,NULL,NULL,0,?1-15),
                    (1,'201',1,100,NULL,NULL,1,?1-45), (1,'502',NULL,NULL,2,-1,2,?1-300),
                    (2,'254',NULL,NULL,NULL,NULL,0,?1-10), (2,'105',0,94.25,NULL,NULL,0,?1-30)",
        )
        .bind(now)
        .execute(&db)
        .await
        .unwrap();
        (test_state(&db), now)
    }

    fn state_ids(data: &Value) -> Vec<&str> {
        data["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item["vmid"].as_str().unwrap())
            .collect()
    }

    #[tokio::test]
    async fn vm_states_uses_strict_cutoffs_and_ignores_non_finite_scores() {
        let db = crate::mfa_tests::memory_db().await;
        sqlx::query("INSERT INTO hosts(id,name,host) VALUES (1,'node1','host1')")
            .execute(&db)
            .await
            .unwrap();
        sqlx::query(
            r#"INSERT INTO native_qos_vm_states(host_id,vmid,net_json,cpu_stage,cpu_points,updated_at)
               VALUES (1,'101','{"net0":{"points":100},"net2":{"points":99.995}}',0,?,1000)"#,
        )
        .bind(f64::NEG_INFINITY)
        .execute(&db)
        .await
        .unwrap();
        let row = sqlx::query(VM_STATES_SELECT).fetch_one(&db).await.unwrap();
        let vm = VmState::from_row(&row, 1180);
        assert!(!vm.stale);
        assert!(VmState::from_row(&row, 1181).stale);
        assert_eq!(vm.min_points, 99.995);
        assert!(!vm.deducted());

        sqlx::query(r#"UPDATE native_qos_vm_states SET net_json='{"net0":{"points":100},"net2":{"points":99.994}}'"#)
            .execute(&db)
            .await
            .unwrap();
        let page = states_data(&test_state(&db), "filter=deducted").await;
        assert_eq!(state_ids(&page), ["101"]);
        assert_eq!(page["items"][0]["min_points"], 99.994);
    }

    #[tokio::test]
    async fn vm_states_sorts_all_managed_dimensions_and_counts_only_fresh_limits() {
        let (state, now) = vm_states_fixture().await;
        let data = states_data(&state, "").await;
        assert_eq!(
            data["summary"],
            json!({
                "total_vms": 7, "throttled_vms": 1, "deducted_vms": 4,
                "stale_vms": 1, "latest_reported_at": now - 10
            })
        );
        assert_eq!(
            state_ids(&data),
            ["502", "201", "254", "105", "999", "1000", "254"]
        );
        let items = &data["items"];
        assert_eq!(items[0]["stale"], true);
        assert_eq!(items[0]["throttled"], true);
        assert_eq!(items[0]["min_points"], -1.0);
        assert_eq!(
            items[2],
            json!({
                "host_id": 1, "host_name": "洛杉矶A1", "vmid": "254", "vm_name": "Web-01",
                "service_id": 36, "origin": "domestic", "max_stage": 0, "throttled": false,
                "min_points": 94.25,
                "network": {
                    "net0": {"stage":0, "points":99.9, "limit_mbps":1000, "base_mbps":1000},
                    "net2": {"stage":0, "points":94.25, "limit_mbps":500, "base_mbps":500}
                },
                "cpu": {"stage":0, "points":99.51, "limit_cores":4.0, "base_cores":4.0},
                "disk": {"stage":0, "points":98.5, "limit":{"mbps_rd":400}, "base":{"iops_wr":5000}},
                "updated_at": now - 30, "stale": false
            })
        );
        assert_eq!(items[4]["min_points"], 96.0);
        assert_eq!(items[6]["min_points"], 100.0);
        assert_eq!(items[6]["vm_name"], Value::Null);
        assert_eq!(items[6]["cpu"], Value::Null);
        assert_eq!(items[6]["disk"], Value::Null);
    }

    #[tokio::test]
    async fn vm_states_filters_searches_and_paginates_without_changing_the_summary() {
        let (state, now) = vm_states_fixture().await;
        let all = states_data(&state, "filter=all&sort=lowest_points&search=+++").await;
        assert_eq!(all["total"], 7);
        for (params, expected) in [
            ("filter=throttled", vec!["502", "201"]),
            ("filter=deducted", vec!["502", "201", "254", "105", "999"]),
            ("search=+wEB-0+", vec!["254"]),
            ("search=54", vec!["254", "254"]),
            ("search=old-name", vec![]),
            (
                "sort=vmid",
                vec!["201", "254", "502", "999", "1000", "105", "254"],
            ),
            (
                "sort=updated",
                vec!["254", "999", "1000", "105", "254", "201", "502"],
            ),
        ] {
            let data = states_data(&state, params).await;
            assert_eq!(state_ids(&data), expected, "{params}");
            assert_eq!(data["total"], expected.len());
            assert_eq!(data["summary"], all["summary"]);
        }
        let page = states_data(
            &state,
            "host_id=1&filter=deducted&search=2&limit=1&offset=1",
        )
        .await;
        assert_eq!(state_ids(&page), ["201"]);
        assert_eq!(page["total"], 3);
        assert_eq!(
            page["summary"],
            json!({
                "total_vms": 5, "throttled_vms": 1, "deducted_vms": 3,
                "stale_vms": 1, "latest_reported_at": now - 15
            })
        );
        let clamped = states_data(&state, "limit=0&offset=-1").await;
        assert_eq!(clamped["limit"], 1);
        assert_eq!(clamped["offset"], 0);
        assert_eq!(state_ids(&clamped), ["502"]);
        let beyond = states_data(&state, "limit=9999&offset=100").await;
        assert_eq!(beyond["limit"], 2000);
        assert_eq!(beyond["total"], 7);
        assert_eq!(beyond["items"], json!([]));
    }

    #[tokio::test]
    async fn service_jobs_are_scoped_and_only_receipts_publish_state() {
        use crate::qos_lifecycle::{self, Action};
        let db = crate::mfa_tests::memory_db().await;
        let state = test_state(&db);
        for id in [1, 2] {
            sqlx::query("INSERT INTO hosts(id,name,host,host_key_status,host_key_fingerprint,host_key_known_hosts,ssh_key_encrypted)
                VALUES(?,'fixture','127.0.0.1','confirmed','fixture-fingerprint','fixture-pin','fixture-only')")
                .bind(id).execute(&db).await.unwrap();
            sqlx::query(
                "INSERT INTO native_qos_nodes(host_id,token_hash,enabled,installed_at,rule_json)
                VALUES(?,?,1,unixepoch(),?)",
            )
            .bind(id)
            .bind(crypto::sha256_hex(&format!("test-{id}")))
            .bind(json!(Rule::default()).to_string())
            .execute(&db)
            .await
            .unwrap();
        }
        sqlx::query("INSERT INTO qos_tokens(host_id,purpose,token_hash,token_enc) VALUES(1,'snapshot',?,'old')")
            .bind(crypto::sha256_hex("legacy-only")).execute(&db).await.unwrap();
        // The fixture supplies receipts explicitly. Never start an SSH process in this test.
        let lock = state.job_locks.get(1);
        let _guard = lock.lock().await;
        let node_state =
            || async { nodes(State(state.clone())).await.unwrap().0["data"][0].clone() };
        let check = || {
            let mut headers = HeaderMap::new();
            headers.insert(AUTHORIZATION, HeaderValue::from_static("Bearer test-1"));
            control(
                State(state.clone()),
                headers,
                Query(CheckIn {
                    ready: true,
                    legacy_running: false,
                    resource_controls: true,
                }),
            )
        };
        assert_eq!(
            required_role(&Method::POST, "/qos/native/nodes/1/uninstall"),
            Role::SuperAdmin
        );
        for action in [Action::Stop, Action::Start, Action::Uninstall] {
            let (job, reused) = qos_lifecycle::enqueue(&state, 1, "test", action)
                .await
                .unwrap();
            assert!(!reused);
            assert_eq!(
                qos_lifecycle::enqueue(&state, 1, "test", action)
                    .await
                    .unwrap(),
                (job, true)
            );
            assert_eq!(
                qos_lifecycle::active_receipt(
                    &mut *db.acquire().await.unwrap(),
                    1,
                    crate::qos_install::KIND
                )
                .await
                .unwrap_err()
                .0,
                StatusCode::CONFLICT
            );
            let row = node_state().await;
            assert_eq!(row["service_operation"]["action"], action.name());
            assert_eq!(row["service_operation"]["status"], "queued");
            assert_eq!(row["enabled"], action != Action::Start);
            assert_eq!(check().await.unwrap().0["data"]["enabled"], false);
            let (entry, steps) = crate::jobs::get_job_with_steps(&db, job).await.unwrap();
            assert_eq!(steps.len(), if action == Action::Start { 1 } else { 2 });
            if action != Action::Start {
                assert!(steps[0].command.starts_with("restore:"));
            }
            sqlx::query("UPDATE jobs SET status='running' WHERE id=?")
                .bind(job)
                .execute(&db)
                .await
                .unwrap();
            let mut tx = db.begin().await.unwrap();
            assert!(
                qos_lifecycle::finish(&mut tx, &entry, action, steps.last().unwrap())
                    .await
                    .is_err()
            );
            tx.rollback().await.unwrap();
            sqlx::query("UPDATE job_steps SET status='succeeded' WHERE job_id=?")
                .bind(job)
                .execute(&db)
                .await
                .unwrap();
            sqlx::query("UPDATE hosts SET host_key_fingerprint='changed' WHERE id=1")
                .execute(&db)
                .await
                .unwrap();
            let mut tx = db.begin().await.unwrap();
            assert!(
                qos_lifecycle::finish(&mut tx, &entry, action, steps.last().unwrap())
                    .await
                    .is_err()
            );
            tx.rollback().await.unwrap();
            sqlx::query("UPDATE hosts SET host_key_fingerprint='fixture-fingerprint' WHERE id=1")
                .execute(&db)
                .await
                .unwrap();
            let mut tx = db.begin().await.unwrap();
            qos_lifecycle::finish(&mut tx, &entry, action, steps.last().unwrap())
                .await
                .unwrap();
            sqlx::query("UPDATE jobs SET status='succeeded' WHERE id=?")
                .bind(job)
                .execute(&mut *tx)
                .await
                .unwrap();
            tx.commit().await.unwrap();
            let row = node_state().await;
            assert_eq!(row["enabled"], action == Action::Start);
            assert_eq!(row["managed"], action != Action::Uninstall);
            if action == Action::Uninstall {
                assert_eq!(row["paired"], false);
                assert_eq!(row["rule_source"], "node");
                assert_eq!(
                    qos_lifecycle::enqueue(&state, 1, "test", action)
                        .await
                        .unwrap(),
                    (job, true)
                );
            } else {
                assert_eq!(
                    check().await.unwrap().0["data"]["enabled"],
                    action == Action::Start
                );
            }
        }
        assert_eq!(check().await.unwrap_err().0, StatusCode::UNAUTHORIZED);
        assert!(crate::qos::verify_token(&db, "snapshot", "legacy-only")
            .await
            .is_none());
        assert_eq!(
            nodes(State(state)).await.unwrap().0["data"][1]["enabled"],
            true
        );
    }

    #[tokio::test]
    async fn website_token_is_write_only_and_bound_to_the_saved_vm_list() {
        let db = crate::mfa_tests::memory_db().await;
        let state = test_state(&db);
        let save = |endpoint: &str, token: Option<Value>| {
            let mut body = json!(Policy::default());
            body["endpoint"] = json!(endpoint);
            if let Some(token) = token {
                body["bearer_token"] = token;
            }
            save_settings(State(state.clone()), CookieJar::new(), Json(body))
        };
        let url = "https://inventory.example.test/list?site=a";
        let credential = "website-test-only";
        let initial = settings(State(state.clone())).await.unwrap().0;
        assert_eq!(initial["data"]["bearer_token_set"], false);
        let write = save(url, Some(json!(credential))).await.unwrap().0;
        let read = settings(State(state.clone())).await.unwrap().0;
        assert_eq!(write, read);
        assert_eq!(read["data"]["bearer_token_set"], true);
        assert!(read["data"].get("bearer_token").is_none());
        let raw = global_value(&mut *db.acquire().await.unwrap())
            .await
            .unwrap()
            .unwrap();
        let stored: StoredPolicy = serde_json::from_str(&raw).unwrap();
        assert_eq!(
            crypto::decrypt(
                stored.bearer_token_encrypted.as_ref().unwrap(),
                &state.master_key
            )
            .unwrap(),
            credential
        );
        assert!(read["data"].get("bearer_token_encrypted").is_none());
        assert!(!read.to_string().contains(credential));
        assert!(!raw.contains(credential));
        for invalid in [
            Value::Null,
            json!("token\r\nother"),
            json!("Bearer double"),
            json!("x".repeat(4097)),
        ] {
            assert_eq!(
                save(url, Some(invalid)).await.unwrap_err().0,
                StatusCode::BAD_REQUEST
            );
        }
        assert_eq!(
            save(url, None).await.unwrap().0["data"]["bearer_token_set"],
            true
        );
        assert_eq!(
            save("https://inventory.example.test/list?site=b", None)
                .await
                .unwrap()
                .0["data"]["bearer_token_set"],
            false
        );
        assert_eq!(
            save("", Some(json!(credential))).await.unwrap().0["data"]["bearer_token_set"],
            true
        );
        assert_eq!(
            save(url, None).await.unwrap().0["data"]["bearer_token_set"],
            true
        );
        assert_eq!(
            save(url, Some(json!(""))).await.unwrap().0["data"]["bearer_token_set"],
            false
        );
        // A settings write by a pre-token release cannot leave a usable token for another URL.
        save(url, Some(json!(credential))).await.unwrap();
        let mut legacy = json!(Policy::default());
        legacy["endpoint"] = json!("https://legacy.example.test/list");
        sqlx::query("UPDATE settings SET value=? WHERE key=?")
            .bind(legacy.to_string())
            .bind(POLICY_KEY)
            .execute(&db)
            .await
            .unwrap();
        assert_eq!(
            settings(State(state)).await.unwrap().0["data"]["bearer_token_set"],
            false
        );
    }

    #[tokio::test]
    async fn existing_rules_credentials_and_pauses_survive_upgrade() {
        let db = crate::mfa_tests::memory_db().await;
        for (id, enabled, previous) in [(1, true, Some(10)), (2, false, Some(11)), (3, false, None)]
        {
            sqlx::query("INSERT INTO hosts(id,name,host) VALUES(?,?,?)")
                .bind(id)
                .bind(format!("pve{id}"))
                .bind(format!("192.0.2.{id}"))
                .execute(&db)
                .await
                .unwrap();
            sqlx::query("INSERT INTO native_qos_nodes(host_id,token_hash,enabled,switched_at) VALUES(?,?,?,?)")
                .bind(id).bind(format!("existing-{id}")).bind(enabled).bind(previous).execute(&db).await.unwrap();
        }
        sqlx::query("INSERT INTO settings(key,value) VALUES(?,?)")
            .bind(POLICY_KEY).bind(r#"{"endpoint":"","bandwidth_percent":[75,30,5],"cpu_enabled":false,"disk_enabled":true,"initial_mbps":500,"cores":8}"#)
            .execute(&db).await.unwrap();
        sqlx::query("UPDATE native_qos_nodes SET rule_json=? WHERE host_id=1")
            .bind(r#"{"cpu_enabled":true,"disk_enabled":false,"cpu_percent":[65,35,10],"initial_mbps":80,"disk":{"mbps_rd":80}}"#)
            .execute(&db)
            .await
            .unwrap();
        sqlx::query("CREATE TABLE native_qos_plans(id INTEGER PRIMARY KEY)")
            .execute(&db)
            .await
            .unwrap();
        sqlx::query("INSERT INTO native_qos_plans VALUES(42)")
            .execute(&db)
            .await
            .unwrap();
        sqlx::query(
            "DELETE FROM _migrations WHERE name IN ('018_qos_node_rules','020_qos_node_resources')",
        )
        .execute(&db)
        .await
        .unwrap();
        crate::run_migrations(&db).await.unwrap();
        let rows: Vec<(String, bool, Option<i64>)> = sqlx::query_as(
            "SELECT token_hash, enabled, installed_at FROM native_qos_nodes ORDER BY host_id",
        )
        .fetch_all(&db)
        .await
        .unwrap();
        assert_eq!(
            rows,
            vec![
                ("existing-1".into(), true, Some(10)),
                ("existing-2".into(), false, Some(11)),
                ("existing-3".into(), false, None)
            ]
        );
        let (stored, custom) = effective_policy(&mut *db.acquire().await.unwrap(), 2)
            .await
            .unwrap();
        let policy = stored.policy;
        assert!(!custom && policy.endpoint.is_empty());
        let (machine, custom) = effective_policy(&mut *db.acquire().await.unwrap(), 1)
            .await
            .unwrap();
        assert!(custom);
        assert_eq!(machine.policy.rule.cpu_percent, [65., 35., 10.]);
        for effective in [json!(policy.rule), json!(machine.policy.rule)] {
            for field in ["initial_mbps", "net2_mbps", "cores", "disk"] {
                assert!(effective.get(field).is_none());
            }
        }
        let switches: Vec<(bool, bool, bool)> = sqlx::query_as(
            "SELECT resource_net,resource_cpu,resource_disk FROM native_qos_nodes ORDER BY host_id",
        )
        .fetch_all(&db)
        .await
        .unwrap();
        assert_eq!(
            switches,
            [
                (true, true, false),
                (true, false, true),
                (true, false, true)
            ]
        );
        assert_eq!(
            sqlx::query_scalar::<_, i64>(
                "SELECT count(*) FROM sqlite_schema WHERE name='native_qos_plans'"
            )
            .fetch_one(&db)
            .await
            .unwrap(),
            0
        );
        assert_eq!(policy.rule.bandwidth_percent, [75., 30., 5.]);
        assert_eq!(policy.rule.disk_percent, [40., 20., 10.]);
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM jobs")
                .fetch_one(&db)
                .await
                .unwrap(),
            0
        );
    }

    #[tokio::test]
    async fn node_policy_precedence_and_installation_scope() {
        let db = crate::mfa_tests::memory_db().await;
        for i in 1..=3 {
            sqlx::query(
                "INSERT INTO hosts(id,name,host,host_key_status) VALUES(?,?,?,'confirmed')",
            )
            .bind(i)
            .bind(format!("host{i}"))
            .bind(format!("192.0.2.{i}"))
            .execute(&db)
            .await
            .unwrap();
        }
        sqlx::query("INSERT INTO qos_policies(host_id,vmid,origin,initial_mbps) VALUES (1,'101','domestic',100)").execute(&db).await.unwrap();
        sqlx::query("INSERT INTO qos_tokens(host_id,purpose,token_hash,token_enc) VALUES (1,'snapshot',?,'fixture')")
            .bind(crypto::sha256_hex("legacy-fixture")).execute(&db).await.unwrap();
        sqlx::query("DELETE FROM _migrations WHERE name='016_native_qos'")
            .execute(&db)
            .await
            .unwrap();
        crate::run_migrations(&db).await.unwrap();
        crate::run_migrations(&db).await.unwrap();
        let s = test_state(&db);
        let jar = CookieJar::new();
        assert_eq!(
            sqlx::query_scalar::<_, i64>(
                "SELECT count(*) FROM sqlite_schema WHERE name='native_qos_plans'"
            )
            .fetch_one(&db)
            .await
            .unwrap(),
            0
        );
        assert_eq!(
            settings(State(s.clone())).await.unwrap().0["data"]["bearer_token_set"],
            false
        );
        assert_eq!(
            crate::qos::verify_token(&db, "snapshot", "legacy-fixture").await,
            Some(1)
        );
        for method in [Method::PUT, Method::DELETE] {
            assert_eq!(
                required_role(&method, "/qos/native/nodes/1/rule"),
                Role::SuperAdmin
            );
        }
        assert_eq!(
            required_role(&Method::PUT, "/qos/native/nodes/1/resources/net"),
            Role::SuperAdmin
        );
        assert_eq!(
            required_role(&Method::POST, "/qos/native/nodes/1/install"),
            Role::SuperAdmin
        );
        assert_eq!(
            required_role(&Method::GET, "/qos/native/nodes/1/rule"),
            Role::Operator
        );
        let rule = Rule::default();
        let mut custom = rule.clone();
        custom.bandwidth_percent = [55., 25., 5.];
        custom.cpu_percent = [78., 45., 15.];
        custom.disk_percent = [65., 30., 8.];
        for obsolete in ["initial_mbps", "net2_mbps", "cores", "disk"] {
            let mut old_form = json!(custom);
            old_form[obsolete] = json!(100);
            assert_eq!(
                replacement(old_form).unwrap_err().0,
                StatusCode::BAD_REQUEST
            );
        }
        assert!(
            save_node_rule(State(s.clone()), Path(3), jar.clone(), Json(json!(custom)))
                .await
                .is_err()
        );
        assert!(set_enabled(
            State(s.clone()),
            Path(3),
            jar.clone(),
            Json(Enabled { enabled: true })
        )
        .await
        .is_err());
        for i in 1..=2 {
            sqlx::query("INSERT INTO native_qos_nodes(host_id,token_hash,enabled,installed_at) VALUES(?,?,1,unixepoch())")
                .bind(i).bind(crypto::sha256_hex(&format!("token{i}"))).execute(&db).await.unwrap();
        }
        let toggle = |id, key: &str, enabled| {
            set_resource(
                State(s.clone()),
                Path((id, key.to_owned())),
                jar.clone(),
                Json(Enabled { enabled }),
            )
        };
        assert_eq!(
            toggle(3, "disk", false).await.unwrap_err().0,
            StatusCode::CONFLICT
        );
        assert_eq!(
            toggle(1, "all", false).await.unwrap_err().0,
            StatusCode::BAD_REQUEST
        );
        let (net, cpu) = tokio::join!(toggle(1, "net", false), toggle(1, "cpu", false));
        net.unwrap();
        cpu.unwrap();
        let listed = nodes(State(s.clone())).await.unwrap().0;
        assert_eq!(
            listed["data"][0]["resources"],
            json!({"net":false,"cpu":false,"disk":true})
        );
        assert_eq!(
            listed["data"][1]["resources"],
            json!({"net":true,"cpu":true,"disk":true})
        );
        assert!(crate::qos::verify_token(&db, "snapshot", "legacy-fixture")
            .await
            .is_none());
        let mut invalid = json!(custom);
        invalid["endpoint"] = json!("https://other.example.test");
        assert!(
            save_node_rule(State(s.clone()), Path(1), jar.clone(), Json(invalid))
                .await
                .is_err()
        );
        let result = save_node_rule(State(s.clone()), Path(1), jar.clone(), Json(json!(custom)))
            .await
            .unwrap();
        assert_eq!(result.0["data"]["source"], "node");
        let header = |i| {
            let mut hdr = HeaderMap::new();
            hdr.insert(
                AUTHORIZATION,
                HeaderValue::from_str(&format!("Bearer token{i}")).unwrap(),
            );
            hdr
        };
        let check = |i| {
            control(
                State(s.clone()),
                header(i),
                Query(CheckIn {
                    ready: false,
                    legacy_running: true,
                    resource_controls: true,
                }),
            )
        };
        let first = check(1).await.unwrap().0;
        assert_eq!(first["data"]["enabled"], true);
        assert_eq!(first["data"]["resources"], listed["data"][0]["resources"]);
        assert_eq!(first["data"]["settings"]["endpoint"], "");
        assert_eq!(
            first["data"]["settings"]["disk_percent"],
            json!(custom.disk_percent)
        );
        let mut global = Policy::default();
        global.endpoint = "https://service.example.test/inventory".into();
        global.rule.cpu_percent = [90., 50., 25.];
        let _ = save_settings(State(s.clone()), jar.clone(), Json(json!(global)))
            .await
            .unwrap();
        let host1 = check(1).await.unwrap().0;
        assert_eq!(
            host1["data"]["settings"]["cpu_percent"],
            json!(custom.cpu_percent)
        );
        assert_eq!(host1["data"]["settings"]["endpoint"], global.endpoint);
        assert_eq!(check(2).await.unwrap().0["data"]["settings"], json!(global));
        let inherited = inherit_rule(State(s.clone()), Path(1), jar.clone())
            .await
            .unwrap()
            .0;
        assert_eq!(
            inherited["data"],
            json!({"host_id":1,"source":"global","rule":global.rule})
        );
        assert_eq!(check(1).await.unwrap().0["data"]["settings"], json!(global));
        let older = control(
            State(s.clone()),
            header(1),
            Query(CheckIn {
                ready: true,
                legacy_running: false,
                resource_controls: false,
            }),
        )
        .await
        .unwrap()
        .0;
        assert_eq!(older["data"]["settings"]["initial_mbps"], 0);
        assert_eq!(older["data"]["settings"]["net2_mbps"], 0);
        assert_eq!(older["data"]["settings"]["cpu_enabled"], false);
        assert_eq!(older["data"]["settings"]["disk_enabled"], true);
        let other = control(
            State(s.clone()),
            header(2),
            Query(CheckIn {
                ready: true,
                legacy_running: false,
                resource_controls: false,
            }),
        )
        .await
        .unwrap()
        .0;
        let other_settings = &other["data"]["settings"];
        for field in ["initial_mbps", "net2_mbps", "cores", "disk"] {
            assert!(other_settings.get(field).is_none());
        }
        assert_eq!(other_settings["cpu_enabled"], true);
        assert_eq!(other_settings["disk_enabled"], true);
        for enabled in [false, true] {
            sqlx::query("UPDATE native_qos_nodes SET enabled=? WHERE host_id=1")
                .bind(enabled)
                .execute(&db)
                .await
                .unwrap();
            assert_eq!(check(1).await.unwrap().0["data"]["enabled"], enabled);
        }
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM jobs")
                .fetch_one(&db)
                .await
                .unwrap(),
            0
        );
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM qos_tokens")
                .fetch_one(&db)
                .await
                .unwrap(),
            1
        );
    }

    #[tokio::test]
    async fn telemetry_validates_auth_payload_and_prunes_stale_vms() {
        let db = crate::mfa_tests::memory_db().await;
        let state = test_state(&db);
        sqlx::query(
            "INSERT INTO hosts(id,name,host,host_key_status) VALUES(1,'qos-node','10.1.0.1','confirmed')",
        )
        .execute(&db)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO native_qos_nodes(host_id,token_hash,enabled,installed_at) VALUES(1,?,1,unixepoch())",
        )
        .bind(crypto::sha256_hex("pair-tok-1"))
        .execute(&db)
        .await
        .unwrap();

        let mut bad_headers = HeaderMap::new();
        bad_headers.insert(AUTHORIZATION, HeaderValue::from_static("Bearer wrong"));
        // 未认证 + 畸形 JSON 必须直接返回 401（认证先行，不泄露解析错误）
        let err = telemetry(
            State(state.clone()),
            bad_headers,
            axum::body::Bytes::from_static(b"{not-valid-json"),
        )
        .await
        .unwrap_err();
        assert_eq!(err.0, StatusCode::UNAUTHORIZED);

        let mut ok_headers = HeaderMap::new();
        ok_headers.insert(AUTHORIZATION, HeaderValue::from_static("Bearer pair-tok-1"));

        // 已认证 + 畸形 JSON 返回 400
        let err = telemetry(
            State(state.clone()),
            ok_headers.clone(),
            axum::body::Bytes::from_static(b"{not-valid-json"),
        )
        .await
        .unwrap_err();
        assert_eq!(err.0, StatusCode::BAD_REQUEST);

        // 无效 stage=4 拒绝
        let bad_stage = serde_json::to_vec(&json!({
            "reported_at": 1700000000,
            "vms": [{
                "vmid": 100,
                "service_id": 1,
                "origin": "domestic",
                "network": { "net0": { "stage": 4, "points": 0.0, "limit_mbps": 100.0, "base_mbps": 1000.0 } }
            }]
        }))
        .unwrap();
        let err = telemetry(
            State(state.clone()),
            ok_headers.clone(),
            axum::body::Bytes::from(bad_stage),
        )
        .await
        .unwrap_err();
        assert_eq!(err.0, StatusCode::BAD_REQUEST);

        // 合法双 VM 上报
        let two_vms = serde_json::to_vec(&json!({
            "reported_at": 1700000000,
            "vms": [
                {
                    "vmid": 100,
                    "service_id": 1,
                    "origin": "domestic",
                    "network": { "net0": { "stage": 1, "points": -2.5, "limit_mbps": 400.0, "base_mbps": 1000.0 } },
                    "cpu": { "stage": 0, "points": 95.0, "limit_cores": 4.0, "base_cores": 4.0 }
                },
                {
                    "vmid": 101,
                    "service_id": 2,
                    "origin": "international",
                    "network": {}
                }
            ]
        }))
        .unwrap();
        let reply = telemetry(
            State(state.clone()),
            ok_headers.clone(),
            axum::body::Bytes::from(two_vms),
        )
        .await
        .unwrap()
        .0;
        assert_eq!(reply["data"]["vms"], 2);
        let cnt: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM native_qos_vm_states WHERE host_id=1")
            .fetch_one(&db)
            .await
            .unwrap();
        assert_eq!(cnt, 2);

        // 二次上报只含 100，应自动清理消失的 101
        let one_vm = serde_json::to_vec(&json!({
            "reported_at": 1700000030,
            "vms": [{
                "vmid": 100,
                "service_id": 1,
                "origin": "domestic",
                "network": {}
            }]
        }))
        .unwrap();
        let _ = telemetry(
            State(state.clone()),
            ok_headers,
            axum::body::Bytes::from(one_vm),
        )
        .await
        .unwrap();
        let remaining: Vec<String> =
            sqlx::query_scalar("SELECT vmid FROM native_qos_vm_states WHERE host_id=1")
                .fetch_all(&db)
                .await
                .unwrap();
        assert_eq!(remaining, vec!["100".to_string()]);
        let reported_at: Option<i64> =
            sqlx::query_scalar("SELECT reported_at FROM native_qos_nodes WHERE host_id=1")
                .fetch_one(&db)
                .await
                .unwrap();
        assert!(reported_at.is_some());
    }
}
