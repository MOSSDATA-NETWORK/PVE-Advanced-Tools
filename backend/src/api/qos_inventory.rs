use super::qos_service::Error;
use crate::{audit, crypto, AppState};
use axum::{
    extract::{Query, State},
    http::{header::CACHE_CONTROL, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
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

pub(crate) fn validate_input(input: &PolicyInput) -> Result<(String, String), Error> {
    let vmid = input
        .vmid
        .parse::<u32>()
        .map_err(|_| bad("VMID 必须是正整数"))?;
    if vmid == 0 {
        return Err(bad("VMID 必须是正整数"));
    }
    let origin = input.origin.as_deref().unwrap_or("domestic");
    if !matches!(origin, "domestic" | "international") {
        return Err(bad("来源只支持 domestic 或 international"));
    }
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
pub struct PolicyInput {
    pub host_id: Option<i64>,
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

/// 原子替换指定主机的全量 QoS 策略，保留未删 VM 的 id（即 service_id）
pub(crate) async fn replace_host_policies(
    db: &sqlx::SqlitePool,
    host_id: i64,
    policies: &[PolicyInput],
) -> Result<usize, Error> {
    let mut tx = db.begin_with("BEGIN IMMEDIATE").await?;
    let count = replace_host_policies_tx(&mut tx, host_id, policies).await?;
    tx.commit().await?;
    Ok(count)
}

/// 在调用方事务内执行单台 VM 额度 upsert，保留已有行的 id（即 service_id）
pub(crate) async fn upsert_single_policy_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    host_id: i64,
    input: &PolicyInput,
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

pub async fn import(
    State(state): State<Arc<AppState>>,
    jar: CookieJar,
    Json(request): Json<ImportRequest>,
) -> Result<Json<Value>, Error> {
    let actor = audit::actor_from_cookie(&state.db, &jar).await;
    let count = replace_host_policies(&state.db, request.host_id, &request.policies).await?;
    audit::log(
        &state.db,
        &actor,
        "qos.inventory.import",
        Some("host"),
        Some(request.host_id),
        Some(&json!({"policies": count}).to_string()),
        None,
    )
    .await;
    Ok(Json(
        json!({"ok": true, "data": {"host_id": request.host_id, "policies": count}}),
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
    use axum::http::{header::AUTHORIZATION, HeaderValue, Method};
    use axum::response::IntoResponse;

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
