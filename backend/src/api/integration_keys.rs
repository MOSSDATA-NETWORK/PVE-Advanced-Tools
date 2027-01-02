//! 超级管理员专属：外部集成 API Key 管理接口（/api/integration-keys*）
//! RBAC 由 auth::required_role 强制收紧为 Role::SuperAdmin，
//! 所有写操作与严格审计（audit::log_strict_tx）在同一 BEGIN IMMEDIATE 事务中原子提交，
//! 所有响应（含错误与提取器拒绝）由外层中间件强制附 Cache-Control: no-store。

use axum::{
    extract::{Path, State},
    http::{header, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Extension, Json,
};
use chrono::{Duration, Utc};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{collections::BTreeSet, sync::Arc};

use crate::{
    audit,
    auth::CurrentUser,
    integration::{self, IntegrationKeyRow, AVAILABLE_SCOPES, KEY_SELECT_COLUMNS, PRESETS},
    AppState,
};

struct NoStoreJson(StatusCode, Value);

impl IntoResponse for NoStoreJson {
    fn into_response(self) -> Response {
        let mut resp = (self.0, Json(self.1)).into_response();
        resp.headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        resp
    }
}

fn ok(data: Value) -> NoStoreJson {
    NoStoreJson(StatusCode::OK, json!({ "ok": true, "data": data }))
}

fn err(status: StatusCode, msg: impl Into<String>) -> NoStoreJson {
    NoStoreJson(status, json!({ "ok": false, "error": msg.into() }))
}

fn deserialize_vmids_opt<'de, D>(deserializer: D) -> Result<Option<Vec<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let opt = Option::<Vec<Value>>::deserialize(deserializer)?;
    let Some(items) = opt else {
        return Ok(None);
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        match item {
            Value::String(s) => out.push(s),
            Value::Number(n) => out.push(n.to_string()),
            _ => {
                return Err(serde::de::Error::custom(
                    "allowed_vmids 成员必须为数字或数字字符串",
                ))
            }
        }
    }
    Ok(Some(out))
}

fn validate_name(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().count() > 64 {
        return Err("密钥名称长度须为 1-64 个字符".into());
    }
    Ok(trimmed.to_string())
}

fn validate_description(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.chars().count() > 512 {
        return Err("备注说明最多 512 个字符".into());
    }
    Ok(trimmed.to_string())
}

fn validate_host_ids(ids: &[i64]) -> Result<Vec<i64>, String> {
    if ids.len() > 500 {
        return Err("主机白名单最多 500 台".into());
    }
    let mut set = BTreeSet::new();
    for &id in ids {
        if id <= 0 {
            return Err(format!("无效的主机 ID: {}", id));
        }
        set.insert(id);
    }
    Ok(set.into_iter().collect())
}

fn validate_vmids(vmids: &[String]) -> Result<Vec<String>, String> {
    if vmids.len() > 1000 {
        return Err("VMID 白名单最多 1000 台".into());
    }
    let mut set = BTreeSet::new();
    for raw in vmids {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let n = integration::validate_vmid(trimmed).map_err(|e| e.message)?;
        set.insert(n.to_string());
    }
    Ok(set.into_iter().collect())
}

fn validate_rate_limit(v: i64) -> Result<i64, String> {
    if !(1..=6000).contains(&v) {
        return Err("每分钟限流次数须在 1-6000 之间".into());
    }
    Ok(v)
}

fn compute_expires_at(days: Option<i64>) -> Result<Option<String>, String> {
    match days {
        None => Ok(None),
        Some(d) if (1..=3650).contains(&d) => {
            let dt = Utc::now().naive_utc() + Duration::days(d);
            Ok(Some(dt.format("%Y-%m-%d %H:%M:%S").to_string()))
        }
        Some(_) => Err("有效天数须在 1-3650 天之间".into()),
    }
}

fn to_nullable_json<T: serde::Serialize>(items: &[T]) -> Option<String> {
    if items.is_empty() {
        None
    } else {
        serde_json::to_string(items).ok()
    }
}

/// GET /api/integration-keys
pub async fn list(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let sql = format!(
        "SELECT {} FROM integration_api_keys ORDER BY (revoked_at IS NOT NULL) ASC, id DESC",
        KEY_SELECT_COLUMNS
    );
    match sqlx::query_as::<_, IntegrationKeyRow>(&sql)
        .fetch_all(&state.db)
        .await
    {
        Ok(rows) => {
            let keys: Vec<_> = rows.into_iter().map(IntegrationKeyRow::into_meta).collect();
            ok(json!({
                "keys": keys,
                "available_scopes": AVAILABLE_SCOPES,
                "presets": PRESETS,
            }))
        }
        Err(e) => {
            tracing::error!("查询 integration_api_keys 失败: {}", e);
            err(StatusCode::INTERNAL_SERVER_ERROR, "查询集成密钥失败")
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct CreateKeyRequest {
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub scopes: Vec<String>,
    #[serde(default)]
    pub allowed_host_ids: Vec<i64>,
    #[serde(default, deserialize_with = "deserialize_vmids_opt")]
    pub allowed_vmids: Option<Vec<String>>,
    #[serde(default)]
    pub allowed_cidrs: Vec<String>,
    pub stop_requires_abuse: Option<bool>,
    pub rate_limit_per_min: Option<i64>,
    pub expires_in_days: Option<i64>,
}

/// POST /api/integration-keys
pub async fn create(
    State(state): State<Arc<AppState>>,
    Extension(me): Extension<CurrentUser>,
    Json(body): Json<CreateKeyRequest>,
) -> impl IntoResponse {
    let name = match validate_name(&body.name) {
        Ok(v) => v,
        Err(m) => return err(StatusCode::BAD_REQUEST, m),
    };
    let description = match validate_description(&body.description) {
        Ok(v) => v,
        Err(m) => return err(StatusCode::BAD_REQUEST, m),
    };
    let scopes = match integration::validate_scopes(&body.scopes) {
        Ok(v) => v,
        Err(m) => return err(StatusCode::BAD_REQUEST, m),
    };
    let allowed_host_ids = match validate_host_ids(&body.allowed_host_ids) {
        Ok(v) => v,
        Err(m) => return err(StatusCode::BAD_REQUEST, m),
    };
    let allowed_vmids = match validate_vmids(body.allowed_vmids.as_deref().unwrap_or(&[])) {
        Ok(v) => v,
        Err(m) => return err(StatusCode::BAD_REQUEST, m),
    };
    let allowed_cidrs = match integration::validate_cidrs(&body.allowed_cidrs) {
        Ok(v) => v,
        Err(m) => return err(StatusCode::BAD_REQUEST, m),
    };
    let stop_requires_abuse = body.stop_requires_abuse.unwrap_or(true);
    let rate_limit_per_min = match validate_rate_limit(body.rate_limit_per_min.unwrap_or(120)) {
        Ok(v) => v,
        Err(m) => return err(StatusCode::BAD_REQUEST, m),
    };
    let expires_at = match compute_expires_at(body.expires_in_days) {
        Ok(v) => v,
        Err(m) => return err(StatusCode::BAD_REQUEST, m),
    };

    let generated = integration::generate_api_key();
    let scopes_json = serde_json::to_string(&scopes).unwrap_or_else(|_| "[]".into());
    let host_ids_json = to_nullable_json(&allowed_host_ids);
    let vmids_json = to_nullable_json(&allowed_vmids);
    let cidrs_json = to_nullable_json(&allowed_cidrs);

    let audit_detail = json!({
        "name": name,
        "key_prefix": generated.key_prefix,
        "scopes": scopes,
        "allowed_host_ids": allowed_host_ids,
        "allowed_vmids": allowed_vmids,
        "allowed_cidrs": allowed_cidrs,
        "stop_requires_abuse": stop_requires_abuse,
        "rate_limit_per_min": rate_limit_per_min,
        "expires_at": expires_at,
    })
    .to_string();

    let mut tx = match state.db.begin_with("BEGIN IMMEDIATE").await {
        Ok(tx) => tx,
        Err(e) => {
            tracing::error!("开启事务创建集成密钥失败: {}", e);
            return err(StatusCode::INTERNAL_SERVER_ERROR, "创建集成密钥失败");
        }
    };

    let id = match sqlx::query(
        "INSERT INTO integration_api_keys \
         (name, description, key_prefix, key_hash, scopes_json, allowed_host_ids_json, allowed_vmids_json, allowed_cidrs_json, \
          stop_requires_abuse, rate_limit_per_min, enabled, expires_at, created_by) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)",
    )
    .bind(&name)
    .bind(&description)
    .bind(&generated.key_prefix)
    .bind(&generated.key_hash)
    .bind(&scopes_json)
    .bind(&host_ids_json)
    .bind(&vmids_json)
    .bind(&cidrs_json)
    .bind(if stop_requires_abuse { 1 } else { 0 })
    .bind(rate_limit_per_min)
    .bind(&expires_at)
    .bind(&me.username)
    .execute(&mut *tx)
    .await
    {
        Ok(res) => res.last_insert_rowid(),
        Err(e) => {
            tracing::error!("创建集成密钥失败: {}", e);
            return err(StatusCode::INTERNAL_SERVER_ERROR, "创建集成密钥失败");
        }
    };

    if let Err(e) = audit::log_strict_tx(
        &mut tx,
        &me.username,
        "integration_key.create",
        Some("integration_key"),
        Some(id),
        Some(&audit_detail),
        None,
    )
    .await
    {
        tracing::error!("创建集成密钥审计日志写入失败: {}", e);
        return err(StatusCode::INTERNAL_SERVER_ERROR, "审计日志写入失败，已阻断操作");
    }

    let meta = match integration::fetch_key_meta_conn(&mut tx, id).await {
        Ok(Some(m)) => m,
        Ok(None) => return err(StatusCode::INTERNAL_SERVER_ERROR, "读取新创建的密钥失败"),
        Err(e) => {
            tracing::error!("读取新创建的集成密钥失败: {}", e);
            return err(StatusCode::INTERNAL_SERVER_ERROR, "读取新创建的密钥失败");
        }
    };

    if let Err(e) = tx.commit().await {
        tracing::error!("提交创建集成密钥事务失败: {}", e);
        return err(StatusCode::INTERNAL_SERVER_ERROR, "创建集成密钥失败");
    }

    ok(json!({
        "key": meta,
        "api_key": generated.full_key,
    }))
}

#[derive(Debug, Deserialize)]
pub struct UpdateKeyRequest {
    pub name: Option<String>,
    pub description: Option<String>,
    pub scopes: Option<Vec<String>>,
    pub allowed_host_ids: Option<Vec<i64>>,
    #[serde(default, deserialize_with = "deserialize_vmids_opt")]
    pub allowed_vmids: Option<Vec<String>>,
    pub allowed_cidrs: Option<Vec<String>>,
    pub stop_requires_abuse: Option<bool>,
    pub rate_limit_per_min: Option<i64>,
    pub enabled: Option<bool>,
    pub expires_in_days: Option<i64>,
    #[serde(default)]
    pub clear_expiry: bool,
}

/// PUT /api/integration-keys/{id}
pub async fn update(
    State(state): State<Arc<AppState>>,
    Extension(me): Extension<CurrentUser>,
    Path(id): Path<i64>,
    Json(body): Json<UpdateKeyRequest>,
) -> impl IntoResponse {
    let mut tx = match state.db.begin_with("BEGIN IMMEDIATE").await {
        Ok(tx) => tx,
        Err(e) => {
            tracing::error!("开启事务更新 API Key {} 失败: {}", id, e);
            return err(StatusCode::INTERNAL_SERVER_ERROR, "更新 API Key 失败");
        }
    };

    let existing = match integration::fetch_key_meta_conn(&mut tx, id).await {
        Ok(Some(k)) => k,
        Ok(None) => return err(StatusCode::NOT_FOUND, "API Key 不存在"),
        Err(e) => {
            tracing::error!("查询 API Key {} 失败: {}", id, e);
            return err(StatusCode::INTERNAL_SERVER_ERROR, "查询失败");
        }
    };

    if existing.revoked_at.is_some() {
        return err(StatusCode::CONFLICT, "已吊销的 API Key 不可编辑");
    }

    let name = match &body.name {
        Some(n) => match validate_name(n) {
            Ok(v) => v,
            Err(m) => return err(StatusCode::BAD_REQUEST, m),
        },
        None => existing.name.clone(),
    };
    let description = match &body.description {
        Some(d) => match validate_description(d) {
            Ok(v) => v,
            Err(m) => return err(StatusCode::BAD_REQUEST, m),
        },
        None => existing.description.clone(),
    };
    let scopes = match &body.scopes {
        Some(s) => match integration::validate_scopes(s) {
            Ok(v) => v,
            Err(m) => return err(StatusCode::BAD_REQUEST, m),
        },
        None => existing.scopes.clone(),
    };
    let allowed_host_ids = match &body.allowed_host_ids {
        Some(h) => match validate_host_ids(h) {
            Ok(v) => v,
            Err(m) => return err(StatusCode::BAD_REQUEST, m),
        },
        None => existing.allowed_host_ids.clone(),
    };
    let allowed_vmids = match &body.allowed_vmids {
        Some(v) => match validate_vmids(v) {
            Ok(v) => v,
            Err(m) => return err(StatusCode::BAD_REQUEST, m),
        },
        None => existing.allowed_vmids.clone(),
    };
    let allowed_cidrs = match &body.allowed_cidrs {
        Some(c) => match integration::validate_cidrs(c) {
            Ok(v) => v,
            Err(m) => return err(StatusCode::BAD_REQUEST, m),
        },
        None => existing.allowed_cidrs.clone(),
    };
    let stop_requires_abuse = body
        .stop_requires_abuse
        .unwrap_or(existing.stop_requires_abuse);
    let rate_limit_per_min = match body.rate_limit_per_min {
        Some(v) => match validate_rate_limit(v) {
            Ok(r) => r,
            Err(m) => return err(StatusCode::BAD_REQUEST, m),
        },
        None => existing.rate_limit_per_min,
    };
    let enabled = body.enabled.unwrap_or(existing.enabled);
    let expires_at = if body.clear_expiry {
        None
    } else if body.expires_in_days.is_some() {
        match compute_expires_at(body.expires_in_days) {
            Ok(v) => v,
            Err(m) => return err(StatusCode::BAD_REQUEST, m),
        }
    } else {
        existing.expires_at.clone()
    };

    let audit_detail = json!({
        "name": name,
        "key_prefix": existing.key_prefix,
        "scopes": scopes,
        "allowed_host_ids": allowed_host_ids,
        "allowed_vmids": allowed_vmids,
        "allowed_cidrs": allowed_cidrs,
        "stop_requires_abuse": stop_requires_abuse,
        "rate_limit_per_min": rate_limit_per_min,
        "enabled": enabled,
        "expires_at": expires_at,
    })
    .to_string();

    let scopes_json = serde_json::to_string(&scopes).unwrap_or_else(|_| "[]".into());
    let host_ids_json = to_nullable_json(&allowed_host_ids);
    let vmids_json = to_nullable_json(&allowed_vmids);
    let cidrs_json = to_nullable_json(&allowed_cidrs);

    let res = sqlx::query(
        "UPDATE integration_api_keys SET \
         name = ?, description = ?, scopes_json = ?, allowed_host_ids_json = ?, allowed_vmids_json = ?, allowed_cidrs_json = ?, \
         stop_requires_abuse = ?, rate_limit_per_min = ?, enabled = ?, expires_at = ?, updated_at = CURRENT_TIMESTAMP \
         WHERE id = ? AND revoked_at IS NULL",
    )
    .bind(&name)
    .bind(&description)
    .bind(&scopes_json)
    .bind(&host_ids_json)
    .bind(&vmids_json)
    .bind(&cidrs_json)
    .bind(if stop_requires_abuse { 1 } else { 0 })
    .bind(rate_limit_per_min)
    .bind(if enabled { 1 } else { 0 })
    .bind(&expires_at)
    .bind(id)
    .execute(&mut *tx)
    .await;

    match res {
        Ok(r) if r.rows_affected() == 1 => {}
        Ok(_) => return err(StatusCode::CONFLICT, "API Key 状态已变更（可能已被吊销）"),
        Err(e) => {
            tracing::error!("更新 API Key {} 失败: {}", id, e);
            return err(StatusCode::INTERNAL_SERVER_ERROR, "更新 API Key 失败");
        }
    }

    if let Err(e) = audit::log_strict_tx(
        &mut tx,
        &me.username,
        "integration_key.update",
        Some("integration_key"),
        Some(id),
        Some(&audit_detail),
        None,
    )
    .await
    {
        tracing::error!("更新 API Key {} 审计日志写入失败: {}", id, e);
        return err(StatusCode::INTERNAL_SERVER_ERROR, "审计日志写入失败，已阻断操作");
    }

    let meta = match integration::fetch_key_meta_conn(&mut tx, id).await {
        Ok(Some(m)) => m,
        _ => return err(StatusCode::INTERNAL_SERVER_ERROR, "读取更新后的密钥失败"),
    };

    if let Err(e) = tx.commit().await {
        tracing::error!("提交更新 API Key {} 事务失败: {}", id, e);
        return err(StatusCode::INTERNAL_SERVER_ERROR, "更新 API Key 失败");
    }

    ok(json!(meta))
}

/// POST /api/integration-keys/{id}/rotate
pub async fn rotate(
    State(state): State<Arc<AppState>>,
    Extension(me): Extension<CurrentUser>,
    Path(id): Path<i64>,
) -> impl IntoResponse {
    let mut tx = match state.db.begin_with("BEGIN IMMEDIATE").await {
        Ok(tx) => tx,
        Err(e) => {
            tracing::error!("开启事务轮换 API Key {} 失败: {}", id, e);
            return err(StatusCode::INTERNAL_SERVER_ERROR, "轮换 API Key 失败");
        }
    };

    let existing = match integration::fetch_key_meta_conn(&mut tx, id).await {
        Ok(Some(k)) => k,
        Ok(None) => return err(StatusCode::NOT_FOUND, "API Key 不存在"),
        Err(e) => {
            tracing::error!("查询 API Key {} 失败: {}", id, e);
            return err(StatusCode::INTERNAL_SERVER_ERROR, "查询失败");
        }
    };
    if existing.revoked_at.is_some() {
        return err(StatusCode::CONFLICT, "已吊销的 API Key 不可轮换");
    }

    let generated = integration::generate_api_key();
    let audit_detail = json!({
        "name": existing.name,
        "old_prefix": existing.key_prefix,
        "new_prefix": generated.key_prefix,
    })
    .to_string();

    let res = sqlx::query(
        "UPDATE integration_api_keys SET key_prefix = ?, key_hash = ?, updated_at = CURRENT_TIMESTAMP \
         WHERE id = ? AND revoked_at IS NULL",
    )
    .bind(&generated.key_prefix)
    .bind(&generated.key_hash)
    .bind(id)
    .execute(&mut *tx)
    .await;

    match res {
        Ok(r) if r.rows_affected() == 1 => {}
        Ok(_) => return err(StatusCode::CONFLICT, "API Key 已被吊销，无法轮换"),
        Err(e) => {
            tracing::error!("轮换 API Key {} 失败: {}", id, e);
            return err(StatusCode::INTERNAL_SERVER_ERROR, "轮换 API Key 失败");
        }
    }

    if let Err(e) = audit::log_strict_tx(
        &mut tx,
        &me.username,
        "integration_key.rotate",
        Some("integration_key"),
        Some(id),
        Some(&audit_detail),
        None,
    )
    .await
    {
        tracing::error!("轮换 API Key {} 审计日志写入失败: {}", id, e);
        return err(StatusCode::INTERNAL_SERVER_ERROR, "审计日志写入失败，已阻断操作");
    }

    let meta = match integration::fetch_key_meta_conn(&mut tx, id).await {
        Ok(Some(m)) => m,
        _ => return err(StatusCode::INTERNAL_SERVER_ERROR, "读取轮换后的密钥失败"),
    };

    if let Err(e) = tx.commit().await {
        tracing::error!("提交轮换 API Key {} 事务失败: {}", id, e);
        return err(StatusCode::INTERNAL_SERVER_ERROR, "轮换 API Key 失败");
    }

    ok(json!({
        "key": meta,
        "api_key": generated.full_key,
    }))
}

/// DELETE /api/integration-keys/{id}
pub async fn revoke(
    State(state): State<Arc<AppState>>,
    Extension(me): Extension<CurrentUser>,
    Path(id): Path<i64>,
) -> impl IntoResponse {
    let mut tx = match state.db.begin_with("BEGIN IMMEDIATE").await {
        Ok(tx) => tx,
        Err(e) => {
            tracing::error!("开启事务吊销 API Key {} 失败: {}", id, e);
            return err(StatusCode::INTERNAL_SERVER_ERROR, "吊销 API Key 失败");
        }
    };

    let existing = match integration::fetch_key_meta_conn(&mut tx, id).await {
        Ok(Some(k)) => k,
        Ok(None) => return err(StatusCode::NOT_FOUND, "API Key 不存在"),
        Err(e) => {
            tracing::error!("查询 API Key {} 失败: {}", id, e);
            return err(StatusCode::INTERNAL_SERVER_ERROR, "查询失败");
        }
    };

    // 已吊销 Key 重复调用直接幂等返回元数据，不重复写审计日志
    if existing.revoked_at.is_some() {
        let _ = tx.rollback().await;
        return ok(json!(existing));
    }

    let res = sqlx::query(
        "UPDATE integration_api_keys SET enabled = 0, revoked_at = CURRENT_TIMESTAMP, updated_at = CURRENT_TIMESTAMP \
         WHERE id = ? AND revoked_at IS NULL",
    )
    .bind(id)
    .execute(&mut *tx)
    .await;

    let affected = match res {
        Ok(r) => r.rows_affected(),
        Err(e) => {
            tracing::error!("吊销 API Key {} 失败: {}", id, e);
            return err(StatusCode::INTERNAL_SERVER_ERROR, "吊销 API Key 失败");
        }
    };

    if affected == 1 {
        let audit_detail = json!({
            "name": existing.name,
            "key_prefix": existing.key_prefix,
        })
        .to_string();
        if let Err(e) = audit::log_strict_tx(
            &mut tx,
            &me.username,
            "integration_key.revoke",
            Some("integration_key"),
            Some(id),
            Some(&audit_detail),
            None,
        )
        .await
        {
            tracing::error!("吊销 API Key {} 审计日志写入失败: {}", id, e);
            return err(StatusCode::INTERNAL_SERVER_ERROR, "审计日志写入失败，已阻断操作");
        }
    }

    let meta = match integration::fetch_key_meta_conn(&mut tx, id).await {
        Ok(Some(m)) => m,
        _ => return err(StatusCode::INTERNAL_SERVER_ERROR, "读取吊销后的密钥失败"),
    };

    if let Err(e) = tx.commit().await {
        tracing::error!("提交吊销 API Key {} 事务失败: {}", id, e);
        return err(StatusCode::INTERNAL_SERVER_ERROR, "吊销 API Key 失败");
    }

    ok(json!(meta))
}
