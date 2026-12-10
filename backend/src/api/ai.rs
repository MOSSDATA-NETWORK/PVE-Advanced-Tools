//! AI 助手 REST API 路由处理
use axum::{
    extract::{Extension, Path, Query, State},
    Json,
};
use base64::Engine;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

use crate::ai::provider::{Protocol, ProviderConfig, probe_provider};
use crate::ai::ssrf::{OFFICIAL_LLM_DOMAINS, validate_provider_url};
use crate::auth::{CurrentUser, Role};
use crate::AppState;

// ==================== 全局 AI 策略 ====================

pub async fn get_settings(
    State(state): State<Arc<AppState>>,
    Extension(me): Extension<CurrentUser>,
) -> Json<Value> {
    let settings = crate::ai::load_settings(&state.db).await;
    let can_add_personal = settings.byok_policy != "disabled" || me.role == Role::SuperAdmin;
    let can_use_auto_approve = settings.allow_auto_approve
        && (me.role != Role::Operator || settings.operator_can_approve);
    Json(json!({
        "ok": true,
        "data": {
            "settings": settings,
            "can_add_personal": can_add_personal,
            "can_use_auto_approve": can_use_auto_approve,
            "is_super_admin": me.role == Role::SuperAdmin,
            "official_domains": OFFICIAL_LLM_DOMAINS,
        }
    }))
}

/// 思考强度：空 = 自动；其余为 Claude 的 effort 档位
fn normalize_effort(v: &str) -> Option<&'static str> {
    match v.trim() {
        "" | "auto" => Some(""),
        "low" => Some("low"),
        "medium" => Some("medium"),
        "high" => Some("high"),
        "xhigh" => Some("xhigh"),
        "max" => Some("max"),
        _ => None,
    }
}

#[derive(Deserialize)]
pub struct UpdateSettingsReq {
    pub byok_policy: String,
    pub default_ip_mode: String,
    #[serde(default = "default_approval_mode")]
    pub default_approval_mode: String,
    #[serde(default = "default_true")]
    pub allow_auto_approve: bool,
    pub tenant_tools_local_only: bool,
    pub operator_can_approve: bool,
    pub default_daily_token_limit: i64,
    pub max_steps_per_turn: i64,
    pub max_ssh_per_session: i64,
    pub session_retention_days: i64,
    #[serde(default)]
    pub default_model_key: String,
}

fn default_approval_mode() -> String {
    "ask".to_string()
}

pub async fn put_settings(
    State(state): State<Arc<AppState>>,
    Extension(me): Extension<CurrentUser>,
    Json(body): Json<UpdateSettingsReq>,
) -> Json<Value> {
    if !matches!(body.byok_policy.as_str(), "allow_any_public" | "official_only" | "disabled") {
        return Json(json!({"ok": false, "error": "byok_policy 参数无效"}));
    }
    if !matches!(body.default_ip_mode.as_str(), "pseudonym" | "preserve" | "redact") {
        return Json(json!({"ok": false, "error": "default_ip_mode 参数无效"}));
    }
    if !matches!(body.default_approval_mode.as_str(), "ask" | "auto") {
        return Json(json!({"ok": false, "error": "default_approval_mode 仅支持 ask / auto"}));
    }
    let effective_default_approval = if body.allow_auto_approve {
        body.default_approval_mode.as_str()
    } else {
        "ask"
    };
    let res = sqlx::query(
        "UPDATE ai_settings SET byok_policy = ?, default_ip_mode = ?, default_approval_mode = ?, \
         allow_auto_approve = ?, tenant_tools_local_only = ?, \
         operator_can_approve = ?, default_daily_token_limit = ?, max_steps_per_turn = ?, \
         max_ssh_per_session = ?, session_retention_days = ?, default_model_key = ?, updated_at = CURRENT_TIMESTAMP WHERE id = 1"
    )
    .bind(&body.byok_policy)
    .bind(&body.default_ip_mode)
    .bind(effective_default_approval)
    .bind(if body.allow_auto_approve { 1i64 } else { 0i64 })
    .bind(if body.tenant_tools_local_only { 1i64 } else { 0i64 })
    .bind(if body.operator_can_approve { 1i64 } else { 0i64 })
    .bind(body.default_daily_token_limit.max(0))
    .bind(body.max_steps_per_turn.clamp(1, 30))
    .bind(body.max_ssh_per_session.clamp(5, 300))
    .bind(body.session_retention_days.max(0))
    .bind(body.default_model_key.trim())
    .execute(&state.db)
    .await;

    match res {
        Ok(_) => {
            crate::audit::log(
                &state.db,
                &me.username,
                "ai.settings_update",
                Some("ai_settings"),
                Some(1),
                Some(&format!(
                    "byok={} ip={} approval={} allow_auto={} op_approve={}",
                    body.byok_policy,
                    body.default_ip_mode,
                    effective_default_approval,
                    body.allow_auto_approve,
                    body.operator_can_approve
                )),
                None,
            )
            .await;
            Json(json!({"ok": true, "message": "AI 全局策略已保存"}))
        }
        Err(e) => Json(json!({"ok": false, "error": e.to_string()})),
    }
}

// ==================== Provider 管理（全局共享+授权 / 个人 BYOK） ====================

#[derive(Deserialize)]
pub struct GrantSpec {
    pub grant_type: String,
    #[serde(default)]
    pub target_value: String,
}

#[derive(Deserialize)]
pub struct UpsertProviderReq {
    pub name: String,
    pub protocol: String,
    pub base_url: String,
    #[serde(default)]
    pub api_key: String,
    #[serde(default)]
    pub model: String,
    #[serde(default)]
    pub models: Vec<String>,
    #[serde(default)]
    pub allow_private_net: bool,
    #[serde(default)]
    pub supports_vision: bool,
    #[serde(default = "default_true")]
    pub supports_tools: bool,
    #[serde(default = "default_ctx")]
    pub max_context_tokens: i64,
    #[serde(default)]
    pub daily_token_limit: i64,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub grants: Option<Vec<GrantSpec>>,
}

fn parse_provider_models(models_json: &str, primary_model: &str) -> Vec<String> {
    let mut list: Vec<String> = serde_json::from_str::<Vec<String>>(models_json)
        .unwrap_or_default()
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let prim = primary_model.trim();
    if list.is_empty() && !prim.is_empty() {
        list.push(prim.to_string());
    }
    list
}

fn default_true() -> bool {
    true
}
fn default_ctx() -> i64 {
    128000
}

fn key_hint(key: &str) -> String {
    let k = key.trim();
    if k.is_empty() {
        return "（无 Key）".to_string();
    }
    let chars: Vec<char> = k.chars().collect();
    if chars.len() <= 4 {
        return "****".to_string();
    }
    let tail: String = chars[chars.len() - 4..].iter().collect();
    format!("••••{}", tail)
}

#[derive(sqlx::FromRow)]
struct ProviderListRow {
    id: i64,
    name: String,
    scope: String,
    owner_user_id: Option<i64>,
    protocol: String,
    base_url: String,
    api_key_hint: String,
    model: String,
    models_json: String,
    allow_private_net: i64,
    supports_vision: i64,
    supports_tools: i64,
    max_context_tokens: i64,
    daily_token_limit: i64,
    enabled: i64,
}

pub async fn list_providers(
    State(state): State<Arc<AppState>>,
    Extension(me): Extension<CurrentUser>,
) -> Json<Value> {
    let rows: Vec<ProviderListRow> = sqlx::query_as(
        "SELECT id, name, scope, owner_user_id, protocol, base_url, api_key_hint, model, models_json, \
         allow_private_net, supports_vision, supports_tools, max_context_tokens, daily_token_limit, enabled \
         FROM ai_providers ORDER BY scope ASC, id ASC"
    )
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();

    let mut usable = Vec::new();
    let mut managed_global = Vec::new();
    let mut personal = Vec::new();

    for r in rows {
        let grants: Vec<Value> = if r.scope == "global" && me.role == Role::SuperAdmin {
            sqlx::query_as::<_, (String, String)>(
                "SELECT grant_type, target_value FROM ai_provider_grants WHERE provider_id = ? ORDER BY id ASC"
            )
            .bind(r.id)
            .fetch_all(&state.db)
            .await
            .unwrap_or_default()
            .into_iter()
            .map(|(gt, tv)| json!({"grant_type": gt, "target_value": tv}))
            .collect()
        } else {
            vec![]
        };

        let models = parse_provider_models(&r.models_json, &r.model);
        let item = json!({
            "id": r.id,
            "name": r.name,
            "scope": r.scope,
            "owner_user_id": r.owner_user_id,
            "protocol": r.protocol,
            "base_url": r.base_url,
            "api_key_hint": r.api_key_hint,
            "model": r.model,
            "models": models,
            "allow_private_net": r.allow_private_net != 0,
            "supports_vision": r.supports_vision != 0,
            "supports_tools": r.supports_tools != 0,
            "max_context_tokens": r.max_context_tokens,
            "daily_token_limit": r.daily_token_limit,
            "enabled": r.enabled != 0,
            "grants": grants,
        });

        if r.scope == "global" && me.role == Role::SuperAdmin {
            managed_global.push(item.clone());
        }
        if r.scope == "personal" && r.owner_user_id == Some(me.id) {
            personal.push(item.clone());
        }
        if crate::ai::can_user_use_provider(&state.db, &me, r.id).await.unwrap_or(false) {
            usable.push(item);
        }
    }

    // 超级管理员额外返回用户列表供勾选授权对象
    let users: Vec<Value> = if me.role == Role::SuperAdmin {
        sqlx::query_as::<_, (i64, String, String, i64)>(
            "SELECT id, username, COALESCE(role, 'operator'), enabled FROM users ORDER BY id ASC"
        )
        .fetch_all(&state.db)
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|(id, u, r, en)| json!({"id": id, "username": u, "role": r, "enabled": en != 0}))
        .collect()
    } else {
        vec![]
    };

    Json(json!({
        "ok": true,
        "data": {
            "usable": usable,
            "global": managed_global,
            "personal": personal,
            "users": users,
        }
    }))
}

pub async fn create_global_provider(
    State(state): State<Arc<AppState>>,
    Extension(me): Extension<CurrentUser>,
    Json(body): Json<UpsertProviderReq>,
) -> Json<Value> {
    upsert_provider_impl(&state, &me, None, "global", body).await
}

pub async fn update_global_provider(
    State(state): State<Arc<AppState>>,
    Extension(me): Extension<CurrentUser>,
    Path(id): Path<i64>,
    Json(body): Json<UpsertProviderReq>,
) -> Json<Value> {
    upsert_provider_impl(&state, &me, Some(id), "global", body).await
}

pub async fn delete_global_provider(
    State(state): State<Arc<AppState>>,
    Extension(me): Extension<CurrentUser>,
    Path(id): Path<i64>,
) -> Json<Value> {
    match sqlx::query("DELETE FROM ai_providers WHERE id = ? AND scope = 'global'")
        .bind(id)
        .execute(&state.db)
        .await
    {
        Ok(r) if r.rows_affected() > 0 => {
            crate::audit::log(&state.db, &me.username, "ai.provider_global_delete", Some("ai_provider"), Some(id), None, None).await;
            Json(json!({"ok": true, "message": "共享模型已删除"}))
        }
        Ok(_) => Json(json!({"ok": false, "error": "模型不存在"})),
        Err(e) => Json(json!({"ok": false, "error": e.to_string()})),
    }
}

pub async fn create_personal_provider(
    State(state): State<Arc<AppState>>,
    Extension(me): Extension<CurrentUser>,
    Json(body): Json<UpsertProviderReq>,
) -> Json<Value> {
    let settings = crate::ai::load_settings(&state.db).await;
    if settings.byok_policy == "disabled" && me.role != Role::SuperAdmin {
        return Json(json!({"ok": false, "error": "超级管理员已禁用个人自带 AI 配置，请联系管理员申请共享模型授权"}));
    }
    upsert_provider_impl(&state, &me, None, "personal", body).await
}

pub async fn update_personal_provider(
    State(state): State<Arc<AppState>>,
    Extension(me): Extension<CurrentUser>,
    Path(id): Path<i64>,
    Json(body): Json<UpsertProviderReq>,
) -> Json<Value> {
    let owner: Option<Option<i64>> = sqlx::query_scalar(
        "SELECT owner_user_id FROM ai_providers WHERE id = ? AND scope = 'personal'"
    )
    .bind(id)
    .fetch_optional(&state.db)
    .await
    .ok();
    if owner != Some(Some(me.id)) {
        return Json(json!({"ok": false, "error": "无权修改该个人模型"}));
    }
    upsert_provider_impl(&state, &me, Some(id), "personal", body).await
}

pub async fn delete_personal_provider(
    State(state): State<Arc<AppState>>,
    Extension(me): Extension<CurrentUser>,
    Path(id): Path<i64>,
) -> Json<Value> {
    match sqlx::query("DELETE FROM ai_providers WHERE id = ? AND scope = 'personal' AND owner_user_id = ?")
        .bind(id)
        .bind(me.id)
        .execute(&state.db)
        .await
    {
        Ok(r) if r.rows_affected() > 0 => {
            crate::audit::log(&state.db, &me.username, "ai.provider_personal_delete", Some("ai_provider"), Some(id), None, None).await;
            Json(json!({"ok": true, "message": "个人模型已删除"}))
        }
        Ok(_) => Json(json!({"ok": false, "error": "个人模型不存在"})),
        Err(e) => Json(json!({"ok": false, "error": e.to_string()})),
    }
}

async fn upsert_provider_impl(
    state: &Arc<AppState>,
    me: &CurrentUser,
    existing_id: Option<i64>,
    scope: &str,
    body: UpsertProviderReq,
) -> Json<Value> {
    let name = body.name.trim();
    if name.is_empty() {
        return Json(json!({"ok": false, "error": "显示名称不能为空"}));
    }
    let mut clean_models: Vec<String> = Vec::new();
    let mut seen_models = std::collections::HashSet::new();
    for raw_m in &body.models {
        let m = raw_m.trim();
        if !m.is_empty() && m.len() <= 128 && !m.chars().any(|c| c.is_control()) && seen_models.insert(m.to_string()) {
            clean_models.push(m.to_string());
            if clean_models.len() >= 500 {
                break;
            }
        }
    }
    let req_primary = body.model.trim();
    if clean_models.is_empty() && !req_primary.is_empty() {
        clean_models.push(req_primary.to_string());
    }
    if clean_models.is_empty() {
        return Json(json!({"ok": false, "error": "请先获取模型列表并勾选，或至少手动添加一个模型 ID"}));
    }
    let primary_model = if !req_primary.is_empty() && clean_models.iter().any(|m| m == req_primary) {
        req_primary.to_string()
    } else {
        clean_models[0].clone()
    };
    let models_json = serde_json::to_string(&clean_models).unwrap_or_else(|_| "[]".into());
    let model = primary_model.as_str();
    if !matches!(body.protocol.as_str(), "anthropic" | "openai") {
        return Json(json!({"ok": false, "error": "协议仅支持 anthropic 或 openai"}));
    }

    // 个人 BYOK 严禁内网直连
    let allow_private = scope == "global" && body.allow_private_net;
    let settings = crate::ai::load_settings(&state.db).await;
    let official_only = scope == "personal" && settings.byok_policy == "official_only";
    let valid_url = match validate_provider_url(&body.base_url, allow_private, official_only) {
        Ok(u) => u.to_string().trim_end_matches('/').to_string(),
        Err(e) => return Json(json!({"ok": false, "error": e.to_string()})),
    };

    let (api_key_enc, hint) = if !body.api_key.trim().is_empty() {
        let k = body.api_key.trim();
        let enc = crate::crypto::encrypt(k, &state.master_key);
        (enc, key_hint(k))
    } else if let Some(id) = existing_id {
        let prev: Option<(String, String)> = sqlx::query_as(
            "SELECT api_key_encrypted, api_key_hint FROM ai_providers WHERE id = ? AND scope = ?"
        )
        .bind(id)
        .bind(scope)
        .fetch_optional(&state.db)
        .await
        .ok()
        .flatten();
        match prev {
            Some(p) => p,
            None => return Json(json!({"ok": false, "error": "模型记录不存在或类型不匹配"})),
        }
    } else if allow_private {
        // 本地自建模型（Ollama/vLLM）允许无 API Key
        (String::new(), "（本地免 Key）".to_string())
    } else {
        return Json(json!({"ok": false, "error": "公网 API 必须填写 API Key"}));
    };

    let mut tx = match state.db.begin().await {
        Ok(t) => t,
        Err(e) => return Json(json!({"ok": false, "error": e.to_string()})),
    };

    let provider_id = if let Some(id) = existing_id {
        let res = sqlx::query(
            "UPDATE ai_providers SET name=?, protocol=?, base_url=?, api_key_encrypted=?, api_key_hint=?, \
             model=?, models_json=?, allow_private_net=?, supports_vision=?, supports_tools=?, max_context_tokens=?, \
             daily_token_limit=?, enabled=?, updated_at=CURRENT_TIMESTAMP WHERE id=? AND scope=?"
        )
        .bind(name)
        .bind(&body.protocol)
        .bind(&valid_url)
        .bind(&api_key_enc)
        .bind(&hint)
        .bind(model)
        .bind(&models_json)
        .bind(if allow_private { 1i64 } else { 0i64 })
        .bind(if body.supports_vision { 1i64 } else { 0i64 })
        .bind(if body.supports_tools { 1i64 } else { 0i64 })
        .bind(body.max_context_tokens.clamp(8192, 2_000_000))
        .bind(body.daily_token_limit.max(0))
        .bind(if body.enabled { 1i64 } else { 0i64 })
        .bind(id)
        .bind(scope)
        .execute(&mut *tx)
        .await;
        match res {
            Ok(r) if r.rows_affected() > 0 => id,
            Ok(_) => return Json(json!({"ok": false, "error": "模型记录不存在或无权修改该作用域"})),
            Err(e) => return Json(json!({"ok": false, "error": e.to_string()})),
        }
    } else {
        let owner_id = if scope == "personal" { Some(me.id) } else { None };
        match sqlx::query(
            "INSERT INTO ai_providers (name, scope, owner_user_id, protocol, base_url, api_key_encrypted, api_key_hint, \
             model, models_json, allow_private_net, supports_vision, supports_tools, max_context_tokens, daily_token_limit, enabled) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
        )
        .bind(name)
        .bind(scope)
        .bind(owner_id)
        .bind(&body.protocol)
        .bind(&valid_url)
        .bind(&api_key_enc)
        .bind(&hint)
        .bind(model)
        .bind(&models_json)
        .bind(if allow_private { 1i64 } else { 0i64 })
        .bind(if body.supports_vision { 1i64 } else { 0i64 })
        .bind(if body.supports_tools { 1i64 } else { 0i64 })
        .bind(body.max_context_tokens.clamp(8192, 2_000_000))
        .bind(body.daily_token_limit.max(0))
        .bind(if body.enabled { 1i64 } else { 0i64 })
        .execute(&mut *tx)
        .await
        {
            Ok(r) => r.last_insert_rowid(),
            Err(e) => return Json(json!({"ok": false, "error": e.to_string()})),
        }
    };

    if scope == "global" {
        if let Some(grants) = body.grants {
            let _ = sqlx::query("DELETE FROM ai_provider_grants WHERE provider_id = ?")
                .bind(provider_id)
                .execute(&mut *tx)
                .await;
            for g in grants {
                if !matches!(g.grant_type.as_str(), "all" | "role" | "user") {
                    continue;
                }
                let tv = if g.grant_type == "all" { "" } else { g.target_value.trim() };
                let _ = sqlx::query(
                    "INSERT OR IGNORE INTO ai_provider_grants (provider_id, grant_type, target_value) VALUES (?, ?, ?)"
                )
                .bind(provider_id)
                .bind(&g.grant_type)
                .bind(tv)
                .execute(&mut *tx)
                .await;
            }
        }
    }

    if let Err(e) = tx.commit().await {
        return Json(json!({"ok": false, "error": e.to_string()}));
    }

    crate::audit::log(
        &state.db,
        &me.username,
        if scope == "global" { "ai.provider_global_save" } else { "ai.provider_personal_save" },
        Some("ai_provider"),
        Some(provider_id),
        Some(&format!("{} ({} / {})", name, body.protocol, model)),
        None,
    )
    .await;

    Json(json!({"ok": true, "data": {"id": provider_id}, "message": "模型配置已保存"}))
}

#[derive(Deserialize)]
pub struct TestProviderReq {
    pub provider_id: Option<i64>,
    pub protocol: Option<String>,
    pub base_url: Option<String>,
    pub api_key: Option<String>,
    pub model: Option<String>,
    #[serde(default)]
    pub allow_private_net: Option<bool>,
    #[serde(default)]
    pub supports_vision: Option<bool>,
}

pub async fn test_provider(
    State(state): State<Arc<AppState>>,
    Extension(me): Extension<CurrentUser>,
    Json(body): Json<TestProviderReq>,
) -> Json<Value> {
    let mut can_persist_probe = false;
    let cfg = if let Some(pid) = body.provider_id {
        let mut loaded = match crate::ai::load_provider_for_user(&state.db, &state.master_key, &me, pid).await {
            Ok(c) => c,
            Err(e) => return Json(json!({"ok": false, "error": e.to_string()})),
        };
        let meta: Option<(String, Option<i64>)> = sqlx::query_as(
            "SELECT scope, owner_user_id FROM ai_providers WHERE id = ?"
        )
        .bind(pid)
        .fetch_optional(&state.db)
        .await
        .ok()
        .flatten();
        let can_manage = match meta {
            Some((ref scope, owner_id)) => {
                (scope == "global" && me.role == Role::SuperAdmin)
                    || (scope == "personal" && owner_id == Some(me.id))
            }
            None => false,
        };

        let has_overlay = body.base_url.as_deref().map(|s| !s.trim().is_empty()).unwrap_or(false)
            || body.model.as_deref().map(|s| !s.trim().is_empty()).unwrap_or(false)
            || body.protocol.as_deref().map(|s| !s.trim().is_empty()).unwrap_or(false)
            || body.allow_private_net.is_some()
            || body.supports_vision.is_some();

        // 编辑已有 Provider 且留空 Key 时：仅在具备管理权限时叠加表单修改字段并重新过 SSRF/BYOK 校验，复用已存 Key
        if has_overlay {
            if !can_manage {
                return Json(json!({"ok": false, "error": "无权修改该模型的测试参数"}));
            }
            if let Some(proto) = body.protocol.as_deref().filter(|s| !s.trim().is_empty()) {
                loaded.protocol = Protocol::from_db(proto);
            }
            if let Some(m) = body.model.as_deref().map(|s| s.trim()).filter(|s| !s.is_empty()) {
                loaded.model = m.to_string();
            }
            if let Some(ap) = body.allow_private_net {
                loaded.allow_private_net = loaded.scope == "global" && me.role == Role::SuperAdmin && ap;
            }
            if let Some(sv) = body.supports_vision {
                loaded.supports_vision = sv;
            }
            if let Some(bu) = body.base_url.as_deref().map(|s| s.trim()).filter(|s| !s.is_empty()) {
                let settings = crate::ai::load_settings(&state.db).await;
                let official_only = loaded.scope == "personal"
                    && me.role != Role::SuperAdmin
                    && settings.byok_policy == "official_only";
                let valid_url = match validate_provider_url(bu, loaded.allow_private_net, official_only) {
                    Ok(u) => u.to_string().trim_end_matches('/').to_string(),
                    Err(e) => return Json(json!({"ok": false, "error": e.to_string()})),
                };
                loaded.base_url = valid_url;
            }
            if let Some(k) = body.api_key.as_deref().map(|s| s.trim()).filter(|s| !s.is_empty()) {
                loaded.api_key = k.to_string();
            }
        }
        // 仅当调用者具备管理权限且未叠加未保存表单修改时，才允许回写 supports_tools（杜绝运维员修改共享 Provider）
        can_persist_probe = can_manage && !has_overlay;
        loaded
    } else {
        let protocol = body.protocol.as_deref().unwrap_or("openai");
        let base_url = body.base_url.as_deref().unwrap_or("");
        let model = body.model.as_deref().unwrap_or("");
        let api_key = body.api_key.as_deref().unwrap_or("").trim().to_string();
        if base_url.is_empty() || model.is_empty() {
            return Json(json!({"ok": false, "error": "请填写 API 地址和模型 ID"}));
        }
        let allow_private = me.role == Role::SuperAdmin && body.allow_private_net.unwrap_or(false);
        let settings = crate::ai::load_settings(&state.db).await;
        if me.role != Role::SuperAdmin && settings.byok_policy == "disabled" {
            return Json(json!({"ok": false, "error": "当前全局策略已禁止个人自带模型，不可测试外部模型接口"}));
        }
        let official_only = me.role != Role::SuperAdmin && settings.byok_policy == "official_only";
        let valid_url = match validate_provider_url(base_url, allow_private, official_only) {
            Ok(u) => u.to_string().trim_end_matches('/').to_string(),
            Err(e) => return Json(json!({"ok": false, "error": e.to_string()})),
        };
        ProviderConfig {
            id: 0,
            name: "probe".into(),
            scope: if me.role == Role::SuperAdmin { "global".into() } else { "personal".into() },
            protocol: Protocol::from_db(protocol),
            base_url: valid_url,
            api_key,
            model: model.to_string(),
            allow_private_net: allow_private,
            supports_vision: body.supports_vision.unwrap_or(false),
            supports_tools: true,
            max_context_tokens: 128000,
            effort: None,
        }
    };

    let vault = crate::ai::redact::SecretVault::load_from_db(&state.db, &state.master_key).await;
    let result = probe_provider(&cfg, &vault).await;
    if can_persist_probe {
        if let Some(pid) = body.provider_id {
            if result.ok {
                let _ = sqlx::query("UPDATE ai_providers SET supports_tools = ? WHERE id = ?")
                    .bind(if result.supports_tools { 1i64 } else { 0i64 })
                    .bind(pid)
                    .execute(&state.db)
                    .await;
            }
        }
    }
    Json(json!({"ok": result.ok, "data": result, "error": if result.ok { Value::Null } else { json!(result.message) }}))
}

#[derive(Deserialize)]
pub struct FetchModelsReq {
    pub provider_id: Option<i64>,
    pub protocol: Option<String>,
    pub base_url: Option<String>,
    pub api_key: Option<String>,
    #[serde(default)]
    pub allow_private_net: Option<bool>,
}

/// 从上游 Provider 实时拉取可用模型列表（供前端多选导入，默认全选）
pub async fn fetch_provider_models(
    State(state): State<Arc<AppState>>,
    Extension(me): Extension<CurrentUser>,
    Json(body): Json<FetchModelsReq>,
) -> Json<Value> {
    let cfg = if let Some(pid) = body.provider_id {
        let mut loaded = match crate::ai::load_provider_for_user(&state.db, &state.master_key, &me, pid).await {
            Ok(c) => c,
            Err(e) => return Json(json!({"ok": false, "error": e.to_string()})),
        };
        let meta: Option<(String, Option<i64>)> = sqlx::query_as(
            "SELECT scope, owner_user_id FROM ai_providers WHERE id = ?"
        )
        .bind(pid)
        .fetch_optional(&state.db)
        .await
        .ok()
        .flatten();
        let can_manage = match meta {
            Some((ref scope, owner_id)) => {
                (scope == "global" && me.role == Role::SuperAdmin)
                    || (scope == "personal" && owner_id == Some(me.id))
            }
            None => false,
        };
        let has_overlay = body.base_url.as_deref().map(|s| !s.trim().is_empty()).unwrap_or(false)
            || body.protocol.as_deref().map(|s| !s.trim().is_empty()).unwrap_or(false)
            || body.allow_private_net.is_some()
            || body.api_key.as_deref().map(|s| !s.trim().is_empty()).unwrap_or(false);
        if has_overlay {
            if !can_manage {
                return Json(json!({"ok": false, "error": "无权修改该模型的拉取参数"}));
            }
            if let Some(proto) = body.protocol.as_deref().filter(|s| !s.trim().is_empty()) {
                loaded.protocol = Protocol::from_db(proto);
            }
            if let Some(ap) = body.allow_private_net {
                loaded.allow_private_net = loaded.scope == "global" && me.role == Role::SuperAdmin && ap;
            }
            if let Some(bu) = body.base_url.as_deref().map(|s| s.trim()).filter(|s| !s.is_empty()) {
                let settings = crate::ai::load_settings(&state.db).await;
                let official_only = loaded.scope == "personal"
                    && me.role != Role::SuperAdmin
                    && settings.byok_policy == "official_only";
                let valid_url = match validate_provider_url(bu, loaded.allow_private_net, official_only) {
                    Ok(u) => u.to_string().trim_end_matches('/').to_string(),
                    Err(e) => return Json(json!({"ok": false, "error": e.to_string()})),
                };
                loaded.base_url = valid_url;
            }
            if let Some(k) = body.api_key.as_deref().map(|s| s.trim()).filter(|s| !s.is_empty()) {
                loaded.api_key = k.to_string();
            }
        }
        loaded
    } else {
        let protocol = body.protocol.as_deref().unwrap_or("openai");
        let base_url = body.base_url.as_deref().unwrap_or("").trim();
        let api_key = body.api_key.as_deref().unwrap_or("").trim().to_string();
        if base_url.is_empty() {
            return Json(json!({"ok": false, "error": "请先填写 API Base URL"}));
        }
        let allow_private = me.role == Role::SuperAdmin && body.allow_private_net.unwrap_or(false);
        let settings = crate::ai::load_settings(&state.db).await;
        if me.role != Role::SuperAdmin && settings.byok_policy == "disabled" {
            return Json(json!({"ok": false, "error": "当前全局策略已禁止个人自带模型"}));
        }
        let official_only = me.role != Role::SuperAdmin && settings.byok_policy == "official_only";
        let valid_url = match validate_provider_url(base_url, allow_private, official_only) {
            Ok(u) => u.to_string().trim_end_matches('/').to_string(),
            Err(e) => return Json(json!({"ok": false, "error": e.to_string()})),
        };
        ProviderConfig {
            id: 0,
            name: "fetch".into(),
            scope: if me.role == Role::SuperAdmin { "global".into() } else { "personal".into() },
            protocol: Protocol::from_db(protocol),
            base_url: valid_url,
            api_key,
            model: String::new(),
            allow_private_net: allow_private,
            supports_vision: false,
            supports_tools: true,
            max_context_tokens: 128000,
            effort: None,
        }
    };

    let vault = crate::ai::redact::SecretVault::load_from_db(&state.db, &state.master_key).await;
    match crate::ai::provider::fetch_remote_models(&cfg, &vault).await {
        Ok(models) => Json(json!({"ok": true, "data": {"models": models}})),
        Err(e) => Json(json!({"ok": false, "error": e.to_string()})),
    }
}

// ==================== Skill 管理（super_admin 导入、定级、锁哈希） ====================

pub async fn list_skills(State(state): State<Arc<AppState>>) -> Json<Value> {
    match crate::ai::skills::list_skills(&state.db).await {
        Ok(list) => Json(json!({"ok": true, "data": list})),
        Err(e) => Json(json!({"ok": false, "error": e.to_string()})),
    }
}

pub async fn list_skill_files(
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
) -> Json<Value> {
    match crate::ai::skills::list_skill_files(&state.db, id).await {
        Ok(files) => Json(json!({"ok": true, "data": files})),
        Err(e) => Json(json!({"ok": false, "error": e.to_string()})),
    }
}

#[derive(Deserialize)]
pub struct ImportSkillZipReq {
    pub filename: String,
    pub content_base64: String,
}

pub async fn import_skill_zip(
    State(state): State<Arc<AppState>>,
    Extension(me): Extension<CurrentUser>,
    Json(body): Json<ImportSkillZipReq>,
) -> Json<Value> {
    let bytes = match base64::engine::general_purpose::STANDARD.decode(body.content_base64.trim()) {
        Ok(b) => b,
        Err(_) => return Json(json!({"ok": false, "error": "Base64 内容解码失败"})),
    };
    match crate::ai::skills::import_skill_zip(&state.db, &bytes, &body.filename, &me.username, me.role).await {
        Ok(skill) => {
            crate::audit::log(
                &state.db,
                &me.username,
                "ai.skill_import",
                Some("ai_skill"),
                Some(skill.id),
                Some(&format!("{} ({} 个文件，{} 个脚本)", skill.name, skill.file_count, skill.scripts.len())),
                None,
            )
            .await;
            Json(json!({"ok": true, "data": skill, "message": format!("Skill「{}」导入成功，请核对并定级其中的只读脚本", skill.name)}))
        }
        Err(e) => Json(json!({"ok": false, "error": e.to_string()})),
    }
}

#[derive(Deserialize)]
pub struct ToggleSkillReq {
    pub enabled: bool,
}

pub async fn toggle_skill(
    State(state): State<Arc<AppState>>,
    Extension(me): Extension<CurrentUser>,
    Path(id): Path<i64>,
    Json(body): Json<ToggleSkillReq>,
) -> Json<Value> {
    match sqlx::query("UPDATE ai_skills SET enabled = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?")
        .bind(if body.enabled { 1i64 } else { 0i64 })
        .bind(id)
        .execute(&state.db)
        .await
    {
        Ok(r) if r.rows_affected() > 0 => {
            crate::audit::log(&state.db, &me.username, "ai.skill_toggle", Some("ai_skill"), Some(id), Some(if body.enabled { "enabled" } else { "disabled" }), None).await;
            Json(json!({"ok": true}))
        }
        Ok(_) => Json(json!({"ok": false, "error": "Skill 不存在"})),
        Err(e) => Json(json!({"ok": false, "error": e.to_string()})),
    }
}

pub async fn delete_skill(
    State(state): State<Arc<AppState>>,
    Extension(me): Extension<CurrentUser>,
    Path(id): Path<i64>,
) -> Json<Value> {
    match sqlx::query("DELETE FROM ai_skills WHERE id = ?")
        .bind(id)
        .execute(&state.db)
        .await
    {
        Ok(r) if r.rows_affected() > 0 => {
            crate::audit::log(&state.db, &me.username, "ai.skill_delete", Some("ai_skill"), Some(id), None, None).await;
            Json(json!({"ok": true, "message": "Skill 已删除"}))
        }
        Ok(_) => Json(json!({"ok": false, "error": "Skill 不存在"})),
        Err(e) => Json(json!({"ok": false, "error": e.to_string()})),
    }
}

#[derive(Deserialize)]
pub struct ImportSkillGitHubReq {
    pub url: String,
    #[serde(default)]
    pub git_ref: Option<String>,
    #[serde(default)]
    pub subpath: Option<String>,
    #[serde(default)]
    pub github_token: Option<String>,
}

pub async fn import_skill_github(
    State(state): State<Arc<AppState>>,
    Extension(me): Extension<CurrentUser>,
    Json(body): Json<ImportSkillGitHubReq>,
) -> Json<Value> {
    match crate::ai::skills::import_skill_from_github(
        &state.db,
        &body.url,
        body.git_ref.as_deref(),
        body.subpath.as_deref(),
        body.github_token.as_deref(),
        &me.username,
        me.role,
    )
    .await
    {
        Ok((skill, canonical_source)) => {
            crate::audit::log(
                &state.db,
                &me.username,
                "ai.skill_import_github",
                Some("ai_skill"),
                Some(skill.id),
                Some(&format!(
                    "{} from {} ({} 文件，{} 脚本，脚本默认未定级)",
                    skill.name,
                    canonical_source,
                    skill.file_count,
                    skill.scripts.len()
                )),
                None,
            )
            .await;
            Json(json!({
                "ok": true,
                "data": skill,
                "message": format!("已从 GitHub 导入 Skill「{}」，其中脚本默认未定级不可执行，请审核后手动定级", skill.name)
            }))
        }
        Err(e) => Json(json!({"ok": false, "error": e.to_string()})),
    }
}

pub async fn seed_builtin_skills(
    State(state): State<Arc<AppState>>,
    Extension(me): Extension<CurrentUser>,
) -> Json<Value> {
    match crate::ai::builtin_skills::seed_builtin_skills(&state.db, true, &me.username).await {
        Ok(n) => {
            crate::audit::log(
                &state.db,
                &me.username,
                "ai.skill_seed_builtin",
                Some("ai_skill"),
                None,
                Some(&format!("restored {} builtin PVE skills", n)),
                None,
            )
            .await;
            Json(json!({"ok": true, "message": format!("已恢复 {} 个内置脱敏 PVE 运维 Skill 与默认安全定级", n)}))
        }
        Err(e) => Json(json!({"ok": false, "error": e.to_string()})),
    }
}

#[derive(Deserialize)]
pub struct ClassifyScriptReq {
    pub risk_level: String,
    #[serde(default)]
    pub allowed_subcommands: Vec<String>,
    #[serde(default = "default_script_timeout")]
    pub timeout_secs: i64,
}
fn default_script_timeout() -> i64 {
    60
}

pub async fn classify_script(
    State(state): State<Arc<AppState>>,
    Extension(me): Extension<CurrentUser>,
    Path(script_id): Path<i64>,
    Json(body): Json<ClassifyScriptReq>,
) -> Json<Value> {
    match crate::ai::skills::classify_script(
        &state.db,
        script_id,
        &body.risk_level,
        &body.allowed_subcommands,
        body.timeout_secs,
        &me.username,
    )
    .await
    {
        Ok(info) => {
            crate::audit::log(
                &state.db,
                &me.username,
                "ai.skill_script_classify",
                Some("ai_skill_script"),
                Some(script_id),
                Some(&format!("{} -> {} ({:?})", info.rel_path, info.risk_level, info.allowed_subcommands)),
                None,
            )
            .await;
            Json(json!({"ok": true, "data": info, "message": "脚本定级已保存并锁定当前 SHA-256"}))
        }
        Err(e) => Json(json!({"ok": false, "error": e.to_string()})),
    }
}

// ==================== 持久化会话（永久保留，随时恢复继续工作） ====================

#[derive(Deserialize)]
pub struct ListSessionsQuery {
    #[serde(default)]
    pub include_archived: bool,
}

#[derive(sqlx::FromRow)]
struct SessionListRow {
    id: i64,
    title: String,
    provider_id: Option<i64>,
    model_name: Option<String>,
    scope_mode: String,
    bound_host_ids_json: String,
    bound_vmid: Option<String>,
    ip_mode: String,
    approval_mode: String,
    thinking_effort: String,
    status: String,
    total_input_tokens: i64,
    total_output_tokens: i64,
    last_error: Option<String>,
    created_at: Option<String>,
    updated_at: Option<String>,
}

pub async fn list_sessions(
    State(state): State<Arc<AppState>>,
    Extension(me): Extension<CurrentUser>,
    Query(q): Query<ListSessionsQuery>,
) -> Json<Value> {
    let sql = if q.include_archived {
        "SELECT id, title, provider_id, model_name, scope_mode, bound_host_ids_json, bound_vmid, ip_mode, approval_mode, thinking_effort, \
         status, total_input_tokens, total_output_tokens, last_error, created_at, updated_at \
         FROM ai_sessions WHERE user_id = ? ORDER BY updated_at DESC LIMIT 100"
    } else {
        "SELECT id, title, provider_id, model_name, scope_mode, bound_host_ids_json, bound_vmid, ip_mode, approval_mode, thinking_effort, \
         status, total_input_tokens, total_output_tokens, last_error, created_at, updated_at \
         FROM ai_sessions WHERE user_id = ? AND status != 'archived' ORDER BY updated_at DESC LIMIT 100"
    };
    let rows: Vec<SessionListRow> = sqlx::query_as(sql)
        .bind(me.id)
        .fetch_all(&state.db)
        .await
        .unwrap_or_default();

    let data: Vec<Value> = rows
        .into_iter()
        .map(|r| {
            let host_ids: Vec<i64> = serde_json::from_str(&r.bound_host_ids_json).unwrap_or_default();
            json!({
                "id": r.id,
                "title": r.title,
                "provider_id": r.provider_id,
                "model_name": r.model_name,
                "scope_mode": r.scope_mode,
                "bound_host_ids": host_ids,
                "bound_vmid": r.bound_vmid,
                "ip_mode": r.ip_mode,
                "approval_mode": r.approval_mode,
                "thinking_effort": r.thinking_effort,
                "status": r.status,
                "total_input_tokens": r.total_input_tokens,
                "total_output_tokens": r.total_output_tokens,
                "last_error": r.last_error,
                "created_at": r.created_at,
                "updated_at": r.updated_at,
            })
        })
        .collect();

    Json(json!({"ok": true, "data": data}))
}

#[derive(Deserialize)]
pub struct CreateSessionReq {
    pub title: Option<String>,
    pub provider_id: Option<i64>,
    pub model_name: Option<String>,
    #[serde(default = "default_scope")]
    pub scope_mode: String,
    #[serde(default)]
    pub bound_host_ids: Vec<i64>,
    pub bound_vmid: Option<String>,
    pub ip_mode: Option<String>,
    pub approval_mode: Option<String>,
    pub thinking_effort: Option<String>,
    pub initial_prompt: Option<String>,
}
fn default_scope() -> String {
    "single".to_string()
}

pub async fn create_session(
    State(state): State<Arc<AppState>>,
    Extension(me): Extension<CurrentUser>,
    Json(body): Json<CreateSessionReq>,
) -> Json<Value> {
    if !matches!(body.scope_mode.as_str(), "single" | "multi" | "all") {
        return Json(json!({"ok": false, "error": "scope_mode 仅支持 single / multi / all"}));
    }
    if let Some(ref v) = body.bound_vmid {
        if !v.trim().is_empty() {
            if let Err(e) = crate::deploy::validate_vmid(v.trim()) {
                return Json(json!({"ok": false, "error": e.to_string()}));
            }
        }
    }

    // 解析或自动选择第一个可用 Provider
    let provider_id = match body.provider_id {
        Some(pid) => {
            if !crate::ai::can_user_use_provider(&state.db, &me, pid).await.unwrap_or(false) {
                return Json(json!({"ok": false, "error": "所选模型无权使用或已禁用"}));
            }
            Some(pid)
        }
        None => find_default_provider_for_user(&state.db, &me).await,
    };

    let settings = crate::ai::load_settings(&state.db).await;
    let ip_mode = body
        .ip_mode
        .as_deref()
        .filter(|m| matches!(*m, "pseudonym" | "preserve" | "redact"))
        .unwrap_or(&settings.default_ip_mode)
        .to_string();

    let can_auto = settings.allow_auto_approve
        && (me.role != Role::Operator || settings.operator_can_approve);
    let requested_approval = body
        .approval_mode
        .as_deref()
        .filter(|m| matches!(*m, "ask" | "auto"))
        .unwrap_or(&settings.default_approval_mode);
    let approval_mode = if requested_approval == "auto" && can_auto {
        "auto".to_string()
    } else {
        "ask".to_string()
    };

    let title = body
        .title
        .as_deref()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .unwrap_or("新会话")
        .chars()
        .take(60)
        .collect::<String>();

    let bound_vmid = body.bound_vmid.as_deref().map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    let host_ids_json = serde_json::to_string(&body.bound_host_ids).unwrap_or_else(|_| "[]".into());
    let resolved_model_name = resolve_valid_model_for_provider(&state.db, provider_id, body.model_name.as_deref()).await;

    let thinking_effort = match body.thinking_effort.as_deref() {
        None => "",
        Some(v) => match normalize_effort(v) {
            Some(x) => x,
            None => return Json(json!({"ok": false, "error": "thinking_effort 参数无效"})),
        },
    };

    let sid = match sqlx::query(
        "INSERT INTO ai_sessions (user_id, title, provider_id, model_name, scope_mode, bound_host_ids_json, bound_vmid, ip_mode, approval_mode, thinking_effort, status) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'idle')"
    )
    .bind(me.id)
    .bind(&title)
    .bind(provider_id)
    .bind(&resolved_model_name)
    .bind(&body.scope_mode)
    .bind(&host_ids_json)
    .bind(&bound_vmid)
    .bind(&ip_mode)
    .bind(&approval_mode)
    .bind(thinking_effort)
    .execute(&state.db)
    .await
    {
        Ok(r) => r.last_insert_rowid(),
        Err(e) => return Json(json!({"ok": false, "error": e.to_string()})),
    };

    // 若携带首条问题（如从主机详情/告警/任务页一键「AI 诊断」），立即异步开始
    if let Some(prompt) = body.initial_prompt.filter(|s| !s.trim().is_empty()) {
        if let Err(e) = crate::ai::agent::start_turn_background(state.clone(), me, sid, Some(prompt)).await {
            return Json(json!({"ok": true, "data": {"id": sid}, "warning": e.to_string()}));
        }
    }

    Json(json!({"ok": true, "data": {"id": sid}}))
}

async fn resolve_valid_model_for_provider(
    pool: &sqlx::SqlitePool,
    provider_id: Option<i64>,
    requested: Option<&str>,
) -> Option<String> {
    let pid = provider_id?;
    let row: Option<(String, String)> = sqlx::query_as("SELECT model, models_json FROM ai_providers WHERE id = ?")
        .bind(pid)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten();
    let (primary, models_json) = row?;
    let models = parse_provider_models(&models_json, &primary);
    if let Some(req) = requested.map(|s| s.trim()).filter(|s| !s.is_empty()) {
        if models.iter().any(|m| m == req) {
            return Some(req.to_string());
        }
    }
    models.into_iter().next().or(Some(primary))
}

async fn find_default_provider_for_user(pool: &sqlx::SqlitePool, user: &CurrentUser) -> Option<i64> {
    let ids: Vec<i64> = sqlx::query_scalar(
        "SELECT id FROM ai_providers WHERE enabled = 1 ORDER BY CASE scope WHEN 'global' THEN 0 ELSE 1 END, id ASC"
    )
    .fetch_all(pool)
    .await
    .unwrap_or_default();
    for id in ids {
        if crate::ai::can_user_use_provider(pool, user, id).await.unwrap_or(false) {
            return Some(id);
        }
    }
    None
}

#[derive(Deserialize)]
pub struct SessionDetailQuery {
    #[serde(default)]
    pub after_seq: i64,
    #[serde(default)]
    pub after_id: i64,
}

#[derive(sqlx::FromRow)]
struct SessionDetailRow {
    id: i64,
    user_id: i64,
    title: String,
    provider_id: Option<i64>,
    model_name: Option<String>,
    scope_mode: String,
    bound_host_ids_json: String,
    bound_vmid: Option<String>,
    ip_mode: String,
    approval_mode: String,
    thinking_effort: String,
    qga_auth_json: Option<String>,
    status: String,
    ssh_call_count: i64,
    total_input_tokens: i64,
    total_output_tokens: i64,
    last_error: Option<String>,
    created_at: Option<String>,
    updated_at: Option<String>,
}

pub async fn get_session(
    State(state): State<Arc<AppState>>,
    Extension(me): Extension<CurrentUser>,
    Path(id): Path<i64>,
    Query(q): Query<SessionDetailQuery>,
) -> Json<Value> {
    let row: Option<SessionDetailRow> = sqlx::query_as(
        "SELECT id, user_id, title, provider_id, model_name, scope_mode, bound_host_ids_json, bound_vmid, ip_mode, approval_mode, thinking_effort, \
         qga_auth_json, status, ssh_call_count, total_input_tokens, total_output_tokens, last_error, created_at, updated_at \
         FROM ai_sessions WHERE id = ?"
    )
    .bind(id)
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten();

    let Some(r) = row else {
        return Json(json!({"ok": false, "error": "会话不存在"}));
    };
    if r.user_id != me.id && me.role != Role::SuperAdmin {
        return Json(json!({"ok": false, "error": "无权查看他人的 AI 会话"}));
    }

    let msg_rows: Vec<(i64, i64, String, String, Option<String>, Option<String>, Option<String>, Option<i64>, Option<String>, Option<String>)> =
        if q.after_id > 0 {
            sqlx::query_as(
                "SELECT id, seq, role, content, tool_calls_json, tool_call_id, tool_name, tool_output_id, meta_json, created_at \
                 FROM ai_messages WHERE session_id = ? AND id > ? ORDER BY id ASC"
            )
            .bind(id)
            .bind(q.after_id)
            .fetch_all(&state.db)
            .await
            .unwrap_or_default()
        } else {
            sqlx::query_as(
                "SELECT id, seq, role, content, tool_calls_json, tool_call_id, tool_name, tool_output_id, meta_json, created_at \
                 FROM ai_messages WHERE session_id = ? AND seq > ? ORDER BY id ASC"
            )
            .bind(id)
            .bind(q.after_seq)
            .fetch_all(&state.db)
            .await
            .unwrap_or_default()
        };

    let messages: Vec<Value> = msg_rows
        .into_iter()
        .map(|m| {
            json!({
                "id": m.0,
                "seq": m.1,
                "role": m.2,
                "content": m.3,
                "tool_calls": m.4.as_deref().and_then(|s| serde_json::from_str::<Value>(s).ok()),
                "tool_call_id": m.5,
                "tool_name": m.6,
                "tool_output_id": m.7,
                "meta": m.8.as_deref().and_then(|s| serde_json::from_str::<Value>(s).ok()),
                "created_at": m.9,
            })
        })
        .collect();

    let approvals = crate::ai::approvals::list_approvals(&state.db, &me, Some(id), None)
        .await
        .unwrap_or_default();
    let rollouts = crate::ai::rollout::list_rollouts(&state.db, &me, Some(id))
        .await
        .unwrap_or_default();

    let bound_host_ids: Vec<i64> = serde_json::from_str(&r.bound_host_ids_json).unwrap_or_default();
    let qga_auth: Option<Value> = r.qga_auth_json.as_deref().and_then(|s| serde_json::from_str(s).ok());

    Json(json!({
        "ok": true,
        "data": {
            "session": {
                "id": r.id,
                "user_id": r.user_id,
                "title": r.title,
                "provider_id": r.provider_id,
                "model_name": r.model_name,
                "scope_mode": r.scope_mode,
                "bound_host_ids": bound_host_ids,
                "bound_vmid": r.bound_vmid,
                "ip_mode": r.ip_mode,
                "approval_mode": r.approval_mode,
                "thinking_effort": r.thinking_effort,
                "qga_auth": qga_auth,
                "status": r.status,
                "ssh_call_count": r.ssh_call_count,
                "total_input_tokens": r.total_input_tokens,
                "total_output_tokens": r.total_output_tokens,
                "last_error": r.last_error,
                "created_at": r.created_at,
                "updated_at": r.updated_at,
            },
            "messages": messages,
            "approvals": approvals,
            "rollouts": rollouts,
        }
    }))
}

#[derive(Deserialize)]
pub struct UpdateSessionReq {
    pub title: Option<String>,
    pub provider_id: Option<i64>,
    pub model_name: Option<String>,
    pub scope_mode: Option<String>,
    pub bound_host_ids: Option<Vec<i64>>,
    pub bound_vmid: Option<String>,
    pub ip_mode: Option<String>,
    pub approval_mode: Option<String>,
    pub thinking_effort: Option<String>,
    pub archived: Option<bool>,
    pub revoke_qga_auth: Option<bool>,
}

pub async fn update_session(
    State(state): State<Arc<AppState>>,
    Extension(me): Extension<CurrentUser>,
    Path(id): Path<i64>,
    Json(body): Json<UpdateSessionReq>,
) -> Json<Value> {
    let owner: Option<i64> = sqlx::query_scalar("SELECT user_id FROM ai_sessions WHERE id = ?")
        .bind(id)
        .fetch_optional(&state.db)
        .await
        .ok()
        .flatten();
    if owner != Some(me.id) && me.role != Role::SuperAdmin {
        return Json(json!({"ok": false, "error": "无权修改该会话"}));
    }

    // 运行中禁止修改模型、主机范围、VM 绑定、脱敏模式、权限模式或归档（防止后台回合仍沿用旧安全上下文继续执行）
    let mutates_exec_context = body.provider_id.is_some()
        || body.model_name.is_some()
        || body.scope_mode.is_some()
        || body.bound_host_ids.is_some()
        || body.bound_vmid.is_some()
        || body.ip_mode.is_some()
        || body.approval_mode.is_some()
        || body.archived == Some(true);
    if mutates_exec_context && state.ai.is_session_running(id).await {
        return Json(json!({
            "ok": false,
            "error": "当前会话正在运行中，请先点击「停止」待回合结束后再修改模型、范围、权限模式或归档"
        }));
    }

    if let Some(ref title) = body.title {
        let clean: String = title.trim().chars().take(60).collect();
        if !clean.is_empty() {
            let _ = sqlx::query("UPDATE ai_sessions SET title = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?")
                .bind(&clean)
                .bind(id)
                .execute(&state.db)
                .await;
        }
    }
    if let Some(pid) = body.provider_id {
        if !crate::ai::can_user_use_provider(&state.db, &me, pid).await.unwrap_or(false) {
            return Json(json!({"ok": false, "error": "无权切换到该模型"}));
        }
        let resolved_m = resolve_valid_model_for_provider(&state.db, Some(pid), body.model_name.as_deref()).await;
        let _ = sqlx::query("UPDATE ai_sessions SET provider_id = ?, model_name = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?")
            .bind(pid)
            .bind(&resolved_m)
            .bind(id)
            .execute(&state.db)
            .await;
    } else if let Some(ref req_model) = body.model_name {
        let cur_pid: Option<i64> = sqlx::query_scalar("SELECT provider_id FROM ai_sessions WHERE id = ?")
            .bind(id)
            .fetch_optional(&state.db)
            .await
            .ok()
            .flatten()
            .flatten();
        if let Some(resolved_m) = resolve_valid_model_for_provider(&state.db, cur_pid, Some(req_model)).await {
            let _ = sqlx::query("UPDATE ai_sessions SET model_name = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?")
                .bind(&resolved_m)
                .bind(id)
                .execute(&state.db)
                .await;
        }
    }
    if let Some(ref sm) = body.scope_mode {
        if matches!(sm.as_str(), "single" | "multi" | "all") {
            let _ = sqlx::query("UPDATE ai_sessions SET scope_mode = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?")
                .bind(sm)
                .bind(id)
                .execute(&state.db)
                .await;
            crate::audit::log(&state.db, &me.username, "ai.session_scope_change", Some("ai_session"), Some(id), Some(sm), None).await;
        }
    }
    if let Some(ref hids) = body.bound_host_ids {
        let j = serde_json::to_string(hids).unwrap_or_else(|_| "[]".into());
        let _ = sqlx::query("UPDATE ai_sessions SET bound_host_ids_json = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?")
            .bind(&j)
            .bind(id)
            .execute(&state.db)
            .await;
    }
    if let Some(ref vmid) = body.bound_vmid {
        let clean = vmid.trim();
        let val = if clean.is_empty() {
            None
        } else {
            if let Err(e) = crate::deploy::validate_vmid(clean) {
                return Json(json!({"ok": false, "error": e.to_string()}));
            }
            Some(clean.to_string())
        };
        let _ = sqlx::query("UPDATE ai_sessions SET bound_vmid = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?")
            .bind(&val)
            .bind(id)
            .execute(&state.db)
            .await;
    }
    if let Some(ref ipm) = body.ip_mode {
        if matches!(ipm.as_str(), "pseudonym" | "preserve" | "redact") {
            let _ = sqlx::query("UPDATE ai_sessions SET ip_mode = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?")
                .bind(ipm)
                .bind(id)
                .execute(&state.db)
                .await;
        }
    }
    if let Some(ref eff) = body.thinking_effort {
        match normalize_effort(eff) {
            Some(v) => {
                let _ = sqlx::query("UPDATE ai_sessions SET thinking_effort = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?")
                    .bind(v)
                    .bind(id)
                    .execute(&state.db)
                    .await;
            }
            None => return Json(json!({"ok": false, "error": "thinking_effort 参数无效"})),
        }
    }
    if let Some(ref apm) = body.approval_mode {
        if matches!(apm.as_str(), "ask" | "auto") {
            if apm == "auto" {
                let settings = crate::ai::load_settings(&state.db).await;
                if !settings.allow_auto_approve {
                    return Json(json!({"ok": false, "error": "全局策略已禁止「无需审批」模式，请联系超级管理员开启"}));
                }
                if me.role == Role::Operator && !settings.operator_can_approve {
                    return Json(json!({"ok": false, "error": "当前策略仅允许管理员及以上角色自动审批执行"}));
                }
            }
            let _ = sqlx::query("UPDATE ai_sessions SET approval_mode = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?")
                .bind(apm)
                .bind(id)
                .execute(&state.db)
                .await;
            crate::audit::log(
                &state.db,
                &me.username,
                "ai.session_approval_mode",
                Some("ai_session"),
                Some(id),
                Some(apm),
                None,
            )
            .await;
        }
    }
    if let Some(arch) = body.archived {
        if arch {
            let _ = sqlx::query("UPDATE ai_sessions SET status = 'archived', updated_at = CURRENT_TIMESTAMP WHERE id = ?")
                .bind(id)
                .execute(&state.db)
                .await;
        } else {
            // 仅允许从 archived 恢复为 idle，防止运行中传 archived=false 把 running 覆盖为 idle
            let _ = sqlx::query(
                "UPDATE ai_sessions SET status = 'idle', updated_at = CURRENT_TIMESTAMP WHERE id = ? AND status = 'archived'"
            )
            .bind(id)
            .execute(&state.db)
            .await;
        }
    }
    if body.revoke_qga_auth == Some(true) {
        let _ = sqlx::query("UPDATE ai_sessions SET qga_auth_json = NULL, updated_at = CURRENT_TIMESTAMP WHERE id = ?")
            .bind(id)
            .execute(&state.db)
            .await;
        crate::audit::log(&state.db, &me.username, "ai.qga_auth_revoke", Some("ai_session"), Some(id), None, None).await;
    }

    Json(json!({"ok": true, "message": "会话已更新"}))
}

pub async fn delete_session(
    State(state): State<Arc<AppState>>,
    Extension(me): Extension<CurrentUser>,
    Path(id): Path<i64>,
) -> Json<Value> {
    let owner: Option<i64> = sqlx::query_scalar("SELECT user_id FROM ai_sessions WHERE id = ?")
        .bind(id)
        .fetch_optional(&state.db)
        .await
        .ok()
        .flatten();
    if owner != Some(me.id) && me.role != Role::SuperAdmin {
        return Json(json!({"ok": false, "error": "无权删除该会话"}));
    }
    state.ai.cancel_session(id).await;
    match sqlx::query("DELETE FROM ai_sessions WHERE id = ?")
        .bind(id)
        .execute(&state.db)
        .await
    {
        Ok(_) => Json(json!({"ok": true, "message": "会话已删除"})),
        Err(e) => Json(json!({"ok": false, "error": e.to_string()})),
    }
}

#[derive(Deserialize)]
pub struct SendMessageReq {
    pub content: Option<String>,
    #[serde(default)]
    pub resume: bool,
}

pub async fn send_message(
    State(state): State<Arc<AppState>>,
    Extension(me): Extension<CurrentUser>,
    Path(id): Path<i64>,
    Json(body): Json<SendMessageReq>,
) -> Json<Value> {
    let text = body.content.filter(|s| !s.trim().is_empty());
    if text.is_none() && !body.resume {
        return Json(json!({"ok": false, "error": "请输入问题内容"}));
    }
    match crate::ai::agent::start_turn_background(state, me, id, text).await {
        Ok(_) => Json(json!({"ok": true, "message": "已提交至 AI 助手处理"})),
        Err(e) => Json(json!({"ok": false, "error": e.to_string()})),
    }
}

pub async fn stop_session(
    State(state): State<Arc<AppState>>,
    Extension(me): Extension<CurrentUser>,
    Path(id): Path<i64>,
) -> Json<Value> {
    let row: Option<(i64, Option<String>, Option<i64>)> = sqlx::query_as(
        "SELECT user_id, active_run_id, active_run_host_id FROM ai_sessions WHERE id = ?"
    )
    .bind(id)
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten();
    let Some((owner, run_id, host_id)) = row else {
        return Json(json!({"ok": false, "error": "会话不存在"}));
    };
    if owner != me.id && me.role != Role::SuperAdmin {
        return Json(json!({"ok": false, "error": "无权停止该会话"}));
    }

    state.ai.cancel_session(id).await;

    if let (Some(rid), Some(hid)) = (run_id, host_id) {
        let st = state.clone();
        tokio::spawn(async move {
            if let Ok(host) = crate::db::get_host(&st.db, hid).await {
                if let Ok(auth) = crate::deploy::SshAuth::from_host(
                    host.password_encrypted.as_deref(),
                    host.ssh_key_encrypted.as_deref(),
                    &st.master_key,
                ) {
                    let kh = crate::deploy::host_known_hosts(&st.known_hosts_path, &host);
                    let _ = crate::deploy::ssh_kill_run_id(&host.host, host.port as u16, &host.username, &auth, kh, &rid).await;
                }
            }
        });
    }

    let _ = sqlx::query(
        "UPDATE ai_sessions SET status = 'interrupted', active_run_id = NULL, active_run_host_id = NULL, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND status = 'running'"
    )
    .bind(id)
    .execute(&state.db)
    .await;

    Json(json!({"ok": true, "message": "已发送停止信号并清理远端诊断进程"}))
}

pub async fn get_tool_output(
    State(state): State<Arc<AppState>>,
    Extension(me): Extension<CurrentUser>,
    Path((session_id, output_id)): Path<(i64, i64)>,
) -> Json<Value> {
    let row: Option<(i64, String)> = sqlx::query_as("SELECT user_id, ip_map_json FROM ai_sessions WHERE id = ?")
        .bind(session_id)
        .fetch_optional(&state.db)
        .await
        .ok()
        .flatten();
    let Some((owner, ip_map_json)) = row else {
        return Json(json!({"ok": false, "error": "会话不存在"}));
    };
    if owner != me.id && me.role != Role::SuperAdmin {
        return Json(json!({"ok": false, "error": "无权查看"}));
    }
    let out: Option<(String, String, String, i64)> = sqlx::query_as(
        "SELECT tool_name, summary, content_redacted, size_bytes FROM ai_tool_outputs WHERE id = ? AND session_id = ?"
    )
    .bind(output_id)
    .bind(session_id)
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten();
    let Some((tool_name, summary, content_redacted, size_bytes)) = out else {
        return Json(json!({"ok": false, "error": "工具输出不存在"}));
    };
    let mapper = crate::ai::redact::IpMapper::from_json(&ip_map_json);
    Json(json!({
        "ok": true,
        "data": {
            "id": output_id,
            "tool_name": tool_name,
            "summary": mapper.restore_for_display(&summary),
            "content_display": mapper.restore_for_display(&content_redacted),
            "content_redacted": content_redacted,
            "size_bytes": size_bytes,
        }
    }))
}

// ==================== 审批队列与多机金丝雀灰度 ====================

#[derive(Deserialize)]
pub struct ListApprovalsQuery {
    pub session_id: Option<i64>,
    pub status: Option<String>,
}

pub async fn list_approvals(
    State(state): State<Arc<AppState>>,
    Extension(me): Extension<CurrentUser>,
    Query(q): Query<ListApprovalsQuery>,
) -> Json<Value> {
    match crate::ai::approvals::list_approvals(&state.db, &me, q.session_id, q.status.as_deref()).await {
        Ok(list) => Json(json!({"ok": true, "data": list})),
        Err(e) => Json(json!({"ok": false, "error": e.to_string()})),
    }
}

#[derive(Deserialize)]
pub struct DecideApprovalReq {
    pub approve: bool,
    pub note: Option<String>,
}

pub async fn decide_approval(
    State(state): State<Arc<AppState>>,
    Extension(me): Extension<CurrentUser>,
    Path(id): Path<i64>,
    Json(body): Json<DecideApprovalReq>,
) -> Json<Value> {
    match crate::ai::approvals::decide_approval(&state, &me, id, body.approve, body.note).await {
        Ok(rec) => Json(json!({"ok": true, "data": rec})),
        Err(e) => Json(json!({"ok": false, "error": e.to_string()})),
    }
}

#[derive(Deserialize)]
pub struct ListRolloutsQuery {
    pub session_id: Option<i64>,
}

pub async fn list_rollouts(
    State(state): State<Arc<AppState>>,
    Extension(me): Extension<CurrentUser>,
    Query(q): Query<ListRolloutsQuery>,
) -> Json<Value> {
    match crate::ai::rollout::list_rollouts(&state.db, &me, q.session_id).await {
        Ok(list) => Json(json!({"ok": true, "data": list})),
        Err(e) => Json(json!({"ok": false, "error": e.to_string()})),
    }
}

pub async fn get_rollout(
    State(state): State<Arc<AppState>>,
    Extension(me): Extension<CurrentUser>,
    Path(id): Path<i64>,
) -> Json<Value> {
    if !crate::ai::rollout::can_user_access_rollout(&state.db, &me, id).await.unwrap_or(false) {
        return Json(json!({"ok": false, "error": "无权查看该灰度发布计划"}));
    }
    match crate::ai::rollout::get_rollout(&state.db, id).await {
        Ok(detail) => Json(json!({"ok": true, "data": detail})),
        Err(e) => Json(json!({"ok": false, "error": e.to_string()})),
    }
}

pub async fn abort_rollout(
    State(state): State<Arc<AppState>>,
    Extension(me): Extension<CurrentUser>,
    Path(id): Path<i64>,
) -> Json<Value> {
    if !crate::ai::rollout::can_user_access_rollout(&state.db, &me, id).await.unwrap_or(false) {
        return Json(json!({"ok": false, "error": "无权中止他人的灰度发布计划"}));
    }
    match crate::ai::rollout::abort_rollout(&state.db, id, &me.username).await {
        Ok(_) => Json(json!({"ok": true, "message": "多机金丝雀灰度已中止"})),
        Err(e) => Json(json!({"ok": false, "error": e.to_string()})),
    }
}

pub async fn get_usage(
    State(state): State<Arc<AppState>>,
    Extension(me): Extension<CurrentUser>,
) -> Json<Value> {
    let today = chrono::Utc::now().format("%Y-%m-%d").to_string();
    let row: Option<(i64, i64, i64)> = sqlx::query_as(
        "SELECT input_tokens, output_tokens, request_count FROM ai_usage_daily WHERE user_id = ? AND day = ?"
    )
    .bind(me.id)
    .bind(&today)
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten();
    let (in_tok, out_tok, reqs) = row.unwrap_or((0, 0, 0));
    let settings = crate::ai::load_settings(&state.db).await;
    Json(json!({
        "ok": true,
        "data": {
            "day": today,
            "input_tokens": in_tok,
            "output_tokens": out_tok,
            "total_tokens": in_tok + out_tok,
            "request_count": reqs,
            "daily_limit": settings.default_daily_token_limit,
        }
    }))
}
