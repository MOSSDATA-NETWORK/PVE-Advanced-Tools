//! 团队成员管理与一次性邀请链接 API（super_admin / admin / operator）
use axum::{
    extract::{ConnectInfo, Extension, Path, State},
    http::HeaderMap,
    Json,
};
use axum_extra::extract::CookieJar;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::sync::Arc;

use crate::auth::{CurrentUser, Role};
use crate::AppState;
use rand::RngCore;

fn generate_invite_token() -> String {
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

fn hash_token(token: &str) -> String {
    let mut h = Sha256::new();
    h.update(token.as_bytes());
    h.finalize().iter().map(|b| format!("{:02x}", b)).collect()
}

fn can_manage_role(actor: Role, target: Role) -> bool {
    match actor {
        Role::SuperAdmin => true,
        Role::Admin => target == Role::Operator,
        Role::Operator => false,
    }
}

fn extract_ip(headers: &HeaderMap, peer: &std::net::SocketAddr) -> Option<String> {
    if !peer.ip().is_loopback() {
        return Some(peer.ip().to_string());
    }
    if let Some(xff) = headers.get("x-forwarded-for") {
        if let Ok(val) = xff.to_str() {
            for part in val.split(',').rev() {
                let ip = part.trim();
                if !ip.is_empty() && ip != "127.0.0.1" && ip != "::1" {
                    return Some(ip.to_string());
                }
            }
        }
    }
    if let Some(xri) = headers.get("x-real-ip") {
        if let Ok(val) = xri.to_str() {
            let ip = val.trim();
            if !ip.is_empty() {
                return Some(ip.to_string());
            }
        }
    }
    Some(peer.ip().to_string())
}

async fn active_super_admin_count(pool: &sqlx::SqlitePool) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE role = 'super_admin' AND enabled = 1")
        .fetch_one(pool)
        .await
        .unwrap_or(0)
}

// ==================== 成员管理（需管理员及以上） ====================

pub async fn list_users(
    State(state): State<Arc<AppState>>,
    Extension(me): Extension<CurrentUser>,
) -> Json<Value> {
    let rows = sqlx::query_as::<_, (i64, String, String, i64, Option<String>, Option<String>, Option<chrono::NaiveDateTime>, i64)>(
        "SELECT u.id, u.username, COALESCE(u.role, 'operator'), u.enabled, u.totp_secret, u.passkey_credential, u.created_at, \
         (SELECT COUNT(*) FROM sessions s WHERE s.user_id = u.id AND s.expires_at > datetime('now') AND s.mfa_verified = 1) \
         FROM users u ORDER BY CASE COALESCE(u.role, 'operator') WHEN 'super_admin' THEN 1 WHEN 'admin' THEN 2 ELSE 3 END, u.id ASC"
    )
    .fetch_all(&state.db)
    .await;

    match rows {
        Ok(list) => {
            let data: Vec<Value> = list.into_iter().map(|(id, username, role_str, enabled, totp, pk, created_at, sessions)| {
                let role = Role::from_db(&role_str);
                let has_totp = totp.as_deref().is_some_and(|s| !s.trim().is_empty());
                let has_passkey = pk.as_deref().is_some_and(crate::passkey::has_usable_credential);
                let manageable = id != me.id && can_manage_role(me.role, role);
                json!({
                    "id": id,
                    "username": username,
                    "role": role.as_str(),
                    "role_label": role.label(),
                    "enabled": enabled != 0,
                    "has_totp": has_totp,
                    "has_passkey": has_passkey,
                    "active_sessions": sessions,
                    "is_self": id == me.id,
                    "manageable": manageable,
                    "created_at": created_at,
                })
            }).collect();
            Json(json!({"ok": true, "data": data}))
        }
        Err(e) => Json(json!({"ok": false, "error": e.to_string()})),
    }
}

#[derive(Deserialize)]
pub struct UpdateRoleRequest {
    pub role: String,
}

pub async fn update_user_role(
    State(state): State<Arc<AppState>>,
    Extension(me): Extension<CurrentUser>,
    Path(id): Path<i64>,
    Json(body): Json<UpdateRoleRequest>,
) -> Json<Value> {
    let Some(new_role) = Role::from_str(&body.role) else {
        return Json(json!({"ok": false, "error": "角色无效（仅支持 super_admin / admin / operator）"}));
    };
    if id == me.id {
        return Json(json!({"ok": false, "error": "不能修改自己的角色"}));
    }
    let target: Option<(String, String, i64)> = sqlx::query_as(
        "SELECT username, COALESCE(role, 'operator'), enabled FROM users WHERE id = ?"
    )
    .bind(id)
    .fetch_optional(&state.db)
    .await
    .unwrap_or(None);
    let Some((username, old_role_str, enabled)) = target else {
        return Json(json!({"ok": false, "error": "成员不存在"}));
    };
    let old_role = Role::from_db(&old_role_str);

    if !can_manage_role(me.role, old_role) || !can_manage_role(me.role, new_role) {
        return Json(json!({"ok": false, "error": "权限不足：普通管理员仅可管理运维员角色"}));
    }
    if old_role == Role::SuperAdmin && new_role != Role::SuperAdmin && enabled != 0 && active_super_admin_count(&state.db).await <= 1 {
        return Json(json!({"ok": false, "error": "至少需要保留一名启用状态的超级管理员"}));
    }

    match sqlx::query("UPDATE users SET role = ? WHERE id = ?")
        .bind(new_role.as_str())
        .bind(id)
        .execute(&state.db)
        .await
    {
        Ok(_) => {
            let detail = format!("{}：{} → {}", username, old_role.label(), new_role.label());
            crate::audit::log(&state.db, &me.username, "team.user_role", Some("user"), Some(id), Some(&detail), None).await;
            Json(json!({"ok": true, "message": "角色已更新"}))
        }
        Err(e) => Json(json!({"ok": false, "error": e.to_string()})),
    }
}

#[derive(Deserialize)]
pub struct ToggleEnabledRequest {
    pub enabled: bool,
}

pub async fn set_user_enabled(
    State(state): State<Arc<AppState>>,
    Extension(me): Extension<CurrentUser>,
    Path(id): Path<i64>,
    Json(body): Json<ToggleEnabledRequest>,
) -> Json<Value> {
    if id == me.id {
        return Json(json!({"ok": false, "error": "不能停用当前登录账号"}));
    }
    let target: Option<(String, String, i64)> = sqlx::query_as(
        "SELECT username, COALESCE(role, 'operator'), enabled FROM users WHERE id = ?"
    )
    .bind(id)
    .fetch_optional(&state.db)
    .await
    .unwrap_or(None);
    let Some((username, role_str, was_enabled)) = target else {
        return Json(json!({"ok": false, "error": "成员不存在"}));
    };
    let target_role = Role::from_db(&role_str);

    if !can_manage_role(me.role, target_role) {
        return Json(json!({"ok": false, "error": "权限不足：无法操作该角色成员"}));
    }
    if !body.enabled && target_role == Role::SuperAdmin && was_enabled != 0 && active_super_admin_count(&state.db).await <= 1 {
        return Json(json!({"ok": false, "error": "至少需要保留一名启用状态的超级管理员"}));
    }

    let mut tx = match state.db.begin().await {
        Ok(tx) => tx,
        Err(e) => return Json(json!({"ok": false, "error": e.to_string()})),
    };
    if let Err(e) = sqlx::query("UPDATE users SET enabled = ? WHERE id = ?")
        .bind(if body.enabled { 1i64 } else { 0i64 })
        .bind(id)
        .execute(&mut *tx)
        .await
    {
        return Json(json!({"ok": false, "error": e.to_string()}));
    }
    if !body.enabled {
        // 停用立即销毁该用户全部会话
        let _ = sqlx::query("DELETE FROM sessions WHERE user_id = ?").bind(id).execute(&mut *tx).await;
    }
    if let Err(e) = tx.commit().await {
        return Json(json!({"ok": false, "error": e.to_string()}));
    }

    if !body.enabled {
        // 停用时立即停止其运行中的 AI 会话并撤销待审批申请
        crate::ai::cleanup_on_user_disabled_or_deleted(&state, id, false).await;
    }

    let detail = format!("{}（{}）", username, if body.enabled { "已启用" } else { "已停用并踢下线" });
    crate::audit::log(&state.db, &me.username, "team.user_toggle", Some("user"), Some(id), Some(&detail), None).await;
    Json(json!({"ok": true, "message": if body.enabled { "账号已启用" } else { "账号已停用，当前会话已立即失效" }}))
}

pub async fn reset_user_mfa(
    State(state): State<Arc<AppState>>,
    Extension(me): Extension<CurrentUser>,
    Path(id): Path<i64>,
) -> Json<Value> {
    if id == me.id {
        return Json(json!({"ok": false, "error": "请在「账户与安全」中管理自己的二次验证"}));
    }
    let target: Option<(String, String)> = sqlx::query_as(
        "SELECT username, COALESCE(role, 'operator') FROM users WHERE id = ?"
    )
    .bind(id)
    .fetch_optional(&state.db)
    .await
    .unwrap_or(None);
    let Some((username, role_str)) = target else {
        return Json(json!({"ok": false, "error": "成员不存在"}));
    };
    if !can_manage_role(me.role, Role::from_db(&role_str)) {
        return Json(json!({"ok": false, "error": "权限不足：无法重置该角色成员的二次验证"}));
    }

    let mut tx = match state.db.begin().await {
        Ok(tx) => tx,
        Err(e) => return Json(json!({"ok": false, "error": e.to_string()})),
    };
    if let Err(e) = sqlx::query(
        "UPDATE users SET totp_secret = NULL, totp_pending_secret = NULL, passkey_credential = NULL WHERE id = ?"
    )
    .bind(id)
    .execute(&mut *tx)
    .await
    {
        return Json(json!({"ok": false, "error": e.to_string()}));
    }
    let _ = sqlx::query("DELETE FROM sessions WHERE user_id = ?").bind(id).execute(&mut *tx).await;
    if let Err(e) = tx.commit().await {
        return Json(json!({"ok": false, "error": e.to_string()}));
    }

    let detail = format!("{}（清空 TOTP/Passkey 并强制重绑）", username);
    crate::audit::log(&state.db, &me.username, "team.user_reset_mfa", Some("user"), Some(id), Some(&detail), None).await;
    Json(json!({"ok": true, "message": "已重置该成员的二次验证，下次登录将强制重新绑定"}))
}

pub async fn delete_user(
    State(state): State<Arc<AppState>>,
    Extension(me): Extension<CurrentUser>,
    Path(id): Path<i64>,
) -> Json<Value> {
    if id == me.id {
        return Json(json!({"ok": false, "error": "不能删除当前登录账号"}));
    }
    let target: Option<(String, String, i64)> = sqlx::query_as(
        "SELECT username, COALESCE(role, 'operator'), enabled FROM users WHERE id = ?"
    )
    .bind(id)
    .fetch_optional(&state.db)
    .await
    .unwrap_or(None);
    let Some((username, role_str, enabled)) = target else {
        return Json(json!({"ok": false, "error": "成员不存在"}));
    };
    let target_role = Role::from_db(&role_str);
    if !can_manage_role(me.role, target_role) {
        return Json(json!({"ok": false, "error": "权限不足：无法删除该角色成员"}));
    }
    if target_role == Role::SuperAdmin && enabled != 0 && active_super_admin_count(&state.db).await <= 1 {
        return Json(json!({"ok": false, "error": "至少需要保留一名启用状态的超级管理员"}));
    }

    crate::ai::cleanup_on_user_disabled_or_deleted(&state, id, true).await;

    match sqlx::query("DELETE FROM users WHERE id = ?").bind(id).execute(&state.db).await {
        Ok(_) => {
            let detail = format!("{}（{}）", username, target_role.label());
            crate::audit::log(&state.db, &me.username, "team.user_delete", Some("user"), Some(id), Some(&detail), None).await;
            Json(json!({"ok": true, "message": "成员已删除"}))
        }
        Err(e) => Json(json!({"ok": false, "error": e.to_string()})),
    }
}

// ==================== 一次性邀请链接（管理侧） ====================

pub async fn list_invites(
    State(state): State<Arc<AppState>>,
    Extension(me): Extension<CurrentUser>,
) -> Json<Value> {
    let rows = sqlx::query_as::<_, (i64, String, Option<String>, Option<String>, chrono::NaiveDateTime, Option<chrono::NaiveDateTime>, Option<String>, i64, Option<chrono::NaiveDateTime>)>(
        "SELECT i.id, i.role, i.note, c.username, i.expires_at, i.used_at, u.username, i.revoked, i.created_at \
         FROM user_invites i \
         LEFT JOIN users c ON c.id = i.created_by \
         LEFT JOIN users u ON u.id = i.used_by \
         ORDER BY i.id DESC LIMIT 100"
    )
    .fetch_all(&state.db)
    .await;

    let now = chrono::Utc::now().naive_utc();
    match rows {
        Ok(list) => {
            let data: Vec<Value> = list.into_iter().map(|(id, role_str, note, created_by, expires_at, used_at, used_by, revoked, created_at)| {
                let role = Role::from_db(&role_str);
                let status = if used_at.is_some() {
                    "used"
                } else if revoked != 0 {
                    "revoked"
                } else if expires_at <= now {
                    "expired"
                } else {
                    "active"
                };
                let can_revoke = status == "active" && can_manage_role(me.role, role);
                json!({
                    "id": id,
                    "role": role.as_str(),
                    "role_label": role.label(),
                    "note": note,
                    "created_by": created_by,
                    "expires_at": expires_at,
                    "used_at": used_at,
                    "used_by": used_by,
                    "status": status,
                    "can_revoke": can_revoke,
                    "created_at": created_at,
                })
            }).collect();
            Json(json!({"ok": true, "data": data}))
        }
        Err(e) => Json(json!({"ok": false, "error": e.to_string()})),
    }
}

#[derive(Deserialize)]
pub struct CreateInviteRequest {
    pub role: String,
    pub note: Option<String>,
    pub expires_hours: Option<i64>,
}

pub async fn create_invite(
    State(state): State<Arc<AppState>>,
    Extension(me): Extension<CurrentUser>,
    Json(body): Json<CreateInviteRequest>,
) -> Json<Value> {
    let Some(role) = Role::from_str(&body.role) else {
        return Json(json!({"ok": false, "error": "角色无效（仅支持 super_admin / admin / operator）"}));
    };
    if !can_manage_role(me.role, role) {
        return Json(json!({"ok": false, "error": "权限不足：普通管理员仅可邀请运维员"}));
    }
    let hours = body.expires_hours.unwrap_or(24).clamp(1, 168);
    let note = body.note.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    if note.as_ref().is_some_and(|n| n.len() > 100) {
        return Json(json!({"ok": false, "error": "备注最多 100 字"}));
    }

    let raw_token = generate_invite_token();
    let token_hash = hash_token(&raw_token);
    let expires_at = chrono::Utc::now().naive_utc() + chrono::Duration::hours(hours);

    let r = sqlx::query(
        "INSERT INTO user_invites (token_hash, role, note, created_by, expires_at) VALUES (?, ?, ?, ?, ?)"
    )
    .bind(&token_hash)
    .bind(role.as_str())
    .bind(&note)
    .bind(me.id)
    .bind(expires_at)
    .execute(&state.db)
    .await;

    match r {
        Ok(res) => {
            let invite_id = res.last_insert_rowid();
            let detail = format!("角色：{}，有效期：{} 小时{}", role.label(), hours,
                note.as_ref().map(|n| format!("，备注：{}", n)).unwrap_or_default());
            crate::audit::log(&state.db, &me.username, "team.invite_create", Some("invite"), Some(invite_id), Some(&detail), None).await;
            Json(json!({
                "ok": true,
                "data": {
                    "id": invite_id,
                    "token": raw_token,
                    "path": format!("/invite/{}", raw_token),
                    "role": role.as_str(),
                    "role_label": role.label(),
                    "expires_at": expires_at,
                }
            }))
        }
        Err(e) => Json(json!({"ok": false, "error": e.to_string()})),
    }
}

pub async fn revoke_invite(
    State(state): State<Arc<AppState>>,
    Extension(me): Extension<CurrentUser>,
    Path(id): Path<i64>,
) -> Json<Value> {
    let row: Option<(String, Option<chrono::NaiveDateTime>, i64)> = sqlx::query_as(
        "SELECT role, used_at, revoked FROM user_invites WHERE id = ?"
    )
    .bind(id)
    .fetch_optional(&state.db)
    .await
    .unwrap_or(None);
    let Some((role_str, used_at, revoked)) = row else {
        return Json(json!({"ok": false, "error": "邀请记录不存在"}));
    };
    if !can_manage_role(me.role, Role::from_db(&role_str)) {
        return Json(json!({"ok": false, "error": "权限不足：无法撤销该角色的邀请"}));
    }
    if used_at.is_some() {
        return Json(json!({"ok": false, "error": "该邀请已被使用，无法撤销"}));
    }
    if revoked != 0 {
        return Json(json!({"ok": true, "message": "已撤销"}));
    }
    match sqlx::query("UPDATE user_invites SET revoked = 1 WHERE id = ? AND used_at IS NULL")
        .bind(id)
        .execute(&state.db)
        .await
    {
        Ok(_) => {
            crate::audit::log(&state.db, &me.username, "team.invite_revoke", Some("invite"), Some(id), None, None).await;
            Json(json!({"ok": true, "message": "邀请已撤销"}))
        }
        Err(e) => Json(json!({"ok": false, "error": e.to_string()})),
    }
}

// ==================== 公开邀请核验与注册 ====================

pub async fn inspect_invite(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>,
    headers: HeaderMap,
    Path(token): Path<String>,
) -> Json<Value> {
    let ip = extract_ip(&headers, &peer).unwrap_or_else(|| "unknown".into());
    let rate_key = format!("invite-inspect:{}", ip);
    if !state.login_limiter.check(&rate_key).await {
        return Json(json!({"ok": false, "error": "尝试次数过多，请稍后再试"}));
    }

    let token_hash = hash_token(token.trim());
    let row: Option<(String, Option<String>, Option<String>, chrono::NaiveDateTime, Option<chrono::NaiveDateTime>, i64)> = sqlx::query_as(
        "SELECT i.role, i.note, c.username, i.expires_at, i.used_at, i.revoked \
         FROM user_invites i LEFT JOIN users c ON c.id = i.created_by \
         WHERE i.token_hash = ?"
    )
    .bind(&token_hash)
    .fetch_optional(&state.db)
    .await
    .unwrap_or(None);

    let now = chrono::Utc::now().naive_utc();
    match row {
        Some((role_str, note, invited_by, expires_at, used_at, revoked))
            if used_at.is_none() && revoked == 0 && expires_at > now =>
        {
            let role = Role::from_db(&role_str);
            Json(json!({
                "ok": true,
                "data": {
                    "role": role.as_str(),
                    "role_label": role.label(),
                    "note": note,
                    "invited_by": invited_by,
                    "expires_at": expires_at,
                }
            }))
        }
        _ => {
            state.login_limiter.record_failure(&rate_key).await;
            Json(json!({"ok": false, "error": "邀请链接无效、已过期或已被使用"}))
        }
    }
}

#[derive(Deserialize)]
pub struct AcceptInviteRequest {
    pub username: String,
    pub password: String,
}

pub async fn accept_invite(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>,
    headers: HeaderMap,
    Path(token): Path<String>,
    Json(body): Json<AcceptInviteRequest>,
) -> (CookieJar, Json<Value>) {
    let jar = CookieJar::new();
    let client_ip = extract_ip(&headers, &peer);
    let rate_key = format!("invite-accept:{}", client_ip.as_deref().unwrap_or("unknown"));
    if !state.login_limiter.check(&rate_key).await {
        let rem = state.login_limiter.remaining_secs(&rate_key).await;
        return (jar, Json(json!({"ok": false, "error": format!("尝试次数过多，请 {} 秒后重试", rem)})));
    }

    let username = body.username.trim();
    if username.len() < 2 || username.len() > 32
        || !username.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        return (jar, Json(json!({"ok": false, "error": "用户名需为 2-32 位字母、数字或 . _ - 字符"})));
    }
    if body.password.len() < 8 {
        return (jar, Json(json!({"ok": false, "error": "密码至少 8 位"})));
    }

    let token_hash = hash_token(token.trim());
    let password_hash = crate::crypto::hash_password(&body.password);

    let mut tx = match state.db.begin_with("BEGIN IMMEDIATE").await {
        Ok(tx) => tx,
        Err(e) => return (jar, Json(json!({"ok": false, "error": e.to_string()}))),
    };

    let invite: Option<(i64, String)> = sqlx::query_as(
        "SELECT id, role FROM user_invites \
         WHERE token_hash = ? AND used_at IS NULL AND revoked = 0 AND expires_at > datetime('now')"
    )
    .bind(&token_hash)
    .fetch_optional(&mut *tx)
    .await
    .unwrap_or(None);

    let Some((invite_id, role_str)) = invite else {
        state.login_limiter.record_failure(&rate_key).await;
        return (jar, Json(json!({"ok": false, "error": "邀请链接无效、已过期或已被使用"})));
    };
    let role = Role::from_db(&role_str);

    let insert_user = sqlx::query(
        "INSERT INTO users (username, password_hash, role, enabled) VALUES (?, ?, ?, 1)"
    )
    .bind(username)
    .bind(&password_hash)
    .bind(role.as_str())
    .execute(&mut *tx)
    .await;

    let user_id = match insert_user {
        Ok(r) => r.last_insert_rowid(),
        Err(e) if e.to_string().contains("UNIQUE") => {
            return (jar, Json(json!({"ok": false, "error": "用户名已被占用，请更换一个"})));
        }
        Err(e) => return (jar, Json(json!({"ok": false, "error": e.to_string()}))),
    };

    let consumed = sqlx::query(
        "UPDATE user_invites SET used_at = CURRENT_TIMESTAMP, used_by = ? \
         WHERE id = ? AND used_at IS NULL AND revoked = 0 AND expires_at > datetime('now')"
    )
    .bind(user_id)
    .bind(invite_id)
    .execute(&mut *tx)
    .await;

    match consumed {
        Ok(r) if r.rows_affected() == 1 => {}
        _ => {
            return (jar, Json(json!({"ok": false, "error": "邀请链接已被使用，请联系管理员重新生成"})));
        }
    }

    if let Err(e) = tx.commit().await {
        return (jar, Json(json!({"ok": false, "error": e.to_string()})));
    }

    state.login_limiter.clear(&rate_key).await;
    let detail = format!("通过邀请 #{} 加入（角色：{}）", invite_id, role.label());
    crate::audit::log(&state.db, username, "team.invite_accept", Some("user"), Some(user_id), Some(&detail), client_ip.as_deref()).await;

    match crate::auth::create_session(&state.db, user_id, false, client_ip.as_deref()).await {
        Ok(session_tok) => {
            let cookie = crate::auth::build_session_cookie(&session_tok, state.tls_enabled);
            let jar = jar.add(cookie);
            (jar, Json(json!({
                "ok": true,
                "needs_enrollment": true,
                "message": "账号已创建，请绑定二次验证（TOTP 或 Passkey）"
            })))
        }
        Err(e) => (jar, Json(json!({"ok": false, "error": e.to_string()}))),
    }
}
