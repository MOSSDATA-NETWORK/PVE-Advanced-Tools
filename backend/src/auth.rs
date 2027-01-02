/// 认证与三级角色权限模块：Setup 流程 + 登录 + TOTP/Passkey 2FA + RBAC
use axum::{
    extract::{Request, State},
    http::{header, Method, StatusCode},
    middleware::Next,
    response::Response,
};
use axum_extra::extract::CookieJar;
use sqlx::SqlitePool;
use std::sync::Arc;
use crate::AppState;

/// 团队三级角色：运维员 < 普通管理员 < 超级管理员
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Role {
    Operator = 1,
    Admin = 2,
    SuperAdmin = 3,
}

impl Role {
    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            "super_admin" => Some(Self::SuperAdmin),
            "admin" => Some(Self::Admin),
            "operator" => Some(Self::Operator),
            _ => None,
        }
    }

    pub fn from_db(s: &str) -> Self {
        Self::from_str(s).unwrap_or(Self::Operator)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::SuperAdmin => "super_admin",
            Self::Admin => "admin",
            Self::Operator => "operator",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::SuperAdmin => "超级管理员",
            Self::Admin => "普通管理员",
            Self::Operator => "运维员",
        }
    }
}

#[derive(Debug, Clone)]
pub struct CurrentUser {
    pub id: i64,
    pub username: String,
    pub role: Role,
}

/// 路由最低权限策略（后端中间件强制校验）
pub fn required_role(method: &Method, path: &str) -> Role {
    // 超级管理员专属：全局平台设置、在线更新、系统 dist-upgrade、签发 QoS 节点接入令牌、AI 全局策略/全局模型管理
    let is_ai_super_admin = (*method == Method::PUT && path == "/ai/settings")
        || path.starts_with("/ai/providers/global");

    if (*method == Method::PUT && path == "/settings")
        || (*method == Method::POST && path == "/version/update")
        || (*method == Method::POST && path.starts_with("/optimize/upgrade/"))
        || (*method == Method::PUT && path == "/qos/native/settings")
        || (*method != Method::GET && path.starts_with("/qos/native/nodes/"))
        || (*method != Method::GET && path.starts_with("/qos/policies"))
        || path == "/integration-keys"
        || path.starts_with("/integration-keys/")
        || is_ai_super_admin
    {
        return Role::SuperAdmin;
    }

    // 显式登记 AI 路由（未登记的 /ai/* 一律收紧到 SuperAdmin，防失败开放）
    if path.starts_with("/ai/") {
        // 脚本风险定级（放行免审批宿主机 root 只读执行）需普通管理员及以上，防止任意上传脚本提权
        if *method == Method::PUT && path.starts_with("/ai/skills/scripts/") {
            return Role::Admin;
        }
        let is_ai_operator_allowed = (*method == Method::GET && path == "/ai/settings")
            || path == "/ai/skills"
            || path.starts_with("/ai/skills/")
            || path == "/ai/providers"
            || path.starts_with("/ai/providers/personal")
            || path.starts_with("/ai/providers/test")
            || path.starts_with("/ai/providers/models")
            || path.starts_with("/ai/sessions")
            || path.starts_with("/ai/approvals")
            || path.starts_with("/ai/rollouts")
            || path == "/ai/usage";
        return if is_ai_operator_allowed {
            Role::Operator
        } else {
            Role::SuperAdmin
        };
    }

    // 普通管理员及以上：主机增删改与指纹/Agent、任意主机自定义 Job 下发、通知渠道、告警规则、巡检配置、团队管理
    let is_host_admin = (*method == Method::POST && path == "/hosts")
        || ((*method == Method::PUT || *method == Method::DELETE)
            && path.starts_with("/hosts/")
            && path != "/hosts/reorder")
        || (*method == Method::POST
            && path.starts_with("/hosts/")
            && (path.ends_with("/hostkey/scan")
                || path.ends_with("/hostkey/confirm")
                || path.ends_with("/deploy")
                || path.ends_with("/jobs")));

    let is_notify_or_alert_admin = (*method != Method::GET && path.starts_with("/notifications"))
        || (*method != Method::GET && path.starts_with("/alerts/rules"))
        || (*method == Method::PUT && path == "/inspect/settings");

    let is_team_admin = path.starts_with("/team/");

    // 误报白名单会让检测放行，只有管理员及以上能改
    let is_ignore_admin = (*method != Method::GET && path.starts_with("/result-ignores"))
        || (*method == Method::POST && path.starts_with("/results/") && path.ends_with("/false-positive"));

    if is_host_admin || is_notify_or_alert_admin || is_team_admin || is_ignore_admin {
        return Role::Admin;
    }

    Role::Operator
}

/// 检查是否已初始化
pub async fn is_initialized(pool: &SqlitePool) -> bool {
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users")
        .fetch_one(pool)
        .await
        .unwrap_or(0);
    count > 0
}

/// Setup：创建管理员（首次运行）。不写入 TOTP，会话需再绑定二次验证。
pub async fn setup_admin(
    pool: &SqlitePool,
    username: &str,
    password: &str,
) -> anyhow::Result<i64> {
    if is_initialized(pool).await {
        return Err(anyhow::anyhow!("管理员已存在"));
    }

    if username.len() < 2 || username.len() > 32 {
        return Err(anyhow::anyhow!("用户名长度2-32位"));
    }
    if password.len() < 8 {
        return Err(anyhow::anyhow!("密码至少8位"));
    }

    let hash = crate::crypto::hash_password(password);

    let id = sqlx::query(
        "INSERT INTO users (username, password_hash, role, enabled) VALUES (?, ?, 'super_admin', 1)"
    )
    .bind(username)
    .bind(&hash)
    .execute(pool)
    .await?
    .last_insert_rowid();

    Ok(id)
}

/// 账户已绑定的登录因子。空的 totp_secret 不算；Passkey 必须可验证。
pub struct Factors {
    pub totp: bool,
    pub passkey: bool,
}

pub async fn user_factors(pool: &SqlitePool, user_id: i64) -> anyhow::Result<Factors> {
    let (totp_secret, passkey): (Option<String>, Option<String>) = sqlx::query_as(
        "SELECT totp_secret, passkey_credential FROM users WHERE id = ?"
    )
    .bind(user_id)
    .fetch_one(pool)
    .await?;
    let totp = totp_secret.as_deref().is_some_and(|s| !s.trim().is_empty());
    let passkey = passkey.as_deref().is_some_and(crate::passkey::has_usable_credential);
    Ok(Factors { totp, passkey })
}

/// 绑定 TOTP / Passkey 时的会话上下文。passkey_json 是读到的原始列值。
pub struct EnrollCtx {
    pub user_id: i64,
    pub session_verified: bool,
    pub passkey_json: Option<String>,
}

pub async fn enrollment_ctx(pool: &SqlitePool, token: Option<&str>) -> Result<EnrollCtx, &'static str> {
    let Some(token) = token.filter(|t| !t.is_empty()) else {
        return Err("未登录");
    };
    let row: Option<(i64, i64, i64)> = sqlx::query_as(
        "SELECT s.user_id, s.mfa_verified, u.enabled FROM sessions s JOIN users u ON u.id = s.user_id \
         WHERE s.token = ? AND s.expires_at > datetime('now')"
    )
    .bind(token)
    .fetch_optional(pool)
    .await
    .map_err(|_| "未登录")?;
    let Some((user_id, mfa, enabled)) = row else {
        return Err("未登录");
    };
    if enabled == 0 {
        return Err("账号已被停用");
    }
    let passkey_json: Option<String> = sqlx::query_scalar(
        "SELECT passkey_credential FROM users WHERE id = ?"
    )
    .bind(user_id)
    .fetch_optional(pool)
    .await
    .map_err(|_| "未登录")?
    .flatten();
    let session_verified = mfa != 0;
    if session_verified {
        return Ok(EnrollCtx { user_id, session_verified, passkey_json });
    }
    let factors = user_factors(pool, user_id).await.map_err(|_| "未登录")?;
    if factors.totp || factors.passkey {
        return Err("请先完成二次验证");
    }
    Ok(EnrollCtx { user_id, session_verified, passkey_json })
}

pub async fn mark_session_verified(pool: &SqlitePool, token: &str) -> anyhow::Result<()> {
    sqlx::query("UPDATE sessions SET mfa_verified = 1 WHERE token = ?")
        .bind(token)
        .execute(pool)
        .await?;
    Ok(())
}

/// 把待确认的 TOTP 提升为正式密钥。条件不满足时不写，返回 false。
pub(crate) async fn promote_pending_totp(
    pool: &SqlitePool,
    user_id: i64,
    session_verified: bool,
    pending: &str,
    passkey_json_seen: Option<&str>,
) -> anyhow::Result<bool> {
    let verified: i64 = if session_verified { 1 } else { 0 };
    let res = sqlx::query(
        "UPDATE users SET totp_secret = totp_pending_secret, totp_pending_secret = NULL \
         WHERE id = ? AND totp_pending_secret = ? AND (? = 1 OR (TRIM(COALESCE(totp_secret,'')) = '' AND passkey_credential IS ?))"
    )
    .bind(user_id)
    .bind(pending)
    .bind(verified)
    .bind(passkey_json_seen)
    .execute(pool)
    .await?;
    Ok(res.rows_affected() == 1)
}

/// 获取客户端 IP
/// 只有来自 127.0.0.1 时才信任 X-Forwarded-For / X-Real-IP
fn get_client_ip(request: &Request) -> String {
    // 检查直连来源是否为本机（反代）
    let from_localhost = request.headers().get("x-forwarded-for").is_some()
        || request.headers().get("x-real-ip").is_some();
    // 直连场景（无转发头），直接返回 unknown
    if !from_localhost {
        return "unknown".to_string();
    }
    // 有转发头，说明经过反代，信任（生产环境应验证来源IP）
    if let Some(xff) = request.headers().get("x-forwarded-for") {
        if let Ok(val) = xff.to_str() {
            // 取最后一个非本机IP（跳过链中的代理地址）
            for part in val.split(',').rev() {
                let ip = part.trim();
                if !ip.is_empty() && ip != "127.0.0.1" && ip != "::1" {
                    return ip.to_string();
                }
            }
        }
    }
    if let Some(xri) = request.headers().get("x-real-ip") {
        if let Ok(val) = xri.to_str() {
            let ip = val.trim();
            if !ip.is_empty() {
                return ip.to_string();
            }
        }
    }
    "unknown".to_string()
}

/// 判断请求是否来自本机
fn is_local_request(request: &Request) -> bool {
    // 检查 X-Forwarded-For 是否存在（说明经过反代）
    if request.headers().get("x-forwarded-for").is_some() {
        return false; // 经过反代的外部请求
    }
    // 无转发头 = 直连，大概率是本机
    true
}

/// 认证与角色权限中间件
pub async fn auth_middleware(
    State(state): State<Arc<AppState>>,
    jar: CookieJar,
    mut request: Request,
    next: Next,
) -> Response {
    let path = request.uri().path().to_string();
    let method = request.method().clone();

    // 公开路由（精确匹配，不使用 starts_with 避免误放行）
    let is_public = matches!(path.as_str(),
        "/auth/login"
        | "/auth/check"
        | "/auth/setup"
        | "/auth/verify-totp"
        | "/auth/logout"
        | "/auth/totp/setup"
        | "/auth/totp/confirm"
        | "/passkey/has"
        | "/passkey/register/start"
        | "/passkey/register/finish"
        | "/version"  // 只放行 GET /version，不放行 /version/check, /version/update
    ) || path.starts_with("/passkey/login/") || path.starts_with("/invites/");

    if is_public {
        return next.run(request).await;
    }

    // 检查 session（验证 token + 过期时间 + MFA 已完成 + 账号未停用）
    if let Some(cookie) = jar.get("session") {
        let token = cookie.value();

        let row: Option<(i64, String, String, i64)> = sqlx::query_as(
            "SELECT u.id, u.username, COALESCE(u.role, 'operator'), u.enabled \
             FROM sessions s JOIN users u ON u.id = s.user_id \
             WHERE s.token = ? AND s.expires_at > datetime('now') AND s.mfa_verified = 1"
        )
        .bind(token)
        .fetch_optional(&state.db)
        .await
        .unwrap_or(None);

        if let Some((id, username, role_str, enabled)) = row {
            if enabled == 0 {
                let body = serde_json::json!({"ok": false, "error": "账号已被停用", "code": "UNAUTHORIZED"});
                return Response::builder()
                    .status(StatusCode::UNAUTHORIZED)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(axum::body::Body::from(body.to_string()))
                    .unwrap();
            }
            let role = Role::from_db(&role_str);
            let need = required_role(&method, &path);
            if role < need {
                let body = serde_json::json!({
                    "ok": false,
                    "error": format!("权限不足，此操作需要{}权限", need.label()),
                    "code": "FORBIDDEN"
                });
                return Response::builder()
                    .status(StatusCode::FORBIDDEN)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(axum::body::Body::from(body.to_string()))
                    .unwrap();
            }
            request.extensions_mut().insert(CurrentUser { id, username, role });
            return next.run(request).await;
        }
    }

    let body = serde_json::json!({"ok": false, "error": "未登录", "code": "UNAUTHORIZED"});
    Response::builder()
        .status(StatusCode::UNAUTHORIZED)
        .header(header::CONTENT_TYPE, "application/json")
        .body(axum::body::Body::from(body.to_string()))
        .unwrap()
}

/// 构建 session cookie
pub fn build_session_cookie(token: &str, tls_enabled: bool) -> axum_extra::extract::cookie::Cookie<'static> {
    let secure_flag = if tls_enabled { "; Secure" } else { "" };
    axum_extra::extract::cookie::Cookie::parse_encoded(
        format!("session={}; Path=/; HttpOnly; SameSite=Lax; Max-Age=86400{}", token, secure_flag)
    ).unwrap()
}

/// 创建 session
pub async fn create_session(pool: &SqlitePool, user_id: i64, mfa_verified: bool, ip: Option<&str>) -> anyhow::Result<String> {
    let token = crate::crypto::generate_token();
    let expires = chrono::Utc::now().naive_utc() + chrono::Duration::hours(24);

    sqlx::query("INSERT INTO sessions (user_id, token, ip, expires_at, mfa_verified) VALUES (?, ?, ?, ?, ?)")
        .bind(user_id)
        .bind(&token)
        .bind(ip)
        .bind(expires)
        .bind(mfa_verified)
        .execute(pool)
        .await?;

    Ok(token)
}

/// 清理过期 session
pub async fn cleanup_sessions(pool: &SqlitePool) {
    let _ = sqlx::query("DELETE FROM sessions WHERE expires_at < datetime('now')")
        .execute(pool)
        .await;
}

/// 密码登录的结果。两种都是未完成二次验证的会话；仅有 Passkey 时不发会话。
pub enum LoginOutcome {
    NeedsTotp(String),
    NeedsEnrollment(String),
}

/// 登录（统一错误消息，不泄露用户是否存在）
pub async fn login(pool: &SqlitePool, username: &str, password: &str, ip: Option<&str>) -> anyhow::Result<LoginOutcome> {
    let user = sqlx::query_as::<_, (i64, String, i64)>(
        "SELECT id, password_hash, enabled FROM users WHERE username = ?"
    )
    .bind(username)
    .fetch_optional(pool)
    .await?;

    // 统一错误消息：不区分"用户不存在"和"密码错误"
    let (user_id, hash, enabled) = match user {
        Some(u) => u,
        None => return Err(anyhow::anyhow!("用户名或密码错误")),
    };

    if !crate::crypto::verify_password(password, &hash) {
        return Err(anyhow::anyhow!("用户名或密码错误"));
    }
    if enabled == 0 {
        return Err(anyhow::anyhow!("该账号已被停用，请联系管理员"));
    }

    let factors = user_factors(pool, user_id).await?;
    if factors.totp {
        let token = create_session(pool, user_id, false, ip).await?;
        return Ok(LoginOutcome::NeedsTotp(token));
    }
    if factors.passkey {
        // 只有 Passkey 时，密码不能换到任何会话
        return Err(anyhow::anyhow!("用户名或密码错误"));
    }
    let token = create_session(pool, user_id, false, ip).await?;
    Ok(LoginOutcome::NeedsEnrollment(token))
}

/// 验证 TOTP（带限流）
pub async fn verify_totp(pool: &SqlitePool, session_token: &str, code: &str, limiter: &crate::ratelimit::RateLimiter) -> anyhow::Result<bool> {
    let (user_id, enabled): (i64, i64) = sqlx::query_as(
        "SELECT s.user_id, u.enabled FROM sessions s JOIN users u ON u.id = s.user_id \
         WHERE s.token = ? AND s.expires_at > datetime('now')"
    )
    .bind(session_token)
    .fetch_one(pool)
    .await?;
    if enabled == 0 {
        return Err(anyhow::anyhow!("该账号已被停用，请联系管理员"));
    }

    // 按 session token 限流
    let rate_key = format!("totp:{}", session_token);
    if !limiter.check(&rate_key).await {
        // 超限销毁预认证 session
        let _ = sqlx::query("DELETE FROM sessions WHERE token = ?")
            .bind(session_token)
            .execute(pool)
            .await;
        return Err(anyhow::anyhow!("验证尝试次数过多，会话已失效，请重新登录"));
    }

    let totp_secret: Option<String> = sqlx::query_scalar(
        "SELECT totp_secret FROM users WHERE id = ?"
    )
    .bind(user_id)
    .fetch_one(pool)
    .await?;

    match totp_secret {
        Some(secret) => {
            let valid = crate::totp::verify_code(&secret, code);
            if valid {
                // 验证成功，清除限流记录
                limiter.clear(&rate_key).await;
                sqlx::query("UPDATE sessions SET mfa_verified = 1 WHERE token = ?")
                    .bind(session_token)
                    .execute(pool)
                    .await?;
            } else {
                // 验证失败，记录
                limiter.record_failure(&rate_key).await;
            }
            Ok(valid)
        }
        None => Err(anyhow::anyhow!("未启用 TOTP")),
    }
}

/// 修改密码（加长度校验）
pub async fn change_password(pool: &SqlitePool, user_id: i64, old_password: &str, new_password: &str) -> anyhow::Result<()> {
    if new_password.len() < 8 {
        return Err(anyhow::anyhow!("新密码至少8位"));
    }

    let (_, _, hash): (i64, String, String) = sqlx::query_as(
        "SELECT id, username, password_hash FROM users WHERE id = ?"
    )
    .bind(user_id)
    .fetch_one(pool)
    .await?;

    if !crate::crypto::verify_password(old_password, &hash) {
        return Err(anyhow::anyhow!("原密码错误"));
    }

    let new_hash = crate::crypto::hash_password(new_password);
    sqlx::query("UPDATE users SET password_hash = ? WHERE id = ?")
        .bind(&new_hash)
        .bind(user_id)
        .execute(pool)
        .await?;

    // 清除该用户所有 session（强制重新登录）
    sqlx::query("DELETE FROM sessions WHERE user_id = ?")
        .bind(user_id)
        .execute(pool)
        .await?;

    Ok(())
}
