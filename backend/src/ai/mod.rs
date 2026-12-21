//! AI 助手核心子系统（Rust 原生 Agent Loop + 5 层防泄密网关 + Skill 引擎 + 跨角色审批 + 金丝雀灰度 + QGA/GRUB 救援）
pub mod agent;
pub mod approvals;
pub mod builtin_skills;
pub mod provider;
pub mod redact;
pub mod rollout;
pub mod skills;
pub mod ssrf;
pub mod tools;
#[cfg(test)]
mod full_access_tests;

use serde::{Deserialize, Serialize};
use sqlx::SqlitePool;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::{Mutex, Semaphore, watch};

use crate::ai::provider::{Protocol, ProviderConfig};
use crate::auth::{CurrentUser, Role};

/// AI 运行时协调状态（挂在 AppState 上）
pub struct AiRuntime {
    /// 正在运行的会话取消信号：session_id -> watch::Sender<bool>
    pub active_sessions: Mutex<HashMap<i64, watch::Sender<bool>>>,
    /// 每台主机独立只读并发限流（每主机最多 1 个并发读，不抢占 HostLocks 写锁）
    pub host_read_sems: Mutex<HashMap<i64, Arc<Semaphore>>>,
    /// 全局批量读并发上限（最多同时 3 台主机）
    pub global_read_sem: Arc<Semaphore>,
    /// 每台主机 QGA 并发锁（每主机同时最多 1 个 QGA 执行）
    pub host_qga_sems: Mutex<HashMap<i64, Arc<Semaphore>>>,
    /// 单 VM 截屏冷却记录：(host_id, vmid) -> 上次截屏时间（至少间隔 10s）
    pub screenshot_cooldown: Mutex<HashMap<(i64, String), Instant>>,
    /// 在线升级排空开关：开启后拒绝新的 AI 执行
    pub draining: AtomicBool,
}

impl AiRuntime {
    pub fn new() -> Self {
        Self {
            active_sessions: Mutex::new(HashMap::new()),
            host_read_sems: Mutex::new(HashMap::new()),
            global_read_sem: Arc::new(Semaphore::new(3)),
            host_qga_sems: Mutex::new(HashMap::new()),
            screenshot_cooldown: Mutex::new(HashMap::new()),
            draining: AtomicBool::new(false),
        }
    }

    pub async fn host_read_sem(&self, host_id: i64) -> Arc<Semaphore> {
        let mut map = self.host_read_sems.lock().await;
        map.entry(host_id)
            .or_insert_with(|| Arc::new(Semaphore::new(1)))
            .clone()
    }

    pub async fn host_qga_sem(&self, host_id: i64) -> Arc<Semaphore> {
        let mut map = self.host_qga_sems.lock().await;
        map.entry(host_id)
            .or_insert_with(|| Arc::new(Semaphore::new(1)))
            .clone()
    }

    pub async fn register_session(&self, session_id: i64) -> anyhow::Result<watch::Receiver<bool>> {
        if self.draining.load(Ordering::SeqCst) {
            return Err(anyhow::anyhow!("系统正在准备在线升级，暂停接收新的 AI 任务"));
        }
        let mut map = self.active_sessions.lock().await;
        if map.contains_key(&session_id) {
            return Err(anyhow::anyhow!("该会话正在运行中，请等待完成或先点击停止"));
        }
        let (tx, rx) = watch::channel(false);
        map.insert(session_id, tx);
        Ok(rx)
    }

    pub async fn unregister_session(&self, session_id: i64) {
        self.active_sessions.lock().await.remove(&session_id);
    }

    pub async fn cancel_session(&self, session_id: i64) -> bool {
        let map = self.active_sessions.lock().await;
        if let Some(tx) = map.get(&session_id) {
            let _ = tx.send(true);
            true
        } else {
            false
        }
    }

    pub async fn is_session_running(&self, session_id: i64) -> bool {
        self.active_sessions.lock().await.contains_key(&session_id)
    }

    pub async fn active_count(&self) -> usize {
        self.active_sessions.lock().await.len()
    }

    /// 在线升级前排空 AI 运行（最多等待 max_wait_secs 秒）
    pub async fn drain_for_upgrade(&self, max_wait_secs: u64) {
        self.draining.store(true, Ordering::SeqCst);
        let deadline = Instant::now() + std::time::Duration::from_secs(max_wait_secs);
        while self.active_count().await > 0 && Instant::now() < deadline {
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        }
        // 超时则发送取消信号
        let map = self.active_sessions.lock().await;
        for tx in map.values() {
            let _ = tx.send(true);
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiSettings {
    pub byok_policy: String,
    pub default_ip_mode: String,
    pub default_approval_mode: String,
    pub allow_auto_approve: bool,
    pub tenant_tools_local_only: bool,
    pub operator_can_approve: bool,
    pub default_daily_token_limit: i64,
    pub max_steps_per_turn: i64,
    pub max_ssh_per_session: i64,
    pub session_retention_days: i64,
    pub default_model_key: String,
}

impl Default for AiSettings {
    fn default() -> Self {
        Self {
            byok_policy: "allow_any_public".to_string(),
            default_ip_mode: "pseudonym".to_string(),
            default_approval_mode: "ask".to_string(),
            allow_auto_approve: true,
            tenant_tools_local_only: false,
            operator_can_approve: true,
            default_daily_token_limit: 0,
            max_steps_per_turn: 40,
            max_ssh_per_session: 200,
            session_retention_days: 0,
            default_model_key: String::new(),
        }
    }
}

pub async fn load_settings(pool: &SqlitePool) -> AiSettings {
    let row: Option<(String, String, String, i64, i64, i64, i64, i64, i64, i64, String)> = sqlx::query_as(
        "SELECT byok_policy, default_ip_mode, default_approval_mode, allow_auto_approve, \
         tenant_tools_local_only, operator_can_approve, \
         default_daily_token_limit, max_steps_per_turn, max_ssh_per_session, session_retention_days, default_model_key \
         FROM ai_settings WHERE id = 1"
    )
    .fetch_optional(pool)
    .await
    .ok()
    .flatten();

    match row {
        Some((bp, ip, apm, allow_auto, local_only, op_app, tok, steps, ssh, ret, dmk)) => AiSettings {
            byok_policy: bp,
            default_ip_mode: ip,
            default_approval_mode: if apm == "auto" { "auto".to_string() } else { "ask".to_string() },
            allow_auto_approve: allow_auto != 0,
            tenant_tools_local_only: local_only != 0,
            operator_can_approve: op_app != 0,
            default_daily_token_limit: tok,
            max_steps_per_turn: steps.clamp(0, 60),
            max_ssh_per_session: ssh.clamp(0, 500),
            session_retention_days: ret.max(0),
            default_model_key: dmk,
        },
        None => AiSettings::default(),
    }
}

/// 检查用户是否有权使用指定的 AI Provider（每次调用前实时鉴权，授权撤销立刻生效）
pub async fn can_user_use_provider(
    pool: &SqlitePool,
    user: &CurrentUser,
    provider_id: i64,
) -> anyhow::Result<bool> {
    let row: Option<(String, Option<i64>, i64)> = sqlx::query_as(
        "SELECT scope, owner_user_id, enabled FROM ai_providers WHERE id = ?"
    )
    .bind(provider_id)
    .fetch_optional(pool)
    .await?;

    let Some((scope, owner_id, enabled)) = row else {
        return Ok(false);
    };
    if enabled == 0 {
        return Ok(false);
    }

    if scope == "personal" {
        let settings = load_settings(pool).await;
        if settings.byok_policy == "disabled" && user.role != Role::SuperAdmin {
            return Ok(false);
        }
        return Ok(owner_id == Some(user.id));
    }

    // global provider：super_admin 始终可用；其他角色检查 ai_provider_grants
    if user.role == Role::SuperAdmin {
        return Ok(true);
    }
    let granted: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM ai_provider_grants WHERE provider_id = ? AND ( \
            grant_type = 'all' \
            OR (grant_type = 'role' AND target_value = ?) \
            OR (grant_type = 'user' AND target_value = ?) \
         )"
    )
    .bind(provider_id)
    .bind(user.role.as_str())
    .bind(user.id.to_string())
    .fetch_one(pool)
    .await
    .unwrap_or(0);

    Ok(granted > 0)
}

/// 加载并解密指定 Provider 配置（校验用户权限与当前策略）
pub async fn load_provider_for_user(
    pool: &SqlitePool,
    master_key: &[u8],
    user: &CurrentUser,
    provider_id: i64,
) -> anyhow::Result<ProviderConfig> {
    if !can_user_use_provider(pool, user, provider_id).await? {
        return Err(anyhow::anyhow!("无权使用该 AI 模型（未获授权、已禁用或已被撤销）"));
    }

    let row: (i64, String, String, String, String, String, String, i64, i64, i64, i64) = sqlx::query_as(
        "SELECT id, name, scope, protocol, base_url, api_key_encrypted, model, \
         allow_private_net, supports_vision, supports_tools, max_context_tokens \
         FROM ai_providers WHERE id = ?"
    )
    .bind(provider_id)
    .fetch_one(pool)
    .await?;

    let api_key = if row.5.is_empty() {
        String::new()
    } else {
        crate::crypto::decrypt(&row.5, master_key)
            .map_err(|e| anyhow::anyhow!("解密模型 API Key 失败: {}", e))?
    };

    // 个人 BYOK 绝不允许私网直连，再做一次防御性校验
    let allow_private_net = row.2 == "global" && row.7 != 0;
    let settings = load_settings(pool).await;
    let official_only = row.2 == "personal" && settings.byok_policy == "official_only";
    crate::ai::ssrf::validate_provider_url(&row.4, allow_private_net, official_only)?;

    Ok(ProviderConfig {
        id: row.0,
        name: row.1,
        scope: row.2,
        protocol: Protocol::from_db(&row.3),
        base_url: row.4,
        api_key,
        model: row.6,
        allow_private_net,
        supports_vision: row.8 != 0,
        supports_tools: row.9 != 0,
        max_context_tokens: row.10.max(8192),
        effort: None,
    })
}

/// 服务启动对账：
/// 1. 将重启前仍在 running 的会话标为 interrupted（不自动重放扣费），并异步清理远端残留 run_id 进程组
/// 2. 将重启前仍在运行中的金丝雀滚动批次标为 paused_restart（绝不自动越闸继续！）
/// 3. 将已超时的 pending 审批标为 expired
pub async fn reconcile_on_boot(state: Arc<crate::AppState>) {
    // 1. 查找中断的会话及其 active_run_id
    let running_sessions: Vec<(i64, Option<String>, Option<i64>)> = sqlx::query_as(
        "SELECT id, active_run_id, active_run_host_id FROM ai_sessions WHERE status = 'running'"
    )
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();

    for (sid, run_id, host_id) in running_sessions {
        let _ = sqlx::query(
            "UPDATE ai_sessions SET status = 'interrupted', active_run_id = NULL, active_run_host_id = NULL, \
             last_error = '平台重启，执行已中断（点击继续或发送消息即可恢复会话）', updated_at = CURRENT_TIMESTAMP WHERE id = ?"
        )
        .bind(sid)
        .execute(&state.db)
        .await;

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
                        let _ = crate::deploy::ssh_kill_run_id(
                            &host.host,
                            host.port as u16,
                            &host.username,
                            &auth,
                            kh,
                            &rid,
                        )
                        .await;
                    }
                }
            });
        }
    }

    // 2. 暂停重启前进行中的金丝雀滚动批次
    let _ = sqlx::query(
        "UPDATE ai_rollouts SET status = 'paused_restart', last_error = '平台重启，滚动发布已自动暂停待人工核对', updated_at = CURRENT_TIMESTAMP \
         WHERE status IN ('running_canary', 'running_waves')"
    )
    .execute(&state.db)
    .await;

    // 3. 过期 pending 审批清理
    let _ = sqlx::query(
        "UPDATE ai_approvals SET status = 'expired' WHERE status = 'pending' AND expires_at <= datetime('now')"
    )
    .execute(&state.db)
    .await;

    // 4. 重启中断的异步已批准审批（approved 但未落终态）标为 failed 并写会话事件，避免前端永久轮询与状态不明
    let stuck_approvals: Vec<(i64, i64, String)> = sqlx::query_as(
        "SELECT id, session_id, title FROM ai_approvals WHERE status = 'approved' AND executed_at IS NULL"
    )
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();

    for (aid, sid, title) in stuck_approvals {
        let msg = "平台在执行期间重启，执行结果未知，请人工核对目标主机/VM 状态";
        let _ = sqlx::query(
            "UPDATE ai_approvals SET status = 'failed', result_text = ?, executed_at = CURRENT_TIMESTAMP \
             WHERE id = ? AND status = 'approved'"
        )
        .bind(msg)
        .bind(aid)
        .execute(&state.db)
        .await;

        approvals::append_session_system_event(
            &state.db,
            sid,
            &format!("审批 #{}「{}」因平台重启中断：{}", aid, title, msg),
            serde_json::json!({"approval_id": aid, "status": "failed", "restart_interrupted": true}),
        )
        .await;
    }
}

/// 当用户被停用或删除时：撤销其所有待审批申请、终止正在运行的会话、并销毁个人 BYOK Key
pub async fn cleanup_on_user_disabled_or_deleted(state: &Arc<crate::AppState>, user_id: i64, delete_personal_keys: bool) {
    let running_ids: Vec<i64> = sqlx::query_scalar(
        "SELECT id FROM ai_sessions WHERE user_id = ? AND status = 'running'"
    )
    .bind(user_id)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();

    for sid in running_ids {
        state.ai.cancel_session(sid).await;
    }

    let _ = sqlx::query(
        "UPDATE ai_approvals SET status = 'rejected', decision_note = '发起人账号已停用或删除', decided_at = CURRENT_TIMESTAMP \
         WHERE requester_user_id = ? AND status = 'pending'"
    )
    .bind(user_id)
    .execute(&state.db)
    .await;

    if delete_personal_keys {
        let _ = sqlx::query("DELETE FROM ai_providers WHERE scope = 'personal' AND owner_user_id = ?")
            .bind(user_id)
            .execute(&state.db)
            .await;
    }
}
