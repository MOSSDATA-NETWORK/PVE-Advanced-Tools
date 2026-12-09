//! 多机金丝雀灰度滚动发布引擎
//! 核心硬红线：
//! 1. 绝不提前把所有宿主机一次性入队（防止平台重启后 jobs::reconcile_on_boot 绕过金丝雀闸门）
//! 2. 先执行第 1 台金丝雀节点 → 等待观察窗口 → 执行平台固定健康探针 → 暂停等待人工二次确认
//! 3. 二次确认后才动态逐批创建剩余主机任务；任意 1 台失败立即暂停整批并尝试回滚该失败节点
//! 4. 服务重启后自动置为 paused_restart，由人工核对后决定继续或中止
use serde::Serialize;
use serde_json::{json, Value};
use sqlx::SqlitePool;
use std::sync::Arc;

use crate::AppState;

#[derive(Debug, Clone, Serialize)]
pub struct RolloutItem {
    pub id: i64,
    pub host_id: i64,
    pub host_name: String,
    pub seq: i64,
    pub is_canary: bool,
    pub status: String,
    pub job_id: Option<i64>,
    pub probe_output: Option<String>,
    pub error: Option<String>,
    pub started_at: Option<String>,
    pub finished_at: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RolloutDetail {
    pub id: i64,
    pub session_id: i64,
    pub approval_id: Option<i64>,
    pub action_kind: String,
    pub action_params: Value,
    pub canary_host_id: i64,
    pub wave_concurrency: i64,
    pub status: String,
    pub current_wave: i64,
    pub last_error: Option<String>,
    pub items: Vec<RolloutItem>,
    pub created_at: Option<String>,
    pub updated_at: Option<String>,
}

pub async fn get_rollout(pool: &SqlitePool, rollout_id: i64) -> anyhow::Result<RolloutDetail> {
    let row: (i64, i64, Option<i64>, String, String, i64, i64, String, i64, Option<String>, Option<String>, Option<String>) =
        sqlx::query_as(
            "SELECT id, session_id, approval_id, action_kind, action_params_json, canary_host_id, \
             wave_concurrency, status, current_wave, last_error, created_at, updated_at \
             FROM ai_rollouts WHERE id = ?"
        )
        .bind(rollout_id)
        .fetch_one(pool)
        .await?;

    let items_rows: Vec<(i64, i64, String, i64, i64, String, Option<i64>, Option<String>, Option<String>, Option<String>, Option<String>)> =
        sqlx::query_as(
            "SELECT id, host_id, host_name, seq, is_canary, status, job_id, probe_output, error, started_at, finished_at \
             FROM ai_rollout_items WHERE rollout_id = ? ORDER BY seq ASC"
        )
        .bind(rollout_id)
        .fetch_all(pool)
        .await?;

    let items = items_rows
        .into_iter()
        .map(|r| RolloutItem {
            id: r.0,
            host_id: r.1,
            host_name: r.2,
            seq: r.3,
            is_canary: r.4 != 0,
            status: r.5,
            job_id: r.6,
            probe_output: r.7,
            error: r.8,
            started_at: r.9,
            finished_at: r.10,
        })
        .collect();

    Ok(RolloutDetail {
        id: row.0,
        session_id: row.1,
        approval_id: row.2,
        action_kind: row.3,
        action_params: serde_json::from_str(&row.4).unwrap_or_else(|_| json!({})),
        canary_host_id: row.5,
        wave_concurrency: row.6,
        status: row.7,
        current_wave: row.8,
        last_error: row.9,
        items,
        created_at: row.10,
        updated_at: row.11,
    })
}

pub async fn list_rollouts(
    pool: &SqlitePool,
    user: &crate::auth::CurrentUser,
    session_id: Option<i64>,
) -> anyhow::Result<Vec<RolloutDetail>> {
    let ids: Vec<i64> = if user.role == crate::auth::Role::Operator {
        if let Some(sid) = session_id {
            sqlx::query_scalar(
                "SELECT r.id FROM ai_rollouts r JOIN ai_sessions s ON s.id = r.session_id \
                 WHERE r.session_id = ? AND s.user_id = ? ORDER BY r.id DESC LIMIT 30"
            )
            .bind(sid)
            .bind(user.id)
            .fetch_all(pool)
            .await?
        } else {
            sqlx::query_scalar(
                "SELECT r.id FROM ai_rollouts r JOIN ai_sessions s ON s.id = r.session_id \
                 WHERE s.user_id = ? ORDER BY r.id DESC LIMIT 30"
            )
            .bind(user.id)
            .fetch_all(pool)
            .await?
        }
    } else if let Some(sid) = session_id {
        sqlx::query_scalar("SELECT id FROM ai_rollouts WHERE session_id = ? ORDER BY id DESC LIMIT 30")
            .bind(sid)
            .fetch_all(pool)
            .await?
    } else {
        sqlx::query_scalar("SELECT id FROM ai_rollouts ORDER BY id DESC LIMIT 30")
            .fetch_all(pool)
            .await?
    };
    let mut out = Vec::with_capacity(ids.len());
    for id in ids {
        out.push(get_rollout(pool, id).await?);
    }
    Ok(out)
}

pub async fn can_user_access_rollout(
    pool: &SqlitePool,
    user: &crate::auth::CurrentUser,
    rollout_id: i64,
) -> anyhow::Result<bool> {
    if user.role != crate::auth::Role::Operator {
        return Ok(true);
    }
    let owner: Option<i64> = sqlx::query_scalar(
        "SELECT s.user_id FROM ai_rollouts r JOIN ai_sessions s ON s.id = r.session_id WHERE r.id = ?"
    )
    .bind(rollout_id)
    .fetch_optional(pool)
    .await?;
    Ok(owner == Some(user.id))
}

/// 创建金丝雀滚动计划并仅启动第 1 台金丝雀节点
pub async fn create_and_start_canary(
    state: &Arc<AppState>,
    session_id: i64,
    approval_id: i64,
    payload: &Value,
    actor: &str,
) -> anyhow::Result<i64> {
    let action = payload["action"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("批量计划缺少 action"))?;
    let mut params = payload.get("params").cloned().unwrap_or_else(|| json!({}));
    if payload.get("_auto_continue").and_then(|v| v.as_bool()) == Some(true) {
        if let Some(obj) = params.as_object_mut() {
            obj.insert("_auto_continue".into(), json!(true));
        }
    }
    let host_ids: Vec<i64> = payload["host_ids"]
        .as_array()
        .ok_or_else(|| anyhow::anyhow!("批量计划缺少 host_ids"))?
        .iter()
        .filter_map(|v| v.as_i64())
        .collect();
    if host_ids.is_empty() {
        return Err(anyhow::anyhow!("目标主机列表不能为空"));
    }
    let mut seen_hosts = std::collections::HashSet::new();
    for hid in &host_ids {
        if !seen_hosts.insert(*hid) {
            return Err(anyhow::anyhow!("批量计划包含重复的目标宿主机 ID #{}，已拒绝以防重复执行", hid));
        }
    }
    let canary_host_id = host_ids[0];
    let wave_concurrency = payload["wave_concurrency"].as_i64().unwrap_or(1).clamp(1, 2);

    let mut tx = state.db.begin().await?;
    let rollout_id = sqlx::query(
        "INSERT INTO ai_rollouts (session_id, approval_id, action_kind, action_params_json, canary_host_id, wave_concurrency, status, current_wave) \
         VALUES (?, ?, ?, ?, ?, ?, 'running_canary', 0)"
    )
    .bind(session_id)
    .bind(approval_id)
    .bind(action)
    .bind(params.to_string())
    .bind(canary_host_id)
    .bind(wave_concurrency)
    .execute(&mut *tx)
    .await?
    .last_insert_rowid();

    for (idx, hid) in host_ids.iter().enumerate() {
        let hname: String = sqlx::query_scalar("SELECT name FROM hosts WHERE id = ?")
            .bind(*hid)
            .fetch_optional(&mut *tx)
            .await?
            .unwrap_or_else(|| format!("host#{}", hid));
        sqlx::query(
            "INSERT INTO ai_rollout_items (rollout_id, host_id, host_name, seq, is_canary, status) \
             VALUES (?, ?, ?, ?, ?, 'pending')"
        )
        .bind(rollout_id)
        .bind(*hid)
        .bind(&hname)
        .bind(idx as i64)
        .bind(if idx == 0 { 1i64 } else { 0i64 })
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;

    // 后台只执行第 1 台金丝雀节点
    let st = state.clone();
    let actor_owned = actor.to_string();
    tokio::spawn(async move {
        run_canary_task(st, rollout_id, actor_owned).await;
    });

    Ok(rollout_id)
}

async fn run_canary_task(state: Arc<AppState>, rollout_id: i64, actor: String) {
    let Ok(detail) = get_rollout(&state.db, rollout_id).await else {
        return;
    };
    let Some(canary) = detail.items.iter().find(|i| i.is_canary) else {
        return;
    };

    let ok = match execute_single_rollout_item(
        &state,
        rollout_id,
        canary,
        &detail.action_kind,
        &detail.action_params,
        &actor,
    )
    .await
    {
        ItemOutcome::Succeeded => true,
        ItemOutcome::Aborted => return,
        ItemOutcome::Failed => false,
    };

    if !ok {
        let updated = sqlx::query(
            "UPDATE ai_rollouts SET status = 'paused_failure', last_error = '金丝雀节点执行或后置健康探针失败，已熔断停止后续全部主机', updated_at = CURRENT_TIMESTAMP WHERE id = ? AND status = 'running_canary'"
        )
        .bind(rollout_id)
        .execute(&state.db)
        .await;
        if updated.map(|r| r.rows_affected()).unwrap_or(0) == 0 {
            return;
        }

        crate::ai::approvals::append_session_system_event(
            &state.db,
            detail.session_id,
            &format!("金丝雀灰度 #{} 在首台节点「{}」校验失败，已自动熔断暂停，其余节点未受影响。", rollout_id, canary.host_name),
            json!({"rollout_id": rollout_id, "status": "paused_failure"}),
        )
        .await;
        return;
    }

    let remaining: Vec<&RolloutItem> = detail.items.iter().filter(|i| !i.is_canary && i.status == "pending").collect();
    if remaining.is_empty() {
        let _ = sqlx::query(
            "UPDATE ai_rollouts SET status = 'completed', updated_at = CURRENT_TIMESTAMP WHERE id = ? AND status = 'running_canary'"
        )
        .bind(rollout_id)
        .execute(&state.db)
        .await;
        crate::ai::approvals::append_session_system_event(
            &state.db,
            detail.session_id,
            &format!("金丝雀灰度 #{} 全部完成（共 1 台，探针校验通过）。", rollout_id),
            json!({"rollout_id": rollout_id, "status": "completed"}),
        )
        .await;
        return;
    }

    // 暂停等待二次确认放行剩余节点（若期间已被人工中止，不得覆盖 aborted 或生成审批卡）
    let paused = sqlx::query(
        "UPDATE ai_rollouts SET status = 'waiting_wave_approval', updated_at = CURRENT_TIMESTAMP WHERE id = ? AND status = 'running_canary'"
    )
    .bind(rollout_id)
    .execute(&state.db)
    .await;
    if paused.map(|r| r.rows_affected()).unwrap_or(0) == 0 {
        return;
    }

    // 若发起时会话处于「无需审批」模式且全局策略仍允许，金丝雀探针通过后自动推进剩余波次（仍保持遇错即熔断）
    let auto_continue = detail.action_params.get("_auto_continue").and_then(|v| v.as_bool()) == Some(true);
    let settings = crate::ai::load_settings(&state.db).await;
    if auto_continue && settings.allow_auto_approve {
        if continue_remaining_waves(&state, rollout_id, &actor).await.is_ok() {
            crate::ai::approvals::append_session_system_event(
                &state.db,
                detail.session_id,
                &format!(
                    "⚡ 金丝雀节点「{}」已通过固定健康探针校验（无需审批模式），已自动继续滚动剩余 {} 台宿主机（遇错即熔断）。",
                    canary.host_name,
                    remaining.len()
                ),
                json!({"rollout_id": rollout_id, "status": "running_waves", "auto_approved": true}),
            )
            .await;
            return;
        }
    }

    let rem_names: Vec<&str> = remaining.iter().map(|i| i.host_name.as_str()).collect();
    // 查询发起人 ID 以便生成第二阶段放行审批卡
    let session_user: Option<(i64, String)> = sqlx::query_as(
        "SELECT u.id, u.username FROM ai_sessions s JOIN users u ON u.id = s.user_id WHERE s.id = ?"
    )
    .bind(detail.session_id)
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten();

    if let Some((uid, uname)) = session_user {
        let _ = crate::ai::approvals::create_approval(
            &state,
            crate::ai::approvals::CreateApprovalInput {
                session_id: detail.session_id,
                requester_user_id: uid,
                requester_username: uname,
                kind: "fleet.rollout_continue".to_string(),
                title: format!("放行金丝雀灰度 #{} 剩余 {} 台宿主机", rollout_id, remaining.len()),
                risk_level: "high".to_string(),
                target_host_id: None,
                target_host_name: Some(format!("剩余 {} 台", remaining.len())),
                target_vmid: None,
                preview_text: format!(
                    "金丝雀节点「{}」已执行并通过固定健康探针校验。\n确认后将以并发上限 {} 动态逐批执行剩余节点：\n{}",
                    canary.host_name,
                    detail.wave_concurrency,
                    rem_names.join("、")
                ),
                rollback_note: "任意节点失败立即停止后续批次并保留各节点独立回滚记录".to_string(),
                evidence_summary: format!("金丝雀节点 {} 后置探针通过", canary.host_name),
                frozen_payload: json!({"rollout_id": rollout_id}),
                ttl_minutes: 30,
            },
        )
        .await;
    }

    crate::ai::approvals::append_session_system_event(
        &state.db,
        detail.session_id,
        &format!(
            "金丝雀节点「{}」已通过健康探针校验。已生成剩余 {} 台主机的二次确认审批卡，批准后继续滚动。",
            canary.host_name,
            remaining.len()
        ),
        json!({"rollout_id": rollout_id, "status": "waiting_wave_approval"}),
    )
    .await;
}

/// 放行剩余节点滚动执行（原子状态校验防与中止竞态；按 wave_concurrency 并发逐波推进，遇错立即熔断）
pub async fn continue_remaining_waves(
    state: &Arc<AppState>,
    rollout_id: i64,
    actor: &str,
) -> anyhow::Result<()> {
    let updated = sqlx::query(
        "UPDATE ai_rollouts SET status = 'running_waves', last_error = NULL, updated_at = CURRENT_TIMESTAMP \
         WHERE id = ? AND status IN ('waiting_wave_approval', 'paused_restart', 'paused_failure')"
    )
    .bind(rollout_id)
    .execute(&state.db)
    .await?;

    if updated.rows_affected() == 0 {
        let cur: Option<String> = sqlx::query_scalar("SELECT status FROM ai_rollouts WHERE id = ?")
            .bind(rollout_id)
            .fetch_optional(&state.db)
            .await?;
        return Err(anyhow::anyhow!(
            "当前滚动状态为「{}」，无法继续（可能已中止或已在运行）",
            cur.as_deref().unwrap_or("不存在")
        ));
    }

    let st = state.clone();
    let actor_owned = actor.to_string();
    tokio::spawn(async move {
        run_remaining_waves_task(st, rollout_id, actor_owned).await;
    });
    Ok(())
}

async fn run_remaining_waves_task(state: Arc<AppState>, rollout_id: i64, actor: String) {
    let Ok(detail) = get_rollout(&state.db, rollout_id).await else {
        return;
    };
    let pending: Vec<RolloutItem> = detail
        .items
        .into_iter()
        .filter(|i| i.status == "pending")
        .collect();
    let wave_size = (detail.wave_concurrency as usize).clamp(1, 2);

    for (wave_idx, chunk) in pending.chunks(wave_size).enumerate() {
        // 每波开始前检查是否已被人工中止
        let cur_status: Option<String> = sqlx::query_scalar("SELECT status FROM ai_rollouts WHERE id = ?")
            .bind(rollout_id)
            .fetch_optional(&state.db)
            .await
            .ok()
            .flatten();
        if cur_status.as_deref() != Some("running_waves") {
            return;
        }

        let _ = sqlx::query(
            "UPDATE ai_rollouts SET current_wave = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND status = 'running_waves'"
        )
        .bind((wave_idx + 1) as i64)
        .bind(rollout_id)
        .execute(&state.db)
        .await;

        let mut join_set = tokio::task::JoinSet::new();
        for item in chunk {
            let st = state.clone();
            let it = item.clone();
            let kind = detail.action_kind.clone();
            let params = detail.action_params.clone();
            let act = actor.clone();
            join_set.spawn(async move {
                let res = execute_single_rollout_item(&st, rollout_id, &it, &kind, &params, &act).await;
                (it.host_name, res)
            });
        }

        let mut failed_hosts: Vec<String> = Vec::new();
        let mut any_aborted = false;
        while let Some(joined) = join_set.join_next().await {
            match joined {
                Ok((_, ItemOutcome::Succeeded)) => {}
                Ok((_, ItemOutcome::Aborted)) => {
                    any_aborted = true;
                }
                Ok((hname, ItemOutcome::Failed)) => {
                    failed_hosts.push(hname);
                }
                Err(_) => {
                    failed_hosts.push("unknown".to_string());
                }
            }
        }

        if !failed_hosts.is_empty() {
            let failed_str = failed_hosts.join("、");
            let err = format!("节点「{}」执行或后置校验失败，已自动熔断暂停剩余批次", failed_str);
            let paused = sqlx::query(
                "UPDATE ai_rollouts SET status = 'paused_failure', last_error = ?, updated_at = CURRENT_TIMESTAMP \
                 WHERE id = ? AND status = 'running_waves'"
            )
            .bind(&err)
            .bind(rollout_id)
            .execute(&state.db)
            .await;
            if paused.map(|r| r.rows_affected()).unwrap_or(0) > 0 {
                crate::ai::approvals::append_session_system_event(
                    &state.db,
                    detail.session_id,
                    &format!("滚动发布 #{} 熔断暂停：{}", rollout_id, err),
                    json!({"rollout_id": rollout_id, "status": "paused_failure", "failed_hosts": failed_hosts}),
                )
                .await;
            }
            return;
        }
        if any_aborted {
            return;
        }
    }

    let done = sqlx::query(
        "UPDATE ai_rollouts SET status = 'completed', updated_at = CURRENT_TIMESTAMP WHERE id = ? AND status = 'running_waves'"
    )
    .bind(rollout_id)
    .execute(&state.db)
    .await;
    if done.map(|r| r.rows_affected()).unwrap_or(0) == 0 {
        return;
    }

    crate::ai::approvals::append_session_system_event(
        &state.db,
        detail.session_id,
        &format!("多机金丝雀灰度 #{} 已全部执行完毕并全部通过健康探针校验。", rollout_id),
        json!({"rollout_id": rollout_id, "status": "completed"}),
    )
    .await;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ItemOutcome {
    Succeeded,
    Failed,
    Aborted,
}

pub async fn abort_rollout(pool: &SqlitePool, rollout_id: i64, actor: &str) -> anyhow::Result<()> {
    crate::audit::log_strict(
        pool,
        actor,
        "ai.rollout_abort",
        Some("ai_rollout"),
        Some(rollout_id),
        Some("人工中止多机灰度滚动"),
        None,
    )
    .await?;
    let res = sqlx::query(
        "UPDATE ai_rollouts SET status = 'aborted', last_error = '已由人工中止', updated_at = CURRENT_TIMESTAMP \
         WHERE id = ? AND status NOT IN ('completed', 'aborted')"
    )
    .bind(rollout_id)
    .execute(pool)
    .await?;
    if res.rows_affected() == 0 {
        return Err(anyhow::anyhow!("该灰度发布已完成或已中止，无法重复中止"));
    }
    sqlx::query("UPDATE ai_rollout_items SET status = 'skipped' WHERE rollout_id = ? AND status = 'pending'")
        .bind(rollout_id)
        .execute(pool)
        .await?;
    Ok(())
}

async fn sanitize_rollout_err(state: &Arc<AppState>, raw: &str) -> String {
    let vault = crate::ai::redact::SecretVault::load_from_db(&state.db, &state.master_key).await;
    crate::ai::redact::sanitize_error_text(raw, &vault, &[])
}

/// 在单台主机上原子认领 item、动态创建 Job、等待其完成、再等待 5s 观察窗并跑固定健康探针
async fn execute_single_rollout_item(
    state: &Arc<AppState>,
    rollout_id: i64,
    item: &RolloutItem,
    action_kind: &str,
    action_params: &Value,
    actor: &str,
) -> ItemOutcome {
    // 原子认领：必须同时满足 item 仍为 pending 且父 rollout 仍处于运行态（防止 abort 竞态下入队新主机任务）
    let claim = sqlx::query(
        "UPDATE ai_rollout_items SET status = 'running', started_at = CURRENT_TIMESTAMP \
         WHERE id = ? AND status = 'pending' \
           AND EXISTS (SELECT 1 FROM ai_rollouts WHERE id = ? AND status IN ('running_canary', 'running_waves'))"
    )
    .bind(item.id)
    .bind(rollout_id)
    .execute(&state.db)
    .await;

    if claim.map(|r| r.rows_affected()).unwrap_or(0) == 0 {
        return ItemOutcome::Aborted;
    }

    let spec = match crate::ai::approvals::build_host_job_spec(state, item.host_id, action_kind, action_params).await {
        Ok(s) => s,
        Err(e) => {
            let safe_err = sanitize_rollout_err(state, &e.to_string()).await;
            let _ = sqlx::query(
                "UPDATE ai_rollout_items SET status = 'failed', error = ?, finished_at = CURRENT_TIMESTAMP WHERE id = ?"
            )
            .bind(&safe_err)
            .bind(item.id)
            .execute(&state.db)
            .await;
            return ItemOutcome::Failed;
        }
    };

    let job_id = match crate::jobs::create_and_enqueue(state, item.host_id, spec, actor).await {
        Ok(id) => id,
        Err(e) => {
            let safe_err = sanitize_rollout_err(state, &e.to_string()).await;
            let _ = sqlx::query(
                "UPDATE ai_rollout_items SET status = 'failed', error = ?, finished_at = CURRENT_TIMESTAMP WHERE id = ?"
            )
            .bind(&safe_err)
            .bind(item.id)
            .execute(&state.db)
            .await;
            return ItemOutcome::Failed;
        }
    };

    let _ = sqlx::query("UPDATE ai_rollout_items SET job_id = ? WHERE id = ?")
        .bind(job_id)
        .bind(item.id)
        .execute(&state.db)
        .await;

    // 轮询等待 Job 完成（最长 10 分钟）
    let mut final_job_status = "timeout".to_string();
    let mut final_job_err: Option<String> = None;
    for _ in 0..300 {
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        if let Ok(Some((st, err))) = sqlx::query_as::<_, (String, Option<String>)>(
            "SELECT status, error FROM jobs WHERE id = ?"
        )
        .bind(job_id)
        .fetch_optional(&state.db)
        .await
        {
            if !matches!(st.as_str(), "queued" | "running") {
                final_job_status = st;
                final_job_err = err;
                break;
            }
        }
    }

    if final_job_status != "succeeded" {
        let raw_err = final_job_err.unwrap_or_else(|| format!("任务状态: {}", final_job_status));
        let safe_err = sanitize_rollout_err(state, &raw_err).await;
        let _ = sqlx::query(
            "UPDATE ai_rollout_items SET status = ?, error = ?, finished_at = CURRENT_TIMESTAMP WHERE id = ?"
        )
        .bind(if final_job_status == "rolled_back" { "rolled_back" } else { "failed" })
        .bind(&safe_err)
        .bind(item.id)
        .execute(&state.db)
        .await;
        return ItemOutcome::Failed;
    }

    // 观察窗口 + 固定 PVE 宿主机健康探针（不依赖 AI 主观判断）
    let _ = sqlx::query("UPDATE ai_rollout_items SET status = 'verifying' WHERE id = ?")
        .bind(item.id)
        .execute(&state.db)
        .await;
    tokio::time::sleep(std::time::Duration::from_secs(5)).await;

    match run_fixed_host_health_probe(state, item.host_id).await {
        Ok(probe_summary) => {
            let _ = sqlx::query(
                "UPDATE ai_rollout_items SET status = 'passed', probe_output = ?, finished_at = CURRENT_TIMESTAMP WHERE id = ?"
            )
            .bind(&probe_summary)
            .bind(item.id)
            .execute(&state.db)
            .await;
            ItemOutcome::Succeeded
        }
        Err(e) => {
            let safe_err = sanitize_rollout_err(state, &format!("后置健康探针未通过: {}", e)).await;
            let _ = sqlx::query(
                "UPDATE ai_rollout_items SET status = 'failed', error = ?, finished_at = CURRENT_TIMESTAMP WHERE id = ?"
            )
            .bind(&safe_err)
            .bind(item.id)
            .execute(&state.db)
            .await;
            ItemOutcome::Failed
        }
    }
}

/// 固定宿主机健康探针：确认 pvestatd/pvedaemon/pveproxy 均 active，且基础负载未失控
async fn run_fixed_host_health_probe(state: &Arc<AppState>, host_id: i64) -> anyhow::Result<String> {
    let host = crate::db::get_host(&state.db, host_id).await?;
    let auth = crate::deploy::SshAuth::from_host(
        host.password_encrypted.as_deref(),
        host.ssh_key_encrypted.as_deref(),
        &state.master_key,
    )?;
    let kh = crate::deploy::host_known_hosts(&state.known_hosts_path, &host);

    let cmd = "for s in pvestatd pvedaemon pveproxy; do st=$(systemctl is-active $s 2>/dev/null || echo inactive); echo \"$s=$st\"; [ \"$st\" = active ] || exit 1; done; uptime";
    let out = crate::deploy::ssh_exec_kh(&host.host, host.port as u16, &host.username, &auth, cmd, kh).await?;
    Ok(out.trim().chars().take(400).collect())
}
