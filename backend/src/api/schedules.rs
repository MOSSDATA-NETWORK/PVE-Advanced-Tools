use axum::{extract::{Path, State}, Json};
use axum_extra::extract::CookieJar;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;
use crate::{AppState, db};

#[derive(Deserialize)]
pub struct CreateScheduleRequest {
    pub host_id: Option<i64>,
    pub cron_expr: String,
}

#[derive(Deserialize)]
pub struct UpdateScheduleRequest {
    pub enabled: bool,
}

pub async fn list(State(state): State<Arc<AppState>>) -> Json<Value> {
    match db::list_schedules(&state.db).await {
        Ok(rows) => Json(json!({"ok": true, "data": rows})),
        Err(e) => Json(json!({"ok": false, "error": e.to_string()})),
    }
}

pub async fn create(
    State(state): State<Arc<AppState>>,
    jar: CookieJar,
    Json(body): Json<CreateScheduleRequest>,
) -> Json<Value> {
    let cron_expr = body.cron_expr.trim();
    let next = match crate::scheduler::next_run(cron_expr) {
        Some(t) => t,
        None => return Json(json!({"ok": false, "error": "执行时间无效"})),
    };

    if let Some(host_id) = body.host_id {
        match sqlx::query_scalar::<_, i64>("SELECT id FROM hosts WHERE id = ?")
            .bind(host_id)
            .fetch_optional(&state.db)
            .await
        {
            Ok(Some(_)) => {}
            Ok(None) => return Json(json!({"ok": false, "error": "主机不存在"})),
            Err(e) => return Json(json!({"ok": false, "error": e.to_string()})),
        }
    }

    let row = match db::create_schedule(&state.db, body.host_id, cron_expr, next).await {
        Ok(s) => s,
        Err(e) => return Json(json!({"ok": false, "error": e.to_string()})),
    };

    let actor = crate::audit::actor_from_cookie(&state.db, &jar).await;
    let host = match body.host_id {
        Some(id) => id.to_string(),
        None => "null".to_string(),
    };
    let detail = format!("cron_expr={} host_id={}", cron_expr, host);
    crate::audit::log(
        &state.db, &actor, "schedule.create", Some("schedule"), Some(row.id), Some(&detail), None,
    ).await;

    Json(json!({"ok": true, "data": row}))
}

pub async fn update(
    State(state): State<Arc<AppState>>,
    jar: CookieJar,
    Path(id): Path<i64>,
    Json(body): Json<UpdateScheduleRequest>,
) -> Json<Value> {
    let existing = match db::get_schedule(&state.db, id).await {
        Ok(Some(row)) => row,
        Ok(None) => return Json(json!({"ok": false, "error": "定时扫描不存在"})),
        Err(e) => return Json(json!({"ok": false, "error": e.to_string()})),
    };

    let next_run = if body.enabled {
        match crate::scheduler::next_run(&existing.cron_expr) {
            Some(t) => Some(t),
            None => return Json(json!({"ok": false, "error": "执行时间无效"})),
        }
    } else {
        None
    };

    let row = match db::set_schedule_enabled(&state.db, id, body.enabled, next_run).await {
        Ok(Some(row)) => row,
        Ok(None) => return Json(json!({"ok": false, "error": "定时扫描不存在"})),
        Err(e) => return Json(json!({"ok": false, "error": e.to_string()})),
    };

    let actor = crate::audit::actor_from_cookie(&state.db, &jar).await;
    let detail = format!("enabled={}", body.enabled);
    crate::audit::log(
        &state.db, &actor, "schedule.update", Some("schedule"), Some(id), Some(&detail), None,
    ).await;

    Json(json!({"ok": true, "data": row}))
}

pub async fn delete(
    State(state): State<Arc<AppState>>,
    jar: CookieJar,
    Path(id): Path<i64>,
) -> Json<Value> {
    match db::delete_schedule(&state.db, id).await {
        Ok(true) => {
            let actor = crate::audit::actor_from_cookie(&state.db, &jar).await;
            crate::audit::log(
                &state.db, &actor, "schedule.delete", Some("schedule"), Some(id), None, None,
            ).await;
            Json(json!({"ok": true}))
        }
        Ok(false) => Json(json!({"ok": false, "error": "定时扫描不存在"})),
        Err(e) => Json(json!({"ok": false, "error": e.to_string()})),
    }
}
