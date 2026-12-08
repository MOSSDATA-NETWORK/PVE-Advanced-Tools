use std::sync::Arc;
use tokio_cron_scheduler::{Job, JobScheduler};
use crate::AppState;

pub async fn start(state: Arc<AppState>) -> anyhow::Result<()> {
    let mut sched = JobScheduler::new().await?;

    // Check schedules every minute
    let state_clone = state.clone();
    let job = Job::new("0 * * * * *", move |_, _| {
        let state = state_clone.clone();
        tokio::spawn(async move {
            if let Err(e) = check_and_run_schedules(state).await {
                tracing::error!("Scheduler check failed: {}", e);
            }
        });
    })?;

    sched.add(job).await?;

    // 巡检：每 5 分钟检查一次是否到点（间隔可在面板设置）
    let inspect_state = state.clone();
    let inspect_job = Job::new("0 */5 * * * *", move |_, _| {
        let state = inspect_state.clone();
        tokio::spawn(async move {
            if let Err(e) = run_due_inspections(state).await {
                tracing::error!("Inspection tick failed: {}", e);
            }
        });
    })?;
    sched.add(inspect_job).await?;
    sched.start().await?;

    tracing::info!("Scheduler started");
    Ok(())
}

/// 到点巡检：对已确认指纹的主机按间隔下发巡检任务
async fn run_due_inspections(state: Arc<AppState>) -> anyhow::Result<()> {
    let enabled: Option<String> = sqlx::query_scalar("SELECT value FROM settings WHERE key='inspect_enabled'")
        .fetch_optional(&state.db).await.unwrap_or(None);
    if enabled.as_deref() == Some("0") {
        return Ok(());
    }
    let interval: i64 = match sqlx::query_scalar::<_, String>("SELECT value FROM settings WHERE key='inspect_interval_mins'")
        .fetch_optional(&state.db).await
    {
        Ok(Some(v)) => v.parse().unwrap_or(60),
        _ => 60,
    };

    let hosts = crate::db::list_hosts(&state.db).await?;
    for host in hosts {
        if host.host_key_status.as_deref() != Some("confirmed") {
            continue;
        }
        // 距上次巡检超过间隔才再发（无巡检记录则立即）
        let last: Option<chrono::NaiveDateTime> = sqlx::query_scalar(
            "SELECT created_at FROM jobs WHERE host_id=? AND kind='inspect.host' ORDER BY id DESC LIMIT 1"
        ).bind(host.id).fetch_optional(&state.db).await.unwrap_or(None);
        let due = match last {
            Some(t) => (chrono::Utc::now().naive_utc() - t).num_minutes() >= interval,
            None => true,
        };
        if !due {
            continue;
        }
        match crate::tasks::inspect_host(&state, host.id).await {
            Ok(spec) => {
                if let Err(e) = crate::jobs::create_and_enqueue(&state, host.id, spec, "system").await {
                    tracing::warn!("巡检任务创建失败 host={}: {}", host.name, e);
                }
            }
            Err(e) => tracing::warn!("巡检任务构建失败 host={}: {}", host.name, e),
        }
    }
    Ok(())
}

/// 调度检查串行锁：上一 tick 未结束时新 tick 直接跳过（防重叠触发重复扫描）
static SCHEDULE_CHECK_LOCK: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();

async fn check_and_run_schedules(state: Arc<AppState>) -> anyhow::Result<()> {
    let lock = SCHEDULE_CHECK_LOCK.get_or_init(|| tokio::sync::Mutex::new(()));
    let Ok(_guard) = lock.try_lock() else { return Ok(()) };
    let schedules = crate::db::list_schedules(&state.db).await?;
    let now = chrono::Utc::now().naive_utc();

    for schedule in &schedules {
        if !schedule.enabled { continue; }

        if next_run(&schedule.cron_expr).is_none() {
            tracing::warn!("计划 {} 的 cron 表达式无法解析，已跳过: {}", schedule.id, schedule.cron_expr);
            continue;
        }

        // next_run 只在缺失（新建/未初始化）时预计算并落库；
        // 已存在时以库内值为准——过期即视为到点触发（重启、停机错过的触发也能补上）
        let next = match schedule.next_run {
            Some(t) => t,
            None => match next_run(&schedule.cron_expr) {
                Some(t) => {
                    sqlx::query("UPDATE schedules SET next_run=? WHERE id=?")
                        .bind(t).bind(schedule.id).execute(&state.db).await?;
                    continue;
                }
                None => continue,
            },
        };

        if now < next {
            continue;
        }

        tracing::info!(
            "Running scheduled scan for host {:?} (disk_fallback={})",
            schedule.host_id,
            schedule.disk_fallback
        );
        let scan = crate::db::create_scan(&state.db, schedule.host_id).await?;
        let state_clone = state.clone();
        let scan_id = scan.id;
        let host_id = schedule.host_id;
        let disk_fallback = schedule.disk_fallback;

        tokio::spawn(async move {
            if let Err(e) = crate::detect::run_scan_with_options(state_clone, scan_id, host_id, disk_fallback).await {
                tracing::error!("Scheduled scan {} failed: {}", scan_id, e);
            }
        });

        let following = next_run(&schedule.cron_expr);
        sqlx::query("UPDATE schedules SET last_run=CURRENT_TIMESTAMP, next_run=? WHERE id=?")
            .bind(following).bind(schedule.id).execute(&state.db).await?;
    }

    Ok(())
}

/// 下次执行时刻，UTC。表达式按北京时间（固定 UTC+8）解释；无效则为 None。
pub fn next_run(expr: &str) -> Option<chrono::NaiveDateTime> {
    next_run_after(expr, chrono::Utc::now())
}

fn next_run_after(expr: &str, from: chrono::DateTime<chrono::Utc>) -> Option<chrono::NaiveDateTime> {
    let schedule = parse_five_field(expr)?;
    let tz = chrono::FixedOffset::east_opt(8 * 3600)?;
    schedule.after(&from.with_timezone(&tz)).next().map(|dt| dt.naive_utc())
}

/// 只接受 5 段（分 时 日 月 周），秒位补 0 交给 cron crate。
fn parse_five_field(expr: &str) -> Option<cron::Schedule> {
    let fields: Vec<&str> = expr.split_whitespace().collect();
    if fields.len() != 5 {
        return None;
    }
    // cron crate 把星期的 1 当作周日，标准 cron 把 1 当作周一，因此星期字段只允许 * 和 MON..SUN
    if fields[4].chars().any(|c| c.is_ascii_digit()) {
        return None;
    }
    format!("0 {}", fields.join(" ")).parse().ok()
}

#[cfg(test)]
mod tests {
    use super::next_run_after;
    use chrono::{DateTime, NaiveDateTime, Utc};

    fn utc(s: &str) -> DateTime<Utc> {
        s.parse().unwrap()
    }

    fn naive(s: &str) -> NaiveDateTime {
        NaiveDateTime::parse_from_str(s, "%Y-%m-%dT%H:%M:%S").unwrap()
    }

    #[test]
    fn daily_0330_beijing() {
        let next = next_run_after("30 3 * * *", utc("2026-12-06T18:00:00Z")).unwrap();
        assert_eq!(next, naive("2026-12-06T19:30:00"));
    }

    #[test]
    fn monday_0300_beijing() {
        let next = next_run_after("0 3 * * MON", utc("2026-12-05T00:00:00Z")).unwrap();
        assert_eq!(next, naive("2026-12-06T19:00:00"));
    }

    #[test]
    fn every_six_hours() {
        let next = next_run_after("0 */6 * * *", utc("2026-12-06T17:00:00Z")).unwrap();
        assert_eq!(next, naive("2026-12-06T22:00:00"));
    }

    #[test]
    fn rejects_numeric_weekday_extra_field_and_garbage() {
        let from = utc("2026-12-06T00:00:00Z");
        assert!(next_run_after("0 3 * * 1", from).is_none());
        assert!(next_run_after("0 0 3 * * *", from).is_none());
        assert!(next_run_after("abc", from).is_none());
    }
}
