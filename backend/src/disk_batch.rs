//! 批量磁盘扫描：在服务器后台跑，关闭页面不中断。
//! 对所有「待检测」的 VM 逐台做只读磁盘扫描：不同主机之间并行，同一台主机一次只扫一台
//! （复用单台扫描的主机锁，不会与其他扫描、任务抢同一台母机）。
//! 状态只放内存：平台重启即中断，已扫完的结果已逐台入库，再点一次会从剩下的待检测 VM 接着扫。
use serde::Serialize;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, OnceLock};
use crate::{db, AppState};

#[derive(Default, Clone, Serialize)]
pub struct Status {
    pub running: bool,
    pub stopping: bool,
    pub total: i64,
    pub done: i64,
    pub ok: i64,
    pub fail: i64,
    /// 正在扫描的 VM，形如「主机名 VM 123」
    pub current: Vec<String>,
    /// 失败原因及数量
    pub reasons: Vec<(String, i64)>,
    pub host_id: Option<i64>,
    pub started_at: Option<i64>,
    pub finished_at: Option<i64>,
}

static BATCH: OnceLock<Mutex<Status>> = OnceLock::new();

fn cell() -> &'static Mutex<Status> {
    BATCH.get_or_init(|| Mutex::new(Status::default()))
}

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

pub fn status() -> Status {
    cell().lock().unwrap().clone()
}

pub fn request_stop() -> bool {
    let mut s = cell().lock().unwrap();
    if s.running {
        s.stopping = true;
    }
    s.running
}

fn stopping() -> bool {
    cell().lock().unwrap().stopping
}

fn record(ok: Result<(), String>, label: &str, host_name: &str) {
    let mut s = cell().lock().unwrap();
    s.done += 1;
    match ok {
        Ok(()) => s.ok += 1,
        Err(reason) => {
            s.fail += 1;
            let _ = label;
            let _ = host_name;
            let full = s.reasons.len() >= 8;
            match s.reasons.iter_mut().find(|(r, _)| *r == reason) {
                Some(e) => e.1 += 1,
                None if !full => s.reasons.push((reason, 1)),
                None => {}
            }
        }
    }
}

/// 后台任务无论正常结束还是异常退出，都保证把「运行中」清掉，页面不会一直显示扫描中
struct FinishGuard;

impl Drop for FinishGuard {
    fn drop(&mut self) {
        let mut s = cell().lock().unwrap_or_else(|e| e.into_inner());
        s.running = false;
        s.current.clear();
        s.finished_at = Some(now());
    }
}

/// 开始批量磁盘扫描。返回要扫描的 VM 数
pub async fn start(state: Arc<AppState>, host_id: Option<i64>, actor: String) -> Result<i64, String> {
    if cell().lock().unwrap().running {
        return Err("已有批量磁盘扫描在运行".to_string());
    }
    let rows: Vec<(i64, String)> = match host_id {
        Some(h) => sqlx::query_as("SELECT host_id, vmid FROM results WHERE status = 'needs_disk_scan' AND host_id = ? ORDER BY CAST(vmid AS INTEGER)").bind(h).fetch_all(&state.db).await,
        None => sqlx::query_as("SELECT host_id, vmid FROM results WHERE status = 'needs_disk_scan' AND host_id IS NOT NULL ORDER BY host_id, CAST(vmid AS INTEGER)").fetch_all(&state.db).await,
    }
    .map_err(|e| e.to_string())?;
    if rows.is_empty() {
        return Err("没有待检测的 VM".to_string());
    }
    let total = rows.len() as i64;
    {
        // 查询期间可能已被别人启动：在锁内再确认一次
        let mut s = cell().lock().unwrap();
        if s.running {
            return Err("已有批量磁盘扫描在运行".to_string());
        }
        *s = Status { running: true, total, host_id, started_at: Some(now()), ..Default::default() };
    }
    let mut by_host: BTreeMap<i64, Vec<String>> = BTreeMap::new();
    for (h, v) in rows {
        by_host.entry(h).or_default().push(v);
    }
    crate::audit::log(&state.db, &actor, "host.scan_vm_batch", None, None, Some(&format!("start total={} host={:?}", total, host_id)), None).await;
    tokio::spawn(async move {
        let _finish = FinishGuard;
        let mut tasks = Vec::new();
        for (hid, vmids) in by_host {
            let state = state.clone();
            tasks.push(tokio::spawn(async move {
                let host = match db::get_host(&state.db, hid).await {
                    Ok(h) => h,
                    Err(e) => {
                        for _ in &vmids { record(Err(format!("读取主机失败: {}", e)), "", ""); }
                        return;
                    }
                };
                for vmid in &vmids {
                    if stopping() {
                        return;
                    }
                    let label = format!("{} VM {}", host.name, vmid);
                    cell().lock().unwrap().current.push(label.clone());
                    let r = crate::api::hosts::scan_one_vm(&state, &host, vmid, true, None).await.map(|_| ());
                    {
                        let mut s = cell().lock().unwrap();
                        s.current.retain(|c| *c != label);
                    }
                    record(r, &label, &host.name);
                }
            }));
        }
        for t in tasks {
            let _ = t.await;
        }
        let summary = {
            let s = cell().lock().unwrap_or_else(|e| e.into_inner());
            format!("done={}/{} ok={} fail={} stopped={}", s.done, s.total, s.ok, s.fail, s.stopping)
        };
        crate::audit::log(&state.db, &actor, "host.scan_vm_batch", None, None, Some(&summary), None).await;
    });
    Ok(total)
}
