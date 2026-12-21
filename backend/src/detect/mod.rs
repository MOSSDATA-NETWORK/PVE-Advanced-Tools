//! 滥用检测：在主机上运行检测脚本，与上次结果比对，保存并通知变化
use serde::Deserialize;
use sqlx::SqlitePool;
use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;
use tokio::time::Instant;
use crate::{db, deploy, AppState};

pub mod ignore;

/// 一台主机的扫描时限（脚本在主机繁忙时最多等待 20 分钟）
const SCAN_TIMEOUT: Duration = Duration::from_secs(60 * 60);

/// 实时轮询命令中分隔进度与增量结果的固定标记
const LIVE_POLL_SPLIT: &str = "---CHICKEN_SPLIT---";

#[derive(Debug, Deserialize)]
pub struct ScriptOutput {
    pub results: Vec<ScriptResult>,
    /// 没有扫描，或结果不完整
    pub error: Option<String>,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
pub struct ScriptResult {
    pub vmid: String,
    /// SMBIOS UUID，VM 没有时为空串
    pub uuid: String,
    pub method: String,
    pub status: String,
    pub evidence: String,
}

/// 需要通知的变化
#[derive(Debug, PartialEq)]
pub struct Event {
    pub status: &'static str,
    pub text: String,
}

#[derive(Default, Clone, Copy)]
struct Counts {
    total: i64,
    ga: i64,
    disk: i64,
    found: i64,
    busy: i64,
}

/// 解析脚本输出。连接中断时输出会被截断：保留完整的部分，标记为不完整
pub fn parse_output(output: &str) -> anyhow::Result<ScriptOutput> {
    if let Ok(o) = serde_json::from_str(output) {
        return Ok(o);
    }
    let end = output.rfind('}').map_or(0, |i| i + 1);
    let mut o: ScriptOutput = serde_json::from_str(&format!("{}]}}", &output[..end]))
        .map_err(|_| anyhow::anyhow!("脚本没有返回有效结果"))?;
    o.error = Some("incomplete".to_string());
    Ok(o)
}

/// 解析实时轮询 SSH 输出：分隔符前为进度 `[done, found]`，分隔符后为增量 NDJSON 结果行。
/// 返回 `(进度, 完整解析的结果, 已消费行数)`。
pub fn parse_live_poll_output(raw: &str) -> (Option<(i64, i64)>, Vec<ScriptResult>, usize) {
    let Some((progress_part, rest)) = raw.split_once(LIVE_POLL_SPLIT) else {
        return (None, Vec::new(), 0);
    };

    let nums: Vec<i64> = progress_part
        .split_whitespace()
        .filter_map(|s| s.parse().ok())
        .collect();
    let progress = match nums[..] {
        [done, found] => Some((done, found)),
        _ => None,
    };

    // 跳过分隔符自身末尾的单个换行符，保留结果区中真实的空行
    let results_part = rest
        .strip_prefix("\r\n")
        .or_else(|| rest.strip_prefix('\n'))
        .unwrap_or(rest);

    let segments: Vec<&str> = results_part.split_inclusive('\n').collect();
    let mut results = Vec::new();
    let mut consumed_lines = 0usize;

    for (idx, seg) in segments.iter().enumerate() {
        let has_newline = seg.ends_with('\n');
        // 未以 '\n' 结尾的尾部片段视为尚未完整落盘的半行，不推进 consumed_lines
        if !has_newline {
            break;
        }
        let line = seg.trim_end_matches(['\r', '\n']);
        if line.trim().is_empty() {
            consumed_lines += 1;
            continue;
        }
        let is_last = idx + 1 == segments.len();
        match serde_json::from_str::<ScriptResult>(line) {
            Ok(res) => {
                results.push(res);
                consumed_lines += 1;
            }
            Err(_) => {
                if is_last {
                    // 尾部半截/未写完行，留待下次轮询重读
                    break;
                }
                // 中间坏行（后面已有新行）：跳过并推进，避免卡死后续行
                consumed_lines += 1;
            }
        }
    }

    (progress, results, consumed_lines)
}

/// 与上次结果比对并保存。返回保存的状态（None = 没有改动）和需要通知的变化
pub async fn apply_result(pool: &SqlitePool, scan_id: i64, host_id: i64, r: &ScriptResult) -> anyhow::Result<(Option<&'static str>, Vec<Event>)> {
    let mut events = Vec::new();
    // 面板侧误报白名单：已确认的误报规则不算发现
    let adjusted;
    let r = match if r.status == "detected" { ignore::apply(pool, host_id, r).await? } else { None } {
        Some(a) => { adjusted = a; &adjusted }
        None => r,
    };
    // 读不到 VM 配置就不知道是哪台 VM
    if r.evidence == "no_config" {
        return Ok((None, events));
    }
    let mut flagged = db::get_result(pool, host_id, &r.vmid).await?
        .filter(|p| p.status == "detected" || p.status == "confirmed");
    // VMID 会被重复使用：UUID 不同就是另一台 VM，原来那台已经不在了
    if let Some(p) = flagged.as_ref().filter(|p| p.vm_uuid.as_ref().is_some_and(|u| *u != r.uuid)) {
        events.push(mark_gone(pool, scan_id, host_id, p).await?);
        flagged = None;
    }
    // 旧版本的记录没有 UUID，不能当成同一台 VM
    let same_vm = flagged.as_ref().is_some_and(|p| p.vm_uuid.is_some());
    // 磁盘检查看不到进程和网络，不能推翻在运行中的 VM 里查到的结果；磁盘也查到时记为 ga+disk，保留这一点
    let live = flagged.as_ref().is_some_and(|p| p.method.as_deref().is_some_and(|m| m.starts_with("ga")));
    let method = if live && r.method == "disk" { "ga+disk" } else { r.method.as_str() };

    let (status, evidence) = match (r.status.as_str(), &flagged) {
        ("detected", _) if same_vm => ("confirmed", r.evidence.as_str()),
        ("detected", _) => ("detected", r.evidence.as_str()),
        ("clean", _) if method == "ga+disk" => return Ok((None, events)),
        // 保留当时的证据
        ("clean", Some(p)) if same_vm => ("cleaned", p.evidence.as_deref().unwrap_or("")),
        ("clean", _) => ("clean", ""),
        // 没查成不等于没问题：已发现的保持不变。关机或主机繁忙而跳过的不记录
        ("skipped", _) | (_, Some(_)) => return Ok((None, events)),
        ("needs_disk_scan", None) => ("needs_disk_scan", r.evidence.as_str()),
        _ => ("error", r.evidence.as_str()),
    };
    db::save_result(pool, scan_id, host_id, &r.vmid, Some(&r.uuid), status, method, evidence).await?;
    match status {
        "detected" => events.push(Event { status, text: format!("VM {}：{}", r.vmid, evidence_summary(evidence)) }),
        "cleaned" => events.push(Event { status, text: format!("VM {}：复查没有发现", r.vmid) }),
        _ => {}
    }
    Ok((Some(status), events))
}

/// VM 已不在这台主机上（删除、迁移，或 VMID 给了别的 VM）
async fn mark_gone(pool: &SqlitePool, scan_id: i64, host_id: i64, p: &db::Result) -> anyhow::Result<Event> {
    let evidence = p.evidence.as_deref().unwrap_or("");
    db::save_result(pool, scan_id, host_id, &p.vmid, p.vm_uuid.as_deref(), "cleaned", "gone", evidence).await?;
    Ok(Event { status: "cleaned", text: format!("VM {}：已不在这台主机上", p.vmid) })
}

/// 保存一台主机的全部结果，变化追加到 events
#[allow(dead_code)]
pub async fn apply_output(pool: &SqlitePool, scan_id: i64, host_id: i64, out: &ScriptOutput, events: &mut Vec<Event>) -> anyhow::Result<()> {
    apply_output_skipping(pool, scan_id, host_id, out, &HashSet::new(), events).await
}

/// 保存一台主机的结果并跳过已实时入库的 VMID，变化追加到 events；
/// 消失 VM 的判定仍使用完整的 out.results，确保已实时入库的 VM 不会被误判为已消失。
pub async fn apply_output_skipping(
    pool: &SqlitePool,
    scan_id: i64,
    host_id: i64,
    out: &ScriptOutput,
    already_applied: &HashSet<String>,
    events: &mut Vec<Event>,
) -> anyhow::Result<()> {
    for r in &out.results {
        if already_applied.contains(&r.vmid) {
            continue;
        }
        events.extend(apply_result(pool, scan_id, host_id, r).await?.1);
    }
    // 列表完整时，没出现的 VM 才是真的不在了
    if out.error.is_none() {
        for p in db::open_results(pool, host_id).await? {
            if out.results.iter().any(|r| r.vmid == p.vmid) {
                continue;
            }
            if p.status == "detected" || p.status == "confirmed" {
                events.push(mark_gone(pool, scan_id, host_id, &p).await?);
            } else {
                // 没能查清的 VM 已经不在了，不再列出
                db::delete_result(pool, p.id).await?;
            }
        }
    }
    Ok(())
}

/// 加载当前扫描在该主机上已落库的 VMID，避免继续扫描或收尾阶段重复 apply_result
async fn load_applied_vmids(pool: &SqlitePool, scan_id: i64, host_id: i64) -> anyhow::Result<HashSet<String>> {
    let vmids: Vec<String> = sqlx::query_scalar(
        "SELECT vmid FROM results WHERE scan_id = ? AND host_id = ?",
    )
    .bind(scan_id)
    .bind(host_id)
    .fetch_all(pool)
    .await?;
    Ok(vmids.into_iter().collect())
}

/// 通知里的证据：代码，卖流量程序和蜜罐程序换成程序名。内容来自客户的 VM，只留字母数字和少量符号，不能破坏消息或带链接
fn evidence_summary(evidence: &str) -> String {
    let safe: String = evidence.chars().filter(|c| c.is_ascii_alphanumeric() || " _-:,#=".contains(*c)).collect();
    let mut sections = safe.split("##");
    let codes = sections.next().unwrap_or("");
    let rest: Vec<&str> = sections.collect();
    let farm = rest.iter().find_map(|s| s.strip_prefix("farm=")).unwrap_or("");
    let programs: Vec<&str> = farm.split(',').filter_map(|s| s.split_whitespace().next()).collect();
    let honeypot = rest.iter().find_map(|s| s.strip_prefix("honeypot=")).unwrap_or("");
    let hp_programs: Vec<&str> = honeypot.split(',').filter_map(|s| s.split_whitespace().next()).collect();
    let text: Vec<String> = codes.split_whitespace()
        .map(|c| {
            if c.starts_with("farm:") {
                format!("卖流量程序 {}", programs.join("/"))
            } else if c.starts_with("honeypot:") {
                format!("蜜罐程序 {}", hp_programs.join("/"))
            } else {
                c.to_string()
            }
        })
        .collect();
    text.join(" ").chars().take(100).collect()
}

/// 运行扫描（默认不对无 QA 的 VM 执行磁盘检测）
pub async fn run_scan(state: Arc<AppState>, scan_id: i64, host_id: Option<i64>) -> anyhow::Result<()> {
    run_scan_with_options(state, scan_id, host_id, false).await
}

/// 运行扫描（可选在 QA 不可用时自动执行只读磁盘检测）
pub async fn run_scan_with_options(
    state: Arc<AppState>,
    scan_id: i64,
    host_id: Option<i64>,
    disk_fallback: bool,
) -> anyhow::Result<()> {
    let _ = sqlx::query("UPDATE scans SET disk_fallback = ? WHERE id = ?")
        .bind(disk_fallback as i64).bind(scan_id).execute(&state.db).await;
    let r = scan_hosts(&state, scan_id, host_id, disk_fallback).await;
    if let Err(e) = &r {
        let _ = db::fail_scan(&state.db, scan_id, &e.to_string()).await;
    }
    r
}

async fn scan_hosts(state: &AppState, scan_id: i64, host_id: Option<i64>, disk_fallback: bool) -> anyhow::Result<()> {
    // 已有开始时间 = 这是「继续」的扫描（新扫描由 start_scan 首次写入）
    let resuming: bool = sqlx::query_scalar("SELECT started_at IS NOT NULL FROM scans WHERE id = ?")
        .bind(scan_id).fetch_one(&state.db).await.unwrap_or(false);
    db::start_scan(&state.db, scan_id).await?;
    let hosts = match host_id {
        Some(hid) => vec![db::get_host(&state.db, hid).await?],
        None => db::list_hosts(&state.db).await?,
    };

    // 扫描记录的统计 = 所有主机相加
    // 「继续」时跳过已扫完的主机，统计接着累加
    let mut sum = Counts::default();
    let mut done_hosts: Vec<i64> = Vec::new();
    let finished: Vec<(i64, i64, i64, i64, i64, i64)> = sqlx::query_as(
        "SELECT host_id, total, ga, disk, found, busy FROM scan_hosts WHERE scan_id = ?",
    ).bind(scan_id).fetch_all(&state.db).await?;
    for (hid, total, ga, disk, found, busy) in finished {
        done_hosts.push(hid);
        sum.total += total; sum.ga += ga; sum.disk += disk; sum.found += found; sum.busy += busy;
    }
    let mut problems: Vec<String> = Vec::new();
    // 继续时：本轮至少一台成功，或已经没有剩余主机，才算完成；剩余主机全部失败仍保持「失败」可再继续
    let remaining = hosts.iter().filter(|h| h.agent_deployed && !done_hosts.contains(&h.id)).count();
    let mut completed = !done_hosts.is_empty() && remaining == 0;
    for host in hosts.iter().filter(|h| h.agent_deployed && !done_hosts.contains(&h.id)) {
        let before = sum;
        match scan_host(state, scan_id, host, &mut sum, disk_fallback, resuming).await {
            Ok(true) => {
                completed = true;
                let _ = sqlx::query("INSERT OR REPLACE INTO scan_hosts (scan_id, host_id, total, ga, disk, found, busy) VALUES (?, ?, ?, ?, ?, ?, ?)")
                    .bind(scan_id).bind(host.id)
                    .bind(sum.total - before.total).bind(sum.ga - before.ga).bind(sum.disk - before.disk)
                    .bind(sum.found - before.found).bind(sum.busy - before.busy)
                    .execute(&state.db).await;
            }
            Ok(false) => {
                tracing::info!("Scan {} stopped by user", scan_id);
                return Ok(());
            }
            Err(e) => {
                tracing::error!("Scan {} host {} failed: {}", scan_id, host.name, e);
                problems.push(format!("{}: {}", host.name, e));
            }
        }
    }

    if !completed && problems.is_empty() {
        problems.push("没有可扫描的主机".to_string());
    }
    if sum.busy > 0 {
        problems.push(format!("{} 台 VM 因主机繁忙没有检查", sum.busy));
    }
    let note = problems.join("；");
    if !completed {
        return db::fail_scan(&state.db, scan_id, &note).await;
    }
    db::complete_scan(&state.db, scan_id, sum.total, sum.ga, sum.disk, sum.found, (!note.is_empty()).then_some(note.as_str())).await
}

/// 扫描一台主机，统计累加到 sum。返回 false = 用户已停止
async fn scan_host(state: &AppState, scan_id: i64, host: &db::Host, sum: &mut Counts, disk_fallback: bool, resuming: bool) -> anyhow::Result<bool> {
    // 指纹未确认的主机不连接（防中间人）
    if host.host_key_status.as_deref() != Some("confirmed") {
        anyhow::bail!("指纹未确认");
    }
    let auth = deploy::SshAuth::from_host(
        host.password_encrypted.as_deref(),
        host.ssh_key_encrypted.as_deref(),
        &state.master_key,
    )?;
    let applied_vmids = load_applied_vmids(&state.db, scan_id, host.id).await?;
    let output = run_script(state, scan_id, host, &auth, sum, resuming, applied_vmids).await;
    let _ = db::update_host_status(&state.db, host.id, if output.is_ok() { "online" } else { "error" }).await;
    let Some((output, applied_vmids)) = output? else { return Ok(false) };

    let out = parse_output(&output)?;
    match out.error.as_deref() {
        Some("scan_running") => anyhow::bail!("这台主机上已有扫描在运行"),
        Some("qm_list_failed") => anyhow::bail!("读取 VM 列表失败"),
        _ => {}
    }
    sum.total += out.results.len() as i64;
    sum.ga += out.results.iter().filter(|r| r.method == "ga").count() as i64;
    sum.found += out.results.iter().filter(|r| r.status == "detected").count() as i64;
    sum.busy += out.results.iter().filter(|r| r.evidence == "host_busy").count() as i64;

    let mut events = Vec::new();
    let applied = apply_output_skipping(&state.db, scan_id, host.id, &out, &applied_vmids, &mut events).await;
    if !events.is_empty() {
        crate::notify::send_events(&state.db, &state.master_key, &host.name, &events).await;
    }
    applied?;
    let _ = db::update_scan_progress(&state.db, scan_id, sum.total, sum.ga, sum.disk, sum.found).await;
    if out.error.is_some() {
        anyhow::bail!("扫描中断，只收到 {} 台 VM 的结果", out.results.len());
    }

    // QA 无法使用时（未安装/被禁用/超时），按配置自动串行执行只读磁盘检测
    if disk_fallback {
        let kh = Some(state.known_hosts_path.as_str());
        let fallback_vmids: Vec<&str> = out
            .results
            .iter()
            .filter(|r| r.status == "needs_disk_scan")
            .map(|r| r.vmid.as_str())
            .collect();
        for vmid in fallback_vmids {
            if db::scan_stopped(&state.db, scan_id).await? {
                return Ok(false);
            }
            let lock = state.job_locks.get(host.id);
            let _guard = lock.lock().await;
            let disk_out = match deploy::run_disk_scan_opts(
                &host.host,
                host.port as u16,
                &host.username,
                &auth,
                vmid,
                kh,
                true,
                false,
            )
            .await
            {
                Ok(o) => o,
                Err(e) => {
                    tracing::warn!("Scan {} host {} VM {} disk fallback failed: {}", scan_id, host.name, vmid, e);
                    continue;
                }
            };
            let parsed = parse_output(&disk_out)
                .ok()
                .and_then(|o| o.results.into_iter().find(|r| r.vmid == vmid));
            let Some(res) = parsed else {
                tracing::warn!("Scan {} host {} VM {} disk fallback returned no result", scan_id, host.name, vmid);
                continue;
            };
            if res.status == "error" {
                tracing::warn!("Scan {} host {} VM {} disk fallback error: {}", scan_id, host.name, vmid, res.evidence);
                continue;
            }
            sum.disk += 1;
            if res.status == "detected" {
                sum.found += 1;
            }
            match apply_result(&state.db, scan_id, host.id, &res).await {
                Ok((_, disk_events)) => {
                    if !disk_events.is_empty() {
                        crate::notify::send_events(&state.db, &state.master_key, &host.name, &disk_events).await;
                    }
                }
                Err(e) => {
                    tracing::warn!("Scan {} host {} VM {} disk fallback save failed: {}", scan_id, host.name, vmid, e);
                }
            }
            let _ = db::update_scan_progress(&state.db, scan_id, sum.total, sum.ga, sum.disk, sum.found).await;
        }
    }

    tracing::info!("Scan {} host {} complete: {} VMs (disk_fallback={})", scan_id, host.name, out.results.len(), disk_fallback);
    Ok(true)
}

/// 在主机上运行脚本并等待输出，期间轮询进度并增量落库与实时推送告警。None = 用户已停止
async fn run_script(
    state: &AppState,
    scan_id: i64,
    host: &db::Host,
    auth: &deploy::SshAuth,
    sum: &Counts,
    resuming: bool,
    mut applied_vmids: HashSet<String>,
) -> anyhow::Result<Option<(String, HashSet<String>)>> {
    let (addr, port, user, kh) = (&host.host, host.port as u16, &host.username, Some(state.known_hosts_path.as_str()));
    deploy::ensure_script(addr, port, user, auth, kh).await?;

    // 继续：结果文件由脚本自己读取并并入输出；文件缺失、超过 24 小时或平台读不到时，脚本会整台重扫（兜底）
    let results_file = format!("/run/chicken-results-{}", scan_id);
    let resume_env = if resuming { "CHICKEN_RESUME=1 " } else { "" };

    // VM 总数，用于显示进度
    let vms: i64 = deploy::ssh_exec_kh_tolerant(addr, port, user, auth, "qm list | awk 'NR>1' | wc -l", kh).await
        .ok().and_then(|s| s.trim().parse().ok()).unwrap_or(0);
    let _ = db::update_scan_progress(&state.db, scan_id, sum.total + vms, sum.ga, sum.disk, sum.found).await;

    // 脚本每处理完一台 VM 把「已处理数 已发现数」写入进度文件，并把单台完整结果追加到结果文件
    let progress_file = format!("/run/chicken-progress-{}", scan_id);
    let cmd = format!("CHICKEN_PROGRESS={} CHICKEN_RESULTS={} {}chicken-check --all", progress_file, results_file, resume_env);
    let scan = deploy::ssh_exec_kh_tolerant(addr, port, user, auth, &cmd, kh);
    tokio::pin!(scan);
    let deadline = Instant::now() + SCAN_TIMEOUT;
    let mut tick = tokio::time::interval(Duration::from_secs(5));
    let mut ticks = 0usize;
    let mut next_line: usize = 1;
    loop {
        tokio::select! {
            output = &mut scan => return output.map(|out| Some((out, applied_vmids))),
            _ = tick.tick() => {}
        }
        // 返回时丢弃 scan 会结束 ssh，主机上的脚本随连接断开而退出
        if db::scan_stopped(&state.db, scan_id).await? {
            return Ok(None);
        }
        if Instant::now() >= deadline {
            anyhow::bail!("扫描超时（60 分钟）");
        }
        ticks += 1;
        // interval 首次立即触发（t=0 为 ticks=1），ticks % 2 == 0 对应第 5s 首次拉取、之后每 10s 拉一次，避免抢在脚本初始化前读取
        if ticks % 2 == 0 {
            let poll_cmd = format!(
                "cat {} 2>/dev/null || true; printf '\\n{}\\n'; tail -n +{} {} 2>/dev/null || true",
                progress_file, LIVE_POLL_SPLIT, next_line, results_file
            );
            if let Ok(text) = deploy::ssh_exec_kh_tolerant(addr, port, user, auth, &poll_cmd, kh).await {
                let (progress, live_results, consumed_lines) = parse_live_poll_output(&text);
                if let Some((done, found)) = progress {
                    let _ = db::update_scan_progress(&state.db, scan_id, sum.total + vms, sum.ga + done, sum.disk, sum.found + found).await;
                }
                let mut batch_events = Vec::new();
                for res in &live_results {
                    if applied_vmids.contains(&res.vmid) {
                        continue;
                    }
                    match apply_result(&state.db, scan_id, host.id, res).await {
                        Ok((saved, ev)) => {
                            // host_busy 在 CHICKEN_RESUME=1 续扫时会被脚本过滤重扫，未改动数据库时不锁死该 VMID
                            if !(res.evidence == "host_busy" && saved.is_none() && ev.is_empty()) {
                                applied_vmids.insert(res.vmid.clone());
                            }
                            batch_events.extend(ev);
                        }
                        Err(e) => {
                            tracing::warn!(
                                "Scan {} host {} VM {} live apply_result failed: {}",
                                scan_id,
                                host.name,
                                res.vmid,
                                e
                            );
                        }
                    }
                }
                if !batch_events.is_empty() {
                    crate::notify::send_events(&state.db, &state.master_key, &host.name, &batch_events).await;
                }
                next_line += consumed_lines;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mfa_tests::memory_db;

    fn sample_line(vmid: &str, uuid: &str, status: &str, evidence: &str) -> String {
        format!(
            r#"{{"vmid":"{vmid}","uuid":"{uuid}","method":"ga","status":"{status}","evidence":"{evidence}"}}"#
        )
    }

    #[test]
    fn parse_live_poll_normal_and_blank_lines() {
        let l1 = sample_line("101", "u1", "detected", "lxd");
        let l2 = sample_line("102", "u2", "clean", "");
        let raw = format!("\n  12 3 \n\n{LIVE_POLL_SPLIT}\n{l1}\n\n{l2}\n");

        let (progress, results, consumed) = parse_live_poll_output(&raw);
        assert_eq!(progress, Some((12, 3)));
        assert_eq!(consumed, 3);
        assert_eq!(results.len(), 2);
        assert_eq!(results[0].vmid, "101");
        assert_eq!(results[0].status, "detected");
        assert_eq!(results[1].vmid, "102");
        assert_eq!(results[1].status, "clean");
    }

    #[test]
    fn parse_live_poll_holds_trailing_partial_line_until_completed() {
        let l1 = sample_line("101", "u1", "detected", "lxd");
        let l2 = sample_line("102", "u2", "clean", "");

        // 第一次轮询：第 2 行刚写了一半（既无换行也非合法 JSON）
        let poll1 = format!("2 1\n\n{LIVE_POLL_SPLIT}\n{l1}\n{{\"vmid\":\"102\",\"uuid\":\"u2\"");
        let (p1, r1, c1) = parse_live_poll_output(&poll1);
        assert_eq!(p1, Some((2, 1)));
        assert_eq!(c1, 1);
        assert_eq!(r1.len(), 1);
        assert_eq!(r1[0].vmid, "101");

        // 即使末尾恰好闭合并合法，只要未以 '\n' 落盘也应等待下次轮询
        let poll1_no_nl = format!("2 1\n\n{LIVE_POLL_SPLIT}\n{l2}");
        let (p1b, r1b, c1b) = parse_live_poll_output(&poll1_no_nl);
        assert_eq!(p1b, Some((2, 1)));
        assert_eq!(c1b, 0);
        assert!(r1b.is_empty());

        // 下一次轮询从 next_line = 1 + c1 = 2 开始，补全后的第 2 行可完整消费
        let poll2 = format!("2 1\n\n{LIVE_POLL_SPLIT}\n{l2}\n");
        let (p2, r2, c2) = parse_live_poll_output(&poll2);
        assert_eq!(p2, Some((2, 1)));
        assert_eq!(c2, 1);
        assert_eq!(r2.len(), 1);
        assert_eq!(r2[0].vmid, "102");
    }

    #[test]
    fn parse_live_poll_skips_middle_corrupt_line_without_stalling() {
        let l1 = sample_line("101", "u1", "clean", "");
        let l3 = sample_line("103", "u3", "detected", "incus_dir");
        let raw = format!("3 1\n\n{LIVE_POLL_SPLIT}\n{l1}\n{{corrupted_resume_line\n{l3}\n");

        let (progress, results, consumed) = parse_live_poll_output(&raw);
        assert_eq!(progress, Some((3, 1)));
        assert_eq!(consumed, 3);
        assert_eq!(results.len(), 2);
        assert_eq!(results[0].vmid, "101");
        assert_eq!(results[1].vmid, "103");

        // 若坏行位于最末尾（后面还没有新行），暂不推进，等后续行到达后再跳过
        let trailing_bad = format!("2 0\n\n{LIVE_POLL_SPLIT}\n{l1}\n{{corrupted_line\n");
        let (_, r_bad, c_bad) = parse_live_poll_output(&trailing_bad);
        assert_eq!(c_bad, 1);
        assert_eq!(r_bad.len(), 1);
    }

    #[test]
    fn parse_live_poll_without_progress_still_parses_results() {
        let l1 = sample_line("101", "u1", "detected", "runman");
        let raw = format!("\n{LIVE_POLL_SPLIT}\n{l1}\n");

        let (progress, results, consumed) = parse_live_poll_output(&raw);
        assert_eq!(progress, None);
        assert_eq!(consumed, 1);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].vmid, "101");
    }

    #[tokio::test]
    async fn incremental_apply_and_final_skipping_is_idempotent() {
        let pool = memory_db().await;
        sqlx::query("INSERT INTO hosts (id, name, host) VALUES (1, 'node1', '127.0.0.1')")
            .execute(&pool)
            .await
            .unwrap();
        let prev_scan = db::create_scan(&pool, Some(1)).await.unwrap().id;
        let scan_id = db::create_scan(&pool, Some(1)).await.unwrap().id;

        // 历史遗留告警：VM 199 在上一次扫描中被发现，本次扫描中已不存在
        let vm199_old = ScriptResult {
            vmid: "199".into(),
            uuid: "u-199".into(),
            method: "ga".into(),
            status: "detected".into(),
            evidence: "lxd".into(),
        };
        apply_result(&pool, prev_scan, 1, &vm199_old).await.unwrap();

        let vm101 = ScriptResult {
            vmid: "101".into(),
            uuid: "u-101".into(),
            method: "ga".into(),
            status: "detected".into(),
            evidence: "lxd".into(),
        };
        let vm102 = ScriptResult {
            vmid: "102".into(),
            uuid: "u-102".into(),
            method: "ga".into(),
            status: "clean".into(),
            evidence: "".into(),
        };
        let vm103 = ScriptResult {
            vmid: "103".into(),
            uuid: "u-103".into(),
            method: "ga".into(),
            status: "detected".into(),
            evidence: "runman".into(),
        };

        // 模拟扫描期间实时轮询落库 VM 101 与 VM 102
        let mut applied_vmids = HashSet::new();
        let (s101, ev101) = apply_result(&pool, scan_id, 1, &vm101).await.unwrap();
        assert_eq!(s101, Some("detected"));
        assert_eq!(ev101, vec![Event { status: "detected", text: "VM 101：lxd".into() }]);
        applied_vmids.insert(vm101.vmid.clone());

        let (s102, ev102) = apply_result(&pool, scan_id, 1, &vm102).await.unwrap();
        assert_eq!(s102, Some("clean"));
        assert!(ev102.is_empty());
        applied_vmids.insert(vm102.vmid.clone());

        // 验证数据库恢复查询能准确加载本次扫描已落库 VMID（不含旧扫描的 199）
        let reloaded = load_applied_vmids(&pool, scan_id, 1).await.unwrap();
        assert_eq!(reloaded, applied_vmids);

        // 模拟扫完收尾：完整结果包含 [101, 102, 103]，但跳过已实时入库的 {101, 102}
        let full_out = ScriptOutput {
            results: vec![vm101, vm102, vm103],
            error: None,
        };
        let mut final_events = Vec::new();
        apply_output_skipping(&pool, scan_id, 1, &full_out, &applied_vmids, &mut final_events)
            .await
            .unwrap();

        // VM 101 必须保持 detected，绝不能被重复 apply 误翻为 confirmed，且不再重复告警
        let r101 = db::get_result(&pool, 1, "101").await.unwrap().unwrap();
        assert_eq!(r101.status, "detected");
        assert_eq!(db::list_result_history(&pool, r101.id).await.unwrap().len(), 1);
        assert!(!final_events.iter().any(|e| e.text.contains("VM 101")));

        // VM 102 保持 clean
        let r102 = db::get_result(&pool, 1, "102").await.unwrap().unwrap();
        assert_eq!(r102.status, "clean");

        // 最后漏网的 VM 103 正常落库为 detected 并产生事件
        let r103 = db::get_result(&pool, 1, "103").await.unwrap().unwrap();
        assert_eq!(r103.status, "detected");
        assert!(final_events.contains(&Event {
            status: "detected",
            text: "VM 103：runman".into(),
        }));

        // 不在 full_out.results 中的历史 VM 199 仍被正确 mark_gone 为 cleaned 并产生消失事件
        let r199 = db::get_result(&pool, 1, "199").await.unwrap().unwrap();
        assert_eq!(r199.status, "cleaned");
        assert_eq!(r199.method.as_deref(), Some("gone"));
        assert!(final_events.contains(&Event {
            status: "cleaned",
            text: "VM 199：已不在这台主机上".into(),
        }));
        assert_eq!(final_events.len(), 2);
    }
}
