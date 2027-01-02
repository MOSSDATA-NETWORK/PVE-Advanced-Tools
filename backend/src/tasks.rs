//! 任务包构建器：把平台组件动作翻译成 SSH 作业器任务（JobSpec）
//! 约定：
//! - 脚本上传走 base64 单步原子落盘（写 .tmp 再 mv），幂等、可安全重跑
//! - netguard（管控类）= fail_closed；arpfilter（ARP 降噪类）= fail_open（不断网优先）
//! - 组件安装状态在任务成功后由 post_job_hook 回写 host_components
use base64::Engine;
use serde_json::json;
use sqlx::SqlitePool;
use std::sync::Arc;

use crate::jobs::{JobSpec, StepSpec, POLICY_FAIL_CLOSED, POLICY_FAIL_OPEN};
use crate::AppState;

const NETGUARD_SCRIPT: &str = include_str!("../scripts/vm-netguard.sh");
const ARPFILTER_PASSIVE: &str = include_str!("../scripts/pve-arpfilter.py");
const ARPFILTER_STATIC: &str = include_str!("../scripts/pve-arpfilter-static.py");

fn b64(s: &str) -> String {
    base64::engine::general_purpose::STANDARD.encode(s)
}

/// 单步原子上传脚本命令（写 .tmp 再 mv，幂等可重跑）
fn upload_cmd(content: &str, dest: &str) -> String {
    format!(
        "echo '{}' | base64 -d > {}.tmp && chmod 755 {}.tmp && mv {}.tmp {}",
        b64(content), dest, dest, dest, dest
    )
}

fn step(name: &str, command: String, rollback: Option<String>) -> StepSpec {
    StepSpec {
        name: name.to_string(),
        command,
        rollback_command: rollback,
        rerun_safe: true,
    }
}

// ==================== netguard ====================

async fn get_setting(conn: &mut sqlx::SqliteConnection, key: &str) -> Option<String> {
    sqlx::query_scalar("SELECT value FROM settings WHERE key=?")
        .bind(key).fetch_optional(conn).await.ok().flatten()
}

/// 从连接或事务组装一台主机的 /etc/vm-netguard.conf 内容
async fn netguard_conf_conn(conn: &mut sqlx::SqliteConnection, host_id: i64) -> anyhow::Result<String> {
    let log_enabled = get_setting(conn, "netguard_log_enabled").await
        .map(|v| v == "1" || v == "true").unwrap_or(false);
    let ports: Vec<(String,)> = sqlx::query_as("SELECT ports FROM netguard_ports WHERE enabled = 1 ORDER BY id")
        .fetch_all(&mut *conn).await?;
    let domains: Vec<(String,)> = sqlx::query_as("SELECT domain FROM netguard_domains WHERE enabled = 1 ORDER BY id")
        .fetch_all(&mut *conn).await?;
    let whitelist: Vec<(i64,)> = sqlx::query_as("SELECT vmid FROM netguard_whitelist WHERE host_id = ? ORDER BY vmid")
        .bind(host_id).fetch_all(&mut *conn).await?;

    let drop_ports = ports.iter().map(|p| p.0.as_str()).collect::<Vec<_>>().join(",");
    // iptables multiport 单规则最多 15 个元素（合并所有启用条目后校验）
    let total_elems = ports.iter().map(|p| p.0.split(',').filter(|x| !x.is_empty()).count()).sum::<usize>();
    if total_elems > 15 {
        return Err(anyhow::anyhow!(
            "启用的端口条目合并后共 {} 个元素，超过 iptables multiport 单规则 15 个上限，请停用部分条目", total_elems
        ));
    }
    let block_domains = domains.iter().map(|d| d.0.as_str()).collect::<Vec<_>>().join(" ");
    let wl = whitelist.iter().map(|w| w.0.to_string()).collect::<Vec<_>>().join(" ");

    Ok(format!(
        "# 由 PVE-Advanced-Tools 平台生成，请勿手工编辑\nBLOCK_DOMAINS=\"{}\"\nDROP_PORTS=\"{}\"\nWHITELIST_VMIDS=\"{}\"\nENABLE_LOG=\"{}\"\n",
        block_domains, drop_ports, wl, if log_enabled { "1" } else { "0" }
    ))
}

async fn netguard_conf(pool: &SqlitePool, host_id: i64) -> anyhow::Result<String> {
    let mut conn = pool.acquire().await?;
    netguard_conf_conn(&mut conn, host_id).await
}

fn netguard_precheck() -> StepSpec {
    step("环境预检", r#"command -v iptables >/dev/null && command -v ip6tables >/dev/null || { echo '缺少 iptables'; exit 1; }
if systemctl is-active pve-firewall >/dev/null 2>&1; then echo '警告: PVE 防火墙运行中，请确认规则不冲突'; fi
echo '预检通过'"#.to_string(), None)
}

/// 新脚本和新配置先放在这里，规则应用成功后才由脚本换成正式文件
const NETGUARD_NEW: &str = "/usr/local/sbin/vm-netguard.sh.new";
const NETGUARD_CONF_NEW: &str = "/etc/vm-netguard.conf.new";
/// 预演专用临时路径（不碰正式脚本与 /etc 配置，结束即删）
const NETGUARD_CHECK_SCRIPT: &str = "/tmp/vm-netguard.check.sh";
const NETGUARD_CHECK_CONF: &str = "/tmp/vm-netguard.conf.check";

/// netguard 只读预演与冲突检测：上传到 /tmp 后执行 check，无论成败都清理并保留原始退出码
pub async fn netguard_check(state: &Arc<AppState>, host_id: i64) -> anyhow::Result<JobSpec> {
    let conf = netguard_conf(&state.db, host_id).await?;
    let cmd = format!(
        "rc=0; ({} && echo '{}' | base64 -d > {NETGUARD_CHECK_CONF} && bash {NETGUARD_CHECK_SCRIPT} check {NETGUARD_CHECK_CONF}) || rc=$?; rm -f {NETGUARD_CHECK_SCRIPT} {NETGUARD_CHECK_SCRIPT}.tmp {NETGUARD_CHECK_CONF}; exit $rc",
        upload_cmd(NETGUARD_SCRIPT, NETGUARD_CHECK_SCRIPT),
        b64(&conf),
    );
    Ok(JobSpec {
        kind: "netguard.check".into(),
        failure_policy: POLICY_FAIL_OPEN.into(),
        timeout_secs: 90,
        queue_ttl_secs: 600,
        steps: vec![step("预演与冲突检测", cmd, None)],
    })
}

/// 范围外但已装主机的预演任务：只读提示将卸载，不修改节点状态
pub fn netguard_check_uninstall() -> JobSpec {
    JobSpec {
        kind: "netguard.check".into(),
        failure_policy: POLICY_FAIL_OPEN.into(),
        timeout_secs: 90,
        queue_ttl_secs: 600,
        steps: vec![step(
            "预演与冲突检测",
            "echo 'CHANGE: 将卸载出网管控（该主机不在生效范围）' && echo 'RESULT: warn'".into(),
            None,
        )],
    }
}

/// 在调用方事务/连接内构建 netguard 安装任务（读取当前事务内的最新白名单）
pub(crate) async fn netguard_install_conn(
    conn: &mut sqlx::SqliteConnection,
    host_id: i64,
) -> anyhow::Result<JobSpec> {
    let conf = netguard_conf_conn(conn, host_id).await?;
    Ok(JobSpec {
        kind: "netguard.install".into(),
        failure_policy: POLICY_FAIL_CLOSED.into(),
        timeout_secs: 120,
        queue_ttl_secs: 1800,
        steps: vec![
            netguard_precheck(),
            step("下发并应用", format!(
                "{} && echo '{}' | base64 -d > {NETGUARD_CONF_NEW} && bash {NETGUARD_NEW} install {NETGUARD_CONF_NEW} && rm -f {NETGUARD_NEW}",
                upload_cmd(NETGUARD_SCRIPT, NETGUARD_NEW), b64(&conf)
            ), Some(format!(
                // 规则已经改动过就不能算回滚成功，让任务显示需要检查
                "rm -f {NETGUARD_NEW} {NETGUARD_CONF_NEW}; [ ! -e /run/vm-netguard.partial ] || {{ echo '节点上的规则可能已更新了一部分，请重新下发' >&2; exit 1; }}"
            ))),
        ],
    })
}

/// netguard 安装与更新共用，每次都带上脚本。配置被 iptables 拒绝时，节点上的规则和文件保持原样
pub async fn netguard_install(state: &Arc<AppState>, host_id: i64) -> anyhow::Result<JobSpec> {
    let mut conn = state.db.acquire().await?;
    netguard_install_conn(&mut conn, host_id).await
}

/// 用平台自带的脚本卸载：节点上可能是旧版脚本，清不掉 PVE-shell 留下的规则
pub fn netguard_uninstall() -> JobSpec {
    JobSpec {
        kind: "netguard.uninstall".into(),
        failure_policy: POLICY_FAIL_CLOSED.into(),
        timeout_secs: 120,
        queue_ttl_secs: 1800,
        steps: vec![step("卸载 netguard", format!(
            "{} && bash {NETGUARD_NEW} uninstall && rm -f {NETGUARD_NEW}", upload_cmd(NETGUARD_SCRIPT, NETGUARD_NEW)
        ), None)],
    }
}

/// 拉取节点拦截日志（需 ENABLE_LOG=1 并重新下发配置后产生记录）
pub fn netguard_logs() -> JobSpec {
    JobSpec {
        kind: "netguard.logs".into(),
        failure_policy: POLICY_FAIL_OPEN.into(),
        timeout_secs: 60,
        queue_ttl_secs: 600,
        // 直接读内核日志，兼容外部已有部署/旧版脚本，且无命中日志时不返回非零退出码
        steps: vec![step(
            "读取拦截日志",
            "(journalctl -k --since '-2 hours' --no-pager 2>/dev/null || dmesg 2>/dev/null || true) | grep -E 'NG_PORT:|NG_DOMAIN' | tail -100 || true".into(),
            None,
        )],
    }
}

/// ARP 效果统计回采（输出 ARPSTATS:{json} 行，post_job_hook 解析入 arp_stats）
pub fn arpfilter_stats(mode: &str) -> JobSpec {
    let dest = if mode == "static" { "/usr/local/sbin/pve-arpfilter-static.py" } else { "/usr/local/sbin/pve-arpfilter.py" };
    JobSpec {
        kind: "arpfilter.stats".into(),
        failure_policy: POLICY_FAIL_OPEN.into(),
        timeout_secs: 60,
        queue_ttl_secs: 600,
        steps: vec![step("采集丢弃计数", format!("{} stats", dest), None)],
    }
}

/// 切鸡特征库下发（/etc/chicken-signatures.conf，chicken-check.sh 运行时读取）
pub async fn detect_push_signatures(state: &Arc<AppState>, host_id: i64) -> anyhow::Result<JobSpec> {
    let rows: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT sig_type, value, name FROM detect_signatures WHERE enabled = 1 ORDER BY id"
    ).fetch_all(&state.db).await?;
    // 字符白名单在脚本侧还有一道；这里先拦掉明显非法的
    let mut lines = String::from("# 由 PVE-Advanced-Tools 平台下发，请勿手工编辑\n");
    for (t, v, n) in &rows {
        let ok = |x: &str| !x.is_empty() && x.chars().all(|c| c.is_ascii_alphanumeric() || ".-_/~:".contains(c));
        if ok(v) && ok(n) {
            lines.push_str(&format!("{}|{}|{}\n", t, v, n));
        }
    }
    Ok(JobSpec {
        kind: "detect.signatures".into(),
        failure_policy: POLICY_FAIL_OPEN.into(),
        timeout_secs: 60,
        queue_ttl_secs: 600,
        steps: vec![step("下发特征库",
            format!("echo '{}' | base64 -d > /etc/chicken-signatures.conf.tmp && chmod 644 /etc/chicken-signatures.conf.tmp && mv /etc/chicken-signatures.conf.tmp /etc/chicken-signatures.conf", b64(&lines)),
            None)],
    })
}

pub fn netguard_status() -> JobSpec {
    JobSpec {
        kind: "netguard.status".into(),
        failure_policy: POLICY_FAIL_OPEN.into(),
        timeout_secs: 60,
        queue_ttl_secs: 600,
        steps: vec![step("读取状态", "/usr/local/sbin/vm-netguard.sh status".into(), None)],
    }
}

// ==================== arpfilter ====================

/// arpfilter 安装任务（mode = passive / static）
pub async fn arpfilter_install(state: &Arc<AppState>, host_id: i64, mode: &str) -> anyhow::Result<JobSpec> {
    let (script, dest) = match mode {
        "passive" => (ARPFILTER_PASSIVE, "/usr/local/sbin/pve-arpfilter.py"),
        "static" => (ARPFILTER_STATIC, "/usr/local/sbin/pve-arpfilter-static.py"),
        _ => return Err(anyhow::anyhow!("模式必须为 passive 或 static")),
    };

    let steps = vec![
        step("环境预检", r#"command -v nft >/dev/null && command -v python3 >/dev/null || { echo '缺少 nft 或 python3'; exit 1; }
if [ "$1" = "passive" ]; then command -v tcpdump >/dev/null || { echo '缺少 tcpdump（被动学习模式需要）'; exit 1; }; fi
echo '预检通过'"#.replace("$1", mode), None),
        // 名单先于脚本落盘：新脚本读不到名单会过滤全部 VM
        step("下发白名单与映射", arp_lists_cmd(&state.db, host_id).await?, None),
        StepSpec {
            name: format!("上传 {} 脚本", mode),
            command: upload_cmd(script, dest),
            rollback_command: Some(format!("rm -f {}", dest)),
            rerun_safe: true,
        },
        step(
            "安装并启动",
            format!("{} install", dest),
            Some(format!("{} uninstall", dest)),
        ),
    ];

    Ok(JobSpec {
        kind: format!("arpfilter.install.{}", mode),
        failure_policy: POLICY_FAIL_OPEN.into(),
        timeout_secs: 180,
        queue_ttl_secs: 1800,
        steps,
    })
}

pub fn arpfilter_uninstall(mode: &str) -> JobSpec {
    let dest = if mode == "static" { "/usr/local/sbin/pve-arpfilter-static.py" } else { "/usr/local/sbin/pve-arpfilter.py" };
    JobSpec {
        kind: format!("arpfilter.uninstall.{}", mode),
        failure_policy: POLICY_FAIL_OPEN.into(),
        timeout_secs: 120,
        queue_ttl_secs: 1800,
        steps: vec![step("卸载 arpfilter", format!("{} uninstall", dest), None)],
    }
}

/// arpfilter 模式切换：单任务内先卸旧再装新（避免两个任务竞争主机锁导致顺序不确定）
pub async fn arpfilter_switch(state: &Arc<AppState>, host_id: i64, old_mode: &str, new_mode: &str) -> anyhow::Result<JobSpec> {
    let old_dest = if old_mode == "static" { "/usr/local/sbin/pve-arpfilter-static.py" } else { "/usr/local/sbin/pve-arpfilter.py" };
    let mut install = arpfilter_install(state, host_id, new_mode).await?;
    let mut steps = vec![step(
        &format!("卸载 {} 模式", old_mode),
        format!("{} uninstall", old_dest),
        None,
    )];
    steps.append(&mut install.steps);
    Ok(JobSpec {
        kind: format!("arpfilter.switch.{}.{}", old_mode, new_mode),
        failure_policy: POLICY_FAIL_OPEN.into(),
        timeout_secs: 300,
        queue_ttl_secs: 1800,
        steps,
    })
}

/// arpfilter 数据同步任务（名单 + 脚本 + 触发一次调和）
pub async fn arpfilter_sync(state: &Arc<AppState>, host_id: i64, mode: &str) -> anyhow::Result<JobSpec> {
    let (script, dest, unit) = if mode == "static" {
        (ARPFILTER_STATIC, "/usr/local/sbin/pve-arpfilter-static.py", "pve-arpfilter-static")
    } else {
        (ARPFILTER_PASSIVE, "/usr/local/sbin/pve-arpfilter.py", "pve-arpfilter")
    };
    let mut steps = vec![
        step("下发白名单与映射", arp_lists_cmd(&state.db, host_id).await?, None),
        // 旧版脚本读的是集群共享的 /etc/pve，要一起换掉
        step("上传脚本", upload_cmd(script, dest), None),
    ];
    // 守护进程每轮 reconcile 自动重读白名单/映射：在跑就只需重启立即生效；
    // 没在跑才用 once（acquire_lock 与 daemon 互斥，直接 once 会撞锁 traceback）
    steps.push(step("下发并生效",
        format!("systemctl is-active --quiet {u} && systemctl restart {u} || {d} once", u = unit, d = dest),
        None));
    Ok(JobSpec {
        kind: format!("arpfilter.sync.{}", mode),
        failure_policy: POLICY_FAIL_OPEN.into(),
        timeout_secs: 180,
        queue_ttl_secs: 1800,
        steps,
    })
}

pub fn arpfilter_status(mode: &str) -> JobSpec {
    let dest = if mode == "static" { "/usr/local/sbin/pve-arpfilter-static.py" } else { "/usr/local/sbin/pve-arpfilter.py" };
    JobSpec {
        kind: "arpfilter.status".into(),
        failure_policy: POLICY_FAIL_OPEN.into(),
        timeout_secs: 60,
        queue_ttl_secs: 600,
        steps: vec![step("读取状态", format!("{} status", dest), None)],
    }
}

/// 写入本机名单：白名单和 static 映射各一个文件，每次整份重写（空文件 = 不限制 / 没有映射）。
/// 不放 /etc/pve：那里全集群共享，各主机会互相覆盖
pub async fn arp_lists_cmd(pool: &SqlitePool, host_id: i64) -> anyhow::Result<String> {
    let whitelist: Vec<(i64,)> = sqlx::query_as("SELECT vmid FROM arp_whitelist WHERE host_id = ? ORDER BY vmid")
        .bind(host_id).fetch_all(pool).await?;
    let maps: Vec<(i64, i64, String)> = sqlx::query_as(
        "SELECT vmid, nic, ip FROM arp_maps WHERE host_id = ? ORDER BY vmid, nic, ip"
    ).bind(host_id).fetch_all(pool).await?;
    let whitelist: String = whitelist.iter().map(|(vmid,)| format!("{vmid}\n")).collect();
    let maps: String = maps.iter().map(|(vmid, nic, ip)| format!("{vmid}.{nic} {ip}\n")).collect();
    Ok(format!(
        "mkdir -p /etc/pve-arpfilter && cd /etc/pve-arpfilter && echo '{}' | base64 -d > whitelist.tmp && echo '{}' | base64 -d > maps.tmp && mv whitelist.tmp whitelist && mv maps.tmp maps",
        b64(&whitelist), b64(&maps)
    ))
}

// ==================== 组件状态回写 ====================

/// 任务成功后回写组件状态（在 jobs.rs 成功路径调用）
pub async fn post_job_hook(state: &Arc<AppState>, job: &crate::jobs::Job) -> anyhow::Result<()> {
    // ARP 统计回采：解析 ARPSTATS 行入库（只留最近 200 条/主机）
    if job.kind == "arpfilter.stats" {
        let out: Option<String> = sqlx::query_scalar(
            "SELECT output FROM job_steps WHERE job_id=? AND output LIKE '%ARPSTATS:%' ORDER BY seq DESC LIMIT 1"
        ).bind(job.id).fetch_optional(&state.db).await?;
        if let Some(out) = out {
            if let Some(line) = out.lines().find(|l| l.starts_with("ARPSTATS:")) {
                let payload = &line["ARPSTATS:".len()..];
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(payload) {
                    if v.get("ok").and_then(|x| x.as_bool()) == Some(true) {
                        let vm = v.get("vm_drops").cloned().unwrap_or(json!({})).to_string();
                        let bpdu = v.get("bpdu_drops").and_then(|x| x.as_i64()).unwrap_or(0);
                        sqlx::query("INSERT INTO arp_stats (host_id, vm_drops, bpdu_drops) VALUES (?, ?, ?)")
                            .bind(job.host_id).bind(vm).bind(bpdu).execute(&state.db).await?;
                        sqlx::query("DELETE FROM arp_stats WHERE host_id=? AND id NOT IN (SELECT id FROM arp_stats WHERE host_id=? ORDER BY id DESC LIMIT 200)")
                            .bind(job.host_id).bind(job.host_id).execute(&state.db).await?;
                    }
                }
            }
        }
    }

    let (component, installed) = match job.kind.as_str() {
        "netguard.install" | "netguard.apply" => ("netguard", true), // netguard.apply：升级前旧版平台排队的任务
        "netguard.uninstall" => ("netguard", false),
        "qos.install" | "qos.config_apply" => ("vmqos", true),
        "qos.uninstall" => ("vmqos", false),
        "optimize.init" => ("nosub", true),
        "optimize.tune" => ("optimize", true),
        "optimize.rollback.nosub" => ("nosub", false),
        "optimize.rollback.optimize" => ("optimize", false),
        k if k.starts_with("arpfilter.install.") || k.starts_with("arpfilter.switch.") => ("arpfilter", true),
        k if k.starts_with("arpfilter.uninstall.") => ("arpfilter", false),
        _ => return Ok(()),
    };

    let r = if installed {
        sqlx::query(
            "INSERT INTO host_components (host_id, component, status, detail, updated_at) VALUES (?, ?, 'installed', ?, CURRENT_TIMESTAMP) \
             ON CONFLICT(host_id, component) DO UPDATE SET status='installed', detail=excluded.detail, updated_at=CURRENT_TIMESTAMP"
        )
        .bind(job.host_id).bind(component).bind(&job.kind)
        .execute(&state.db).await
    } else {
        sqlx::query("DELETE FROM host_components WHERE host_id=? AND component=?")
            .bind(job.host_id).bind(component)
            .execute(&state.db).await
    };
    // 回写失败向上传播：由调用方在任务上标注异常（任务本体已成功，不回滚远端状态）
    if let Err(e) = r {
        return Err(anyhow::anyhow!("组件状态回写失败 host={} {}: {}", job.host_id, component, e));
    }

    // arpfilter 安装/切换/卸载同步 arp_mode 表（失败向上传播，由调用方标注任务）
    if let Some(mode) = job.kind.strip_prefix("arpfilter.install.") {
        sqlx::query(
            "INSERT INTO arp_mode (host_id, mode, updated_at) VALUES (?, ?, CURRENT_TIMESTAMP) \
             ON CONFLICT(host_id) DO UPDATE SET mode=excluded.mode, updated_at=CURRENT_TIMESTAMP"
        )
        .bind(job.host_id).bind(mode).execute(&state.db).await?;
    } else if let Some(rest) = job.kind.strip_prefix("arpfilter.switch.") {
        // kind = arpfilter.switch.<old>.<new>
        if let Some(new_mode) = rest.rsplit('.').next() {
            sqlx::query(
                "INSERT INTO arp_mode (host_id, mode, updated_at) VALUES (?, ?, CURRENT_TIMESTAMP) \
                 ON CONFLICT(host_id) DO UPDATE SET mode=excluded.mode, updated_at=CURRENT_TIMESTAMP"
            )
            .bind(job.host_id).bind(new_mode).execute(&state.db).await?;
        }
    } else if job.kind.starts_with("arpfilter.uninstall.") {
        sqlx::query("DELETE FROM arp_mode WHERE host_id=?")
            .bind(job.host_id).execute(&state.db).await?;
    }

    // 配置下发成功 = 节点已用新 token 运行：撤销轮换重叠期的 retiring token
    if job.kind == "qos.config_apply" || job.kind == "qos.install" {
        crate::qos::revoke_retiring(&state.db, job.host_id).await?;
    }
    // 卸载成功 = 节点接入凭据全部作废（token 不再可用）
    if job.kind == "qos.uninstall" {
        sqlx::query("UPDATE qos_tokens SET status='revoked' WHERE host_id=? AND status != 'revoked'")
            .bind(job.host_id).execute(&state.db).await?;
    }
    Ok(())
}

/// 组件状态查询
pub async fn component_map(pool: &SqlitePool) -> anyhow::Result<serde_json::Value> {
    let rows: Vec<(i64, String, String, Option<String>)> = sqlx::query_as(
        "SELECT host_id, component, status, detail FROM host_components"
    ).fetch_all(pool).await?;
    let mut map = serde_json::Map::new();
    for (host_id, comp, status, detail) in rows {
        map.entry(host_id.to_string()).or_insert_with(|| json!({}))
            .as_object_mut().unwrap()
            .insert(comp, json!({"status": status, "detail": detail}));
    }
    Ok(json!(map))
}

// ==================== M6 母机优化与初始化 ====================

const NOSUB_SCRIPT: &str = include_str!("../scripts/pve-nosub.sh");
const OPTIMIZE_SCRIPT: &str = include_str!("../scripts/pve-optimize.sh");

fn pve_precheck() -> StepSpec {
    step("环境预检", "pveversion >/dev/null 2>&1 || { echo '不是 PVE 主机'; exit 1; }; echo '预检通过'".into(), None)
}

/// 一键初始化：换 no-subscription 源 + 去弹窗
pub fn optimize_init() -> JobSpec {
    JobSpec {
        kind: "optimize.init".into(),
        failure_policy: POLICY_FAIL_CLOSED.into(),
        timeout_secs: 300,
        queue_ttl_secs: 1800,
        steps: vec![
            pve_precheck(),
            StepSpec {
                name: "上传 pve-nosub 脚本".into(),
                command: upload_cmd(NOSUB_SCRIPT, "/usr/local/sbin/pve-nosub.sh"),
                rollback_command: Some("rm -f /usr/local/sbin/pve-nosub.sh".into()),
                rerun_safe: true,
            },
            // 恢复确认走管道 echo y；不能加 < /dev/null（会覆盖管道让 read 读到 EOF）
            step("换源与去弹窗", "bash /usr/local/sbin/pve-nosub.sh < /dev/null".into(),
                Some("echo y | bash /usr/local/sbin/pve-nosub.sh --restore".into())),
        ],
    }
}

/// 系统更新（dist-upgrade）：软件包变更无法回滚，独立任务且不声明回滚
pub fn optimize_upgrade() -> JobSpec {
    JobSpec {
        kind: "optimize.upgrade".into(),
        failure_policy: POLICY_FAIL_CLOSED.into(),
        timeout_secs: 3600,
        queue_ttl_secs: 1800,
        steps: vec![
            pve_precheck(),
            step("系统更新（不可回滚）",
                "apt-get update && DEBIAN_FRONTEND=noninteractive apt-get -y -o Dpkg::Options::=--force-confold dist-upgrade".into(),
                None),
        ],
    }
}

/// 内核参数自适应优化（按硬件分档）；items=None 全量，Some 按选择执行（白名单校验，防命令注入）
pub const OPTIMIZE_ITEMS: [&str; 12] = [
    "ulimit", "systemd_limits", "journald", "sysctl", "bbr", "thp",
    "cpu_governor", "ksm", "io_scheduler", "dmesg", "zfs_arc", "timezone",
];

pub fn optimize_tune(items: Option<Vec<String>>) -> Result<JobSpec, String> {
    let only_arg = match &items {
        None => String::new(),
        Some(list) => {
            if list.is_empty() {
                return Err("至少选择一项优化项".into());
            }
            for it in list {
                if !OPTIMIZE_ITEMS.contains(&it.as_str()) {
                    return Err(format!("未知优化项: {}", it));
                }
            }
            // 去重（保持顺序），保证步骤标签计数与实际执行一致
            let mut seen = std::collections::HashSet::new();
            let deduped: Vec<String> = list.iter().filter(|it| seen.insert(it.clone())).cloned().collect();
            format!(" --only {}", deduped.join(","))
        }
    };
    let label = match &items {
        None => "执行优化（全部项）".to_string(),
        Some(list) => {
            let mut seen = std::collections::HashSet::new();
            let deduped: Vec<&String> = list.iter().filter(|it| seen.insert(it.clone())).collect();
            format!("执行优化（{} 项: {}）", deduped.len(), deduped.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(","))
        }
    };
    Ok(JobSpec {
        kind: "optimize.tune".into(),
        failure_policy: POLICY_FAIL_CLOSED.into(),
        timeout_secs: 600,
        queue_ttl_secs: 1800,
        steps: vec![
            pve_precheck(),
            StepSpec {
                name: "上传 pve-optimize 脚本".into(),
                command: upload_cmd(OPTIMIZE_SCRIPT, "/usr/local/sbin/pve-optimize.sh"),
                rollback_command: Some("rm -f /usr/local/sbin/pve-optimize.sh".into()),
                rerun_safe: true,
            },
            step(&label, format!("bash /usr/local/sbin/pve-optimize.sh{} < /dev/null", only_arg),
                Some("echo y | bash /usr/local/sbin/pve-optimize.sh --restore".into())),
        ],
    })
}

/// 回滚（component = nosub / optimize）
pub fn optimize_rollback(component: &str) -> Option<JobSpec> {
    let script = match component {
        "nosub" => "/usr/local/sbin/pve-nosub.sh",
        "optimize" => "/usr/local/sbin/pve-optimize.sh",
        _ => return None,
    };
    Some(JobSpec {
        kind: format!("optimize.rollback.{}", component),
        failure_policy: POLICY_FAIL_CLOSED.into(),
        timeout_secs: 300,
        queue_ttl_secs: 1800,
        steps: vec![step(
            "回滚到上次备份",
            format!("echo y | bash {} --restore", script),
            None,
        )],
    })
}

/// 优化状态回采（备份列表 + 各组件落地标记）
pub fn optimize_status() -> JobSpec {
    let cmd = r#"echo '{"nosub":' ; [ -f /etc/apt/apt.conf.d/90pve-no-nag ] && echo -n true || echo -n false
echo -n ',"nosub_sources":' ; ls /etc/apt/sources.list.d/ 2>/dev/null | grep -c 'no-subscription' || true
echo -n ',"optimized":' ; cat /etc/sysctl.d/*.conf 2>/dev/null | grep -c 'PVE 宿主机优化' || true
echo -n ',"nosub_backups":"' ; ls -1 /root/pve-nosub-backup 2>/dev/null | tail -3 | tr '\n' ' ' ; echo -n '"'
echo -n ',"optimize_backups":"' ; ls -1 /root/pve-optimize-backup 2>/dev/null | tail -3 | tr '\n' ' ' ; echo -n '"'
echo '}'"#.to_string();
    JobSpec {
        kind: "optimize.status".into(),
        failure_policy: POLICY_FAIL_OPEN.into(),
        timeout_secs: 60,
        queue_ttl_secs: 600,
        steps: vec![step("读取优化状态", cmd, None)],
    }
}

// ==================== M7 巡检 ====================

/// 主机巡检任务：资源水位（机器可读输出）+ 已装组件存活检查
/// 输出约定（alerts::evaluate_inspection 解析）：
///   DISK:85 / MEM:62 / LOAD:1.20 / VMRUN:42 / DEAD:<component>
pub async fn inspect_host(state: &Arc<AppState>, host_id: i64) -> anyhow::Result<JobSpec> {
    let mut cmd = String::from(
        r#"echo "DISK:$(df / --output=pcent 2>/dev/null | tail -1 | tr -d ' %')"
echo "MEM:$(free 2>/dev/null | awk '/^Mem:/{printf "%d", $3/$2*100}')"
echo "LOAD:$(cut -d' ' -f1 /proc/loadavg)"
echo "VMRUN:$(qm list 2>/dev/null | awk 'NR>1' | wc -l)""#
    );

    // 已安装组件的存活检查（失效输出 DEAD:<component>）
    let comps: Vec<(String, Option<String>)> = sqlx::query_as(
        "SELECT component, detail FROM host_components c WHERE host_id = ? AND (component != 'vmqos' OR NOT EXISTS \
         (SELECT 1 FROM native_qos_nodes n WHERE n.host_id=c.host_id AND n.installed_at IS NOT NULL))"
    ).bind(host_id).fetch_all(&state.db).await?;
    let arp_mode: Option<(String,)> = sqlx::query_as("SELECT mode FROM arp_mode WHERE host_id = ?")
        .bind(host_id).fetch_optional(&state.db).await?;

    for (comp, _) in comps {
        match comp.as_str() {
            "netguard" => cmd.push_str("\n(iptables -S VMNETGUARD >/dev/null 2>&1 || systemctl is-active --quiet vm-netguard.service || iptables -S FORWARD 2>/dev/null | grep -qE 'vm-netguard|6880:6999') || echo 'DEAD:netguard'"),
            "vmqos" => cmd.push_str("\nsystemctl is-active --quiet vmqos || echo 'DEAD:vmqos'"),
            "arpfilter" => {
                let unit = match arp_mode.as_ref().map(|m| m.0.as_str()) {
                    Some("static") => "pve-arpfilter-static",
                    _ => "pve-arpfilter",
                };
                cmd.push_str(&format!("\nsystemctl is-active --quiet {} || echo 'DEAD:arpfilter'", unit));
            }
            _ => {}
        }
    }

    Ok(JobSpec {
        kind: "inspect.host".into(),
        failure_policy: POLICY_FAIL_OPEN.into(),
        timeout_secs: 60,
        queue_ttl_secs: 600,
        steps: vec![step("巡检采集", cmd, None)],
    })
}
