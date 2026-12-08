//! 主机能力与已有组件探测（P0 / M3 / M4）：
//! - 探测 PVE 版本与架构差异（兼容矩阵：PVE 7.x / 8.x / 9.x）
//! - 探测节点上是否已预先部署出网管控（vm-netguard，含平台版与 PVE-shell 手工版）
//! - 探测节点上是否已预先部署 ARP 降噪（pve-arpfilter / pve-arpfilter-static）
use serde::Serialize;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::task::JoinSet;

use crate::AppState;

#[derive(Debug, Clone, Serialize)]
pub struct Capabilities {
    /// PVE 主版本号（7/8/9），无法识别为 None
    pub pve_major: Option<u32>,
    pub arch: String,
    /// 该主版本是否在支持矩阵内
    pub supported: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct NetguardDetectResult {
    pub host_id: i64,
    pub host_name: String,
    pub ok: bool,
    pub installed: bool,
    /// platform / external / none
    pub source: String,
    pub service: String,
    pub rules_v4: i64,
    pub rules_v6: i64,
    pub detail: String,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ArpDetectResult {
    pub host_id: i64,
    pub host_name: String,
    pub ok: bool,
    pub installed: bool,
    /// passive / static / None
    pub mode: Option<String>,
    /// platform / external / none
    pub source: String,
    pub service: String,
    pub filtered_nics: i64,
    pub detail: String,
    pub error: Option<String>,
}

const NETGUARD_PROBE_CMD: &str = r#"
c4=$(iptables -S VMNETGUARD 2>/dev/null | grep -c '^-A' || true)
c6=$(ip6tables -S VMNETGUARD6 2>/dev/null | grep -c '^-A' || true)
fwd=$(iptables -S FORWARD 2>/dev/null | grep -cE 'vm-netguard|6880:6999|--dports 25,' || true)
svc=$(systemctl is-active vm-netguard.service 2>/dev/null || true); [ -n "$svc" ] || svc=inactive
en=$(systemctl is-enabled vm-netguard.service 2>/dev/null || true); [ -n "$en" ] || en=disabled
timer=$(systemctl is-active vm-netguard-gmail-refresh.timer 2>/dev/null || true); [ -n "$timer" ] || timer=inactive
script=$([ -f /usr/local/sbin/vm-netguard.sh ] && echo 1 || echo 0)
conf=$([ -f /etc/vm-netguard.conf ] && echo 1 || echo 0)
printf 'c4=%s\nc6=%s\nfwd=%s\nsvc=%s\nen=%s\ntimer=%s\nscript=%s\nconf=%s\n' "$c4" "$c6" "$fwd" "$svc" "$en" "$timer" "$script" "$conf"
"#;

const ARP_PROBE_CMD: &str = r#"
psvc=$(systemctl is-active pve-arpfilter.service 2>/dev/null || true); [ -n "$psvc" ] || psvc=inactive
ssvc=$(systemctl is-active pve-arpfilter-static.service 2>/dev/null || true); [ -n "$ssvc" ] || ssvc=inactive
punit=$([ -f /etc/systemd/system/pve-arpfilter.service ] && echo 1 || echo 0)
sunit=$([ -f /etc/systemd/system/pve-arpfilter-static.service ] && echo 1 || echo 0)
pbin=$([ -f /usr/local/sbin/pve-arpfilter.py ] && echo 1 || echo 0)
sbin=$([ -f /usr/local/sbin/pve-arpfilter-static.py ] && echo 1 || echo 0)
nft_ok=$(nft list table bridge pve-arpfilter >/dev/null 2>&1 && echo 1 || echo 0)
nics=$(nft list table bridge pve-arpfilter 2>/dev/null | grep -cE 'chain c_[0-9]+_[0-9]+' || true)
pdir=$([ -d /etc/pve-arpfilter ] && echo 1 || echo 0)
printf 'psvc=%s\nssvc=%s\npunit=%s\nsunit=%s\npbin=%s\nsbin=%s\nnft_ok=%s\nnics=%s\npdir=%s\n' "$psvc" "$ssvc" "$punit" "$sunit" "$pbin" "$sbin" "$nft_ok" "$nics" "$pdir"
"#;

fn parse_kv(out: &str) -> HashMap<&str, &str> {
    let mut map = HashMap::new();
    for line in out.lines() {
        if let Some((k, v)) = line.trim().split_once('=') {
            map.insert(k.trim(), v.trim());
        }
    }
    map
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NetguardParsed {
    pub installed: bool,
    pub source: String,
    pub service: String,
    pub rules_v4: i64,
    pub rules_v6: i64,
    pub detail: String,
}

pub(crate) fn parse_netguard_probe(out: &str) -> NetguardParsed {
    let kv = parse_kv(out);
    let c4: i64 = kv.get("c4").and_then(|s| s.parse().ok()).unwrap_or(0);
    let c6: i64 = kv.get("c6").and_then(|s| s.parse().ok()).unwrap_or(0);
    let fwd: i64 = kv.get("fwd").and_then(|s| s.parse().ok()).unwrap_or(0);
    let svc = kv.get("svc").copied().unwrap_or("inactive");
    let en = kv.get("en").copied().unwrap_or("disabled");
    let timer = kv.get("timer").copied().unwrap_or("inactive");
    let script = kv.get("script").copied().unwrap_or("0") == "1";
    let conf = kv.get("conf").copied().unwrap_or("0") == "1";

    let active = svc == "active" || en == "enabled";
    let has_rules = c4 > 0 || c6 > 0 || fwd > 0;
    let installed = conf || script || active || has_rules || timer == "active";

    if !installed {
        return NetguardParsed {
            installed: false,
            source: "none".into(),
            service: svc.into(),
            rules_v4: 0,
            rules_v6: 0,
            detail: "未检测到出网管控规则或服务".into(),
        };
    }

    let is_platform = conf && timer != "active";
    let source = if is_platform { "platform" } else { "external" };
    let source_label = if is_platform {
        "平台托管"
    } else {
        "已有部署（外部/PVE-shell，下发后由平台接管）"
    };
    let svc_label = if svc == "active" {
        "服务运行中"
    } else if en == "enabled" {
        "服务已启用"
    } else {
        "无独立服务"
    };
    let rules_label = if c4 > 0 || c6 > 0 {
        format!("规则 v4:{} / v6:{}", c4, c6)
    } else if fwd > 0 {
        format!("FORWARD 规则 {} 条", fwd)
    } else {
        "规则未加载".to_string()
    };

    NetguardParsed {
        installed: true,
        source: source.into(),
        service: svc.into(),
        rules_v4: c4,
        rules_v6: c6,
        detail: format!("{} · {} · {}", source_label, svc_label, rules_label),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ArpParsed {
    pub installed: bool,
    pub mode: Option<String>,
    pub source: String,
    pub service: String,
    pub filtered_nics: i64,
    pub detail: String,
}

pub(crate) fn parse_arp_probe(out: &str) -> ArpParsed {
    let kv = parse_kv(out);
    let psvc = kv.get("psvc").copied().unwrap_or("inactive");
    let ssvc = kv.get("ssvc").copied().unwrap_or("inactive");
    let punit = kv.get("punit").copied().unwrap_or("0") == "1";
    let sunit = kv.get("sunit").copied().unwrap_or("0") == "1";
    let pbin = kv.get("pbin").copied().unwrap_or("0") == "1";
    let sbin = kv.get("sbin").copied().unwrap_or("0") == "1";
    let nft_ok = kv.get("nft_ok").copied().unwrap_or("0") == "1";
    let nics: i64 = kv.get("nics").and_then(|s| s.parse().ok()).unwrap_or(0);
    let pdir = kv.get("pdir").copied().unwrap_or("0") == "1";

    let mode = if ssvc == "active" || (sunit && psvc != "active") || (!punit && !pbin && sbin && nft_ok) {
        Some("static")
    } else if psvc == "active" || punit || (pbin && nft_ok) || nft_ok {
        Some("passive")
    } else {
        None
    };

    let Some(mode) = mode else {
        return ArpParsed {
            installed: false,
            mode: None,
            source: "none".into(),
            service: "inactive".into(),
            filtered_nics: 0,
            detail: "未检测到 ARP 降噪服务或 nft 规则表".into(),
        };
    };

    let svc = if mode == "static" { ssvc } else { psvc };
    let source = if pdir { "platform" } else { "external" };
    let mode_label = if mode == "static" { "静态映射" } else { "被动学习" };
    let source_label = if pdir { "平台托管" } else { "已有部署（外部/PVE-shell）" };
    let svc_label = if svc == "active" { "服务运行中" } else { "服务未运行" };
    let nft_label = if nft_ok {
        format!("已过滤 {} 张网卡", nics)
    } else {
        "nft 表未建立".to_string()
    };

    ArpParsed {
        installed: true,
        mode: Some(mode.into()),
        source: source.into(),
        service: svc.into(),
        filtered_nics: nics,
        detail: format!("{} · {} · {} · {}", mode_label, source_label, svc_label, nft_label),
    }
}

/// 探测单台主机的出网管控（vm-netguard）真实部署状态，并同步到 host_components / netguard_scope
pub async fn detect_netguard_host(state: &Arc<AppState>, host_id: i64) -> NetguardDetectResult {
    let host = match crate::db::get_host(&state.db, host_id).await {
        Ok(h) => h,
        Err(e) => {
            return NetguardDetectResult {
                host_id,
                host_name: format!("#{}", host_id),
                ok: false,
                installed: false,
                source: "none".into(),
                service: "unknown".into(),
                rules_v4: 0,
                rules_v6: 0,
                detail: String::new(),
                error: Some(e.to_string()),
            };
        }
    };
    if host.host_key_status.as_deref() != Some("confirmed") {
        return NetguardDetectResult {
            host_id,
            host_name: host.name,
            ok: false,
            installed: false,
            source: "none".into(),
            service: "unknown".into(),
            rules_v4: 0,
            rules_v6: 0,
            detail: String::new(),
            error: Some("SSH 主机指纹未确认".into()),
        };
    }
    let auth = match crate::deploy::SshAuth::from_host(
        host.password_encrypted.as_deref(),
        host.ssh_key_encrypted.as_deref(),
        &state.master_key,
    ) {
        Ok(a) => a,
        Err(e) => {
            return NetguardDetectResult {
                host_id,
                host_name: host.name,
                ok: false,
                installed: false,
                source: "none".into(),
                service: "unknown".into(),
                rules_v4: 0,
                rules_v6: 0,
                detail: String::new(),
                error: Some(e.to_string()),
            };
        }
    };

    let out = match crate::deploy::ssh_exec_kh(
        &host.host,
        host.port as u16,
        &host.username,
        &auth,
        NETGUARD_PROBE_CMD,
        Some(&state.known_hosts_path),
    )
    .await
    {
        Ok(o) => o,
        Err(e) => {
            return NetguardDetectResult {
                host_id,
                host_name: host.name,
                ok: false,
                installed: false,
                source: "none".into(),
                service: "unknown".into(),
                rules_v4: 0,
                rules_v6: 0,
                detail: String::new(),
                error: Some(e.to_string()),
            };
        }
    };

    let parsed = parse_netguard_probe(&out);
    if parsed.installed {
        let _ = sqlx::query(
            "INSERT INTO host_components (host_id, component, status, detail, updated_at) VALUES (?, 'netguard', 'installed', ?, CURRENT_TIMESTAMP) \
             ON CONFLICT(host_id, component) DO UPDATE SET status='installed', detail=excluded.detail, updated_at=CURRENT_TIMESTAMP",
        )
        .bind(host_id)
        .bind(&parsed.detail)
        .execute(&state.db)
        .await;
        // 仅在尚未设置过管控范围时默认纳入，防止后续点「下发」时误卸载已有部署
        let _ = sqlx::query("INSERT OR IGNORE INTO netguard_scope (host_id, enabled, updated_at) VALUES (?, 1, CURRENT_TIMESTAMP)")
            .bind(host_id)
            .execute(&state.db)
            .await;
    } else {
        let _ = sqlx::query("DELETE FROM host_components WHERE host_id=? AND component='netguard'")
            .bind(host_id)
            .execute(&state.db)
            .await;
    }

    NetguardDetectResult {
        host_id,
        host_name: host.name,
        ok: true,
        installed: parsed.installed,
        source: parsed.source,
        service: parsed.service,
        rules_v4: parsed.rules_v4,
        rules_v6: parsed.rules_v6,
        detail: parsed.detail,
        error: None,
    }
}

/// 并发探测全部主机的出网管控真实状态
pub async fn detect_netguard_all(state: &Arc<AppState>) -> anyhow::Result<Vec<NetguardDetectResult>> {
    let hosts = crate::db::list_hosts(&state.db).await?;
    let order: HashMap<i64, usize> = hosts.iter().enumerate().map(|(i, h)| (h.id, i)).collect();
    let mut set = JoinSet::new();
    for h in hosts {
        let st = state.clone();
        set.spawn(async move { detect_netguard_host(&st, h.id).await });
    }
    let mut results = Vec::new();
    while let Some(res) = set.join_next().await {
        if let Ok(r) = res {
            results.push(r);
        }
    }
    results.sort_by_key(|r| order.get(&r.host_id).copied().unwrap_or(usize::MAX));
    Ok(results)
}

/// 探测单台主机的 ARP 降噪（pve-arpfilter / pve-arpfilter-static）真实部署状态，并同步到 arp_mode / host_components
pub async fn detect_arp_host(state: &Arc<AppState>, host_id: i64) -> ArpDetectResult {
    let host = match crate::db::get_host(&state.db, host_id).await {
        Ok(h) => h,
        Err(e) => {
            return ArpDetectResult {
                host_id,
                host_name: format!("#{}", host_id),
                ok: false,
                installed: false,
                mode: None,
                source: "none".into(),
                service: "unknown".into(),
                filtered_nics: 0,
                detail: String::new(),
                error: Some(e.to_string()),
            };
        }
    };
    if host.host_key_status.as_deref() != Some("confirmed") {
        return ArpDetectResult {
            host_id,
            host_name: host.name,
            ok: false,
            installed: false,
            mode: None,
            source: "none".into(),
            service: "unknown".into(),
            filtered_nics: 0,
            detail: String::new(),
            error: Some("SSH 主机指纹未确认".into()),
        };
    }
    let auth = match crate::deploy::SshAuth::from_host(
        host.password_encrypted.as_deref(),
        host.ssh_key_encrypted.as_deref(),
        &state.master_key,
    ) {
        Ok(a) => a,
        Err(e) => {
            return ArpDetectResult {
                host_id,
                host_name: host.name,
                ok: false,
                installed: false,
                mode: None,
                source: "none".into(),
                service: "unknown".into(),
                filtered_nics: 0,
                detail: String::new(),
                error: Some(e.to_string()),
            };
        }
    };

    let out = match crate::deploy::ssh_exec_kh(
        &host.host,
        host.port as u16,
        &host.username,
        &auth,
        ARP_PROBE_CMD,
        Some(&state.known_hosts_path),
    )
    .await
    {
        Ok(o) => o,
        Err(e) => {
            return ArpDetectResult {
                host_id,
                host_name: host.name,
                ok: false,
                installed: false,
                mode: None,
                source: "none".into(),
                service: "unknown".into(),
                filtered_nics: 0,
                detail: String::new(),
                error: Some(e.to_string()),
            };
        }
    };

    let parsed = parse_arp_probe(&out);
    if let Some(ref mode) = parsed.mode {
        let _ = sqlx::query(
            "INSERT INTO arp_mode (host_id, mode, updated_at) VALUES (?, ?, CURRENT_TIMESTAMP) \
             ON CONFLICT(host_id) DO UPDATE SET mode=excluded.mode, updated_at=CURRENT_TIMESTAMP",
        )
        .bind(host_id)
        .bind(mode)
        .execute(&state.db)
        .await;
        let _ = sqlx::query(
            "INSERT INTO host_components (host_id, component, status, detail, updated_at) VALUES (?, 'arpfilter', 'installed', ?, CURRENT_TIMESTAMP) \
             ON CONFLICT(host_id, component) DO UPDATE SET status='installed', detail=excluded.detail, updated_at=CURRENT_TIMESTAMP",
        )
        .bind(host_id)
        .bind(&parsed.detail)
        .execute(&state.db)
        .await;
    } else {
        let _ = sqlx::query("DELETE FROM arp_mode WHERE host_id=?")
            .bind(host_id)
            .execute(&state.db)
            .await;
        let _ = sqlx::query("DELETE FROM host_components WHERE host_id=? AND component='arpfilter'")
            .bind(host_id)
            .execute(&state.db)
            .await;
    }

    ArpDetectResult {
        host_id,
        host_name: host.name,
        ok: true,
        installed: parsed.installed,
        mode: parsed.mode,
        source: parsed.source,
        service: parsed.service,
        filtered_nics: parsed.filtered_nics,
        detail: parsed.detail,
        error: None,
    }
}

/// 并发探测全部主机的 ARP 降噪真实状态
pub async fn detect_arp_all(state: &Arc<AppState>) -> anyhow::Result<Vec<ArpDetectResult>> {
    let hosts = crate::db::list_hosts(&state.db).await?;
    let order: HashMap<i64, usize> = hosts.iter().enumerate().map(|(i, h)| (h.id, i)).collect();
    let mut set = JoinSet::new();
    for h in hosts {
        let st = state.clone();
        set.spawn(async move { detect_arp_host(&st, h.id).await });
    }
    let mut results = Vec::new();
    while let Some(res) = set.join_next().await {
        if let Ok(r) = res {
            results.push(r);
        }
    }
    results.sort_by_key(|r| order.get(&r.host_id).copied().unwrap_or(usize::MAX));
    Ok(results)
}

/// 探测主机能力并写库，同时自动检测节点上是否已有出网管控与 ARP 降噪部署
pub async fn probe_capabilities(state: &Arc<AppState>, host_id: i64) -> anyhow::Result<Capabilities> {
    let host = crate::db::get_host(&state.db, host_id).await?;
    if host.host_key_status.as_deref() != Some("confirmed") {
        return Err(anyhow::anyhow!("主机密钥指纹未确认，拒绝连接"));
    }
    let auth = crate::deploy::SshAuth::from_host(
        host.password_encrypted.as_deref(),
        host.ssh_key_encrypted.as_deref(),
        &state.master_key,
    )?;
    let kh = Some(state.known_hosts_path.as_str());

    let out = crate::deploy::ssh_exec_kh(
        &host.host, host.port as u16, &host.username, &auth,
        "pveversion 2>/dev/null | head -1; uname -m",
        kh,
    ).await?;

    let mut lines = out.lines();
    let version_line = lines.next().unwrap_or("").trim().to_string();
    let arch = lines.next().unwrap_or("unknown").trim().to_string();

    // 形如 "pve-manager/8.2.4/faa83925c9641325 (running kernel: 6.8.4-2-pve)"
    let pve_major = version_line
        .strip_prefix("pve-manager/")
        .and_then(|rest| rest.split('.').next())
        .and_then(|major| major.parse::<u32>().ok());

    let caps = Capabilities {
        pve_major,
        arch,
        supported: matches!(pve_major, Some(7) | Some(8) | Some(9)),
    };

    let pve_version = if version_line.is_empty() { None } else { Some(version_line) };
    sqlx::query("UPDATE hosts SET pve_version=?, capabilities=?, updated_at=CURRENT_TIMESTAMP WHERE id=?")
        .bind(&pve_version)
        .bind(serde_json::to_string(&caps)?)
        .bind(host_id)
        .execute(&state.db)
        .await?;

    // 顺带自动识别节点上已预先安装的出网管控与 ARP 降噪（失败不阻断能力探测）
    let _ = tokio::join!(
        detect_netguard_host(state, host_id),
        detect_arp_host(state, host_id),
    );

    Ok(caps)
}
