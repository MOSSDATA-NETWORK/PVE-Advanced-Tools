//! AI 审批卡与冻结载荷执行引擎
//! - 所有审批载荷在入库时用 master_key 做 HMAC-SHA256 签名，批准执行前强校验，模型无法事后篡改
//! - 写操作遵循「先写严格审计，写失败则阻断执行」
//! - 执行前做前置条件检查（过期校验、主机存在、高危命令二次拦截、QGA 宿主负载熔断）
use hmac::{Hmac, Mac};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::Sha256;
use sqlx::SqlitePool;
use std::sync::{Arc, OnceLock};

use crate::auth::{CurrentUser, Role};
use crate::AppState;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct ApprovalRecord {
    pub id: i64,
    pub session_id: i64,
    pub requester_user_id: i64,
    pub requester_username: String,
    pub approver_user_id: Option<i64>,
    pub approver_username: Option<String>,
    pub kind: String,
    pub title: String,
    pub risk_level: String,
    pub target_host_id: Option<i64>,
    pub target_host_name: Option<String>,
    pub target_vmid: Option<String>,
    pub preview_text: String,
    pub rollback_note: String,
    pub evidence_summary: String,
    pub status: String,
    pub expires_at: String,
    pub decision_note: Option<String>,
    pub job_id: Option<i64>,
    pub rollout_id: Option<i64>,
    pub result_text: Option<String>,
    pub created_at: Option<String>,
    pub decided_at: Option<String>,
    pub executed_at: Option<String>,
}

#[derive(Debug, Clone)]
pub struct CreateApprovalInput {
    pub session_id: i64,
    pub requester_user_id: i64,
    pub requester_username: String,
    pub kind: String,
    pub title: String,
    pub risk_level: String,
    pub target_host_id: Option<i64>,
    pub target_host_name: Option<String>,
    pub target_vmid: Option<String>,
    pub preview_text: String,
    pub rollback_note: String,
    pub evidence_summary: String,
    pub frozen_payload: Value,
    pub ttl_minutes: i64,
}

pub fn sign_approval_payload(
    master_key: &[u8],
    session_id: i64,
    kind: &str,
    frozen_payload_json: &str,
) -> String {
    let mut mac = HmacSha256::new_from_slice(master_key).expect("HMAC accepts any key length");
    mac.update(b"pve-ai-approval-v1|");
    mac.update(session_id.to_string().as_bytes());
    mac.update(b"|");
    mac.update(kind.as_bytes());
    mac.update(b"|");
    mac.update(frozen_payload_json.as_bytes());
    mac.finalize()
        .into_bytes()
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect()
}

pub fn verify_approval_payload(
    master_key: &[u8],
    session_id: i64,
    kind: &str,
    frozen_payload_json: &str,
    sig_hex: &str,
) -> bool {
    let Ok(sig_bytes) = hex_decode(sig_hex) else {
        return false;
    };
    let mut mac = HmacSha256::new_from_slice(master_key).expect("HMAC accepts any key length");
    mac.update(b"pve-ai-approval-v1|");
    mac.update(session_id.to_string().as_bytes());
    mac.update(b"|");
    mac.update(kind.as_bytes());
    mac.update(b"|");
    mac.update(frozen_payload_json.as_bytes());
    mac.verify_slice(&sig_bytes).is_ok()
}

fn hex_decode(hex: &str) -> Result<Vec<u8>, ()> {
    if hex.len() % 2 != 0 {
        return Err(());
    }
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).map_err(|_| ()))
        .collect()
}

/// 宿主机受控命令底线安全校验（在生成审批卡与执行前双重校验）：
/// 放行正常运维命令（systemctl/sysctl/patch/cp/mv/sed/awk/nft/iptables/ip/bridge/qm/pvesh 等），
/// 严格拦截毁盘、删根目录/关键系统目录、远程管道执行、窃密/改密及宿主机直接 qemu-nbd mount 客户盘。
pub fn validate_host_command(cmd: &str) -> anyhow::Result<()> {
    let c = cmd.trim();
    if c.is_empty() {
        return Err(anyhow::anyhow!("命令不能为空"));
    }
    if c.chars().count() > 8000 {
        return Err(anyhow::anyhow!("单次宿主机命令长度不能超过 8000 字符"));
    }
    if c.contains('\0') {
        return Err(anyhow::anyhow!("命令包含非法空字节"));
    }

    if has_dangerous_host_rm(c) {
        return Err(anyhow::anyhow!(
            "底线安全拦截：禁止递归删除根目录或关键系统目录（如 /、/*、/etc、/usr、/var、/boot、/root）"
        ));
    }

    static BLOCK_PATTERNS: OnceLock<Vec<(Regex, &'static str)>> = OnceLock::new();
    let patterns = BLOCK_PATTERNS.get_or_init(|| {
        vec![
            (
                Regex::new(r#"(?i)(?:^|[\s;|&'"\\(`])(?:/[^\s;|&'"()`]*/)?dd\b[^\n;|&]*\bof\s*=\s*['"]?/dev/"#).unwrap(),
                "禁止使用 dd 直接写入 /dev/ 设备",
            ),
            (
                Regex::new(r#"(?i)(?:>>?\s*|tee\s+(?:-[a-zA-Z]+\s+)*|cp\s+(?:-[a-zA-Z]+\s+)*\S+\s+|mv\s+(?:-[a-zA-Z]+\s+)*\S+\s+|install\s+[^\n;|&]*\s+)['"]?/dev/(?:sd|vd|nvme|xvd|hd|loop|mapper|disk/)"#).unwrap(),
                "禁止直接写入或覆盖块设备",
            ),
            (
                Regex::new(r#"(?i)(?:^|[\s;|&'"\\(`])(?:/[^\s;|&'"()`]*/)?(?:mkfs(?:\.[a-z0-9]+)?|mke2fs|mkswap|blkdiscard|wipefs|shred|sfdisk|fdisk|parted|lvremove|vgremove|pvremove)\b"#).unwrap(),
                "禁止执行磁盘格式化、擦除、分区破坏或 LVM 删除命令",
            ),
            (
                Regex::new(r#"(?i)(?:(?:/[^\s;|&'"()`]*/)?(?:curl|wget|fetch))\b[^|\n]*\|\s*(?:(?:/[^\s|]*/)?sudo\s+)?(?:/[^\s|]*/)?(?:sh|bash|dash|zsh|ash|ksh|python\d*|perl|ruby)\b"#).unwrap(),
                "禁止远程下载并直接管道执行脚本（curl|sh / wget|bash）",
            ),
            (
                Regex::new(r#"(?i)/etc/shadow\b|/etc/gshadow\b|authorized_keys\b"#).unwrap(),
                "禁止读写 /etc/shadow、/etc/gshadow 或 SSH authorized_keys",
            ),
            (
                Regex::new(r#"(?i)(?:^|[\n;|&(`]|(?:\$\()|\bsudo\s+|\benv\s+|\bexec\s+)\s*(?:/(?:usr/)?(?:s?bin)/)?(?:passwd|chpasswd|userdel|usermod)\b"#).unwrap(),
                "禁止修改系统用户密码或账号（passwd/chpasswd/userdel/usermod）",
            ),
        ]
    });

    for (re, reason) in patterns {
        if re.is_match(c) {
            return Err(anyhow::anyhow!("底线安全拦截：{}", reason));
        }
    }

    static RE_QEMU_NBD: OnceLock<Regex> = OnceLock::new();
    static RE_MOUNT_CMD: OnceLock<Regex> = OnceLock::new();
    static RE_MOUNT_NBD: OnceLock<Regex> = OnceLock::new();
    let re_qemu_nbd = RE_QEMU_NBD.get_or_init(|| Regex::new(r"(?i)\bqemu-nbd\b").unwrap());
    let re_mount_cmd = RE_MOUNT_CMD.get_or_init(|| Regex::new(r"(?i)(?:^|[\s;|&(`])(?:/[^\s;|&()]*/)?mount\b").unwrap());
    let re_mount_nbd = RE_MOUNT_NBD.get_or_init(|| Regex::new(r"(?i)(?:^|[\s;|&(`])(?:/[^\s;|&()]*/)?mount\b[^\n;|&]*/dev/nbd").unwrap());
    if (re_qemu_nbd.is_match(c) && re_mount_cmd.is_match(c)) || re_mount_nbd.is_match(c) {
        return Err(anyhow::anyhow!(
            "底线安全拦截：严禁在宿主机通过 qemu-nbd 或 /dev/nbd 直接 mount 客户机磁盘（请使用 vm_disk_scan / vm_disk_forensics 或救援 ISO）"
        ));
    }

    Ok(())
}

fn normalize_abs_path_for_rm(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_matches(|c| c == '\'' || c == '"');
    if !trimmed.starts_with('/') {
        return None;
    }
    let mut stack: Vec<&str> = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." || seg == "*" {
            continue;
        }
        if seg == ".." {
            stack.pop();
        } else {
            stack.push(seg);
        }
    }
    if stack.is_empty() {
        Some("/".to_string())
    } else {
        Some(format!("/{}", stack.join("/")))
    }
}

fn has_dangerous_host_rm(cmd: &str) -> bool {
    static RE_RM_SEG: OnceLock<Regex> = OnceLock::new();
    let re = RE_RM_SEG.get_or_init(|| {
        Regex::new(r#"(?i)(?:^|[\s;|&'"\\(`])(?:/[^\s;|&'"()`]*/)?rm['"]?(\s+[^\n;|&;()`]+)"#).unwrap()
    });
    for cap in re.captures_iter(cmd) {
        let args_str = cap.get(1).map(|m| m.as_str()).unwrap_or("");
        let mut recursive = false;
        let mut after_double_dash = false;
        let mut targets: Vec<&str> = Vec::new();
        for tok in args_str.split_whitespace() {
            let clean = tok.trim_matches(|c| c == '\'' || c == '"');
            if !after_double_dash && clean == "--" {
                after_double_dash = true;
                continue;
            }
            if !after_double_dash && clean.starts_with('-') && clean.len() > 1 {
                if clean.eq_ignore_ascii_case("--recursive")
                    || (!clean.starts_with("--") && clean[1..].chars().any(|ch| ch == 'r' || ch == 'R'))
                {
                    recursive = true;
                }
                continue;
            }
            targets.push(clean);
        }
        if !recursive {
            continue;
        }
        for target in targets {
            if let Some(norm) = normalize_abs_path_for_rm(target) {
                let norm_lower = norm.to_ascii_lowercase();
                if matches!(
                    norm_lower.as_str(),
                    "/" | "/etc" | "/usr" | "/var" | "/boot" | "/root" | "/bin" | "/sbin"
                        | "/lib" | "/lib64" | "/proc" | "/sys" | "/dev" | "/home" | "/opt"
                        | "/etc/pve" | "/etc/systemd" | "/var/lib" | "/var/log"
                ) {
                    return true;
                }
            }
        }
    }
    false
}

/// 宿主机受控文件写入校验（路径合法性、禁止敏感目录/文件、体积上限 256 KiB、八进制权限）
pub fn validate_host_file_write(path: &str, content: &str, mode: &str) -> anyhow::Result<()> {
    if path.is_empty() || !path.starts_with('/') {
        return Err(anyhow::anyhow!("目标路径必须是以 / 开头的绝对路径"));
    }
    if path.contains('\0') || path.contains('\r') || path.contains('\n') {
        return Err(anyhow::anyhow!("目标路径包含非法控制字符"));
    }
    if path.ends_with('/') {
        return Err(anyhow::anyhow!("目标路径必须是具体文件路径，不能以 / 结尾"));
    }
    if path.split('/').any(|seg| seg == ".." || seg == ".") {
        return Err(anyhow::anyhow!("目标路径不允许包含 . 或 .. 路径穿越段"));
    }
    let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    if segs.is_empty() {
        return Err(anyhow::anyhow!("目标文件路径不能是根目录"));
    }
    let first = segs[0].to_ascii_lowercase();
    if matches!(first.as_str(), "dev" | "proc" | "sys" | "boot") {
        return Err(anyhow::anyhow!(
            "安全限制：禁止直接写入系统敏感目录 /{}",
            first
        ));
    }
    let norm = format!("/{}", segs.join("/"));
    let norm_lower = norm.to_ascii_lowercase();
    if matches!(
        norm_lower.as_str(),
        "/etc/shadow" | "/etc/gshadow" | "/etc/passwd"
    ) || segs.iter().any(|s| s.eq_ignore_ascii_case("authorized_keys"))
        || norm_lower.contains("authorized_keys")
    {
        return Err(anyhow::anyhow!(
            "安全限制：禁止写入系统账号密码文件或 SSH authorized_keys（{}）",
            norm
        ));
    }
    if content.len() > 256 * 1024 {
        return Err(anyhow::anyhow!(
            "文件内容大小（{} 字节）超过 256 KiB 上限",
            content.len()
        ));
    }
    let m = mode.trim();
    if !(3..=4).contains(&m.len()) || !m.chars().all(|c| ('0'..='7').contains(&c)) {
        return Err(anyhow::anyhow!(
            "文件权限 mode 格式无效（仅允许 3~4 位八进制数字，如 0644、0755）"
        ));
    }
    Ok(())
}

/// 构造宿主机原子文件写入脚本（POSIX sh 兼容，从 stdin 读取目标内容）
pub(crate) fn build_atomic_file_write_script(path: &str, mode: &str, backup: bool) -> String {
    let backup_flag = if backup { 1 } else { 0 };
    format!(
        "set -eu\n\
         TARGET={target}\n\
         DIR=$(dirname \"$TARGET\")\n\
         BASE=$(basename \"$TARGET\")\n\
         mkdir -p \"$DIR\"\n\
         TMP=$(mktemp \"$DIR/.${{BASE}}.pveai.XXXXXX\" 2>/dev/null || mktemp \"$DIR/${{BASE}}.pveai.XXXXXX\")\n\
         trap 'rm -f \"$TMP\"' EXIT\n\
         cat > \"$TMP\"\n\
         chmod {mode} \"$TMP\"\n\
         BACKUP_PATH=\"\"\n\
         if [ {backup_flag} -eq 1 ] && [ -e \"$TARGET\" ]; then\n\
           TS=$(date +%Y%m%d-%H%M%S)\n\
           BACKUP_PATH=\"${{TARGET}}.bak.${{TS}}\"\n\
           cp -a \"$TARGET\" \"$BACKUP_PATH\"\n\
         fi\n\
         mv -f \"$TMP\" \"$TARGET\"\n\
         trap - EXIT\n\
         SHA=$( (sha256sum \"$TARGET\" 2>/dev/null || shasum -a 256 \"$TARGET\") | awk '{{print $1}}')\n\
         BYTES=$(wc -c < \"$TARGET\" | tr -d ' ')\n\
         printf 'path=%s\\nbytes=%s\\nmode={mode}\\nsha256=%s\\nbackup=%s\\n' \"$TARGET\" \"$BYTES\" \"$SHA\" \"${{BACKUP_PATH:-none}}\"\n",
        target = crate::deploy::shell_single_quote(path),
        mode = mode.trim(),
        backup_flag = backup_flag,
    )
}

async fn sanitize_host_exec_output(state: &Arc<AppState>, raw: &str, max_chars: usize) -> String {
    let vault = crate::ai::redact::SecretVault::load_from_db(&state.db, &state.master_key).await;
    let mut dummy_ip = crate::ai::redact::IpMapper::default();
    let safe = crate::ai::redact::sanitize_for_llm(
        raw,
        &vault,
        &mut dummy_ip,
        crate::ai::redact::IpMode::Preserve,
        false,
    )
    .map(|r| r.into_inner())
    .unwrap_or_else(|_| "[输出含敏感信息已拦截]".to_string());
    let total_chars = safe.chars().count();
    if total_chars > max_chars {
        let head: String = safe.chars().take(max_chars).collect();
        format!("{}\n...[输出已截断，共 {} 字符，最多展示 {} 字符]", head, total_chars, max_chars)
    } else {
        safe
    }
}

/// QGA 客户机修复命令硬拦截清单（在生成审批卡和执行前双重校验，直接拒绝高危破坏/改密/下载执行）
pub fn validate_qga_fix_command(cmd: &str) -> anyhow::Result<()> {
    let c = cmd.trim();
    if c.is_empty() {
        return Err(anyhow::anyhow!("命令不能为空"));
    }
    if c.len() > 1200 {
        return Err(anyhow::anyhow!("单条客户机命令长度不能超过 1200 字符"));
    }
    if c.contains('\0') {
        return Err(anyhow::anyhow!("命令包含非法空字节"));
    }

    static BLOCK_PATTERNS: OnceLock<Vec<(Regex, &'static str)>> = OnceLock::new();
    let patterns = BLOCK_PATTERNS.get_or_init(|| {
        vec![
            (Regex::new(r#"(?i)(?:^|[\s;|&'"\\])(?:/[^\s;|&'"]*/)?rm['"]?(?:\s+[^\n;|&]*?)?\s+(?:-[a-z]*r|--recursive\b)"#).unwrap(), "安全限制：禁止在 QGA 中执行递归 rm -r（清理日志请用 journalctl --vacuum 或 truncate）"),
            (Regex::new(r#"(?i)(?:^|[\s;|&'"])(?:/[^\s;|&'"]*/)?dd\s+"#).unwrap(), "禁止执行 dd 底层块写入"),
            (Regex::new(r#"(?i)(?:^|[\s;|&'"])(?:/[^\s;|&'"]*/)?(?:mkfs(?:\.[a-z0-9]+)?|mke2fs|mkswap|blkdiscard)\b"#).unwrap(), "禁止执行磁盘格式化或底层块丢弃命令"),
            (Regex::new(r#"(?i)(?:^|[\s;|&'"])(?:/[^\s;|&'"]*/)?(?:wipefs|shred|sfdisk|fdisk|parted|lvremove|vgremove|pvremove)\b"#).unwrap(), "禁止破坏性磁盘分区/LVM 删除命令"),
            (Regex::new(r#"(?i)(?:(?:/[^\s;|&'"]*/)?(?:curl|wget|fetch))\b[^|\n]*\|\s*(?:(?:/[^\s|]*/)?sudo\s+)?(?:/[^\s|]*/)?(?:sh|bash|dash|zsh|ash|ksh|python\d*|perl|ruby)\b"#).unwrap(), "禁止管道下载并直接执行远程脚本"),
            (Regex::new(r#"(?i)(?:^|[\s;|&'"])(?:/[^\s;|&'"]*/)?(?:passwd|chpasswd|userdel|usermod|adduser|useradd)\b"#).unwrap(), "禁止通过 AI 修改密码或增删用户（重置密码请走 PVE/面板自身流程）"),
            (Regex::new(r"(?i)(?:>|tee\s+(?:-a\s+)?|cp\s+\S+\s+)/dev/(?:sd|vd|nvme|xvd|hd|loop|mapper|disk/)").unwrap(), "禁止直接写入或覆盖块设备"),
            (Regex::new(r"(?i)/etc/shadow|/etc/gshadow|authorized_keys").unwrap(), "禁止读写系统密码哈希或 SSH authorized_keys"),
        ]
    });

    for (re, reason) in patterns {
        if re.is_match(c) {
            return Err(anyhow::anyhow!("高危命令已被安全策略拦截（提示性防护，最终安全边界由人工审批把关）：{}", reason));
        }
    }
    Ok(())
}

/// 构造客户机侧单次执行脚本：先探测 timeout 实现（GNU / BusyBox / none），
/// 严格只调用用户命令一次，完整保留真实退出码（不被 head 管道吞掉）并限制输出 64 KiB。
pub fn build_qga_single_exec_script(command: &str, timeout_secs: u64) -> String {
    let tmo = timeout_secs.clamp(5, 60);
    let quoted_cmd = crate::deploy::shell_single_quote(command);
    format!(
        "TMO_MODE=none; \
         if command -v timeout >/dev/null 2>&1; then \
           if timeout -k 1 1 true >/dev/null 2>&1; then TMO_MODE=gnu; \
           elif timeout -t 1 true >/dev/null 2>&1; then TMO_MODE=busybox; fi; \
         fi; \
         TMPF=$(mktemp /dev/shm/.pve_ai_qga_XXXXXX 2>/dev/null || mktemp /tmp/.pve_ai_qga_XXXXXX 2>/dev/null || echo ''); \
         if [ -n \"$TMPF\" ]; then \
           case \"$TMO_MODE\" in \
             gnu) timeout -k 5 {tmo} sh -c {c} >\"$TMPF\" 2>&1; RC=$? ;; \
             busybox) timeout -t {tmo} sh -c {c} >\"$TMPF\" 2>&1; RC=$? ;; \
             *) sh -c {c} >\"$TMPF\" 2>&1; RC=$? ;; \
           esac; \
           head -c 65536 \"$TMPF\" 2>/dev/null || true; \
           rm -f \"$TMPF\" 2>/dev/null || true; \
           exit \"$RC\"; \
         else \
           case \"$TMO_MODE\" in \
             gnu) timeout -k 5 {tmo} sh -c {c} 2>&1 ;; \
             busybox) timeout -t {tmo} sh -c {c} 2>&1 ;; \
             *) sh -c {c} 2>&1 ;; \
           esac; \
         fi",
        tmo = tmo,
        c = quoted_cmd,
    )
}

/// 从真实 `qm config <vmid>` 输出解析当前 boot 行与非 CDROM/CloudInit 磁盘设备列表
pub fn parse_qm_config_boot_and_disks(raw_config: &str) -> (Option<String>, Vec<String>) {
    let mut boot_val: Option<String> = None;
    let mut disks: Vec<String> = Vec::new();
    for line in raw_config.lines() {
        let trimmed = line.trim();
        let Some((k, v)) = trimmed.split_once(':') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        if key == "boot" && !val.is_empty() {
            boot_val = Some(val.to_string());
        } else if (key.starts_with("scsi") || key.starts_with("virtio") || key.starts_with("sata") || key.starts_with("ide"))
            && key.chars().last().map(|c| c.is_ascii_digit()).unwrap_or(false)
            && !val.contains("media=cdrom")
            && !val.contains("cloudinit")
            && key != "ide3"
        {
            disks.push(key.to_string());
        }
    }
    (boot_val, disks)
}

/// 从真实 `qm config <vmid>` 输出读取指定槽位（如 `ide3`）的当前原始值
pub fn parse_qm_config_slot(raw_config: &str, slot: &str) -> Option<String> {
    for line in raw_config.lines() {
        let trimmed = line.trim();
        if let Some((k, v)) = trimmed.split_once(':') {
            if k.trim() == slot {
                let val = v.trim();
                if !val.is_empty() {
                    return Some(val.to_string());
                }
            }
        }
    }
    None
}

fn is_legacy_pve_boot_str(s: &str) -> bool {
    let t = s.trim();
    !t.is_empty() && t.len() <= 4 && t.chars().all(|c| matches!(c, 'a' | 'c' | 'd' | 'n'))
}

/// 校验 ISO 存储路径（仅允许标准 PVE ISO 引用，如 local:iso/systemrescue.iso）
pub fn validate_iso_volume(iso: &str) -> anyhow::Result<()> {
    static RE_ISO: OnceLock<Regex> = OnceLock::new();
    let re = RE_ISO.get_or_init(|| {
        Regex::new(r"^[A-Za-z0-9_-]{1,32}:iso/[A-Za-z0-9._-]{1,128}\.iso$").unwrap()
    });
    if !re.is_match(iso.trim()) {
        return Err(anyhow::anyhow!(
            "ISO 卷路径格式无效（需形如 local:iso/rescue.iso，不含特殊字符）"
        ));
    }
    Ok(())
}

/// 创建待审批卡片（载荷冻结 + HMAC 签名 + 审计记录）
pub async fn create_approval(state: &Arc<AppState>, input: CreateApprovalInput) -> anyhow::Result<ApprovalRecord> {
    let frozen_json = serde_json::to_string(&input.frozen_payload)?;
    let sig = sign_approval_payload(&state.master_key, input.session_id, &input.kind, &frozen_json);
    let ttl = input.ttl_minutes.clamp(5, 60);

    let audit_detail = format!(
        "session={} kind={} host={:?} vmid={:?} title={}",
        input.session_id, input.kind, input.target_host_name, input.target_vmid, input.title
    );
    crate::audit::log_strict(
        &state.db,
        &input.requester_username,
        "ai.approval_create",
        Some("ai_session"),
        Some(input.session_id),
        Some(&audit_detail),
        None,
    )
    .await?;

    let id = sqlx::query(
        "INSERT INTO ai_approvals ( \
            session_id, requester_user_id, requester_username, kind, title, risk_level, \
            target_host_id, target_host_name, target_vmid, preview_text, rollback_note, \
            evidence_summary, frozen_payload_json, payload_hmac, status, expires_at \
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', datetime('now', ?))"
    )
    .bind(input.session_id)
    .bind(input.requester_user_id)
    .bind(&input.requester_username)
    .bind(&input.kind)
    .bind(&input.title)
    .bind(&input.risk_level)
    .bind(input.target_host_id)
    .bind(&input.target_host_name)
    .bind(&input.target_vmid)
    .bind(&input.preview_text)
    .bind(&input.rollback_note)
    .bind(&input.evidence_summary)
    .bind(&frozen_json)
    .bind(&sig)
    .bind(format!("+{} minutes", ttl))
    .execute(&state.db)
    .await?
    .last_insert_rowid();

    let _ = sqlx::query(
        "UPDATE ai_sessions SET status = 'waiting_approval', updated_at = CURRENT_TIMESTAMP WHERE id = ?"
    )
    .bind(input.session_id)
    .execute(&state.db)
    .await;

    get_approval(&state.db, id).await
}

/// 创建审批卡；当会话处于「无需审批」(auto) 且全局策略允许时，仍先落库+HMAC签名+强审计，随后自动放行并执行。
/// 返回 `(ApprovalRecord, auto_executed)`：
/// - `auto_executed == false`: 等待用户在对话内点击「批准执行 / 拒绝」；
/// - `auto_executed == true`: 已自动审计执行（成功或失败均已写回 `record.status` 与 `record.result_text`）。
pub async fn create_and_maybe_auto_execute(
    state: &Arc<AppState>,
    user: &CurrentUser,
    input: CreateApprovalInput,
    approval_mode: &str,
) -> anyhow::Result<(ApprovalRecord, bool)> {
    let settings = crate::ai::load_settings(&state.db).await;
    let can_auto = approval_mode == "auto"
        && settings.allow_auto_approve
        && (user.role != Role::Operator || settings.operator_can_approve);

    let session_id = input.session_id;
    let kind = input.kind.clone();
    let title = input.title.clone();
    let mut payload = input.frozen_payload.clone();
    if can_auto && kind == "fleet.rollout" {
        if let Some(obj) = payload.as_object_mut() {
            obj.insert("_auto_continue".into(), json!(true));
        }
    }
    let mut final_input = input;
    final_input.frozen_payload = payload.clone();

    let rec = create_approval(state, final_input).await?;
    if !can_auto {
        return Ok((rec, false));
    }

    // 强审计记录自动放行
    let audit_detail = format!(
        "approval_id={} session={} kind={} title={} mode=auto_approve",
        rec.id, session_id, kind, title
    );
    crate::audit::log_strict(
        &state.db,
        &user.username,
        "ai.approval_auto_approve",
        Some("ai_approval"),
        Some(rec.id),
        Some(&audit_detail),
        None,
    )
    .await?;

    let claimed = sqlx::query(
        "UPDATE ai_approvals SET status = 'approved', approver_user_id = ?, approver_username = ?, \
         decision_note = '会话处于「无需审批」模式，已自动审计放行', decided_at = CURRENT_TIMESTAMP \
         WHERE id = ? AND status = 'pending'"
    )
    .bind(user.id)
    .bind(&user.username)
    .bind(rec.id)
    .execute(&state.db)
    .await?;

    if claimed.rows_affected() == 0 {
        return Ok((get_approval(&state.db, rec.id).await?, false));
    }

    // 在当前回合同步执行动作（保证脱敏、高危拦截、漂移检测与探针全部生效），将结果直接反馈给 AI 与对话卡片
    let exec_res = execute_frozen_action(state, user, session_id, rec.id, &kind, &payload).await;
    match exec_res {
        Ok((job_id, rollout_id, result_text)) => {
            let _ = sqlx::query(
                "UPDATE ai_approvals SET status = 'executed', job_id = ?, rollout_id = ?, result_text = ?, executed_at = CURRENT_TIMESTAMP WHERE id = ?"
            )
            .bind(job_id)
            .bind(rollout_id)
            .bind(&result_text)
            .bind(rec.id)
            .execute(&state.db)
            .await;

            append_session_system_event(
                &state.db,
                session_id,
                &format!("⚡ [无需审批自动放行] #{}「{}」：{}", rec.id, title, result_text),
                json!({"approval_id": rec.id, "status": "executed", "auto_approved": true, "job_id": job_id, "rollout_id": rollout_id}),
            )
            .await;
        }
        Err(e) => {
            let vault = crate::ai::redact::SecretVault::load_from_db(&state.db, &state.master_key).await;
            let err_str = crate::ai::redact::sanitize_error_text(&e.to_string(), &vault, &[]);
            let _ = sqlx::query(
                "UPDATE ai_approvals SET status = 'failed', result_text = ?, executed_at = CURRENT_TIMESTAMP WHERE id = ?"
            )
            .bind(&err_str)
            .bind(rec.id)
            .execute(&state.db)
            .await;

            append_session_system_event(
                &state.db,
                session_id,
                &format!("⚡ [无需审批自动放行] #{}「{}」执行失败：{}", rec.id, title, err_str),
                json!({"approval_id": rec.id, "status": "failed", "auto_approved": true}),
            )
            .await;
        }
    }

    // 恢复会话运行态（create_approval 曾将状态置为 waiting_approval）
    let _ = sqlx::query(
        "UPDATE ai_sessions SET status = 'running', updated_at = CURRENT_TIMESTAMP WHERE id = ? AND status = 'waiting_approval'"
    )
    .bind(session_id)
    .execute(&state.db)
    .await;

    Ok((get_approval(&state.db, rec.id).await?, true))
}

pub async fn get_approval(pool: &SqlitePool, id: i64) -> anyhow::Result<ApprovalRecord> {
    let rec = sqlx::query_as::<_, ApprovalRecord>(
        "SELECT id, session_id, requester_user_id, requester_username, approver_user_id, approver_username, \
         kind, title, risk_level, target_host_id, target_host_name, target_vmid, \
         preview_text, rollback_note, evidence_summary, status, expires_at, decision_note, \
         job_id, rollout_id, result_text, created_at, decided_at, executed_at \
         FROM ai_approvals WHERE id = ?"
    )
    .bind(id)
    .fetch_one(pool)
    .await?;
    Ok(rec)
}

pub async fn list_approvals(
    pool: &SqlitePool,
    user: &CurrentUser,
    session_id: Option<i64>,
    status: Option<&str>,
) -> anyhow::Result<Vec<ApprovalRecord>> {
    // 先将过期的 pending 标为 expired
    let _ = sqlx::query(
        "UPDATE ai_approvals SET status = 'expired' WHERE status = 'pending' AND expires_at <= datetime('now')"
    )
    .execute(pool)
    .await;

    let mut sql = String::from("SELECT id FROM ai_approvals WHERE 1=1");
    if user.role == Role::Operator {
        // 运维员查看自己会话的审批卡
        sql.push_str(&format!(" AND requester_user_id = {}", user.id));
    }
    if let Some(sid) = session_id {
        sql.push_str(&format!(" AND session_id = {}", sid));
    }
    if let Some(st) = status {
        if matches!(st, "pending" | "approved" | "rejected" | "expired" | "executed" | "failed") {
            sql.push_str(&format!(" AND status = '{}'", st));
        }
    }
    sql.push_str(" ORDER BY id DESC LIMIT 100");

    let ids: Vec<i64> = sqlx::query_scalar(&sql).fetch_all(pool).await?;
    let mut out = Vec::with_capacity(ids.len());
    for id in ids {
        out.push(get_approval(pool, id).await?);
    }
    Ok(out)
}

/// 审批决策（批准或拒绝）并按冻结签名载荷执行
pub async fn decide_approval(
    state: &Arc<AppState>,
    user: &CurrentUser,
    approval_id: i64,
    approve: bool,
    decision_note: Option<String>,
) -> anyhow::Result<ApprovalRecord> {
    let settings = crate::ai::load_settings(&state.db).await;
    if user.role == Role::Operator && !settings.operator_can_approve {
        return Err(anyhow::anyhow!("当前全局策略仅允许管理员及以上角色审批执行"));
    }

    let raw: (i64, i64, String, String, String, String, String, i64) = sqlx::query_as(
        "SELECT session_id, requester_user_id, kind, title, frozen_payload_json, payload_hmac, status, \
         (CASE WHEN expires_at <= datetime('now') THEN 1 ELSE 0 END) AS is_expired \
         FROM ai_approvals WHERE id = ?"
    )
    .bind(approval_id)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| anyhow::anyhow!("审批记录不存在"))?;

    let (session_id, requester_user_id, kind, title, frozen_json, sig, status, is_expired) = raw;

    // 运维员只能审批自己发起的申请（避免越权批其他人的会话）；管理员及以上可批任意待办
    if user.role == Role::Operator && requester_user_id != user.id {
        return Err(anyhow::anyhow!("运维员仅能审批自己发起的申请"));
    }
    if status != "pending" {
        return Err(anyhow::anyhow!("该审批状态已为「{}」，无法重复操作", status));
    }
    if is_expired != 0 {
        let _ = sqlx::query("UPDATE ai_approvals SET status = 'expired' WHERE id = ?")
            .bind(approval_id)
            .execute(&state.db)
            .await;
        return Err(anyhow::anyhow!("审批已超过有效期，请让 AI 重新核查后发起新提议"));
    }

    if !verify_approval_payload(&state.master_key, session_id, &kind, &frozen_json, &sig) {
        return Err(anyhow::anyhow!("安全校验失败：审批载荷 HMAC 签名不匹配，已拒绝执行"));
    }

    // 严格先写审计（写入失败则直接阻断执行；自由文本备注必经脱敏网关防止明文凭据落审计日志）
    let action_name = if approve { "ai.approval_approve" } else { "ai.approval_reject" };
    let safe_note_for_audit = if let Some(raw_note) = decision_note.as_deref().filter(|s| !s.trim().is_empty()) {
        let vault = crate::ai::redact::SecretVault::load_from_db(&state.db, &state.master_key).await;
        let cleaned = crate::ai::redact::sanitize_error_text(raw_note, &vault, &[]);
        cleaned.chars().take(120).collect::<String>()
    } else {
        String::new()
    };
    let audit_detail = format!(
        "approval_id={} session={} kind={} title={} note={}",
        approval_id,
        session_id,
        kind,
        title,
        safe_note_for_audit
    );
    crate::audit::log_strict(
        &state.db,
        &user.username,
        action_name,
        Some("ai_approval"),
        Some(approval_id),
        Some(&audit_detail),
        None,
    )
    .await?;

    if !approve {
        let rej = sqlx::query(
            "UPDATE ai_approvals SET status = 'rejected', approver_user_id = ?, approver_username = ?, \
             decision_note = ?, decided_at = CURRENT_TIMESTAMP WHERE id = ? AND status = 'pending'"
        )
        .bind(user.id)
        .bind(&user.username)
        .bind(&decision_note)
        .bind(approval_id)
        .execute(&state.db)
        .await?;
        if rej.rows_affected() == 0 {
            return Err(anyhow::anyhow!("该审批已被其他人处理"));
        }

        append_session_system_event(
            &state.db,
            session_id,
            &format!(
                "审批 #{}「{}」已被 {} 拒绝{}",
                approval_id,
                title,
                user.username,
                decision_note
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .map(|s| format!("（原因：{}）", s))
                    .unwrap_or_default()
            ),
            json!({"approval_id": approval_id, "status": "rejected"}),
        )
        .await;

        let _ = sqlx::query("UPDATE ai_sessions SET status = 'idle', updated_at = CURRENT_TIMESTAMP WHERE id = ? AND status = 'waiting_approval'")
            .bind(session_id)
            .execute(&state.db)
            .await;
        return get_approval(&state.db, approval_id).await;
    }

    // 原子抢占 pending -> approved（同时复核 expires_at，防并发双击与过期竞态）
    let claimed = sqlx::query(
        "UPDATE ai_approvals SET status = 'approved', approver_user_id = ?, approver_username = ?, \
         decision_note = ?, decided_at = CURRENT_TIMESTAMP WHERE id = ? AND status = 'pending' AND expires_at > datetime('now')"
    )
    .bind(user.id)
    .bind(&user.username)
    .bind(&decision_note)
    .bind(approval_id)
    .execute(&state.db)
    .await?;
    if claimed.rows_affected() == 0 {
        return Err(anyhow::anyhow!("该审批已被其他人处理或已过期"));
    }

    let payload: Value = serde_json::from_str(&frozen_json)?;
    // 真正异步在后台 tokio::spawn 执行：HTTP 立即返回 approved 状态（避免 40s+ QGA/SSH 导致反代超时），前端轮询获取最终结果
    let st_bg = state.clone();
    let user_bg = user.clone();
    let kind_bg = kind.clone();
    let title_bg = title.clone();
    tokio::spawn(async move {
        let exec_res = execute_frozen_action(&st_bg, &user_bg, session_id, approval_id, &kind_bg, &payload).await;
        match exec_res {
            Ok((job_id, rollout_id, result_text)) => {
                let _ = sqlx::query(
                    "UPDATE ai_approvals SET status = 'executed', job_id = ?, rollout_id = ?, result_text = ?, executed_at = CURRENT_TIMESTAMP WHERE id = ?"
                )
                .bind(job_id)
                .bind(rollout_id)
                .bind(&result_text)
                .bind(approval_id)
                .execute(&st_bg.db)
                .await;

                append_session_system_event(
                    &st_bg.db,
                    session_id,
                    &format!("审批 #{}「{}」已由 {} 批准执行：{}", approval_id, title_bg, user_bg.username, result_text),
                    json!({"approval_id": approval_id, "status": "executed", "job_id": job_id, "rollout_id": rollout_id}),
                )
                .await;
            }
            Err(e) => {
                let vault = crate::ai::redact::SecretVault::load_from_db(&st_bg.db, &st_bg.master_key).await;
                let err_str = crate::ai::redact::sanitize_error_text(&e.to_string(), &vault, &[]);
                let _ = sqlx::query(
                    "UPDATE ai_approvals SET status = 'failed', result_text = ?, executed_at = CURRENT_TIMESTAMP WHERE id = ?"
                )
                .bind(&err_str)
                .bind(approval_id)
                .execute(&st_bg.db)
                .await;

                append_session_system_event(
                    &st_bg.db,
                    session_id,
                    &format!("审批 #{}「{}」执行失败：{}", approval_id, title_bg, err_str),
                    json!({"approval_id": approval_id, "status": "failed"}),
                )
                .await;
            }
        }

        let _ = sqlx::query("UPDATE ai_sessions SET status = 'idle', updated_at = CURRENT_TIMESTAMP WHERE id = ? AND status = 'waiting_approval'")
            .bind(session_id)
            .execute(&st_bg.db)
            .await;
    });

    get_approval(&state.db, approval_id).await
}

/// 按冻结载荷执行对应已审核动作，返回 (Option<job_id>, Option<rollout_id>, result_summary)
async fn execute_frozen_action(
    state: &Arc<AppState>,
    user: &CurrentUser,
    session_id: i64,
    approval_id: i64,
    kind: &str,
    payload: &Value,
) -> anyhow::Result<(Option<i64>, Option<i64>, String)> {
    match kind {
        "session.tenant_auth" => {
            let host_id = payload["host_id"].as_i64().ok_or_else(|| anyhow::anyhow!("缺少 host_id"))?;
            let vmid = payload["vmid"].as_str().ok_or_else(|| anyhow::anyhow!("缺少 vmid"))?;
            crate::deploy::validate_vmid(vmid)?;
            let ticket = payload["ticket"].as_str().unwrap_or("未填工单");
            let expires_at = (chrono::Utc::now() + chrono::Duration::minutes(30))
                .format("%Y-%m-%d %H:%M:%S")
                .to_string();
            let auth_obj = json!({
                "host_id": host_id,
                "vmid": vmid,
                "ticket": ticket,
                "authorized_by": user.username,
                "expires_at": expires_at,
            });
            sqlx::query("UPDATE ai_sessions SET qga_auth_json = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?")
                .bind(auth_obj.to_string())
                .bind(session_id)
                .execute(&state.db)
                .await?;
            Ok((
                None,
                None,
                format!("已开通主机 #{} VM {} 的 QGA/截屏限时授权（工单：{}，30 分钟有效）", host_id, vmid, ticket),
            ))
        }

        "host.action" => {
            let host_id = payload["host_id"].as_i64().ok_or_else(|| anyhow::anyhow!("缺少 host_id"))?;
            let action = payload["action"].as_str().ok_or_else(|| anyhow::anyhow!("缺少 action"))?;
            let spec = build_host_job_spec(state, host_id, action, payload).await?;
            let job_id = crate::jobs::create_and_enqueue(state, host_id, spec, &user.username).await?;
            Ok((
                Some(job_id),
                None,
                format!("已通过任务框架入队执行（任务 #{}，可在「任务」页实时查看进度与回滚信息）", job_id),
            ))
        }

        "fleet.rollout" => {
            let rollout_id = crate::ai::rollout::create_and_start_canary(
                state,
                session_id,
                approval_id,
                payload,
                &user.username,
            )
            .await?;
            Ok((
                None,
                Some(rollout_id),
                format!("已创建多机金丝雀灰度计划 #{}，正在先执行第 1 台金丝雀节点并等待探针校验", rollout_id),
            ))
        }

        "fleet.rollout_continue" => {
            let rollout_id = payload["rollout_id"].as_i64().ok_or_else(|| anyhow::anyhow!("缺少 rollout_id"))?;
            crate::ai::rollout::continue_remaining_waves(state, rollout_id, &user.username).await?;
            Ok((
                None,
                Some(rollout_id),
                format!("金丝雀灰度 #{} 已获批准，正在低并发滚动执行剩余节点（遇错自动熔断暂停）", rollout_id),
            ))
        }

        "vm.lifecycle" => {
            let host_id = payload["host_id"].as_i64().ok_or_else(|| anyhow::anyhow!("缺少 host_id"))?;
            let vmid = payload["vmid"].as_str().ok_or_else(|| anyhow::anyhow!("缺少 vmid"))?;
            let op = payload["op"].as_str().ok_or_else(|| anyhow::anyhow!("缺少 op"))?;
            crate::deploy::validate_vmid(vmid)?;
            if !matches!(op, "start" | "shutdown" | "stop" | "reboot" | "reset") {
                return Err(anyhow::anyhow!("不支持的 VM 操作: {}", op));
            }
            let cmd = format!("qm {} {}", op, vmid);
            let spec = crate::jobs::JobSpec {
                kind: format!("ai.vm.{}", op),
                failure_policy: "fail_closed".to_string(),
                timeout_secs: 120,
                queue_ttl_secs: 1800,
                steps: vec![crate::jobs::StepSpec {
                    name: format!("VM {} 执行 {}", vmid, op),
                    command: cmd,
                    rollback_command: None,
                    rerun_safe: false,
                }],
            };
            let job_id = crate::jobs::create_and_enqueue(state, host_id, spec, &user.username).await?;
            Ok((Some(job_id), None, format!("已提交 VM {} {} 任务 #{}", vmid, op, job_id)))
        }

        "vm.rescue_iso" => {
            let host_id = payload["host_id"].as_i64().ok_or_else(|| anyhow::anyhow!("缺少 host_id"))?;
            let vmid = payload["vmid"].as_str().ok_or_else(|| anyhow::anyhow!("缺少 vmid"))?;
            let iso = payload["iso"].as_str().ok_or_else(|| anyhow::anyhow!("缺少 iso"))?;
            let reboot = payload["reboot"].as_bool().unwrap_or(true);
            crate::deploy::validate_vmid(vmid)?;
            validate_iso_volume(iso)?;
            let orig_boot_opt: Option<String> = payload["orig_boot"]
                .as_str()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let fallback_disks: Vec<String> = payload["fallback_disks"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str())
                        .filter(|d| d.chars().all(|c| c.is_ascii_alphanumeric()))
                        .map(|s| s.to_string())
                        .collect()
                })
                .unwrap_or_default();

            let orig_ide3 = payload["orig_ide3"].as_str().unwrap_or("").trim().to_string();
            // 安全复核：orig_ide3 若非空且非 cdrom/none，拒绝覆盖客户磁盘
            if !orig_ide3.is_empty() && orig_ide3 != "none" && !orig_ide3.contains("media=cdrom") {
                return Err(anyhow::anyhow!(
                    "安全阻断：VM {} 的 ide3 槽位当前挂载的不是光驱（{}），不可挂载救援 ISO 覆盖",
                    vmid,
                    orig_ide3
                ));
            }

            // 挂载到 ide3 槽位（绝不覆盖 PVE 默认放在 ide2 的 Cloud-Init 盘！），且保留真实原磁盘启动顺序（兼容老格式 boot 如 cdn，绝不虚构 scsi0）
            let (boot_order, rollback_cmd, expected_boot_str) = if let Some(ref orig_boot) = orig_boot_opt {
                if is_legacy_pve_boot_str(orig_boot) {
                    let new_order = if fallback_disks.is_empty() {
                        "order=ide3".to_string()
                    } else {
                        format!("order=ide3;{}", fallback_disks.join(";"))
                    };
                    let rb = format!(
                        "qm set {} --delete ide3 --boot {}",
                        vmid,
                        crate::deploy::shell_single_quote(orig_boot)
                    );
                    (new_order, rb, orig_boot.clone())
                } else {
                    let safe_orig_boot = normalize_pve_boot_order(orig_boot);
                    let rest_devs: Vec<&str> = safe_orig_boot
                        .trim_start_matches("order=")
                        .split(';')
                        .filter(|d| !d.is_empty() && *d != "ide3")
                        .collect();
                    let new_order = if rest_devs.is_empty() {
                        "order=ide3".to_string()
                    } else {
                        format!("order=ide3;{}", rest_devs.join(";"))
                    };
                    let rb = format!(
                        "qm set {} --delete ide3 --boot {}",
                        vmid,
                        crate::deploy::shell_single_quote(&safe_orig_boot)
                    );
                    (new_order, rb, orig_boot.clone())
                }
            } else {
                let new_order = if fallback_disks.is_empty() {
                    "order=ide3".to_string()
                } else {
                    format!("order=ide3;{}", fallback_disks.join(";"))
                };
                let rb = format!("qm set {} --delete ide3 --delete boot", vmid);
                (new_order, rb, String::new())
            };

            // 执行前在宿主机同时复核当前 qm config 的 boot 与 ide3 均未漂移（防止覆盖客户磁盘）
            let drift_guard = format!(
                "CFG=$(qm config {v}); \
                 CUR_BOOT=$(printf '%s\\n' \"$CFG\" | awk -F': ' '/^boot:/{{print $2; exit}}'); \
                 CUR_IDE3=$(printf '%s\\n' \"$CFG\" | awk -F': ' '/^ide3:/{{print $2; exit}}'); \
                 if [ \"$CUR_BOOT\" != {exp_boot} ]; then \
                   echo \"安全阻断：VM {v} 启动配置已漂移（期望 {exp_boot}，当前 $CUR_BOOT），请重新诊断后发起审批\" >&2; exit 3; \
                 fi; \
                 if [ \"$CUR_IDE3\" != {exp_ide3} ]; then \
                   echo \"安全阻断：VM {v} ide3 槽位配置已漂移（期望 {exp_ide3}，当前 $CUR_IDE3），已拒绝覆盖\" >&2; exit 4; \
                 fi; \
                 qm set {v} --ide3 {iso},media=cdrom --boot {bo}",
                v = vmid,
                exp_boot = crate::deploy::shell_single_quote(&expected_boot_str),
                exp_ide3 = crate::deploy::shell_single_quote(&orig_ide3),
                iso = crate::deploy::shell_single_quote(iso),
                bo = crate::deploy::shell_single_quote(&boot_order),
            );

            let mut steps = vec![crate::jobs::StepSpec {
                name: format!("核对 boot 配置未漂移并挂载救援 ISO 到 VM {} (ide3，保留 ide2 Cloud-Init)", vmid),
                command: drift_guard,
                rollback_command: Some(rollback_cmd),
                rerun_safe: false,
            }];
            if reboot {
                steps.push(crate::jobs::StepSpec {
                    name: format!("重启 VM {} 进入救援环境", vmid),
                    command: format!("qm reset {} || qm start {}", vmid, vmid),
                    rollback_command: None,
                    rerun_safe: false,
                });
            }
            let spec = crate::jobs::JobSpec {
                kind: "ai.vm.rescue_iso".to_string(),
                failure_policy: "fail_closed".to_string(),
                timeout_secs: 120,
                queue_ttl_secs: 1800,
                steps,
            };
            let job_id = crate::jobs::create_and_enqueue(state, host_id, spec, &user.username).await?;
            Ok((
                Some(job_id),
                None,
                format!("已提交 VM {} 挂载救援 ISO（{} 到 ide3）任务 #{}，已冻结真实原 boot 回滚命令", vmid, iso, job_id),
            ))
        }

        "vm.rescue_restore" => {
            let host_id = payload["host_id"].as_i64().ok_or_else(|| anyhow::anyhow!("缺少 host_id"))?;
            let vmid = payload["vmid"].as_str().ok_or_else(|| anyhow::anyhow!("缺少 vmid"))?;
            let boot_opt: Option<String> = payload["boot"]
                .as_str()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let expected_iso: Option<String> = payload["expected_iso"]
                .as_str()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            if let Some(ref iso) = expected_iso {
                validate_iso_volume(iso)?;
            }
            let reboot = payload["reboot"].as_bool().unwrap_or(true);
            crate::deploy::validate_vmid(vmid)?;

            // 卸载前先核验 ide3 确实是救援光驱（若已变成非 CDROM 磁盘，直接阻断绝不误删客户盘）
            let ide3_check = if let Some(ref iso) = expected_iso {
                format!(
                    "CUR_IDE3=$(qm config {v} | awk -F': ' '/^ide3:/{{print $2; exit}}'); \
                     case \"$CUR_IDE3\" in \
                       ''|none) ;; \
                       {iso},*media=cdrom*|{iso}*media=cdrom*) ;; \
                       *) echo \"安全阻断：VM {v} 的 ide3 当前为 $CUR_IDE3，与预期救援 ISO 不符，拒绝卸载\" >&2; exit 4 ;; \
                     esac; ",
                    v = vmid,
                    iso = crate::deploy::shell_single_quote(iso),
                )
            } else {
                format!(
                    "CUR_IDE3=$(qm config {v} | awk -F': ' '/^ide3:/{{print $2; exit}}'); \
                     case \"$CUR_IDE3\" in \
                       ''|none|*media=cdrom*) ;; \
                       *) echo \"安全阻断：VM {v} 的 ide3 当前挂载的不是光驱（$CUR_IDE3），拒绝执行 --delete ide3\" >&2; exit 4 ;; \
                     esac; ",
                    v = vmid,
                )
            };

            let restore_cmd = if let Some(ref boot) = boot_opt {
                let final_boot = if is_legacy_pve_boot_str(boot) {
                    boot.clone()
                } else {
                    normalize_pve_boot_order(boot)
                };
                format!(
                    "{}qm set {} --delete ide3 --boot {}",
                    ide3_check,
                    vmid,
                    crate::deploy::shell_single_quote(&final_boot)
                )
            } else {
                format!("{}qm set {} --delete ide3 --delete boot", ide3_check, vmid)
            };
            let mut steps = vec![crate::jobs::StepSpec {
                name: format!("卸载 VM {} 救援 ISO (ide3) 并恢复原启动顺序", vmid),
                command: restore_cmd,
                rollback_command: None,
                rerun_safe: true,
            }];
            if reboot {
                steps.push(crate::jobs::StepSpec {
                    name: format!("重启 VM {} 正常启动", vmid),
                    command: format!("qm reset {} || qm start {}", vmid, vmid),
                    rollback_command: None,
                    rerun_safe: false,
                });
            }
            let spec = crate::jobs::JobSpec {
                kind: "ai.vm.rescue_restore".to_string(),
                failure_policy: "fail_closed".to_string(),
                timeout_secs: 120,
                queue_ttl_secs: 1800,
                steps,
            };
            let job_id = crate::jobs::create_and_enqueue(state, host_id, spec, &user.username).await?;
            Ok((Some(job_id), None, format!("已提交 VM {} 还原启动配置任务 #{}", vmid, job_id)))
        }

        "vm.qga_fix" => {
            let host_id = payload["host_id"].as_i64().ok_or_else(|| anyhow::anyhow!("缺少 host_id"))?;
            let vmid = payload["vmid"].as_str().ok_or_else(|| anyhow::anyhow!("缺少 vmid"))?;
            let command = payload["command"].as_str().ok_or_else(|| anyhow::anyhow!("缺少 command"))?;
            crate::deploy::validate_vmid(vmid)?;
            validate_qga_fix_command(command)?;

            // 校验会话 QGA 限时授权仍有效
            crate::ai::tools::assert_tenant_auth_active(&state.db, session_id, host_id, vmid).await?;

            // 宿主机单并发 QGA 锁 + 宿主机负载/IO PSI 前置熔断
            let host = crate::db::get_host(&state.db, host_id).await?;
            let auth = crate::deploy::SshAuth::from_host(
                host.password_encrypted.as_deref(),
                host.ssh_key_encrypted.as_deref(),
                &state.master_key,
            )?;
            let kh = crate::deploy::host_known_hosts(&state.known_hosts_path, &host);

            let qga_sem = state.ai.host_qga_sem(host_id).await;
            let _permit = qga_sem.acquire().await.map_err(|_| anyhow::anyhow!("QGA 限流器异常"))?;

            // 先探测客户机 timeout 语法，严格只调用用户命令一次并保留真实退出码（杜绝重复执行与 head 吞退出码）
            let inner_wrapped = build_qga_single_exec_script(command, 25);
            let host_cmd = format!(
                "PSI=$(awk '/^some/ {{for(i=1;i<=NF;i++) if($i~/^avg10=/) {{sub(\"avg10=\",\"\",$i); print $i}}}}' /proc/pressure/io 2>/dev/null || echo 0); \
                 awk -v p=\"$PSI\" 'BEGIN {{if (p+0 >= 35.0) exit 1}}' || {{ echo '宿主机 IO PSI 过高（'$PSI'），已熔断拒绝 QGA 执行' >&2; exit 2; }}; \
                 qm guest exec {} --timeout 35 -- /bin/sh -c {}",
                vmid,
                crate::deploy::shell_single_quote(&inner_wrapped)
            );
            let run_id = format!("qga_{}_{}", approval_id, uuid::Uuid::new_v4().simple());
            // 客户机内已限 64 KiB，JSON 转义后可能膨胀至 ~200 KiB，留足 256 KiB 避免合法 JSON 被误截断
            let raw_out = crate::deploy::ssh_exec_with_stdin(
                &host.host,
                host.port as u16,
                &host.username,
                &auth,
                kh,
                &host_cmd,
                None,
                45,
                &run_id,
                256 * 1024,
                None,
                None,
            )
            .await?;

            // 脱敏后再回写结果摘要，并严格失败关闭核验 qm guest exec JSON 的 exited==1 && exitcode==0
            let vault = crate::ai::redact::SecretVault::load_from_db(&state.db, &state.master_key).await;
            let mut dummy_ip = crate::ai::redact::IpMapper::default();
            let safe = crate::ai::redact::sanitize_for_llm(
                &raw_out,
                &vault,
                &mut dummy_ip,
                crate::ai::redact::IpMode::Preserve,
                false,
            )?;
            let preview: String = safe.as_str().chars().take(1500).collect();

            if raw_out.contains("...[输出已达字节上限并主动终止读取]") {
                return Err(anyhow::anyhow!(
                    "QGA 输出超过传输上限被截断，无法确认客户机退出码，请人工核对：\n{}",
                    preview
                ));
            }
            let qga_json: Value = serde_json::from_str(raw_out.trim()).map_err(|_| {
                anyhow::anyhow!(
                    "QGA 返回非标准 JSON，无法确认命令是否成功执行，请人工核对：\n{}",
                    preview
                )
            })?;
            let exited = qga_json.get("exited").and_then(|v| v.as_i64());
            let exitcode = qga_json.get("exitcode").and_then(|v| v.as_i64());
            if exited != Some(1) || exitcode != Some(0) {
                return Err(anyhow::anyhow!(
                    "客户机命令未成功结束（exited={:?}, exitcode={:?}）：\n{}",
                    exited,
                    exitcode,
                    preview
                ));
            }
            Ok((None, None, format!("QGA 修复执行完成：\n{}", preview)))
        }

        "host.skill_script" => {
            let host_id = payload["host_id"].as_i64().ok_or_else(|| anyhow::anyhow!("缺少 host_id"))?;
            let skill = payload["skill"].as_str().ok_or_else(|| anyhow::anyhow!("缺少 skill"))?;
            let script = payload["script"].as_str().ok_or_else(|| anyhow::anyhow!("缺少 script"))?;
            let expected_sha = payload["expected_sha256"]
                .as_str()
                .ok_or_else(|| anyhow::anyhow!("缺少 expected_sha256"))?;
            let script_args: Vec<String> = payload
                .get("args")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .map(|x| x.as_str().unwrap_or("").trim().to_string())
                        .collect()
                })
                .unwrap_or_default();

            let (interpreter, content, actual_sha, timeout_secs, _risk) =
                crate::ai::skills::load_verified_executable_script(&state.db, skill, script, &script_args, true)
                    .await?;
            if actual_sha != expected_sha {
                return Err(anyhow::anyhow!(
                    "安全阻断：脚本 {} 内容哈希已漂移（审批冻结 {}，当前 {}），已拒绝执行",
                    script,
                    expected_sha,
                    actual_sha
                ));
            }

            let quoted_args: Vec<String> = script_args
                .iter()
                .map(|a| crate::deploy::shell_single_quote(a))
                .collect();
            let remote_cmd = match interpreter.as_str() {
                "python3" => {
                    if quoted_args.is_empty() {
                        "python3 -".to_string()
                    } else {
                        format!("python3 - {}", quoted_args.join(" "))
                    }
                }
                _ => {
                    if quoted_args.is_empty() {
                        "bash -s".to_string()
                    } else {
                        format!("bash -s -- {}", quoted_args.join(" "))
                    }
                }
            };

            let host = crate::db::get_host(&state.db, host_id).await?;
            let auth = crate::deploy::SshAuth::from_host(
                host.password_encrypted.as_deref(),
                host.ssh_key_encrypted.as_deref(),
                &state.master_key,
            )?;
            let kh = crate::deploy::host_known_hosts(&state.known_hosts_path, &host);
            let run_id = format!("sk_{}_{}", approval_id, uuid::Uuid::new_v4().simple());

            match crate::deploy::ssh_exec_with_stdin(
                &host.host,
                host.port as u16,
                &host.username,
                &auth,
                kh,
                &remote_cmd,
                Some(content.as_bytes()),
                timeout_secs.clamp(10, 300),
                &run_id,
                512 * 1024,
                None,
                None,
            )
            .await
            {
                Ok(raw_out) => {
                    let safe = sanitize_host_exec_output(state, &raw_out, 4000).await;
                    let summary = if safe.trim().is_empty() {
                        format!("Skill 脚本 `{}` ({}) 执行完成（无输出）", script, script_args.join(" "))
                    } else {
                        format!("Skill 脚本 `{}` ({}) 执行完成：\n{}", script, script_args.join(" "), safe)
                    };
                    Ok((None, None, summary))
                }
                Err(e) => {
                    let safe_err = sanitize_host_exec_output(state, &e.to_string(), 4000).await;
                    Err(anyhow::anyhow!("Skill 脚本 `{}` 执行失败：{}", script, safe_err))
                }
            }
        }

        "host.command" => {
            let host_id = payload["host_id"].as_i64().ok_or_else(|| anyhow::anyhow!("缺少 host_id"))?;
            let command = payload["command"].as_str().ok_or_else(|| anyhow::anyhow!("缺少 command"))?;
            let timeout_secs = payload
                .get("timeout_secs")
                .and_then(|v| v.as_u64())
                .unwrap_or(120)
                .clamp(10, 300);
            validate_host_command(command)?;

            let host = crate::db::get_host(&state.db, host_id).await?;
            let auth = crate::deploy::SshAuth::from_host(
                host.password_encrypted.as_deref(),
                host.ssh_key_encrypted.as_deref(),
                &state.master_key,
            )?;
            let kh = crate::deploy::host_known_hosts(&state.known_hosts_path, &host);
            let run_id = format!("cmd_{}_{}", approval_id, uuid::Uuid::new_v4().simple());

            match crate::deploy::ssh_exec_with_stdin(
                &host.host,
                host.port as u16,
                &host.username,
                &auth,
                kh,
                "bash -s",
                Some(command.as_bytes()),
                timeout_secs,
                &run_id,
                512 * 1024,
                None,
                None,
            )
            .await
            {
                Ok(raw_out) => {
                    let safe = sanitize_host_exec_output(state, &raw_out, 4000).await;
                    let summary = if safe.trim().is_empty() {
                        "宿主机命令执行完成（无输出）".to_string()
                    } else {
                        format!("宿主机命令执行完成：\n{}", safe)
                    };
                    Ok((None, None, summary))
                }
                Err(e) => {
                    let safe_err = sanitize_host_exec_output(state, &e.to_string(), 4000).await;
                    Err(anyhow::anyhow!("宿主机命令执行失败：{}", safe_err))
                }
            }
        }

        "host.file_write" => {
            let host_id = payload["host_id"].as_i64().ok_or_else(|| anyhow::anyhow!("缺少 host_id"))?;
            let path = payload["path"].as_str().ok_or_else(|| anyhow::anyhow!("缺少 path"))?;
            let content = payload["content"].as_str().ok_or_else(|| anyhow::anyhow!("缺少 content"))?;
            let mode = payload.get("mode").and_then(|v| v.as_str()).unwrap_or("0644");
            let backup = payload.get("backup").and_then(|v| v.as_bool()).unwrap_or(true);
            validate_host_file_write(path, content, mode)?;

            let host = crate::db::get_host(&state.db, host_id).await?;
            let auth = crate::deploy::SshAuth::from_host(
                host.password_encrypted.as_deref(),
                host.ssh_key_encrypted.as_deref(),
                &state.master_key,
            )?;
            let kh = crate::deploy::host_known_hosts(&state.known_hosts_path, &host);
            let run_id = format!("fw_{}_{}", approval_id, uuid::Uuid::new_v4().simple());
            let remote_cmd = build_atomic_file_write_script(path, mode, backup);

            match crate::deploy::ssh_exec_with_stdin(
                &host.host,
                host.port as u16,
                &host.username,
                &auth,
                kh,
                &remote_cmd,
                Some(content.as_bytes()),
                60,
                &run_id,
                64 * 1024,
                None,
                None,
            )
            .await
            {
                Ok(raw_out) => {
                    let safe = sanitize_host_exec_output(state, &raw_out, 4000).await;
                    Ok((None, None, format!("宿主机文件原子写入完成：\n{}", safe)))
                }
                Err(e) => {
                    let safe_err = sanitize_host_exec_output(state, &e.to_string(), 4000).await;
                    Err(anyhow::anyhow!("宿主机文件写入失败：{}", safe_err))
                }
            }
        }

        _ => Err(anyhow::anyhow!("不支持的审批类型: {}", kind)),
    }
}

/// 根据已审核的平台动作构造 JobSpec（供单机审批与多机金丝雀共享）
pub async fn build_host_job_spec(
    state: &Arc<AppState>,
    host_id: i64,
    action: &str,
    params: &Value,
) -> anyhow::Result<crate::jobs::JobSpec> {
    match action {
        "optimize.tune" => {
            let items: Option<Vec<String>> = params
                .get("items")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_str().map(|s| s.to_string()))
                        .collect()
                });
            crate::tasks::optimize_tune(items).map_err(|e| anyhow::anyhow!(e))
        }
        "optimize.rollback" => {
            let comp = params
                .get("component")
                .and_then(|v| v.as_str())
                .unwrap_or("all");
            crate::tasks::optimize_rollback(comp)
                .ok_or_else(|| anyhow::anyhow!("不支持的回滚项: {}", comp))
        }
        "optimize.init" => Ok(crate::tasks::optimize_init()),
        "netguard.deploy" => crate::tasks::netguard_install(state, host_id).await,
        "arp.sync" => {
            let mode = params
                .get("mode")
                .and_then(|v| v.as_str())
                .unwrap_or("passive");
            Ok(crate::tasks::arpfilter_sync(state, host_id, mode).await?)
        }
        "arp.install" => {
            let mode = params
                .get("mode")
                .and_then(|v| v.as_str())
                .unwrap_or("passive");
            crate::tasks::arpfilter_install(state, host_id, mode).await
        }
        "host.inspect" => crate::tasks::inspect_host(state, host_id).await,
        _ => Err(anyhow::anyhow!("不支持的平台主机动作: {}", action)),
    }
}

/// 规范化 PVE --boot 参数为合法的 `order=dev1;dev2` 格式（避免裸 scsi0 导致 qm set 拒绝）
fn normalize_pve_boot_order(raw: &str) -> String {
    let clean: String = raw
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == ';' || *c == '=' || *c == '_' || *c == '-')
        .collect();
    let stripped = clean.trim_start_matches("order=");
    let devs: Vec<&str> = stripped.split(';').filter(|d| !d.is_empty()).collect();
    if devs.is_empty() {
        "order=scsi0".to_string()
    } else {
        format!("order={}", devs.join(";"))
    }
}

pub async fn append_session_system_event(
    pool: &SqlitePool,
    session_id: i64,
    text: &str,
    meta: Value,
) {
    let next_seq: i64 = sqlx::query_scalar(
        "SELECT COALESCE(MAX(seq), 0) + 1 FROM ai_messages WHERE session_id = ?"
    )
    .bind(session_id)
    .fetch_one(pool)
    .await
    .unwrap_or(1);

    let _ = sqlx::query(
        "INSERT INTO ai_messages (session_id, seq, role, content, redacted_content, meta_json) \
         VALUES (?, ?, 'system_event', ?, ?, ?)"
    )
    .bind(session_id)
    .bind(next_seq)
    .bind(text)
    .bind(text)
    .bind(meta.to_string())
    .execute(pool)
    .await;
}
