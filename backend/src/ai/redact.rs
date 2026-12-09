//! 5 层零凭据防泄密网关 + 可逆网段保形 IP 假名化（198.18.0.0/15 + 2001:db8::/32）
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::OnceLock;

/// 经出站网关清洗后的安全文本新类型：保证只有通过网关的数据才能发往外部 LLM
#[derive(Debug, Clone)]
pub struct RedactedText(String);

impl RedactedText {
    pub fn as_str(&self) -> &str {
        &self.0
    }
    pub fn into_inner(self) -> String {
        self.0
    }
}

/// IP 脱敏模式
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IpMode {
    /// 可逆网段保形假名化（默认推荐：发给模型 198.18.x.y / 2001:db8::，界面与审批前自动还原）
    Pseudonym,
    /// 完全保留（仅建议内网自建模型使用；个人 BYOK 强制禁用）
    Preserve,
    /// 不可逆打码 [REDACTED_IP]
    Redact,
}

impl IpMode {
    pub fn from_db(s: &str) -> Self {
        match s {
            "preserve" => Self::Preserve,
            "redact" => Self::Redact,
            _ => Self::Pseudonym,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pseudonym => "pseudonym",
            Self::Preserve => "preserve",
            Self::Redact => "redact",
        }
    }
}

/// 会话级可逆 IP 假名映射表（按 /24 和 /64 映射，保留主机位与同网段拓扑）
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IpMapper {
    /// 真实 IPv4 /24 前缀（如 "123.45.67"） -> 假名前缀（如 "198.18.1"）
    pub v4_prefix_fwd: HashMap<String, String>,
    pub v4_prefix_rev: HashMap<String, String>,
    pub next_v4_idx: u16,

    /// 真实 IPv6 /64 前缀（前 4 组十六进制） -> 假名前缀（"2001:db8:XXXX:YYYY"）
    pub v6_prefix_fwd: HashMap<String, String>,
    pub v6_prefix_rev: HashMap<String, String>,
    pub next_v6_idx: u32,

    /// 记录实际发生过映射的完整假名 -> 完整真实 IP（还原时只还原映射表里存在的假名，防注入）
    pub exact_rev: HashMap<String, String>,
}

impl IpMapper {
    pub fn from_json(s: &str) -> Self {
        serde_json::from_str(s).unwrap_or_default()
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_else(|_| "{}".to_string())
    }

    /// 将真实 IPv4 映射为 198.18.0.0/15（198.18.1.x ~ 198.19.254.x，共 508 个互不冲突的 /24）
    fn map_v4(&mut self, ip: Ipv4Addr) -> String {
        // 回环、0.0.0.0、组播、广播保留原样（无泄露风险且排障必要）
        if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast() {
            return ip.to_string();
        }
        let oct = ip.octets();
        let real_prefix = format!("{}.{}.{}", oct[0], oct[1], oct[2]);
        let fake_prefix = if let Some(p) = self.v4_prefix_fwd.get(&real_prefix) {
            p.clone()
        } else {
            // 严格限制在 508 个互不重叠的 /24（0..254 -> 198.18.1..254，254..508 -> 198.19.1..254），超限降级打码绝不撞车
            if self.next_v4_idx >= 508 {
                return "[REDACTED_IP]".to_string();
            }
            let idx = self.next_v4_idx;
            self.next_v4_idx += 1;
            let second = 18u8 + (idx / 254) as u8;
            let third = ((idx % 254) + 1) as u8;
            let p = format!("198.{}.{}", second, third);
            self.v4_prefix_fwd.insert(real_prefix.clone(), p.clone());
            self.v4_prefix_rev.insert(p.clone(), real_prefix);
            p
        };
        let fake = format!("{}.{}", fake_prefix, oct[3]);
        self.exact_rev.insert(fake.clone(), ip.to_string());
        fake
    }

    /// 将真实 IPv6 映射为 2001:db8::/32（保留后 64 位接口标识）
    fn map_v6(&mut self, ip: Ipv6Addr) -> String {
        if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
            return ip.to_string();
        }
        let seg = ip.segments();
        // fe80::/10 链路本地保留（排障 bridge fe80 隔离必需）
        if (seg[0] & 0xffc0) == 0xfe80 {
            return ip.to_string();
        }
        // ::ffff:a.b.c.d 转成映射后的 IPv4
        if let Some(v4) = ip.to_ipv4_mapped() {
            return format!("::ffff:{}", self.map_v4(v4));
        }
        let real_prefix = format!("{:04x}:{:04x}:{:04x}:{:04x}", seg[0], seg[1], seg[2], seg[3]);
        let fake_prefix_segs = if let Some(p) = self.v6_prefix_fwd.get(&real_prefix) {
            p.clone()
        } else {
            self.next_v6_idx = self.next_v6_idx.saturating_add(1);
            let hi = ((self.next_v6_idx >> 16) & 0xffff) as u16;
            let lo = (self.next_v6_idx & 0xffff) as u16;
            let p = format!("2001:0db8:{:04x}:{:04x}", hi, lo);
            self.v6_prefix_fwd.insert(real_prefix.clone(), p.clone());
            self.v6_prefix_rev.insert(p.clone(), real_prefix);
            p
        };
        let parts: Vec<u16> = fake_prefix_segs
            .split(':')
            .filter_map(|h| u16::from_str_radix(h, 16).ok())
            .collect();
        let fake_ip = Ipv6Addr::new(
            parts[0], parts[1], parts[2], parts[3],
            seg[4], seg[5], seg[6], seg[7],
        );
        let fake = fake_ip.to_string();
        self.exact_rev.insert(fake.clone(), ip.to_string());
        fake
    }

    /// 将文本中的 IP 按指定模式处理（先正则候选，再 std::net 严格解析 + 前后边界校验，绝不误伤 9.2.18 版本号）
    pub fn transform_ips(&mut self, text: &str, mode: IpMode) -> String {
        if mode == IpMode::Preserve {
            return text.to_string();
        }
        let step1 = self.transform_ipv4(text, mode);
        self.transform_ipv6(&step1, mode)
    }

    fn transform_ipv4(&mut self, text: &str, mode: IpMode) -> String {
        static RE_V4: OnceLock<Regex> = OnceLock::new();
        let re = RE_V4.get_or_init(|| {
            Regex::new(r"\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b").unwrap()
        });

        let bytes = text.as_bytes();
        let mut out = String::with_capacity(text.len());
        let mut last = 0;

        for m in re.find_iter(text) {
            let start = m.start();
            let end = m.end();
            // 若是 IPv4-mapped IPv6（如 ::ffff:10.1.2.3）中的尾部 IPv4，留给 transform_ipv6 统一处理避免二次映射
            if start >= 7 && text[..start].to_ascii_lowercase().ends_with("::ffff:") {
                continue;
            }
            // 边界防误伤：仅在前后紧贴「数字.」或字母时跳过（保护 OID 1.3.6.1.4.1 与 v1.2.3.4，但不放过句末 IP 如 "from 10.1.2.3."）
            let prev_is_ver_or_oid = start > 0 && {
                let b = bytes[start - 1];
                b.is_ascii_alphabetic()
                    || (b == b'.' && start >= 2 && bytes[start - 2].is_ascii_digit())
            };
            let next_is_oid = end < bytes.len()
                && bytes[end] == b'.'
                && bytes.get(end + 1).is_some_and(u8::is_ascii_digit);
            if prev_is_ver_or_oid || next_is_oid {
                continue;
            }
            if let Ok(ip) = m.as_str().parse::<Ipv4Addr>() {
                // 避免把当前会话已经生成的 198.18/198.19 假名再次二次映射
                if mode == IpMode::Pseudonym && self.exact_rev.contains_key(m.as_str()) {
                    continue;
                }
                let replacement = match mode {
                    IpMode::Pseudonym => self.map_v4(ip),
                    IpMode::Redact => {
                        if ip.is_loopback() || ip.is_unspecified() {
                            ip.to_string()
                        } else {
                            "[REDACTED_IP]".to_string()
                        }
                    }
                    IpMode::Preserve => ip.to_string(),
                };
                out.push_str(&text[last..start]);
                out.push_str(&replacement);
                last = end;
            }
        }
        out.push_str(&text[last..]);
        out
    }

    fn transform_ipv6(&mut self, text: &str, mode: IpMode) -> String {
        static RE_V6: OnceLock<Regex> = OnceLock::new();
        let re = RE_V6.get_or_init(|| {
            // 匹配至少含两个冒号的 IPv6 候选（允许 :: 压缩与 ::ffff:a.b.c.d）
            Regex::new(r"(?i)(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}(?:\.\d{1,3}\.\d{1,3}\.\d{1,3})?").unwrap()
        });

        let bytes = text.as_bytes();
        let mut out = String::with_capacity(text.len());
        let mut last = 0;

        for m in re.find_iter(text) {
            let raw = m.as_str();
            if raw.len() < 4 || !raw.contains(':') {
                continue;
            }
            // 排除纯时间戳（如 12:34:56）和 MAC 地址（6 组 2 位十六进制）
            if raw.matches(':').count() == 2 && !raw.contains("::") {
                continue;
            }
            if raw.matches(':').count() == 5 && raw.len() == 17 && !raw.contains("::") {
                continue;
            }
            let start = m.start();
            let end = m.end();
            // 避免把已映射过的 2001:db8:: 二次映射
            if let Ok(ip) = raw.parse::<Ipv6Addr>() {
                let seg = ip.segments();
                if seg[0] == 0x2001 && seg[1] == 0x0db8 {
                    continue;
                }
                let prev_alnum = start > 0 && bytes[start - 1].is_ascii_alphanumeric();
                let next_alnum = end < bytes.len() && bytes[end].is_ascii_alphanumeric();
                if prev_alnum || next_alnum {
                    continue;
                }
                let replacement = match mode {
                    IpMode::Pseudonym => self.map_v6(ip),
                    IpMode::Redact => {
                        if ip.is_loopback() || ip.is_unspecified() || (seg[0] & 0xffc0) == 0xfe80 {
                            ip.to_string()
                        } else {
                            "[REDACTED_IP6]".to_string()
                        }
                    }
                    IpMode::Preserve => ip.to_string(),
                };
                out.push_str(&text[last..start]);
                out.push_str(&replacement);
                last = end;
            }
        }
        out.push_str(&text[last..]);
        out
    }

    /// 将展示文本中的已知假名还原为真实 IP（单遍扫描查表还原，杜绝真实 198.18.x 与假名发生二次连锁覆写）
    pub fn restore_for_display(&self, text: &str) -> String {
        if self.exact_rev.is_empty() {
            return text.to_string();
        }
        static RE_PSEUDO_V4: OnceLock<Regex> = OnceLock::new();
        let re_v4 = RE_PSEUDO_V4.get_or_init(|| {
            Regex::new(r"\b198\.(?:18|19)\.\d{1,3}\.\d{1,3}\b").unwrap()
        });
        let pass1 = re_v4
            .replace_all(text, |caps: &regex::Captures| {
                let token = caps.get(0).map(|m| m.as_str()).unwrap_or("");
                self.exact_rev.get(token).cloned().unwrap_or_else(|| token.to_string())
            })
            .into_owned();

        // IPv6 假名可能以 `::` 结尾（如 `2001:db8:0:1::`），不能依赖尾部 `\b`，需按 IPv6 字符边界扫描
        replace_pseudo_v6_spans(&pass1, |cand| {
            if let Some(real) = self.exact_rev.get(cand) {
                return Some(real.clone());
            }
            if let Ok(ip6) = cand.parse::<Ipv6Addr>() {
                let norm = ip6.to_string();
                if let Some(real) = self.exact_rev.get(&norm) {
                    return Some(real.clone());
                }
            }
            None
        })
    }

    /// 严格还原审批载荷中的假名 IP：若载荷里出现了映射表之外的 198.18/198.19 或 2001:db8 假名，直接拒绝（防提示词注入伪造目标）
    pub fn restore_strict_for_approval(&self, text: &str) -> anyhow::Result<String> {
        static RE_FAKE_V4: OnceLock<Regex> = OnceLock::new();
        let re_v4 = RE_FAKE_V4.get_or_init(|| {
            Regex::new(r"\b(198\.(?:18|19)\.\d{1,3}\.\d{1,3})\b").unwrap()
        });
        for m in re_v4.find_iter(text) {
            let cand = m.as_str();
            if !self.exact_rev.contains_key(cand) {
                return Err(anyhow::anyhow!(
                    "审批载荷包含未在当前会话映射过的假名 IP（{}），已拒绝防注入",
                    cand
                ));
            }
        }
        for cand in find_pseudo_v6_candidates(text) {
            if let Ok(ip) = cand.parse::<Ipv6Addr>() {
                let norm = ip.to_string();
                if !self.exact_rev.contains_key(&norm) && !self.exact_rev.contains_key(cand) {
                    return Err(anyhow::anyhow!(
                        "审批载荷包含未在当前会话映射过的假名 IPv6（{}），已拒绝防注入",
                        norm
                    ));
                }
            }
        }
        Ok(self.restore_for_display(text))
    }
}

fn is_v6_char(b: u8) -> bool {
    b.is_ascii_hexdigit() || b == b':'
}

fn find_pseudo_v6_spans(text: &str) -> Vec<(usize, usize)> {
    static RE_V6_PSEUDO: OnceLock<Regex> = OnceLock::new();
    let re = RE_V6_PSEUDO.get_or_init(|| Regex::new(r"(?i)2001:0?db8:[0-9a-f:]+").unwrap());
    let bytes = text.as_bytes();
    let mut spans = Vec::new();
    for m in re.find_iter(text) {
        let start = m.start();
        let mut end = m.end();
        if start > 0 && is_v6_char(bytes[start - 1]) {
            continue;
        }
        if end < bytes.len() && is_v6_char(bytes[end]) {
            continue;
        }
        // 若末尾是单个冒号（如 `2001:db8:0:1:2: port` 中的标点），剥离该单冒号；保留合法的 `::` 结尾
        while end > start + 9 && bytes[end - 1] == b':' && bytes[end - 2] != b':' {
            end -= 1;
        }
        spans.push((start, end));
    }
    spans
}

fn find_pseudo_v6_candidates(text: &str) -> Vec<&str> {
    find_pseudo_v6_spans(text)
        .into_iter()
        .map(|(s, e)| &text[s..e])
        .collect()
}

fn replace_pseudo_v6_spans<F>(text: &str, mut replacer: F) -> String
where
    F: FnMut(&str) -> Option<String>,
{
    let spans = find_pseudo_v6_spans(text);
    if spans.is_empty() {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len());
    let mut last = 0;
    for (s, e) in spans {
        out.push_str(&text[last..s]);
        if let Some(rep) = replacer(&text[s..e]) {
            out.push_str(&rep);
        } else {
            out.push_str(&text[s..e]);
        }
        last = e;
    }
    out.push_str(&text[last..]);
    out
}

fn replace_ident_boundary(text: &str, needle: &str, replacement: &str) -> String {
    if needle.is_empty() {
        return text.to_string();
    }
    let bytes = text.as_bytes();
    let nlen = needle.len();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while let Some(pos) = text[i..].find(needle) {
        let abs = i + pos;
        let end = abs + nlen;
        let left_ok = abs == 0 || (!bytes[abs - 1].is_ascii_alphanumeric() && bytes[abs - 1] != b'_');
        let right_ok = end == bytes.len() || (!bytes[end].is_ascii_alphanumeric() && bytes[end] != b'_');
        if left_ok && right_ok {
            out.push_str(&text[i..abs]);
            out.push_str(replacement);
            i = end;
        } else {
            out.push_str(&text[i..end]);
            i = end;
        }
    }
    out.push_str(&text[i..]);
    out
}

/// 内存中持有的平台敏感值集合（仅用于精确值比对抹除，绝不输出、绝不记日志）
#[derive(Default, Clone)]
pub struct SecretVault {
    secrets: Vec<String>,
    short_secrets: Vec<String>,
}

impl SecretVault {
    pub fn add_secret(&mut self, s: impl Into<String>) {
        let s = s.into();
        let trimmed = s.trim();
        if trimmed.len() >= 6 {
            self.secrets.push(trimmed.to_string());
        } else if trimmed.len() >= 3 {
            // 3~5 字符短密码也纳入精确抹除（采用 ASCII 标识符边界匹配，既覆盖“密码是 abc12”又不误伤普通英文单词）
            self.short_secrets.push(trimmed.to_string());
        }
        // 多行私钥：逐行加入非头尾的 base64 核心片段，确保哪怕只泄露一行也能拦截
        if trimmed.contains('\n') {
            for line in trimmed.lines() {
                let l = line.trim();
                if l.len() >= 16 && !l.starts_with("-----") {
                    self.secrets.push(l.to_string());
                }
            }
        }
    }

    /// 从数据库加载当前平台持有的全部敏感凭据（仅在内存中做比对抹除用，作用域结束即释放）
    pub async fn load_from_db(pool: &sqlx::SqlitePool, master_key: &[u8]) -> Self {
        let mut vault = Self::default();

        // 1. 所有主机 SSH 密码、SSH 私钥、PVE API Token（同时拆出 '=' 右侧核心密钥段防止裸 UUID 泄露）
        if let Ok(rows) = sqlx::query_as::<_, (Option<String>, Option<String>, Option<String>)>(
            "SELECT password_encrypted, ssh_key_encrypted, api_token_encrypted FROM hosts"
        ).fetch_all(pool).await {
            for (pw, key, tok) in rows {
                if let Some(enc) = pw {
                    if let Ok(plain) = crate::crypto::decrypt(&enc, master_key) {
                        vault.add_secret(plain);
                    }
                }
                if let Some(enc) = key {
                    if let Ok(plain) = crate::crypto::decrypt(&enc, master_key) {
                        vault.add_secret(plain);
                    }
                }
                if let Some(enc) = tok {
                    if let Ok(plain) = crate::crypto::decrypt(&enc, master_key) {
                        if let Some((_, rhs)) = plain.split_once('=') {
                            vault.add_secret(rhs.to_string());
                        }
                        vault.add_secret(plain);
                    }
                }
            }
        }

        // 2. 所有 AI Provider 的 API Key
        if let Ok(rows) = sqlx::query_scalar::<_, String>("SELECT api_key_encrypted FROM ai_providers")
            .fetch_all(pool)
            .await
        {
            for enc in rows {
                if let Ok(plain) = crate::crypto::decrypt(&enc, master_key) {
                    vault.add_secret(plain);
                }
            }
        }

        // 3. 通知渠道加密配置（真实表名为 notifications，列为 config_encrypted）
        if let Ok(rows) = sqlx::query_scalar::<_, String>("SELECT config_encrypted FROM notifications")
            .fetch_all(pool)
            .await
        {
            for enc in rows {
                if let Ok(cfg) = crate::crypto::decrypt(&enc, master_key) {
                    if let Ok(v) = serde_json::from_str::<serde_json::Value>(&cfg) {
                        for k in ["bot_token", "token", "webhook_url", "webhook", "secret", "password", "smtp_pass"] {
                            if let Some(s) = v.get(k).and_then(|x| x.as_str()) {
                                vault.add_secret(s.to_string());
                            }
                        }
                    }
                }
            }
        }

        // 4. QoS 节点接入明文 Token（qos_tokens.token_enc）
        if let Ok(rows) = sqlx::query_scalar::<_, String>(
            "SELECT token_enc FROM qos_tokens WHERE token_enc IS NOT NULL AND token_enc != ''"
        )
        .fetch_all(pool)
        .await
        {
            for enc in rows {
                if let Ok(plain) = crate::crypto::decrypt(&enc, master_key) {
                    vault.add_secret(plain);
                }
            }
        }

        // 按长度降序排序，避免短子串先替换
        vault.secrets.sort_by(|a, b| b.len().cmp(&a.len()));
        vault.secrets.dedup();
        vault.short_secrets.sort_by(|a, b| b.len().cmp(&a.len()));
        vault.short_secrets.dedup();
        vault
    }
}

/// 对错误消息、审计备注等非对话文本执行强脱敏（抹除 Vault 凭据 + 额外密钥 + 常见凭据正则 + IP 打码）
pub fn sanitize_error_text(raw: &str, vault: &SecretVault, extra_secrets: &[&str]) -> String {
    let mut temp_vault = SecretVault {
        secrets: vault.secrets.clone(),
        short_secrets: vault.short_secrets.clone(),
    };
    for s in extra_secrets {
        temp_vault.add_secret(*s);
    }
    temp_vault.secrets.sort_by(|a, b| b.len().cmp(&a.len()));
    temp_vault.secrets.dedup();
    temp_vault.short_secrets.sort_by(|a, b| b.len().cmp(&a.len()));
    temp_vault.short_secrets.dedup();
    let mut mapper = IpMapper::default();
    sanitize_for_llm(raw, &temp_vault, &mut mapper, IpMode::Redact, false)
        .map(|r| r.into_inner())
        .unwrap_or_else(|_| "[敏感内容已拦截]".to_string())
}

/// 唯一出站脱敏网关：所有发往 LLM 的文本必经此函数
pub fn sanitize_for_llm(
    raw: &str,
    vault: &SecretVault,
    ip_mapper: &mut IpMapper,
    ip_mode: IpMode,
    abort_on_private_key: bool,
) -> anyhow::Result<RedactedText> {
    static RE_PRIVKEY_HDR: OnceLock<Regex> = OnceLock::new();
    let re_pk = RE_PRIVKEY_HDR.get_or_init(|| {
        Regex::new(r"(?i)-----BEGIN\s+[A-Z0-9 ]*PRIVATE KEY-----").unwrap()
    });

    // 硬熔断：检测到私钥块直接中止发送，绝不冒险局部打码
    if abort_on_private_key && re_pk.is_match(raw) {
        return Err(anyhow::anyhow!(
            "安全网关拦截：内容包含私钥头（BEGIN PRIVATE KEY），已中止发送给模型"
        ));
    }

    let mut text = raw.to_string();

    // 1. 若未熔断（如用户输入误贴），剥离整个 PEM 私钥块
    static RE_PEM_BLOCK: OnceLock<Regex> = OnceLock::new();
    let re_pem = RE_PEM_BLOCK.get_or_init(|| {
        Regex::new(r"(?is)-----BEGIN\s+[A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END\s+[A-Z0-9 ]*PRIVATE KEY-----").unwrap()
    });
    text = re_pem.replace_all(&text, "[REDACTED_PRIVATE_KEY_BLOCK]").into_owned();

    // 2. 动态精确值抹除（平台持有的所有 SSH 密码/私钥行/PVE Token/LLM API Key/通知密钥，含 3~5 字符短密码边界精确抹除）
    for secret in &vault.secrets {
        if text.contains(secret.as_str()) {
            text = text.replace(secret.as_str(), "[REDACTED_SECRET]");
        }
    }
    for short in &vault.short_secrets {
        if text.contains(short.as_str()) {
            text = replace_ident_boundary(&text, short.as_str(), "[REDACTED_SECRET]");
        }
    }

    // 3. 高危模式正则清洗
    static PATTERNS: OnceLock<Vec<(Regex, &'static str)>> = OnceLock::new();
    let patterns = PATTERNS.get_or_init(|| {
        vec![
            // PVE API Token
            (Regex::new(r"(?i)PVEAPIToken\s*=\s*[^\s;,\x22']+").unwrap(), "PVEAPIToken=[REDACTED]"),
            // Authorization Bearer / Basic
            (Regex::new(r"(?i)(Authorization\s*:\s*(?:Bearer|Basic)\s+)[^\s\r\n\x22']+").unwrap(), "${1}[REDACTED]"),
            // pveproxy/access.log 查询参数中的 password / ticket
            (Regex::new(r"(?i)([?&](?:password|passwd|pwd|ticket|token|api_key|apikey|secret)=)[^&\s\x22']+").unwrap(), "${1}[REDACTED]"),
            // 常见键值对密码/密钥/Token（含裸 token/secret/pwd 及 JSON 引号形式）
            (Regex::new(r#"(?i)\b(password|passwd|pwd|cipassword|api[_-]?key|api[_-]?token|access[_-]?token|refresh[_-]?token|auth[_-]?token|secret[_-]?key|client[_-]?secret|ssh[_-]?pass|bot[_-]?token|webhook[_-]?secret|token|secret)\b(['"]?\s*[:=]\s*['"]?)([^\s,;'"\r\n\}\]]{3,})"#).unwrap(), "${1}${2}[REDACTED]"),
            // URL 内嵌账密 https://user:pass@host
            (Regex::new(r"(?i)(https?://[^/\s:@]+:)([^@\s/]+)(@)").unwrap(), "${1}[REDACTED]${3}"),
            // 主流云端 LLM Key 前缀（Anthropic / OpenAI / GitHub / AWS）
            (Regex::new(r"\bsk-(?:ant-[a-zA-Z0-9_-]{12,}|proj-[a-zA-Z0-9_-]{12,}|[a-zA-Z0-9_-]{20,})\b").unwrap(), "[REDACTED_API_KEY]"),
            (Regex::new(r"\b(?:ghp|gho|ghu|ghs|github_pat)_[A-Za-z0-9_]{20,}\b").unwrap(), "[REDACTED_TOKEN]"),
            // SSH 公钥串（防暴露客户 SSH key）
            (Regex::new(r"(?m)(ssh-(?:rsa|ed25519|dss)|ecdsa-sha2-nistp\d+)\s+[A-Za-z0-9+/=]{32,}(?:\s+[^\r\n]+)?").unwrap(), "[REDACTED_SSH_KEY]"),
            // 再次确保未闭合私钥头不会泄露
            (Regex::new(r"(?i)-----BEGIN\s+[A-Z0-9 ]*PRIVATE KEY-----").unwrap(), "[REDACTED_PRIVATE_KEY]"),
        ]
    });

    for (re, rep) in patterns {
        text = re.replace_all(&text, *rep).into_owned();
    }

    // 4. 可逆 IP 假名化 / 打码
    text = ip_mapper.transform_ips(&text, ip_mode);

    Ok(RedactedText(text))
}

/// 白名单解析 `qm config <vmid>` 输出：只放行排障所需的安全字段，丢弃 cipassword/sshkeys/args/description 等租户敏感项
pub fn filter_qm_config_whitelist(raw_config: &str) -> String {
    const EXACT_ALLOW: &[&str] = &[
        "agent", "balloon", "bios", "boot", "bootdisk", "cores", "cpu", "cpulimit",
        "cpuunits", "efidisk0", "hotplug", "kvm", "machine", "memory", "numa",
        "onboot", "ostype", "parent", "protection", "scsihw", "serial0", "shares",
        "sockets", "startup", "tablet", "template", "tpmstate0", "vcpus", "vga", "vmgenid",
    ];
    const PREFIX_ALLOW: &[&str] = &[
        "scsi", "virtio", "ide", "sata", "net", "unused", "ipconfig",
    ];

    let mut kept = Vec::new();
    let mut dropped = 0usize;

    for line in raw_config.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        // 快照节头部 [snapname] 保留结构但不保留其 description/cipassword
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            kept.push(trimmed.to_string());
            continue;
        }
        let Some((key, val)) = trimmed.split_once(':') else {
            continue;
        };
        let k = key.trim();
        let allowed = EXACT_ALLOW.contains(&k)
            || PREFIX_ALLOW.iter().any(|p| k.starts_with(p) && k[p.len()..].chars().all(|c| c.is_ascii_digit()));
        if allowed {
            kept.push(format!("{}: {}", k, val.trim()));
        } else {
            dropped += 1;
        }
    }
    if dropped > 0 {
        kept.push(format!("# [已按安全白名单过滤 {} 个非排障/租户敏感字段]", dropped));
    }
    kept.join("\n")
}

/// 判断高危路径是否被绝对禁止读取
pub fn is_forbidden_host_path(path: &str) -> bool {
    let p = path.trim();
    const BLOCKED_PREFIXES: &[&str] = &[
        "/etc/pve/priv",
        "/etc/pve/user.cfg",
        "/etc/pve/domains.cfg",
        "/etc/pve/storage.cfg",
        "/etc/corosync/authkey",
        "/root/.ssh",
        "/root/.bash_history",
        "/etc/shadow",
        "/etc/gshadow",
        "/etc/apt/auth.conf",
        "/etc/postfix/sasl_passwd",
        "/etc/wireguard",
        "/var/lib/vz/snippets",
        "/etc/ssh/ssh_host_",
    ];
    if BLOCKED_PREFIXES.iter().any(|b| p.starts_with(b)) {
        return true;
    }
    if p.contains("/environ") || p.ends_with(".key") || p.ends_with(".pem") || p.ends_with(".pw") || p.ends_with(".enc") {
        return true;
    }
    false
}
