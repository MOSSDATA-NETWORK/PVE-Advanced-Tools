//! IDC 对外集成 API v1 核心基础设施：
//! - 专用 API Key 生成、哈希与元数据模型（明文永不落库/打日志）
//! - 11 个严格白名单 Scope 与 4 套预设模板
//! - 纯 Rust IPv4/IPv6 CIDR 匹配与防 XFF 伪造的安全客户端 IP 提取
//! - 按 Key 滑窗限流器（KeyRateLimiter）
//! - 独立认证中间件（仅认 API Key，绝不接受 Cookie session）
//! - 幂等性记录（Idempotency-Key + 请求哈希校验）
//! - 受控 VM 电源执行器（参数化白名单命令 + 滥用护栏 + SMBIOS UUID 双重校验 + 事务内原子幂等入队）

use axum::{
    extract::{ConnectInfo, Request, State},
    http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    Json,
};
use chrono::{NaiveDateTime, Utc};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::SqliteConnection;
use std::{
    collections::{BTreeSet, HashMap, VecDeque},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use crate::{audit, crypto, db, jobs, AppState};

// ======================== Scopes 与预设模板 ========================

#[derive(Debug, Clone, Serialize)]
pub struct ScopeMeta {
    pub id: &'static str,
    pub group: &'static str,
    pub label: &'static str,
    pub description: &'static str,
    pub risk: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScopePreset {
    pub id: &'static str,
    pub label: &'static str,
    pub description: &'static str,
    pub scopes: &'static [&'static str],
    pub stop_requires_abuse: bool,
}

pub const AVAILABLE_SCOPES: &[ScopeMeta] = &[
    ScopeMeta {
        id: "hosts:read",
        group: "主机与 VM",
        label: "读取宿主机",
        description: "读取节点列表、状态与组件信息（脱敏）",
        risk: "read",
    },
    ScopeMeta {
        id: "vms:read",
        group: "主机与 VM",
        label: "读取 VM 清单",
        description: "读取宿主机 VM 列表与 SMBIOS UUID",
        risk: "read",
    },
    ScopeMeta {
        id: "vms:power",
        group: "主机与 VM",
        label: "VM 电源控制",
        description: "执行受控停机/关机/开机/重启（异步任务）",
        risk: "high",
    },
    ScopeMeta {
        id: "abuse:read",
        group: "滥用检测",
        label: "读取滥用结果",
        description: "读取滥用检测结果、历史记录、统计与扫描进度",
        risk: "read",
    },
    ScopeMeta {
        id: "abuse:write",
        group: "滥用检测",
        label: "触发扫描/误报",
        description: "发起扫描任务与标记误报",
        risk: "write",
    },
    ScopeMeta {
        id: "qos:read",
        group: "QoS 限速",
        label: "读取 QoS 状态",
        description: "读取 QoS 节点状态、VM 额度与实时积分/档位",
        risk: "read",
    },
    ScopeMeta {
        id: "qos:write",
        group: "QoS 限速",
        label: "同步 QoS 额度",
        description: "批量或单台写入/删除 VM QoS 额度策略",
        risk: "write",
    },
    ScopeMeta {
        id: "netguard:read",
        group: "出网管控",
        label: "读取出网管控",
        description: "读取出网管控状态与 VM 白名单",
        risk: "read",
    },
    ScopeMeta {
        id: "netguard:write",
        group: "出网管控",
        label: "管理出网白名单",
        description: "增删 VM 出网白名单并触发下发",
        risk: "write",
    },
    ScopeMeta {
        id: "alerts:read",
        group: "告警与任务",
        label: "读取告警历史",
        description: "读取节点与资源告警历史",
        risk: "read",
    },
    ScopeMeta {
        id: "jobs:read",
        group: "告警与任务",
        label: "查询异步任务",
        description: "查询停机/下发等异步任务进度与结果",
        risk: "read",
    },
];

pub const PRESETS: &[ScopePreset] = &[
    ScopePreset {
        id: "readonly_monitor",
        label: "只读监控",
        description: "只读查询宿主机、VM、滥用记录、QoS 实时状态、出网管控与告警历史",
        scopes: &[
            "hosts:read",
            "vms:read",
            "abuse:read",
            "qos:read",
            "netguard:read",
            "alerts:read",
        ],
        stop_requires_abuse: true,
    },
    ScopePreset {
        id: "abuse_mitigation",
        label: "滥用处置（读+受控停机）",
        description: "读取滥用结果与 VM UUID，并允许对命中滥用的 VM 执行受控停机与任务追踪",
        scopes: &[
            "hosts:read",
            "vms:read",
            "abuse:read",
            "vms:power",
            "jobs:read",
        ],
        stop_requires_abuse: true,
    },
    ScopePreset {
        id: "qos_sync",
        label: "QoS 状态读取与额度同步",
        description: "读取节点/VM QoS 实时档位与积分，并在开/销机或升降配时同步 VM 额度",
        scopes: &["hosts:read", "qos:read", "qos:write"],
        stop_requires_abuse: true,
    },
    ScopePreset {
        id: "full_idc",
        label: "完整 IDC 面板联动",
        description: "包含全部 11 项外部集成能力，默认开启滥用停机护栏以防误停正常业务",
        scopes: &[
            "hosts:read",
            "vms:read",
            "vms:power",
            "abuse:read",
            "abuse:write",
            "qos:read",
            "qos:write",
            "netguard:read",
            "netguard:write",
            "alerts:read",
            "jobs:read",
        ],
        stop_requires_abuse: true,
    },
];

pub fn is_valid_scope(scope: &str) -> bool {
    AVAILABLE_SCOPES.iter().any(|s| s.id == scope)
}

pub fn validate_scopes(scopes: &[String]) -> Result<Vec<String>, String> {
    if scopes.is_empty() {
        return Err("至少需要选择一个权限点（scopes 不能为空）".into());
    }
    let mut dedup = BTreeSet::new();
    for raw in scopes {
        let s = raw.trim();
        if !is_valid_scope(s) {
            return Err(format!("未知权限点: {}", s));
        }
        dedup.insert(s.to_string());
    }
    Ok(dedup.into_iter().collect())
}

// ======================== API Key 生成 ========================

pub struct GeneratedKey {
    pub full_key: String,
    pub key_prefix: String,
    pub key_hash: String,
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{:02x}", b);
    }
    s
}

/// 生成专用 API Key：`pveat_live_<8位小写hex>_<48位小写hex>`
pub fn generate_api_key() -> GeneratedKey {
    let mut prefix_bytes = [0u8; 4];
    let mut secret_bytes = [0u8; 24];
    rand::rngs::OsRng.fill_bytes(&mut prefix_bytes);
    rand::rngs::OsRng.fill_bytes(&mut secret_bytes);
    let prefix_hex = hex_lower(&prefix_bytes);
    let secret_hex = hex_lower(&secret_bytes);
    let key_prefix = format!("pveat_live_{}", prefix_hex);
    let full_key = format!("{}_{}", key_prefix, secret_hex);
    let key_hash = crypto::sha256_hex(&full_key);
    GeneratedKey {
        full_key,
        key_prefix,
        key_hash,
    }
}

// ======================== 纯 Rust CIDR 匹配 ========================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cidr {
    V4 { net: Ipv4Addr, prefix: u8 },
    V6 { net: Ipv6Addr, prefix: u8 },
}

pub fn parse_cidr(raw: &str) -> Result<Cidr, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("CIDR 不能为空".into());
    }
    if let Some((ip_part, prefix_part)) = trimmed.split_once('/') {
        let ip: IpAddr = ip_part
            .trim()
            .parse()
            .map_err(|_| format!("无效的 IP 地址: {}", trimmed))?;
        let prefix: u8 = prefix_part
            .trim()
            .parse()
            .map_err(|_| format!("无效的 CIDR 前缀长度: {}", trimmed))?;
        match ip {
            IpAddr::V4(v4) => {
                if prefix > 32 {
                    return Err(format!("IPv4 CIDR 前缀长度必须在 0-32 之间: {}", trimmed));
                }
                let mask = if prefix == 0 {
                    0u32
                } else {
                    u32::MAX << (32 - prefix)
                };
                Ok(Cidr::V4 {
                    net: Ipv4Addr::from(u32::from(v4) & mask),
                    prefix,
                })
            }
            IpAddr::V6(v6) => {
                if prefix > 128 {
                    return Err(format!("IPv6 CIDR 前缀长度必须在 0-128 之间: {}", trimmed));
                }
                if let Some(v4) = v6.to_ipv4_mapped() {
                    if prefix >= 96 {
                        let v4_prefix = prefix - 96;
                        let mask = if v4_prefix == 0 {
                            0u32
                        } else {
                            u32::MAX << (32 - v4_prefix)
                        };
                        return Ok(Cidr::V4 {
                            net: Ipv4Addr::from(u32::from(v4) & mask),
                            prefix: v4_prefix,
                        });
                    }
                }
                let mask = if prefix == 0 {
                    0u128
                } else {
                    u128::MAX << (128 - prefix)
                };
                Ok(Cidr::V6 {
                    net: Ipv6Addr::from(u128::from(v6) & mask),
                    prefix,
                })
            }
        }
    } else {
        let ip: IpAddr = trimmed
            .parse()
            .map_err(|_| format!("无效的 IP 或 CIDR: {}", trimmed))?;
        match canonical_ip(ip) {
            IpAddr::V4(v4) => Ok(Cidr::V4 {
                net: v4,
                prefix: 32,
            }),
            IpAddr::V6(v6) => Ok(Cidr::V6 {
                net: v6,
                prefix: 128,
            }),
        }
    }
}

pub fn validate_cidrs(cidrs: &[String]) -> Result<Vec<String>, String> {
    if cidrs.len() > 64 {
        return Err("IP 白名单最多支持 64 条 CIDR 规则".into());
    }
    let mut out = Vec::with_capacity(cidrs.len());
    let mut seen = BTreeSet::new();
    for raw in cidrs {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        parse_cidr(trimmed)?;
        if seen.insert(trimmed.to_string()) {
            out.push(trimmed.to_string());
        }
    }
    Ok(out)
}

pub fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        other => other,
    }
}

pub fn cidr_matches(cidr: &Cidr, ip: IpAddr) -> bool {
    let ip = canonical_ip(ip);
    match (*cidr, ip) {
        (Cidr::V4 { net, prefix }, IpAddr::V4(addr)) => {
            if prefix == 0 {
                return true;
            }
            let mask = u32::MAX << (32 - prefix);
            (u32::from(net) & mask) == (u32::from(addr) & mask)
        }
        (Cidr::V6 { net, prefix }, IpAddr::V6(addr)) => {
            if prefix == 0 {
                return true;
            }
            let mask = u128::MAX << (128 - prefix);
            (u128::from(net) & mask) == (u128::from(addr) & mask)
        }
        _ => false,
    }
}

pub fn ip_in_cidrs(ip: IpAddr, cidrs: &[String]) -> bool {
    cidrs
        .iter()
        .filter_map(|raw| parse_cidr(raw).ok())
        .any(|c| cidr_matches(&c, ip))
}

fn trust_cf_connecting_ip() -> bool {
    std::env::var("TRUST_CF_CONNECTING_IP")
        .map(|v| {
            let s = v.trim();
            s == "1" || s.eq_ignore_ascii_case("true")
        })
        .unwrap_or(false)
}

pub(crate) fn parse_forwarded_ip_with_cf(headers: &HeaderMap, trust_cf: bool) -> Option<IpAddr> {
    if trust_cf {
        if let Some(val) = headers.get("cf-connecting-ip").and_then(|v| v.to_str().ok()) {
            if let Ok(ip) = val.trim().parse::<IpAddr>() {
                return Some(canonical_ip(ip));
            }
        }
    }
    if let Some(val) = headers.get("x-real-ip").and_then(|v| v.to_str().ok()) {
        if let Ok(ip) = val.trim().parse::<IpAddr>() {
            return Some(canonical_ip(ip));
        }
    }
    if let Some(val) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
        let mut fallback = None;
        for part in val.split(',').rev() {
            if let Ok(ip) = part.trim().parse::<IpAddr>() {
                let ip = canonical_ip(ip);
                if !ip.is_loopback() {
                    return Some(ip);
                }
                if fallback.is_none() {
                    fallback = Some(ip);
                }
            }
        }
        if fallback.is_some() {
            return fallback;
        }
    }
    None
}

fn parse_forwarded_ip(headers: &HeaderMap) -> Option<IpAddr> {
    parse_forwarded_ip_with_cf(headers, trust_cf_connecting_ip())
}

/// 安全提取客户端 IP：
/// - 若存在 `ConnectInfo<SocketAddr>`：仅当直连对端是 loopback（127.0.0.1 / ::1）时，
///   才信任转发头（默认优先由反代覆盖的 `X-Real-IP`，其次 `X-Forwarded-For` 最后非 loopback IP；
///   仅当显式设置 `TRUST_CF_CONNECTING_IP=1|true` 时才优先信任 `CF-Connecting-IP`）；
///   非 loopback 直连始终返回真实对端 IP，防止伪造代理头绕过 CIDR 白名单。
/// - 测试中未注入 `ConnectInfo` 时，回退读取转发头；无头则返回 `None`。
pub fn extract_client_ip(request: &Request) -> Option<IpAddr> {
    if let Some(ConnectInfo(addr)) = request.extensions().get::<ConnectInfo<SocketAddr>>() {
        let peer = canonical_ip(addr.ip());
        if !peer.is_loopback() {
            return Some(peer);
        }
        if let Some(forwarded) = parse_forwarded_ip(request.headers()) {
            return Some(forwarded);
        }
        return Some(peer);
    }
    parse_forwarded_ip(request.headers())
}

// ======================== 按 Key 限流器 ========================

const MAX_LIMITER_KEYS: usize = 4096;
const LIMITER_WINDOW: Duration = Duration::from_secs(60);

#[derive(Default)]
pub struct KeyRateLimiter {
    buckets: Mutex<HashMap<i64, VecDeque<Instant>>>,
}

impl KeyRateLimiter {
    /// 检查并记录一次请求；超限时返回 `Err(retry_after_secs)`（至少 1 秒）
    pub fn check_and_record(&self, key_id: i64, limit_per_min: u32) -> Result<(), u64> {
        let limit = limit_per_min.max(1) as usize;
        let now = Instant::now();
        let mut map = self.buckets.lock().unwrap_or_else(|e| e.into_inner());

        if !map.contains_key(&key_id) && map.len() >= MAX_LIMITER_KEYS {
            map.retain(|_, q| {
                while let Some(&front) = q.front() {
                    if now.saturating_duration_since(front) >= LIMITER_WINDOW {
                        q.pop_front();
                    } else {
                        break;
                    }
                }
                !q.is_empty()
            });
            if map.len() >= MAX_LIMITER_KEYS {
                if let Some(&evict_id) = map.keys().next() {
                    map.remove(&evict_id);
                }
            }
        }

        let q = map.entry(key_id).or_default();
        while let Some(&front) = q.front() {
            if now.saturating_duration_since(front) >= LIMITER_WINDOW {
                q.pop_front();
            } else {
                break;
            }
        }
        if q.len() >= limit {
            let oldest = q.front().copied().unwrap_or(now);
            let elapsed = now.saturating_duration_since(oldest);
            let wait = LIMITER_WINDOW
                .saturating_sub(elapsed)
                .as_secs()
                .max(1);
            return Err(wait);
        }
        q.push_back(now);
        Ok(())
    }

    #[allow(dead_code)]
    pub fn clear_key(&self, key_id: i64) {
        let mut map = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        map.remove(&key_id);
    }
}

// ======================== 响应与错误封装 ========================

#[derive(Debug)]
pub struct IntegrationError {
    pub status: StatusCode,
    pub code: &'static str,
    pub message: String,
    pub retry_after: Option<u64>,
}

impl IntegrationError {
    pub fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
            retry_after: None,
        }
    }

    pub fn unauthorized(message: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, "UNAUTHORIZED", message)
    }

    pub fn invalid_param(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "INVALID_PARAM", message)
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, "NOT_FOUND", message)
    }

    pub fn conflict(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, code, message)
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, "INTERNAL_ERROR", message)
    }

    pub fn rate_limited(retry_after: u64) -> Self {
        Self {
            status: StatusCode::TOO_MANY_REQUESTS,
            code: "RATE_LIMITED",
            message: format!("请求频率超限，请在 {} 秒后重试", retry_after),
            retry_after: Some(retry_after),
        }
    }
}

impl From<sqlx::Error> for IntegrationError {
    fn from(e: sqlx::Error) -> Self {
        tracing::error!("Integration API DB error: {}", e);
        Self::internal("数据库操作失败")
    }
}

impl IntoResponse for IntegrationError {
    fn into_response(self) -> Response {
        let mut resp = (
            self.status,
            Json(json!({
                "ok": false,
                "error": self.message,
                "code": self.code,
            })),
        )
            .into_response();
        resp.headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        if let Some(secs) = self.retry_after {
            if let Ok(v) = HeaderValue::from_str(&secs.to_string()) {
                resp.headers_mut().insert(header::RETRY_AFTER, v);
            }
        }
        resp
    }
}

pub struct IntegrationResponse {
    pub status: StatusCode,
    pub body: Value,
    pub replayed: bool,
}

impl IntegrationResponse {
    pub fn ok(data: Value) -> Self {
        Self {
            status: StatusCode::OK,
            body: json!({ "ok": true, "data": data }),
            replayed: false,
        }
    }

    pub fn raw(status: StatusCode, body: Value) -> Self {
        Self {
            status,
            body,
            replayed: false,
        }
    }

    pub fn replayed(status: StatusCode, body: Value) -> Self {
        Self {
            status,
            body,
            replayed: true,
        }
    }
}

impl IntoResponse for IntegrationResponse {
    fn into_response(self) -> Response {
        let mut resp = (self.status, Json(self.body)).into_response();
        resp.headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        if self.replayed {
            resp.headers_mut().insert(
                HeaderName::from_static("x-idempotency-replayed"),
                HeaderValue::from_static("true"),
            );
        }
        resp
    }
}

// ======================== Key 元数据与调用者上下文 ========================

#[derive(Debug, Clone, Serialize)]
pub struct IntegrationKeyMeta {
    pub id: i64,
    pub name: String,
    pub description: String,
    pub key_prefix: String,
    pub scopes: Vec<String>,
    pub allowed_host_ids: Vec<i64>,
    pub allowed_vmids: Vec<String>,
    pub allowed_cidrs: Vec<String>,
    pub stop_requires_abuse: bool,
    pub rate_limit_per_min: i64,
    pub enabled: bool,
    pub expires_at: Option<String>,
    pub last_used_at: Option<String>,
    pub last_used_ip: Option<String>,
    pub created_by: String,
    pub created_at: Option<String>,
    pub updated_at: Option<String>,
    pub revoked_at: Option<String>,
}

#[derive(Debug, sqlx::FromRow)]
pub struct IntegrationKeyRow {
    pub id: i64,
    pub name: String,
    pub description: String,
    pub key_prefix: String,
    pub scopes_json: String,
    pub allowed_host_ids_json: Option<String>,
    pub allowed_vmids_json: Option<String>,
    pub allowed_cidrs_json: Option<String>,
    pub stop_requires_abuse: i64,
    pub rate_limit_per_min: i64,
    pub enabled: i64,
    pub expires_at: Option<String>,
    pub last_used_at: Option<String>,
    pub last_used_ip: Option<String>,
    pub created_by: String,
    pub created_at: Option<String>,
    pub updated_at: Option<String>,
    pub revoked_at: Option<String>,
}

impl IntegrationKeyRow {
    pub fn into_meta(self) -> IntegrationKeyMeta {
        let scopes: Vec<String> = serde_json::from_str(&self.scopes_json).unwrap_or_default();
        let allowed_host_ids: Vec<i64> = self
            .allowed_host_ids_json
            .as_deref()
            .and_then(|s| serde_json::from_str(s).ok())
            .unwrap_or_default();
        let allowed_vmids: Vec<String> = self
            .allowed_vmids_json
            .as_deref()
            .and_then(|s| serde_json::from_str(s).ok())
            .unwrap_or_default();
        let allowed_cidrs: Vec<String> = self
            .allowed_cidrs_json
            .as_deref()
            .and_then(|s| serde_json::from_str(s).ok())
            .unwrap_or_default();
        IntegrationKeyMeta {
            id: self.id,
            name: self.name,
            description: self.description,
            key_prefix: self.key_prefix,
            scopes,
            allowed_host_ids,
            allowed_vmids,
            allowed_cidrs,
            stop_requires_abuse: self.stop_requires_abuse != 0,
            rate_limit_per_min: self.rate_limit_per_min,
            enabled: self.enabled != 0,
            expires_at: self.expires_at,
            last_used_at: self.last_used_at,
            last_used_ip: self.last_used_ip,
            created_by: self.created_by,
            created_at: self.created_at,
            updated_at: self.updated_at,
            revoked_at: self.revoked_at,
        }
    }
}

pub const KEY_SELECT_COLUMNS: &str = "id, name, description, key_prefix, scopes_json, \
    allowed_host_ids_json, allowed_vmids_json, allowed_cidrs_json, \
    stop_requires_abuse, rate_limit_per_min, enabled, \
    CAST(expires_at AS TEXT) AS expires_at, \
    CAST(last_used_at AS TEXT) AS last_used_at, \
    last_used_ip, created_by, \
    CAST(created_at AS TEXT) AS created_at, \
    CAST(updated_at AS TEXT) AS updated_at, \
    CAST(revoked_at AS TEXT) AS revoked_at";

#[derive(Debug, Clone)]
pub struct IntegrationCaller {
    pub id: i64,
    pub name: String,
    pub key_prefix: String,
    pub scopes: BTreeSet<String>,
    pub allowed_host_ids: Option<BTreeSet<i64>>,
    pub allowed_vmids: Option<BTreeSet<String>>,
    pub stop_requires_abuse: bool,
    pub rate_limit_per_min: i64,
    pub client_ip: Option<String>,
}

pub fn normalize_vmid_key(vmid: &str) -> String {
    let t = vmid.trim();
    match t.parse::<u64>() {
        Ok(n) => n.to_string(),
        Err(_) => t.to_string(),
    }
}

impl IntegrationCaller {
    pub fn actor(&self) -> String {
        format!("apikey:{}#{}", self.name, self.id)
    }

    pub fn require_scope(&self, scope: &str) -> Result<(), IntegrationError> {
        if self.scopes.contains(scope) {
            Ok(())
        } else {
            Err(IntegrationError::new(
                StatusCode::FORBIDDEN,
                "INSUFFICIENT_SCOPE",
                format!("API Key 缺少所需权限点: {}", scope),
            ))
        }
    }

    pub fn has_host_restriction(&self) -> bool {
        self.allowed_host_ids.is_some()
    }

    pub fn has_vm_restriction(&self) -> bool {
        self.allowed_vmids.is_some()
    }

    pub fn host_allowed(&self, host_id: i64) -> bool {
        match &self.allowed_host_ids {
            Some(set) => set.contains(&host_id),
            None => true,
        }
    }

    pub fn vm_allowed(&self, vmid: &str) -> bool {
        match &self.allowed_vmids {
            Some(set) => set.contains(&normalize_vmid_key(vmid)),
            None => true,
        }
    }

    pub fn check_host_scope(&self, host_id: i64) -> Result<(), IntegrationError> {
        if self.host_allowed(host_id) {
            Ok(())
        } else {
            Err(IntegrationError::new(
                StatusCode::FORBIDDEN,
                "HOST_OUT_OF_SCOPE",
                format!("主机 {} 不在当前 API Key 允许的作用域内", host_id),
            ))
        }
    }

    pub fn check_vm_scope(&self, vmid: &str) -> Result<(), IntegrationError> {
        if self.vm_allowed(vmid) {
            Ok(())
        } else {
            Err(IntegrationError::new(
                StatusCode::FORBIDDEN,
                "VM_OUT_OF_SCOPE",
                format!("VM {} 不在当前 API Key 允许的作用域内", vmid),
            ))
        }
    }
}

// ======================== 认证中间件 ========================

fn extract_api_key(headers: &HeaderMap) -> Option<&str> {
    if let Some(auth) = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()) {
        if let Some(bearer) = auth.strip_prefix("Bearer ") {
            return Some(bearer.trim());
        }
    }
    if let Some(xkey) = headers.get("x-api-key").and_then(|v| v.to_str().ok()) {
        return Some(xkey.trim());
    }
    None
}

fn parse_utc_datetime(raw: &str) -> Option<chrono::DateTime<Utc>> {
    let trimmed = raw.trim();
    if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(trimmed) {
        return Some(dt.with_timezone(&Utc));
    }
    if let Ok(naive) = NaiveDateTime::parse_from_str(trimmed, "%Y-%m-%d %H:%M:%S") {
        return Some(naive.and_utc());
    }
    if let Ok(naive) = NaiveDateTime::parse_from_str(trimmed, "%Y-%m-%dT%H:%M:%S") {
        return Some(naive.and_utc());
    }
    None
}

/// 外部集成 API 认证中间件：仅接受 API Key，绝不接受 Web 管理 Cookie session
pub async fn auth_middleware(
    State(state): State<Arc<AppState>>,
    mut request: Request,
    next: Next,
) -> Response {
    let raw_key = match extract_api_key(request.headers()) {
        Some(k) if !k.is_empty() && k.len() <= 256 && k.bytes().all(|b| b.is_ascii_graphic()) => k,
        Some(_) => return IntegrationError::unauthorized("API Key 格式无效").into_response(),
        None => {
            return IntegrationError::unauthorized(
                "缺少 API Key（请提供 Authorization: Bearer <key> 或 X-API-Key 请求头）",
            )
            .into_response()
        }
    };

    let key_hash = crypto::sha256_hex(raw_key);
    let sql = format!(
        "SELECT {} FROM integration_api_keys WHERE key_hash = ?",
        KEY_SELECT_COLUMNS
    );
    let row = match sqlx::query_as::<_, IntegrationKeyRow>(&sql)
        .bind(&key_hash)
        .fetch_optional(&state.db)
        .await
    {
        Ok(Some(r)) => r,
        Ok(None) => return IntegrationError::unauthorized("API Key 无效").into_response(),
        Err(e) => {
            tracing::error!("查询 integration_api_keys 失败: {}", e);
            return IntegrationError::internal("鉴权服务暂时不可用").into_response();
        }
    };

    let meta = row.into_meta();
    if meta.revoked_at.is_some() {
        return IntegrationError::unauthorized("API Key 已被吊销").into_response();
    }
    if !meta.enabled {
        return IntegrationError::unauthorized("API Key 已被停用").into_response();
    }
    if let Some(exp_str) = &meta.expires_at {
        match parse_utc_datetime(exp_str) {
            Some(exp_dt) if exp_dt <= Utc::now() => {
                return IntegrationError::unauthorized("API Key 已过期").into_response();
            }
            None => {
                tracing::warn!(key_id = meta.id, "无法解析 API Key 过期时间，默认按过期拒绝");
                return IntegrationError::unauthorized("API Key 过期时间异常").into_response();
            }
            _ => {}
        }
    }

    let client_ip = extract_client_ip(&request);
    if !meta.allowed_cidrs.is_empty() {
        let allowed = client_ip.is_some_and(|ip| ip_in_cidrs(ip, &meta.allowed_cidrs));
        if !allowed {
            return IntegrationError::new(
                StatusCode::FORBIDDEN,
                "IP_NOT_ALLOWED",
                "当前来源 IP 不在 API Key 允许的 CIDR 白名单内",
            )
            .into_response();
        }
    }

    let limit = meta.rate_limit_per_min.clamp(1, 6000) as u32;
    if let Err(wait) = state.integration_limiter.check_and_record(meta.id, limit) {
        return IntegrationError::rate_limited(wait).into_response();
    }

    let client_ip_str = client_ip.map(|ip| ip.to_string());
    if let Err(e) = sqlx::query(
        "UPDATE integration_api_keys SET last_used_at = CURRENT_TIMESTAMP, last_used_ip = ? WHERE id = ?",
    )
    .bind(&client_ip_str)
    .bind(meta.id)
    .execute(&state.db)
    .await
    {
        tracing::warn!(key_id = meta.id, "更新 API Key 最近使用信息失败: {}", e);
    }

    let allowed_host_ids = if meta.allowed_host_ids.is_empty() {
        None
    } else {
        Some(meta.allowed_host_ids.into_iter().collect())
    };
    let allowed_vmids = if meta.allowed_vmids.is_empty() {
        None
    } else {
        Some(
            meta.allowed_vmids
                .into_iter()
                .map(|v| normalize_vmid_key(&v))
                .collect(),
        )
    };

    let caller = IntegrationCaller {
        id: meta.id,
        name: meta.name,
        key_prefix: meta.key_prefix,
        scopes: meta.scopes.into_iter().collect(),
        allowed_host_ids,
        allowed_vmids,
        stop_requires_abuse: meta.stop_requires_abuse,
        rate_limit_per_min: meta.rate_limit_per_min,
        client_ip: client_ip_str,
    };
    request.extensions_mut().insert(caller);

    let mut resp = next.run(request).await;
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

// ======================== 幂等性支持 ========================

pub fn extract_idempotency_key(
    headers: &HeaderMap,
    required: bool,
) -> Result<Option<String>, IntegrationError> {
    match headers.get("idempotency-key") {
        None => {
            if required {
                Err(IntegrationError::new(
                    StatusCode::BAD_REQUEST,
                    "IDEMPOTENCY_KEY_REQUIRED",
                    "此写操作必须提供 Idempotency-Key 请求头",
                ))
            } else {
                Ok(None)
            }
        }
        Some(val) => {
            let s = val
                .to_str()
                .map_err(|_| IntegrationError::invalid_param("Idempotency-Key 必须为可见 ASCII"))?
                .trim();
            if s.is_empty()
                || s.len() > 128
                || !s.bytes().all(|b| b.is_ascii_graphic())
            {
                return Err(IntegrationError::invalid_param(
                    "Idempotency-Key 须为 1-128 位不含空白的可见 ASCII 字符",
                ));
            }
            Ok(Some(s.to_string()))
        }
    }
}

pub fn hash_idempotent_request(method: &str, canonical_path: &str, canonical_body: &Value) -> String {
    let envelope = json!({
        "method": method,
        "path": canonical_path,
        "body": canonical_body,
    });
    crypto::sha256_hex(&envelope.to_string())
}

pub async fn lookup_idempotency(
    conn: &mut SqliteConnection,
    key_id: i64,
    idem_key: &str,
    request_hash: &str,
) -> Result<Option<IntegrationResponse>, IntegrationError> {
    let row: Option<(String, i64, String)> = sqlx::query_as(
        "SELECT request_hash, status_code, response_json FROM integration_idempotency \
         WHERE key_id = ? AND idempotency_key = ?",
    )
    .bind(key_id)
    .bind(idem_key)
    .fetch_optional(conn)
    .await?;

    let Some((stored_hash, status_code, response_json)) = row else {
        return Ok(None);
    };
    if stored_hash != request_hash {
        return Err(IntegrationError::conflict(
            "IDEMPOTENCY_CONFLICT",
            "该 Idempotency-Key 已被用于不同的请求目标或参数，请更换新的幂等键",
        ));
    }
    let status = StatusCode::from_u16(status_code as u16).unwrap_or(StatusCode::OK);
    let body: Value = serde_json::from_str(&response_json).unwrap_or_else(|_| json!({"ok": true}));
    Ok(Some(IntegrationResponse::replayed(status, body)))
}

pub async fn save_idempotency(
    conn: &mut SqliteConnection,
    key_id: i64,
    idem_key: &str,
    method: &str,
    path: &str,
    request_hash: &str,
    status: StatusCode,
    response: &Value,
) -> Result<(), IntegrationError> {
    sqlx::query(
        "INSERT INTO integration_idempotency \
         (key_id, idempotency_key, method, path, request_hash, status_code, response_json) \
         VALUES (?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(key_id)
    .bind(idem_key)
    .bind(method)
    .bind(path)
    .bind(request_hash)
    .bind(status.as_u16() as i64)
    .bind(response.to_string())
    .execute(&mut *conn)
    .await?;

    let _ = sqlx::query(
        "DELETE FROM integration_idempotency WHERE created_at < datetime('now', '-7 days')",
    )
    .execute(&mut *conn)
    .await;
    Ok(())
}

// ======================== 受控 VM 电源执行器 ========================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum VmPowerAction {
    Shutdown,
    Stop,
    Start,
    Reboot,
}

impl VmPowerAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Shutdown => "shutdown",
            Self::Stop => "stop",
            Self::Start => "start",
            Self::Reboot => "reboot",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "shutdown" => Some(Self::Shutdown),
            "stop" => Some(Self::Stop),
            "start" => Some(Self::Start),
            "reboot" => Some(Self::Reboot),
            _ => None,
        }
    }
}

pub fn validate_vmid(raw: &str) -> Result<u32, IntegrationError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Err(IntegrationError::invalid_param(
            "VMID 必须为 1-999999999 之间的正整数",
        ));
    }
    let v: u64 = trimmed
        .parse()
        .map_err(|_| IntegrationError::invalid_param("VMID 必须为 1-999999999 之间的正整数"))?;
    if !(1..=999_999_999).contains(&v) {
        return Err(IntegrationError::invalid_param(
            "VMID 必须为 1-999999999 之间的正整数",
        ));
    }
    Ok(v as u32)
}

pub fn validate_vm_uuid_opt(raw: Option<&str>) -> Result<Option<String>, IntegrationError> {
    let Some(s) = raw else {
        return Ok(None);
    };
    let trimmed = s.trim();
    let bytes = trimmed.as_bytes();
    let valid = bytes.len() == 36
        && bytes
            .iter()
            .enumerate()
            .all(|(i, &b)| match i {
                8 | 13 | 18 | 23 => b == b'-',
                _ => b.is_ascii_hexdigit(),
            });
    if !valid {
        return Err(IntegrationError::invalid_param(
            "expected_vm_uuid 格式无效，须为标准 36 位 UUID",
        ));
    }
    Ok(Some(trimmed.to_ascii_lowercase()))
}

/// 构造完全参数化的白名单 VM 电源命令（零字符串注入风险；内部再次强校验 UUID 防御纵深）
pub fn build_vm_power_command(
    vmid: u32,
    action: VmPowerAction,
    timeout_secs: i64,
    expected_vm_uuid: Option<&str>,
) -> Result<String, IntegrationError> {
    let validated_uuid = validate_vm_uuid_opt(expected_vm_uuid)?;
    let timeout = timeout_secs.clamp(15, 300);
    let action_cmd = match action {
        VmPowerAction::Shutdown => format!(
            "qm status {vmid} | grep -q 'status: stopped' && echo 'ALREADY_STOPPED' || qm shutdown {vmid} --timeout {timeout}"
        ),
        VmPowerAction::Stop => format!(
            "qm status {vmid} | grep -q 'status: stopped' && echo 'ALREADY_STOPPED' || qm stop {vmid} --timeout {timeout}"
        ),
        VmPowerAction::Start => format!(
            "qm status {vmid} | grep -q 'status: running' && echo 'ALREADY_RUNNING' || qm start {vmid}"
        ),
        VmPowerAction::Reboot => format!("qm reboot {vmid} --timeout {timeout}"),
    };
    if let Some(uuid_lower) = validated_uuid {
        Ok(format!(
            "u=$(qm config {vmid} 2>/dev/null | grep -oE 'uuid=[0-9a-fA-F-]{{36}}' | head -1 | cut -d= -f2 | tr 'A-F' 'a-f'); \
             [ \"$u\" = '{uuid_lower}' ] || {{ echo \"UUID_MISMATCH: expected={uuid_lower} actual=${{u:-none}}\" >&2; exit 2; }}; \
             {action_cmd}"
        ))
    } else {
        Ok(action_cmd)
    }
}

pub struct VmPowerRequest {
    pub host_id: i64,
    pub vmid_raw: String,
    pub action: VmPowerAction,
    pub expected_vm_uuid: Option<String>,
    pub timeout_secs: Option<i64>,
    pub reason: Option<String>,
    pub idempotency_key: String,
    /// 路径端点后缀：`"power"` 或 `"stop"`（用于构造不含前导零别名的规范化路径）
    pub endpoint_suffix: &'static str,
}

/// 校验并原子入队受控 VM 电源任务（同一 BEGIN IMMEDIATE 事务内检查幂等键 + 写入签名任务 + 严格审计 + 写入幂等记录）
pub async fn enqueue_vm_power(
    state: &Arc<AppState>,
    caller: &IntegrationCaller,
    req: VmPowerRequest,
) -> Result<IntegrationResponse, IntegrationError> {
    caller.require_scope("vms:power")?;
    caller.check_host_scope(req.host_id)?;

    let vmid = validate_vmid(&req.vmid_raw)?;
    let vmid_str = vmid.to_string();
    caller.check_vm_scope(&vmid_str)?;

    let expected_uuid = validate_vm_uuid_opt(req.expected_vm_uuid.as_deref())?;
    let timeout_secs = req.timeout_secs.unwrap_or(60).clamp(15, 300);
    let reason = req
        .reason
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.chars().take(256).collect::<String>());

    let canonical_path = format!(
        "/api/integration/v1/hosts/{}/vms/{}/{}",
        req.host_id, vmid_str, req.endpoint_suffix
    );
    let canonical_body = json!({
        "host_id": req.host_id,
        "vmid": vmid_str,
        "action": req.action.as_str(),
        "expected_vm_uuid": expected_uuid,
        "timeout_secs": timeout_secs,
        "reason": reason,
    });
    let req_hash = hash_idempotent_request("POST", &canonical_path, &canonical_body);

    // 1. 先检查是否幂等重放（避免重复验证变化后的状态或重复写审计）
    {
        let mut conn = state.db.acquire().await?;
        if let Some(replayed) =
            lookup_idempotency(&mut conn, caller.id, &req.idempotency_key, &req_hash).await?
        {
            return Ok(replayed);
        }
    }

    // 2. 校验主机存在、指纹已确认、SSH 凭据非空可用（拒绝 SshAuth::None 与空白凭据）
    let host = db::get_host(&state.db, req.host_id)
        .await
        .map_err(|_| IntegrationError::not_found(format!("主机 {} 不存在", req.host_id)))?;
    if host.host_key_status.as_deref() != Some("confirmed") {
        return Err(IntegrationError::conflict(
            "CONFLICT",
            "目标主机 SSH 指纹尚未确认，拒绝执行电源操作",
        ));
    }
    match crate::deploy::SshAuth::from_host(
        host.password_encrypted.as_deref(),
        host.ssh_key_encrypted.as_deref(),
        &state.master_key,
    ) {
        Ok(crate::deploy::SshAuth::KeyContent(k)) if !k.trim().is_empty() => {}
        Ok(crate::deploy::SshAuth::Password(p)) if !p.trim().is_empty() => {}
        _ => {
            return Err(IntegrationError::conflict(
                "CONFLICT",
                "目标主机未配置可用的 SSH 凭据，无法执行受控电源操作",
            ));
        }
    }

    // 3. stop_requires_abuse 护栏校验（省略 expected_vm_uuid 时自动绑定滥用记录的 UUID；若均缺失则失败关闭）
    let effective_uuid: Option<String> = if caller.stop_requires_abuse {
        if matches!(req.action, VmPowerAction::Start | VmPowerAction::Reboot) {
            return Err(IntegrationError::new(
                StatusCode::FORBIDDEN,
                "ABUSE_GUARD_BLOCKED",
                "当前 API Key 开启了滥用停机护栏（stop_requires_abuse），禁止执行 start/reboot",
            ));
        }
        let abuse_row: Option<(String, Option<String>)> = sqlx::query_as(
            "SELECT status, vm_uuid FROM results \
             WHERE host_id = ? AND (vmid = ? OR CAST(vmid AS INTEGER) = ?) \
             AND status IN ('detected', 'confirmed') \
             ORDER BY id DESC LIMIT 1",
        )
        .bind(req.host_id)
        .bind(&vmid_str)
        .bind(vmid as i64)
        .fetch_optional(&state.db)
        .await?;

        let Some((_status, raw_result_uuid)) = abuse_row else {
            return Err(IntegrationError::new(
                StatusCode::FORBIDDEN,
                "ABUSE_GUARD_BLOCKED",
                "当前 API Key 开启了滥用停机护栏，目标 VM 不存在处于 detected/confirmed 状态的滥用记录",
            ));
        };
        let result_uuid = match raw_result_uuid
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw) => match validate_vm_uuid_opt(Some(raw)) {
                Ok(valid) => valid,
                Err(_) => {
                    return Err(IntegrationError::conflict(
                        "UUID_MISMATCH",
                        "滥用记录中的 SMBIOS UUID 格式异常，为防止误操作已拒绝自动停机",
                    ));
                }
            },
            None => None,
        };
        if let (Some(exp), Some(actual)) = (&expected_uuid, &result_uuid) {
            if exp != actual {
                return Err(IntegrationError::conflict(
                    "UUID_MISMATCH",
                    "目标 VM 在滥用记录中的 SMBIOS UUID 与 expected_vm_uuid 不一致，已阻止操作以防 VMID 复用串扰",
                ));
            }
        }
        let bound = expected_uuid.clone().or(result_uuid);
        if bound.is_none() {
            return Err(IntegrationError::conflict(
                "UUID_MISMATCH",
                "该滥用记录缺少 SMBIOS UUID 且未传入 expected_vm_uuid，为防止 VMID 复用误停机已拒绝操作",
            ));
        }
        bound
    } else {
        expected_uuid.clone()
    };

    // 4. vms 表 active 记录 UUID 校验（防 VMID 复用串扰，含护栏自动绑定的 effective_uuid）
    if let Some(exp) = &effective_uuid {
        let active_uuid: Option<Option<String>> = sqlx::query_scalar(
            "SELECT smbios_uuid FROM vms WHERE host_id = ? AND vmid = ? AND status = 'active' LIMIT 1",
        )
        .bind(req.host_id)
        .bind(vmid as i64)
        .fetch_optional(&state.db)
        .await?;
        if let Some(Some(actual)) = active_uuid {
            let actual_trimmed = actual.trim();
            if !actual_trimmed.is_empty() && !actual_trimmed.eq_ignore_ascii_case(exp) {
                return Err(IntegrationError::conflict(
                    "UUID_MISMATCH",
                    "目标 VM 在资产表中的 SMBIOS UUID 与预期 UUID 不一致，已阻止操作以防 VMID 复用串扰",
                ));
            }
        }
    }

    // 5. 构造白名单命令并在同一 BEGIN IMMEDIATE 事务中原子检查幂等键 + 写入签名任务 + 严格审计 + 写入幂等记录
    let actor = caller.actor();
    let audit_detail = json!({
        "vmid": vmid_str,
        "action": req.action.as_str(),
        "timeout_secs": timeout_secs,
        "expected_vm_uuid": effective_uuid,
        "reason": reason,
        "idempotency_key": req.idempotency_key,
    })
    .to_string();

    let cmd = build_vm_power_command(vmid, req.action, timeout_secs, effective_uuid.as_deref())?;
    let spec = jobs::JobSpec {
        kind: "vm.power".to_string(),
        failure_policy: jobs::POLICY_FAIL_CLOSED.to_string(),
        timeout_secs: (timeout_secs + 30).max(60),
        queue_ttl_secs: 1800,
        steps: vec![jobs::StepSpec {
            name: format!("VM {} {}", vmid_str, req.action.as_str()),
            command: cmd,
            rollback_command: None,
            rerun_safe: false,
        }],
    };

    let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await?;
    if let Some(replayed) =
        lookup_idempotency(&mut tx, caller.id, &req.idempotency_key, &req_hash).await?
    {
        tx.rollback().await?;
        return Ok(replayed);
    }

    let (job_id, _seq) =
        jobs::insert_signed(&mut tx, &state.master_key, req.host_id, &spec, &actor)
            .await
            .map_err(|e| {
                tracing::error!(host_id = req.host_id, "创建电源任务失败: {}", e);
                IntegrationError::internal("创建电源任务失败")
            })?;

    audit::log_strict_tx(
        &mut tx,
        &actor,
        "integration.vm.power",
        Some("host"),
        Some(req.host_id),
        Some(&audit_detail),
        caller.client_ip.as_deref(),
    )
    .await
    .map_err(|e| {
        tracing::error!(host_id = req.host_id, "写入严格审计日志失败: {}", e);
        IntegrationError::internal("审计日志写入失败，已阻断操作")
    })?;

    let body = json!({
        "ok": true,
        "data": {
            "job_id": job_id,
            "host_id": req.host_id,
            "vmid": vmid_str,
            "action": req.action.as_str(),
            "status": "queued",
        }
    });

    save_idempotency(
        &mut tx,
        caller.id,
        &req.idempotency_key,
        "POST",
        &canonical_path,
        &req_hash,
        StatusCode::ACCEPTED,
        &body,
    )
    .await?;

    tx.commit().await?;

    jobs::resume_background(state.clone(), job_id);
    Ok(IntegrationResponse::raw(StatusCode::ACCEPTED, body))
}

// ======================== 供测试与内部模块使用的查询辅助 ========================

pub async fn fetch_key_meta_conn(
    conn: &mut SqliteConnection,
    id: i64,
) -> Result<Option<IntegrationKeyMeta>, sqlx::Error> {
    let sql = format!(
        "SELECT {} FROM integration_api_keys WHERE id = ?",
        KEY_SELECT_COLUMNS
    );
    Ok(sqlx::query_as::<_, IntegrationKeyRow>(&sql)
        .bind(id)
        .fetch_optional(conn)
        .await?
        .map(IntegrationKeyRow::into_meta))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn api_key_format_and_prefix() {
        let g = generate_api_key();
        assert!(g.full_key.starts_with("pveat_live_"));
        assert_eq!(g.key_prefix.len(), 19);
        assert!(g.full_key.starts_with(&format!("{}_", g.key_prefix)));
        // pveat_live_ (11) + 8 + _ (1) + 48 = 68
        assert_eq!(g.full_key.len(), 68);
        assert_eq!(g.key_hash, crypto::sha256_hex(&g.full_key));
    }

    #[test]
    fn cidr_v4_and_v6_matching() {
        let c4 = parse_cidr("203.0.113.10/24").unwrap();
        assert!(cidr_matches(&c4, "203.0.113.1".parse().unwrap()));
        assert!(cidr_matches(&c4, "203.0.113.255".parse().unwrap()));
        assert!(!cidr_matches(&c4, "203.0.114.1".parse().unwrap()));
        // IPv4-mapped IPv6 也应匹配 IPv4 CIDR
        assert!(cidr_matches(&c4, "::ffff:203.0.113.42".parse().unwrap()));

        let bare4 = parse_cidr("198.51.100.7").unwrap();
        assert!(cidr_matches(&bare4, "198.51.100.7".parse().unwrap()));
        assert!(!cidr_matches(&bare4, "198.51.100.8".parse().unwrap()));

        let any4 = parse_cidr("0.0.0.0/0").unwrap();
        assert!(cidr_matches(&any4, "1.2.3.4".parse().unwrap()));

        let c6 = parse_cidr("2001:db8:abcd::/48").unwrap();
        assert!(cidr_matches(&c6, "2001:db8:abcd:1::42".parse().unwrap()));
        assert!(!cidr_matches(&c6, "2001:db8:abce::1".parse().unwrap()));

        let bare6 = parse_cidr("2001:db8::1").unwrap();
        assert!(cidr_matches(&bare6, "2001:db8::1".parse().unwrap()));
        assert!(!cidr_matches(&bare6, "2001:db8::2".parse().unwrap()));

        let any6 = parse_cidr("::/0").unwrap();
        assert!(cidr_matches(&any6, "2001:db8::99".parse().unwrap()));

        // L5: IPv4-mapped IPv6 CIDR 规范化为 IPv4 CIDR
        let mapped_cidr = parse_cidr("::ffff:203.0.113.0/120").unwrap();
        assert_eq!(
            mapped_cidr,
            Cidr::V4 {
                net: Ipv4Addr::new(203, 0, 113, 0),
                prefix: 24,
            }
        );
        assert!(cidr_matches(&mapped_cidr, "203.0.113.55".parse().unwrap()));
        assert!(cidr_matches(&mapped_cidr, "::ffff:203.0.113.55".parse().unwrap()));
        assert!(!cidr_matches(&mapped_cidr, "203.0.114.1".parse().unwrap()));

        let mapped_bare = parse_cidr("::ffff:198.51.100.7").unwrap();
        assert_eq!(
            mapped_bare,
            Cidr::V4 {
                net: Ipv4Addr::new(198, 51, 100, 7),
                prefix: 32,
            }
        );
        assert!(cidr_matches(&mapped_bare, "198.51.100.7".parse().unwrap()));

        assert!(parse_cidr("1.2.3.4/33").is_err());
        assert!(parse_cidr("2001:db8::/129").is_err());
        assert!(parse_cidr("not-an-ip").is_err());
    }

    #[test]
    fn forwarded_ip_ignores_cf_header_unless_explicitly_trusted() {
        let mut hdrs = HeaderMap::new();
        hdrs.insert("cf-connecting-ip", HeaderValue::from_static("203.0.113.10"));
        hdrs.insert("x-real-ip", HeaderValue::from_static("198.51.100.99"));
        // 默认不信任 CF-Connecting-IP，取反代覆盖的 X-Real-IP
        assert_eq!(
            parse_forwarded_ip_with_cf(&hdrs, false),
            Some("198.51.100.99".parse().unwrap())
        );
        // 仅显式信任时才优先读取 CF-Connecting-IP
        assert_eq!(
            parse_forwarded_ip_with_cf(&hdrs, true),
            Some("203.0.113.10".parse().unwrap())
        );
    }

    #[test]
    fn vm_power_command_is_parameterized_and_injection_free() {
        let cmd = build_vm_power_command(
            205,
            VmPowerAction::Shutdown,
            90,
            Some("550E8400-E29B-41D4-A716-446655440000"),
        )
        .unwrap();
        assert!(cmd.contains("qm config 205"));
        assert!(cmd.contains("[ \"$u\" = '550e8400-e29b-41d4-a716-446655440000' ]"));
        assert!(cmd.contains("qm shutdown 205 --timeout 90"));

        let stop_cmd = build_vm_power_command(205, VmPowerAction::Stop, 5, None).unwrap();
        assert!(stop_cmd.contains("qm stop 205 --timeout 15"));
        assert!(!stop_cmd.contains("UUID_MISMATCH"));

        let start_cmd = build_vm_power_command(205, VmPowerAction::Start, 60, None).unwrap();
        assert!(start_cmd.contains("qm start 205"));

        let reboot_cmd = build_vm_power_command(205, VmPowerAction::Reboot, 999, None).unwrap();
        assert!(reboot_cmd.contains("qm reboot 205 --timeout 300"));

        // 防御纵深：build_vm_power_command 自身拒绝任何非法/注入 UUID
        assert!(build_vm_power_command(205, VmPowerAction::Stop, 60, Some("\"; id; #")).is_err());
        assert!(build_vm_power_command(205, VmPowerAction::Stop, 60, Some("$(whoami)")).is_err());
        assert!(build_vm_power_command(205, VmPowerAction::Stop, 60, Some("")).is_err());

        assert!(validate_vmid("100; rm -rf /").is_err());
        assert!(validate_vmid("0").is_err());
        assert!(validate_vm_uuid_opt(Some("550e8400;id")).is_err());
        assert!(validate_vm_uuid_opt(Some("")).is_err());
    }
}
