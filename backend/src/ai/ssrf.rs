//! 防 SSRF 的出站 HTTP 客户端与 URL 校验（用于 BYOK 与第三方公网 LLM API）
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::redirect::Policy;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use url::Url;

/// 预设主流官方 LLM API 域名（当 byok_policy == 'official_only' 时使用）
pub const OFFICIAL_LLM_DOMAINS: &[&str] = &[
    "api.anthropic.com",
    "api.openai.com",
    "api.deepseek.com",
    "openrouter.ai",
    "generativelanguage.googleapis.com",
    "api.groq.com",
    "api.mistral.ai",
    "api.x.ai",
    "dashscope.aliyuncs.com",
    "ark.cn-beijing.volces.com",
    "api.moonshot.cn",
    "api.minimax.chat",
    "api.siliconflow.cn",
    "open.bigmodel.cn",
];

/// 判断 IPv4 是否属于禁止公网客户端访问的保留/内网/元数据段
pub fn is_forbidden_v4(ip: Ipv4Addr) -> bool {
    let oct = ip.octets();
    ip.is_loopback()                                // 127.0.0.0/8
        || ip.is_private()                          // 10/8, 172.16/12, 192.168/16
        || ip.is_link_local()                       // 169.254.0.0/16 (含云元数据 169.254.169.254)
        || ip.is_unspecified()                      // 0.0.0.0/8
        || oct[0] == 0
        || ip.is_broadcast()                        // 255.255.255.255
        || ip.is_multicast()                        // 224.0.0.0/4
        || (oct[0] == 100 && (oct[1] & 0b1100_0000) == 64) // 100.64.0.0/10 (CGNAT / Tailscale)
        || (oct[0] == 192 && oct[1] == 0 && oct[2] == 0)   // 192.0.0.0/24
        || (oct[0] == 192 && oct[1] == 0 && oct[2] == 2)   // TEST-NET-1
        || (oct[0] == 198 && (oct[1] == 18 || oct[1] == 19)) // 198.18.0.0/15 压测/假名段
        || (oct[0] == 198 && oct[1] == 51 && oct[2] == 100)  // TEST-NET-2
        || (oct[0] == 203 && oct[1] == 0 && oct[2] == 113)   // TEST-NET-3
        || oct[0] >= 240                            // 240.0.0.0/4 保留
}

/// 判断 IPv6 是否属于禁止公网客户端访问的保留/内网/映射段
pub fn is_forbidden_v6(ip: Ipv6Addr) -> bool {
    let seg = ip.segments();
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return true;
    }
    // ULA fc00::/7 & 废弃 site-local fec0::/10
    if (seg[0] & 0xfe00) == 0xfc00 || (seg[0] & 0xffc0) == 0xfec0 {
        return true;
    }
    // 链路本地 fe80::/10
    if (seg[0] & 0xffc0) == 0xfe80 {
        return true;
    }
    // 文档段 2001:db8::/32（也是本平台 IPv6 假名段）与 Teredo 2001:0000::/32
    if seg[0] == 0x2001 && (seg[1] == 0x0db8 || seg[1] == 0x0000) {
        return true;
    }
    // 6to4 2002::/16（内嵌 IPv4 可能指向内网）
    if seg[0] == 0x2002 {
        return true;
    }
    // IPv4 映射 ::ffff:a.b.c.d 与废弃的 IPv4 兼容 ::a.b.c.d
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_forbidden_v4(v4);
    }
    if seg[0] == 0 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0 && seg[4] == 0 && seg[5] == 0 {
        let v4 = Ipv4Addr::new(
            (seg[6] >> 8) as u8,
            (seg[6] & 0xff) as u8,
            (seg[7] >> 8) as u8,
            (seg[7] & 0xff) as u8,
        );
        return is_forbidden_v4(v4);
    }
    // NAT64 64:ff9b::/96 与 64:ff9b:1::/48
    if seg[0] == 0x0064 && seg[1] == 0xff9b {
        let v4 = Ipv4Addr::new(
            (seg[6] >> 8) as u8,
            (seg[6] & 0xff) as u8,
            (seg[7] >> 8) as u8,
            (seg[7] & 0xff) as u8,
        );
        return is_forbidden_v4(v4) || seg[2] == 1;
    }
    false
}

pub fn is_forbidden_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_v4(v4),
        IpAddr::V6(v6) => is_forbidden_v6(v6),
    }
}

/// 校验 LLM Provider 的 base_url 安全性
pub fn validate_provider_url(
    raw_url: &str,
    allow_private_net: bool,
    official_only: bool,
) -> anyhow::Result<Url> {
    let trimmed = raw_url.trim().trim_end_matches('/');
    let url = Url::parse(trimmed).map_err(|_| anyhow::anyhow!("API 地址格式无效"))?;

    if !url.username().is_empty() || url.password().is_some() {
        return Err(anyhow::anyhow!("API 地址不允许内嵌用户名或密码"));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(anyhow::anyhow!("Base URL 不允许附带查询参数或锚点"));
    }

    match url.scheme() {
        "https" => {}
        "http" if allow_private_net => {}
        "http" => return Err(anyhow::anyhow!("公网 API 地址必须使用 HTTPS 协议")),
        _ => return Err(anyhow::anyhow!("不支持的协议，仅支持 HTTPS")),
    }

    let host = url
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("API 地址缺少主机名"))?
        .to_ascii_lowercase();

    if official_only && !allow_private_net {
        let matched = OFFICIAL_LLM_DOMAINS
            .iter()
            .any(|d| host == *d || host.ends_with(&format!(".{}", d)));
        if !matched {
            return Err(anyhow::anyhow!(
                "当前全局策略仅允许预设官方 API 域名（{} 不在允许列表中）",
                host
            ));
        }
    }

    if !allow_private_net {
        if host == "localhost" || host.ends_with(".localhost") || host.ends_with(".local") || host.ends_with(".internal") {
            return Err(anyhow::anyhow!("公网 API 地址禁止指向本地或内网域名"));
        }
        // URL 字面 IP（url::Url 已经规范化十进制/十六进制 IP 为标准形式，不会经过 dns_resolver）
        let bare = host.trim_start_matches('[').trim_end_matches(']');
        if let Ok(ip) = bare.parse::<IpAddr>() {
            if is_forbidden_ip(ip) {
                return Err(anyhow::anyhow!("公网 API 地址禁止指向回环、私网或保留 IP"));
            }
        }
    }

    Ok(url)
}

/// 自定义 DNS 解析器：解析后拦截所有禁止网段，从根上阻断 DNS Rebinding SSRF
struct SsrfGuardedResolver;

impl Resolve for SsrfGuardedResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_string();
        Box::pin(async move {
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await
                .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?
                .collect();

            if addrs.is_empty() {
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "DNS 未解析到任何地址",
                )) as Box<dyn std::error::Error + Send + Sync>);
            }

            let mut safe: Vec<SocketAddr> = Vec::with_capacity(addrs.len());
            for addr in addrs {
                if is_forbidden_ip(addr.ip()) {
                    return Err(Box::new(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        format!("目标域名解析到受限内网/保留地址，已拒绝连接"),
                    )) as Box<dyn std::error::Error + Send + Sync>);
                }
                safe.push(addr);
            }
            let iter: Addrs = Box::new(safe.into_iter());
            Ok(iter)
        })
    }
}

/// 构建发往 LLM 的 HTTP 客户端：
/// - 公网/BYOK 强制无重定向、无环境变量代理、自定义 DNS IP 过滤
/// - 仅 super_admin 显式标记 allow_private_net 的内网自建模型允许私网直连（仍禁重定向）
pub fn build_llm_http_client(allow_private_net: bool, timeout_secs: u64) -> anyhow::Result<reqwest::Client> {
    let mut builder = reqwest::Client::builder()
        .redirect(Policy::none())
        .no_proxy()
        .connect_timeout(std::time::Duration::from_secs(15))
        .timeout(std::time::Duration::from_secs(timeout_secs.clamp(15, 300)));

    if !allow_private_net {
        builder = builder.dns_resolver(Arc::new(SsrfGuardedResolver));
    }

    builder
        .build()
        .map_err(|e| anyhow::anyhow!("创建 HTTP 客户端失败: {}", e.without_url()))
}
