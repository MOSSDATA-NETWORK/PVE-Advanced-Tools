//! 双协议直连 LLM HTTP 客户端（Anthropic Messages + OpenAI-compatible）
//! 所有发往外部模型的文本均由 RedactedText 类型在唯一出口强制脱敏。
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::ai::redact::RedactedText;
use crate::ai::ssrf::build_llm_http_client;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    Anthropic,
    Openai,
}

impl Protocol {
    pub fn from_db(s: &str) -> Self {
        match s {
            "anthropic" => Self::Anthropic,
            _ => Self::Openai,
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Anthropic => "anthropic",
            Self::Openai => "openai",
        }
    }
}

#[derive(Debug, Clone)]
pub struct ProviderConfig {
    pub id: i64,
    pub name: String,
    pub scope: String,
    pub protocol: Protocol,
    pub base_url: String,
    pub api_key: String,
    pub model: String,
    pub allow_private_net: bool,
    pub supports_vision: bool,
    pub supports_tools: bool,
    pub max_context_tokens: i64,
    /// 本次请求的思考强度（来自会话设置）；None = 自动，不向模型传参
    pub effort: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolSpec {
    pub name: String,
    pub description: String,
    pub parameters: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolCall {
    pub id: String,
    pub name: String,
    pub arguments: Value,
    /// 若上游模型输出的 arguments 不是合法 JSON，保留原始错误以便回传模型自纠
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parse_error: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ImageAttachment {
    pub media_type: String,
    pub base64_data: String,
}

#[derive(Debug, Clone)]
pub enum ChatMessage {
    User {
        text: RedactedText,
        images: Vec<ImageAttachment>,
    },
    Assistant {
        text: RedactedText,
        tool_calls: Vec<ToolCall>,
    },
    ToolResult {
        tool_call_id: String,
        tool_name: String,
        content: RedactedText,
        images: Vec<ImageAttachment>,
    },
}

#[derive(Debug, Clone, Default)]
pub struct LlmUsage {
    pub input_tokens: i64,
    pub output_tokens: i64,
}

#[derive(Debug, Clone)]
pub struct LlmResponse {
    pub text: String,
    pub tool_calls: Vec<ToolCall>,
    pub usage: LlmUsage,
    pub stop_reason: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProbeResult {
    pub ok: bool,
    pub message: String,
    pub supports_tools: bool,
    pub supports_vision: bool,
    pub latency_ms: u64,
}

const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024; // 4 MB 响应上限，防恶意中转站打爆内存

fn normalize_anthropic_url(base_url: &str) -> String {
    let b = base_url.trim().trim_end_matches('/');
    if b.ends_with("/v1/messages") {
        b.to_string()
    } else if b.ends_with("/v1") {
        format!("{}/messages", b)
    } else {
        format!("{}/v1/messages", b)
    }
}

fn normalize_openai_url(base_url: &str) -> String {
    let b = base_url.trim().trim_end_matches('/');
    if b.ends_with("/chat/completions") {
        b.to_string()
    } else if b.ends_with("/v1") || b.ends_with("/v1beta") || b.ends_with("/v4") {
        format!("{}/chat/completions", b)
    } else {
        format!("{}/v1/chat/completions", b)
    }
}

/// 统一发往 LLM 的唯一出口（自动重试 429/502/503，错误经 SecretVault + IP 网关脱敏防凭据回显）
pub async fn chat_completion(
    cfg: &ProviderConfig,
    system_prompt: &RedactedText,
    messages: &[ChatMessage],
    tools: &[ToolSpec],
    max_tokens: u32,
    vault: &crate::ai::redact::SecretVault,
) -> anyhow::Result<LlmResponse> {
    let client = build_llm_http_client(cfg.allow_private_net, 120)?;
    let effective_tools: &[ToolSpec] = if cfg.supports_tools { tools } else { &[] };

    let mut last_err = None;
    for attempt in 0..3u32 {
        let res = match cfg.protocol {
            Protocol::Anthropic => {
                call_anthropic(&client, cfg, system_prompt, messages, effective_tools, max_tokens, vault).await
            }
            Protocol::Openai => {
                call_openai(&client, cfg, system_prompt, messages, effective_tools, max_tokens, vault).await
            }
        };
        match res {
            Ok(resp) => return Ok(resp),
            Err(e) => {
                let msg = e.to_string();
                let retryable = msg.contains("HTTP 429")
                    || msg.contains("HTTP 502")
                    || msg.contains("HTTP 503")
                    || msg.contains("HTTP 529");
                last_err = Some(e);
                if !retryable || attempt == 2 {
                    break;
                }
                let backoff_ms = 1200u64 * (1u64 << attempt);
                tokio::time::sleep(std::time::Duration::from_millis(backoff_ms)).await;
            }
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("LLM 请求失败")))
}

async fn read_limited_body(mut resp: reqwest::Response) -> anyhow::Result<(reqwest::StatusCode, String)> {
    let status = resp.status();
    let mut buf = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| anyhow::anyhow!("读取响应失败: {}", e.without_url()))? {
        if buf.len() + chunk.len() > MAX_RESPONSE_BYTES {
            return Err(anyhow::anyhow!("模型响应体超过 4MB 安全上限"));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok((status, String::from_utf8_lossy(&buf).into_owned()))
}

async fn call_anthropic(
    client: &reqwest::Client,
    cfg: &ProviderConfig,
    system_prompt: &RedactedText,
    messages: &[ChatMessage],
    tools: &[ToolSpec],
    max_tokens: u32,
    vault: &crate::ai::redact::SecretVault,
) -> anyhow::Result<LlmResponse> {
    let url = normalize_anthropic_url(&cfg.base_url);
    let is_official = url.starts_with("https://api.anthropic.com/");

    // 将连续 ToolResult 合并进同一个 user 消息（Anthropic Messages 协议硬要求）
    let mut api_msgs: Vec<Value> = Vec::new();
    for msg in messages {
        match msg {
            ChatMessage::User { text, images } => {
                let mut blocks = Vec::new();
                if !text.as_str().is_empty() {
                    blocks.push(json!({"type": "text", "text": text.as_str()}));
                }
                if cfg.supports_vision {
                    for img in images {
                        blocks.push(json!({
                            "type": "image",
                            "source": {
                                "type": "base64",
                                "media_type": img.media_type,
                                "data": img.base64_data
                            }
                        }));
                    }
                }
                if blocks.is_empty() {
                    blocks.push(json!({"type": "text", "text": "继续"}));
                }
                // Anthropic 要求连续 user 消息合并（如 system_event 紧跟 tool_result 或连续两条 user 消息）
                let merge_prev = api_msgs
                    .last()
                    .and_then(|m| m.get("role"))
                    .and_then(|r| r.as_str())
                    == Some("user");
                if merge_prev {
                    if let Some(arr) = api_msgs.last_mut().and_then(|m| m.get_mut("content")).and_then(|c| c.as_array_mut()) {
                        arr.extend(blocks);
                    }
                } else {
                    api_msgs.push(json!({"role": "user", "content": blocks}));
                }
            }
            ChatMessage::Assistant { text, tool_calls } => {
                let mut blocks = Vec::new();
                if !text.as_str().is_empty() {
                    blocks.push(json!({"type": "text", "text": text.as_str()}));
                }
                for tc in tool_calls {
                    let input = if tc.arguments.is_object() {
                        tc.arguments.clone()
                    } else {
                        json!({})
                    };
                    blocks.push(json!({
                        "type": "tool_use",
                        "id": tc.id,
                        "name": tc.name,
                        "input": input
                    }));
                }
                if !blocks.is_empty() {
                    api_msgs.push(json!({"role": "assistant", "content": blocks}));
                }
            }
            ChatMessage::ToolResult { tool_call_id, content, images, .. } => {
                let mut inner_blocks = vec![json!({"type": "text", "text": content.as_str()})];
                if cfg.supports_vision {
                    for img in images {
                        inner_blocks.push(json!({
                            "type": "image",
                            "source": {
                                "type": "base64",
                                "media_type": img.media_type,
                                "data": img.base64_data
                            }
                        }));
                    }
                }
                let block = json!({
                    "type": "tool_result",
                    "tool_use_id": tool_call_id,
                    "content": inner_blocks
                });
                let merge_prev = api_msgs
                    .last()
                    .and_then(|m| m.get("role"))
                    .and_then(|r| r.as_str())
                    == Some("user")
                    && api_msgs
                        .last()
                        .and_then(|m| m.get("content"))
                        .and_then(|c| c.as_array())
                        .is_some();
                if merge_prev {
                    if let Some(arr) = api_msgs.last_mut().and_then(|m| m.get_mut("content")).and_then(|c| c.as_array_mut()) {
                        arr.push(block);
                    }
                } else {
                    api_msgs.push(json!({"role": "user", "content": [block]}));
                }
            }
        }
    }

    let system_val = if is_official {
        json!([{
            "type": "text",
            "text": system_prompt.as_str(),
            "cache_control": {"type": "ephemeral"}
        }])
    } else {
        json!(system_prompt.as_str())
    };

    let mut body = json!({
        "model": cfg.model,
        "max_tokens": max_tokens,
        "system": system_val,
        "messages": api_msgs,
    });
    // 思考强度：output_config.effort（GA，无需 beta 头）；仅用户在会话里设置了才传，不传即模型默认
    if let Some(e) = cfg.effort.as_deref() {
        body["output_config"] = json!({"effort": e});
    }

    if !tools.is_empty() {
        let tool_defs: Vec<Value> = tools
            .iter()
            .map(|t| {
                json!({
                    "name": t.name,
                    "description": t.description,
                    "input_schema": t.parameters
                })
            })
            .collect();
        body["tools"] = Value::Array(tool_defs);
    }

    let resp = client
        .post(&url)
        .header("x-api-key", &cfg.api_key)
        .header("anthropic-version", "2023-06-01")
        .header("content-type", "application/json")
        .json(&body)
        .send()
        .await
        .map_err(|e| anyhow::anyhow!("连接 Anthropic 接口失败: {}", e.without_url()))?;

    let (status, raw) = read_limited_body(resp).await?;
    if !status.is_success() {
        let brief = extract_error_brief(status, &raw, cfg, vault);
        return Err(anyhow::anyhow!("模型接口返回 HTTP {}: {}", status.as_u16(), brief));
    }

    let v: Value = serde_json::from_str(&raw).map_err(|_| anyhow::anyhow!("模型返回了非 JSON 响应"))?;
    let mut text_parts = Vec::new();
    let mut tool_calls = Vec::new();
    if let Some(arr) = v.get("content").and_then(|c| c.as_array()) {
        for block in arr {
            match block.get("type").and_then(|t| t.as_str()) {
                Some("text") => {
                    if let Some(t) = block.get("text").and_then(|x| x.as_str()) {
                        text_parts.push(t.to_string());
                    }
                }
                Some("tool_use") => {
                    let id = block.get("id").and_then(|x| x.as_str()).unwrap_or("").to_string();
                    let name = block.get("name").and_then(|x| x.as_str()).unwrap_or("").to_string();
                    let input = block.get("input").cloned().unwrap_or_else(|| json!({}));
                    if !name.is_empty() {
                        tool_calls.push(ToolCall {
                            id: if id.is_empty() { uuid::Uuid::new_v4().to_string() } else { id },
                            name,
                            arguments: input,
                            parse_error: None,
                        });
                    }
                }
                _ => {}
            }
        }
    }

    let usage = LlmUsage {
        input_tokens: v.pointer("/usage/input_tokens").and_then(|x| x.as_i64()).unwrap_or(0),
        output_tokens: v.pointer("/usage/output_tokens").and_then(|x| x.as_i64()).unwrap_or(0),
    };
    let stop_reason = v.get("stop_reason").and_then(|x| x.as_str()).unwrap_or("end_turn").to_string();

    Ok(LlmResponse {
        text: text_parts.join("\n"),
        tool_calls,
        usage,
        stop_reason,
    })
}

async fn call_openai(
    client: &reqwest::Client,
    cfg: &ProviderConfig,
    system_prompt: &RedactedText,
    messages: &[ChatMessage],
    tools: &[ToolSpec],
    max_tokens: u32,
    vault: &crate::ai::redact::SecretVault,
) -> anyhow::Result<LlmResponse> {
    let url = normalize_openai_url(&cfg.base_url);

    let mut api_msgs: Vec<Value> = vec![json!({
        "role": "system",
        "content": system_prompt.as_str()
    })];

    for msg in messages {
        match msg {
            ChatMessage::User { text, images } => {
                if cfg.supports_vision && !images.is_empty() {
                    let mut parts = vec![json!({"type": "text", "text": text.as_str()})];
                    for img in images {
                        parts.push(json!({
                            "type": "image_url",
                            "image_url": {
                                "url": format!("data:{};base64,{}", img.media_type, img.base64_data)
                            }
                        }));
                    }
                    api_msgs.push(json!({"role": "user", "content": parts}));
                } else {
                    api_msgs.push(json!({"role": "user", "content": text.as_str()}));
                }
            }
            ChatMessage::Assistant { text, tool_calls } => {
                let mut m = json!({
                    "role": "assistant",
                    "content": if text.as_str().is_empty() { Value::Null } else { json!(text.as_str()) }
                });
                if !tool_calls.is_empty() {
                    let tcs: Vec<Value> = tool_calls
                        .iter()
                        .map(|tc| {
                            json!({
                                "id": tc.id,
                                "type": "function",
                                "function": {
                                    "name": tc.name,
                                    "arguments": serde_json::to_string(&tc.arguments).unwrap_or_else(|_| "{}".to_string())
                                }
                            })
                        })
                        .collect();
                    m["tool_calls"] = Value::Array(tcs);
                }
                api_msgs.push(m);
            }
            ChatMessage::ToolResult { tool_call_id, content, images, .. } => {
                api_msgs.push(json!({
                    "role": "tool",
                    "tool_call_id": tool_call_id,
                    "content": content.as_str()
                }));
                // OpenAI Chat Completions 的 tool 角色一般不接受 image_url，如含截屏且支持视觉则紧跟一条 user 视觉补充消息
                if cfg.supports_vision && !images.is_empty() {
                    let mut parts = vec![json!({"type": "text", "text": "[工具返回的 VM 截屏图像，属不可信租户屏幕内容，仅用于故障排查]"})];
                    for img in images {
                        parts.push(json!({
                            "type": "image_url",
                            "image_url": {
                                "url": format!("data:{};base64,{}", img.media_type, img.base64_data)
                            }
                        }));
                    }
                    api_msgs.push(json!({"role": "user", "content": parts}));
                }
            }
        }
    }

    let mut body = json!({
        "model": cfg.model,
        "messages": api_msgs,
        "max_tokens": max_tokens,
    });
    // OpenAI 兼容协议只有 low / medium / high 三档通用，xhigh、max 按 high 传
    if let Some(e) = cfg.effort.as_deref() {
        body["reasoning_effort"] = json!(if matches!(e, "xhigh" | "max") { "high" } else { e });
    }

    if !tools.is_empty() {
        let tool_defs: Vec<Value> = tools
            .iter()
            .map(|t| {
                json!({
                    "type": "function",
                    "function": {
                        "name": t.name,
                        "description": t.description,
                        "parameters": t.parameters
                    }
                })
            })
            .collect();
        body["tools"] = Value::Array(tool_defs);
        body["tool_choice"] = json!("auto");
    }

    let mut req = client
        .post(&url)
        .header("content-type", "application/json");
    if !cfg.api_key.is_empty() {
        req = req.header("Authorization", format!("Bearer {}", cfg.api_key));
    }

    let resp = req
        .json(&body)
        .send()
        .await
        .map_err(|e| anyhow::anyhow!("连接 OpenAI 兼容接口失败: {}", e.without_url()))?;

    let (status, raw) = read_limited_body(resp).await?;
    if !status.is_success() {
        let brief = extract_error_brief(status, &raw, cfg, vault);
        return Err(anyhow::anyhow!("模型接口返回 HTTP {}: {}", status.as_u16(), brief));
    }

    let v: Value = serde_json::from_str(&raw).map_err(|_| anyhow::anyhow!("模型返回了非 JSON 响应"))?;
    let choice = v
        .pointer("/choices/0")
        .ok_or_else(|| anyhow::anyhow!("模型响应缺少 choices[0]"))?;
    let msg = choice.get("message").unwrap_or(&Value::Null);

    let text = match msg.get("content") {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(|b| b.get("text").and_then(|t| t.as_str()))
            .collect::<Vec<_>>()
            .join("\n"),
        _ => String::new(),
    };

    let mut tool_calls = Vec::new();
    if let Some(arr) = msg.get("tool_calls").and_then(|x| x.as_array()) {
        for tc in arr {
            let id = tc.get("id").and_then(|x| x.as_str()).unwrap_or("").to_string();
            let name = tc.pointer("/function/name").and_then(|x| x.as_str()).unwrap_or("").to_string();
            let raw_args = tc.pointer("/function/arguments").and_then(|x| x.as_str()).unwrap_or("{}");
            if name.is_empty() {
                continue;
            }
            let (arguments, parse_error) = match serde_json::from_str::<Value>(raw_args) {
                Ok(parsed) => (parsed, None),
                Err(e) => (json!({}), Some(format!("参数 JSON 格式错误: {}", e))),
            };
            tool_calls.push(ToolCall {
                id: if id.is_empty() { uuid::Uuid::new_v4().to_string() } else { id },
                name,
                arguments,
                parse_error,
            });
        }
    }

    let usage = LlmUsage {
        input_tokens: v.pointer("/usage/prompt_tokens").and_then(|x| x.as_i64()).unwrap_or(0),
        output_tokens: v.pointer("/usage/completion_tokens").and_then(|x| x.as_i64()).unwrap_or(0),
    };
    let stop_reason = choice
        .get("finish_reason")
        .and_then(|x| x.as_str())
        .unwrap_or("stop")
        .to_string();

    Ok(LlmResponse {
        text,
        tool_calls,
        usage,
        stop_reason,
    })
}

/// 从上游 Provider 实时拉取可用模型列表（OpenAI 兼容 `/v1/models`、Anthropic `/v1/models`、Ollama 兼容），
/// 全程经 SSRF 防护客户端与 4MB 上限，错误严格脱敏。
pub async fn fetch_remote_models(
    cfg: &ProviderConfig,
    vault: &crate::ai::redact::SecretVault,
) -> anyhow::Result<Vec<String>> {
    let client = build_llm_http_client(cfg.allow_private_net, 25)?;
    let b = cfg.base_url.trim().trim_end_matches('/');

    let candidate_urls: Vec<String> = match cfg.protocol {
        Protocol::Anthropic => {
            let root = b.trim_end_matches("/messages");
            if root.ends_with("/v1") {
                vec![format!("{}/models?limit=200", root)]
            } else {
                vec![format!("{}/v1/models?limit=200", root)]
            }
        }
        Protocol::Openai => {
            let root = b.trim_end_matches("/chat/completions");
            if root.ends_with("/v1") || root.ends_with("/v1beta") || root.ends_with("/v4") {
                vec![format!("{}/models", root)]
            } else {
                vec![format!("{}/v1/models", root), format!("{}/models", root)]
            }
        }
    };

    let mut last_err: Option<anyhow::Error> = None;
    for url in candidate_urls {
        let mut req = client.get(&url).header("accept", "application/json");
        match cfg.protocol {
            Protocol::Anthropic => {
                if !cfg.api_key.is_empty() {
                    req = req.header("x-api-key", &cfg.api_key);
                }
                req = req.header("anthropic-version", "2023-06-01");
            }
            Protocol::Openai => {
                if !cfg.api_key.is_empty() {
                    req = req.header("Authorization", format!("Bearer {}", cfg.api_key));
                }
            }
        }

        let resp = match req.send().await {
            Ok(r) => r,
            Err(e) => {
                last_err = Some(anyhow::anyhow!("连接模型列表接口失败: {}", e.without_url()));
                continue;
            }
        };
        let (status, raw) = read_limited_body(resp).await?;
        if !status.is_success() {
            let brief = extract_error_brief(status, &raw, cfg, vault);
            last_err = Some(anyhow::anyhow!("获取模型列表返回 HTTP {}: {}", status.as_u16(), brief));
            if status.as_u16() == 401 || status.as_u16() == 403 {
                break;
            }
            continue;
        }

        let v: Value = serde_json::from_str(&raw)
            .map_err(|_| anyhow::anyhow!("上游模型列表接口返回了非 JSON 格式响应"))?;
        let mut models = parse_models_json_response(&v);
        models.sort();
        models.dedup();
        if models.len() > 500 {
            models.truncate(500);
        }
        if models.is_empty() {
            return Err(anyhow::anyhow!("接口连接成功，但未返回可用模型列表（可手动添加模型 ID）"));
        }
        return Ok(models);
    }

    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("获取模型列表失败")))
}

/// 解析 OpenAI (`data[].id`)、Anthropic (`data[].id`)、Ollama (`models[].name`) 或纯字符串数组
pub fn parse_models_json_response(v: &Value) -> Vec<String> {
    let mut out = Vec::new();
    let mut push_clean = |s: &str| {
        let t = s.trim();
        if !t.is_empty() && t.len() <= 128 && !t.chars().any(|c| c.is_control()) {
            out.push(t.to_string());
        }
    };
    if let Some(arr) = v.get("data").and_then(|x| x.as_array()) {
        for item in arr {
            if let Some(id) = item.get("id").and_then(|x| x.as_str()) {
                push_clean(id);
            } else if let Some(s) = item.as_str() {
                push_clean(s);
            }
        }
    } else if let Some(arr) = v.get("models").and_then(|x| x.as_array()) {
        for item in arr {
            if let Some(id) = item.get("id").or_else(|| item.get("name")).and_then(|x| x.as_str()) {
                push_clean(id);
            } else if let Some(s) = item.as_str() {
                push_clean(s);
            }
        }
    } else if let Some(arr) = v.as_array() {
        for item in arr {
            if let Some(s) = item.as_str() {
                push_clean(s);
            } else if let Some(id) = item.get("id").and_then(|x| x.as_str()) {
                push_clean(id);
            }
        }
    }
    out
}

/// 精简并强制脱敏上游错误摘要：401/403 隐藏原始上游文本；其余错误必经 SecretVault + cfg.api_key + IP 脱敏
pub fn extract_error_brief(
    status: reqwest::StatusCode,
    raw: &str,
    cfg: &ProviderConfig,
    vault: &crate::ai::redact::SecretVault,
) -> String {
    if status.as_u16() == 401 || status.as_u16() == 403 {
        return "上游鉴权失败或无权限（详情已按安全策略隐藏，请核对 API Key 与模型权限）".to_string();
    }
    if let Ok(v) = serde_json::from_str::<Value>(raw) {
        let raw_msg = v
            .pointer("/error/message")
            .and_then(|x| x.as_str())
            .or_else(|| v.get("message").and_then(|x| x.as_str()));
        if let Some(m) = raw_msg {
            let safe = crate::ai::redact::sanitize_error_text(m, vault, &[&cfg.api_key]);
            return safe.chars().take(180).collect();
        }
    }
    "请求被上游拒绝（详情已隐藏）".to_string()
}

/// 测试 Provider 连通性与 Tool Calling 实际能力
pub async fn probe_provider(cfg: &ProviderConfig, vault: &crate::ai::redact::SecretVault) -> ProbeResult {
    let start = std::time::Instant::now();
    let sys = RedactedText_from_static("You are a connectivity probe. Reply with 'ok'.");
    let msgs = vec![ChatMessage::User {
        text: RedactedText_from_static("Reply with ok."),
        images: vec![],
    }];
    let dummy_tool = vec![ToolSpec {
        name: "ping_probe".to_string(),
        description: "No-op probe tool".to_string(),
        parameters: json!({"type": "object", "properties": {}}),
    }];

    // 先测带 tools 的请求；若失败且报错疑似不支持 tools，再退化测纯文本
    let mut cfg_with_tools = cfg.clone();
    cfg_with_tools.supports_tools = true;
    match chat_completion(&cfg_with_tools, &sys, &msgs, &dummy_tool, 32, vault).await {
        Ok(_) => ProbeResult {
            ok: true,
            message: "连接成功，已验证支持原生工具调用".to_string(),
            supports_tools: true,
            supports_vision: cfg.supports_vision,
            latency_ms: start.elapsed().as_millis() as u64,
        },
        Err(e1) => {
            let mut cfg_no_tools = cfg.clone();
            cfg_no_tools.supports_tools = false;
            match chat_completion(&cfg_no_tools, &sys, &msgs, &[], 32, vault).await {
                Ok(_) => ProbeResult {
                    ok: true,
                    message: "连接成功（该模型不支持原生工具调用，将自动以只读顾问模式运行）".to_string(),
                    supports_tools: false,
                    supports_vision: cfg.supports_vision,
                    latency_ms: start.elapsed().as_millis() as u64,
                },
                Err(_) => {
                    let safe_err = crate::ai::redact::sanitize_error_text(&e1.to_string(), vault, &[&cfg.api_key]);
                    ProbeResult {
                        ok: false,
                        message: safe_err,
                        supports_tools: false,
                        supports_vision: false,
                        latency_ms: start.elapsed().as_millis() as u64,
                    }
                }
            }
        }
    }
}

#[allow(non_snake_case)]
fn RedactedText_from_static(s: &'static str) -> RedactedText {
    // 静态编译期字面量，不含任何动态/凭据数据
    let vault = crate::ai::redact::SecretVault::default();
    let mut mapper = crate::ai::redact::IpMapper::default();
    crate::ai::redact::sanitize_for_llm(s, &vault, &mut mapper, crate::ai::redact::IpMode::Preserve, true)
        .expect("static probe text is always safe")
}
