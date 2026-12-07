use serde::Deserialize;
use sqlx::SqlitePool;

#[derive(Debug, Deserialize)]
struct TelegramConfig {
    bot_token: String,
    chat_id: String,
}

#[derive(Debug, Deserialize)]
struct WecomConfig {
    webhook: String,
}

pub async fn test_telegram(config_str: &str) -> Result<String, String> {
    let config: TelegramConfig = serde_json::from_str(config_str).map_err(|e| format!("配置解析失败: {}", e))?;
    let msg = "🧪 Chicken Detect 测试通知\n\n如果您收到此消息，说明 Telegram 通知配置正确。";
    send_telegram(&config.bot_token, &config.chat_id, msg).await
}

pub async fn test_wecom(config_str: &str) -> Result<String, String> {
    let config: WecomConfig = serde_json::from_str(config_str).map_err(|e| format!("配置解析失败: {}", e))?;
    let msg = "## 🧪 Chicken Detect 测试通知\n\n如果您收到此消息，说明企业微信通知配置正确。";
    send_wecom(&config.webhook, msg).await
}

pub async fn send_telegram(bot_token: &str, chat_id: &str, text: &str) -> Result<String, String> {
    // 粘贴带入的首尾空白会导致 Telegram 返回 404
    let (bot_token, chat_id) = (bot_token.trim(), chat_id.trim());
    let url = format!("https://api.telegram.org/bot{}/sendMessage", bot_token);
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(15))
        .build()
        .unwrap_or_default();
    let resp = client.post(&url)
        .json(&serde_json::json!({
            "chat_id": chat_id,
            "text": text,
            "parse_mode": "HTML"
        }))
        .send()
        .await
        .map_err(|e| format!("请求失败: {}", e.without_url()))?; // 地址里有 bot token

    let status = resp.status();
    if status.is_success() {
        Ok("发送成功".to_string())
    } else {
        // 附上 Telegram 返回的原因（404 多为 token 错误或已被收回）
        let reason = resp.text().await.unwrap_or_default();
        Err(format!("HTTP {} {}", status, reason.chars().take(120).collect::<String>()))
    }
}

pub async fn send_wecom(webhook: &str, text: &str) -> Result<String, String> {
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(15))
        .build()
        .unwrap_or_default();
    let resp = client.post(webhook)
        .json(&serde_json::json!({
            "msgtype": "markdown",
            "markdown": { "content": text }
        }))
        .send()
        .await
        .map_err(|e| format!("请求失败: {}", e.without_url()))?; // 地址里有密钥

    if resp.status().is_success() {
        Ok("发送成功".to_string())
    } else {
        Err(format!("HTTP {}", resp.status()))
    }
}

/// 一条消息最多列出的 VM 数：企业微信单条上限 4096 字节，每台 VM 最多约 130 字节
const MAX_VMS: usize = 25;

/// 检测结果变化通知：每种变化一条消息。首次扫描可能一次发现几十台，逐台发送会刷屏并触发限流
pub async fn send_events(pool: &SqlitePool, master_key: &[u8], host_name: &str, events: &[crate::detect::Event]) {
    for (status, label) in [("detected", "🚨 滥用检测 [新发现]"), ("cleaned", "✅ 滥用检测 [不再发现]")] {
        let vms: Vec<&str> = events.iter().filter(|e| e.status == status).map(|e| e.text.as_str()).collect();
        if vms.is_empty() { continue; }
        let mut message = format!("主机: {}\n{}", host_name.replace(['<', '>', '&'], " "), vms[..vms.len().min(MAX_VMS)].join("\n"));
        if vms.len() > MAX_VMS {
            message.push_str(&format!("\n另有 {} 台，见检测结果页", vms.len() - MAX_VMS));
        }
        deliver(pool, master_key, &format!("{} {} 台", label, vms.len()), &message, |level| {
            status == "detected" || !matches!(level, "detected_only" | "detected_and_confirmed")
        }).await;
    }
}

/// 通用告警通知（M7 巡检告警用，与检测告警共用渠道配置）
/// 返回成功送达的渠道数（0 = 无渠道或全部失败）
pub async fn send_alert(pool: &SqlitePool, master_key: &[u8], title: &str, message: &str) -> usize {
    deliver(pool, master_key, &format!("🛎 {}", title), message, |_| true).await
}

/// 发送到所有启用且通知级别符合的渠道，返回成功送达的渠道数
async fn deliver(pool: &SqlitePool, master_key: &[u8], title: &str, message: &str, wanted: impl Fn(&str) -> bool) -> usize {
    let notifications = match crate::db::list_notifications(pool).await {
        Ok(n) => n,
        Err(e) => {
            tracing::error!("Failed to load notifications: {}", e);
            return 0;
        }
    };

    let mut sent = 0usize;
    for n in &notifications {
        if !n.enabled || !wanted(&n.notify_level) { continue; }

        let config = match crate::crypto::decrypt(&n.config_encrypted, master_key) {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!("Notification config decrypt failed: {}", e);
                continue;
            }
        };

        let now = chrono::Local::now().format("%Y-%m-%d %H:%M:%S");
        let result = match n.r#type.as_str() {
            "telegram" => {
                let msg = format!("<b>{}</b>\n{}\n时间: {}", title, message, now);
                if let Ok(cfg) = serde_json::from_str::<TelegramConfig>(&config) {
                    send_telegram(&cfg.bot_token, &cfg.chat_id, &msg).await
                } else {
                    Err("Telegram 配置解析失败".to_string())
                }
            }
            "wecom" => {
                let msg = format!("## {}\n{}\n- **时间**: {}", title, message, now);
                if let Ok(cfg) = serde_json::from_str::<WecomConfig>(&config) {
                    send_wecom(&cfg.webhook, &msg).await
                } else {
                    Err("企业微信配置解析失败".to_string())
                }
            }
            _ => continue,
        };

        match result {
            Ok(_) => sent += 1,
            Err(e) => tracing::warn!("Alert send failed ({}): {}", n.r#type, e),
        }
    }
    sent
}
