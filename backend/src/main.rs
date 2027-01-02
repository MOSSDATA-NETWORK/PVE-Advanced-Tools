mod ai;
mod api;
mod alerts;
mod audit;
mod auth;
mod crypto;
mod db;
mod deploy;
mod detect;
mod disk_batch;
mod hostkey;
mod integration;
mod jobs;
mod qos_policy;
mod notify;
mod passkey;
mod probe;
mod qos;
mod qos_install;
mod qos_lifecycle;
mod qos_package;
mod ratelimit;
mod scheduler;
mod tasks;
mod totp;
mod version;
mod vms;
mod web_ui;

#[cfg(test)]
mod ai_tests;
#[cfg(test)]
mod mfa_tests;
#[cfg(test)]
mod node_tests;
#[cfg(test)]
mod scan_tests;

use axum::Router;
use sqlx::sqlite::SqlitePoolOptions;
use std::sync::Arc;
use tower_http::cors::{CorsLayer, AllowOrigin, AllowMethods, AllowHeaders};
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

pub struct AppState {
    pub db: sqlx::SqlitePool,
    pub master_key: Vec<u8>,
    pub tls_enabled: bool,
    pub login_limiter: ratelimit::RateLimiter,
    pub static_dir: String,
    /// 平台维护的 known_hosts 文件路径（指纹固定后 SSH 必用）
    pub known_hosts_path: String,
    /// 每主机任务串行锁
    pub job_locks: jobs::HostLocks,
    /// AI 助手运行时协调器（取消信号、独立只读/QGA 并发限流、截屏冷却、升级排空）
    pub ai: ai::AiRuntime,
    /// 外部集成 API 按 Key 限流器
    pub integration_limiter: integration::KeyRateLimiter,
}

/// 迁移器：按名称记录已应用的迁移，避免重复执行（ALTER 不具备幂等性）
async fn run_migrations(pool: &sqlx::SqlitePool) -> anyhow::Result<()> {
    sqlx::query("CREATE TABLE IF NOT EXISTS _migrations (name TEXT PRIMARY KEY, applied_at DATETIME DEFAULT CURRENT_TIMESTAMP)")
        .execute(pool)
        .await?;

    let migrations: [(&str, &str); 27] = [
        ("001_init", include_str!("../migrations/001_init.sql")),
        ("002_p0", include_str!("../migrations/002_p0.sql")),
        ("003_p1", include_str!("../migrations/003_p1.sql")),
        ("004_p4", include_str!("../migrations/004_p4.sql")),
        ("005_p3", include_str!("../migrations/005_p3.sql")),
        ("006_extras", include_str!("../migrations/006_extras.sql")),
        ("007_mfa", include_str!("../migrations/007_mfa.sql")),
        ("008_result_history", include_str!("../migrations/008_result_history.sql")),
        ("009_netguard_domains", include_str!("../migrations/009_netguard_domains.sql")),
        ("010_host_sort_order", include_str!("../migrations/010_host_sort_order.sql")),
        ("011_team_rbac", include_str!("../migrations/011_team_rbac.sql")),
        ("012_schedule_disk_fallback", include_str!("../migrations/012_schedule_disk_fallback.sql")),
        ("013_ai_assistant", include_str!("../migrations/013_ai_assistant.sql")),
        ("014_ai_approval_mode", include_str!("../migrations/014_ai_approval_mode.sql")),
        ("015_ai_provider_models", include_str!("../migrations/015_ai_provider_models.sql")),
        ("016_native_qos", include_str!("../migrations/016_native_qos.sql")),
        ("017_qos_installation", include_str!("../migrations/017_qos_installation.sql")),
        ("018_qos_node_rules", include_str!("../migrations/018_qos_node_rules.sql")),
        ("019_qos_service_controls", include_str!("../migrations/019_qos_service_controls.sql")),
        ("020_qos_node_resources", include_str!("../migrations/020_qos_node_resources.sql")),
        // 以下两条在上游 QoS 迁移合入前已在线上应用，名称不可改（迁移按名称记录）
        ("016_ai_default_model", include_str!("../migrations/016_ai_default_model.sql")),
        ("017_scan_resume_and_ignores", include_str!("../migrations/017_scan_resume_and_ignores.sql")),
        ("021_ai_thinking_effort", include_str!("../migrations/021_ai_thinking_effort.sql")),
        ("022_ai_session_limits", include_str!("../migrations/022_ai_session_limits.sql")),
        ("023_scan_findings", include_str!("../migrations/023_scan_findings.sql")),
        ("024_qos_inventory_allocations", include_str!("../migrations/024_qos_inventory_allocations.sql")),
        ("025_integration_api", include_str!("../migrations/025_integration_api.sql")),
    ];

    for (name, sql) in migrations {
        let applied: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM _migrations WHERE name = ?)")
            .bind(name)
            .fetch_one(pool)
            .await?;
        if applied {
            continue;
        }
        // 先剥离 -- 注释行（注释中可能含分号），再逐语句执行；
        // ALTER 列已存在（老库升级中途失败重跑）时容忍
        let stripped: String = sql
            .lines()
            .filter(|l| !l.trim_start().starts_with("--"))
            .collect::<Vec<_>>()
            .join("\n");
        for stmt in stripped.split(';') {
            let stmt = stmt.trim();
            if stmt.is_empty() {
                continue;
            }
            if let Err(e) = sqlx::query(stmt).execute(pool).await {
                let msg = e.to_string();
                if msg.contains("duplicate column name") {
                    continue;
                }
                return Err(anyhow::anyhow!("迁移 {} 失败: {}", name, msg));
            }
        }
        sqlx::query("INSERT INTO _migrations (name) VALUES (?)")
            .bind(name)
            .execute(pool)
            .await?;
        tracing::info!("数据库迁移 {} 已应用", name);
    }

    // 结构性补丁：job_steps 的 CHECK 约束无法通过 ALTER 追加，
    // 老库（002 早期版本）缺约束时重建表
    let table_sql: Option<String> = sqlx::query_scalar("SELECT sql FROM sqlite_master WHERE name='job_steps'")
        .fetch_optional(pool)
        .await?;
    if let Some(sql) = table_sql {
        if !sql.contains("CHECK") {
            tracing::info!("重建 job_steps 表以补充 CHECK 约束");
            // 单事务重建：DROP 后中断也不会留下缺表状态
            let rebuild = [
                "CREATE TABLE job_steps_new (id INTEGER PRIMARY KEY AUTOINCREMENT, job_id INTEGER NOT NULL REFERENCES jobs(id) ON DELETE CASCADE, seq INTEGER NOT NULL, name TEXT NOT NULL, command TEXT NOT NULL, rollback_command TEXT, rerun_safe INTEGER NOT NULL DEFAULT 1 CHECK (rerun_safe IN (0,1)), status TEXT NOT NULL DEFAULT 'pending', output TEXT, exit_code INTEGER, started_at DATETIME, finished_at DATETIME, UNIQUE(job_id, seq))",
                "INSERT INTO job_steps_new SELECT * FROM job_steps",
                "DROP TABLE job_steps",
                "ALTER TABLE job_steps_new RENAME TO job_steps",
            ];
            let mut tx = pool.begin().await?;
            for stmt in rebuild {
                sqlx::query(stmt).execute(&mut *tx).await?;
            }
            tx.commit().await?;
        }
    }
    // 结构性补丁（幂等）：老库补建 P4 的 trigger_type 唯一索引。
    // 单事务：先去重（历史告警的 rule_id 重映射到保留项）再建索引，失败整体回滚
    if sqlx::query("SELECT 1 FROM sqlite_master WHERE type='table' AND name='alert_rules'")
        .fetch_optional(pool).await?.is_some()
    {
        let mut tx = pool.begin().await?;
        sqlx::query(
            "UPDATE alert_history SET rule_id = (SELECT MIN(r2.id) FROM alert_rules r2 WHERE r2.trigger_type = \
             (SELECT trigger_type FROM alert_rules WHERE id = alert_history.rule_id)) \
             WHERE rule_id IN (SELECT id FROM alert_rules WHERE id NOT IN (SELECT MIN(id) FROM alert_rules GROUP BY trigger_type))"
        ).execute(&mut *tx).await?;
        sqlx::query(
            "DELETE FROM alert_rules WHERE id NOT IN (SELECT MIN(id) FROM alert_rules GROUP BY trigger_type)"
        ).execute(&mut *tx).await?;
        sqlx::query("CREATE UNIQUE INDEX IF NOT EXISTS idx_alert_rules_trigger ON alert_rules(trigger_type)")
            .execute(&mut *tx).await?;
        tx.commit().await?;
    }

    // 结构性补丁（幂等）：qos_tokens 轮换重叠期允许 active+retiring 并存，
    // 唯一索引只能约束 active；旧索引（含 retiring）丢弃重建
    let tok_idx: Option<String> = sqlx::query_scalar(
        "SELECT sql FROM sqlite_master WHERE type='index' AND name='idx_qos_tokens_active'"
    ).fetch_optional(pool).await?;
    if let Some(sql) = tok_idx {
        if sql.contains("!= 'revoked'") {
            sqlx::query("DROP INDEX idx_qos_tokens_active").execute(pool).await?;
        }
    }
    // 无论旧索引是否存在都确保新索引就位（IF NOT EXISTS 幂等）
    if sqlx::query("SELECT 1 FROM sqlite_master WHERE type='table' AND name='qos_tokens'")
        .fetch_optional(pool).await?.is_some()
    {
        sqlx::query("CREATE UNIQUE INDEX IF NOT EXISTS idx_qos_tokens_active ON qos_tokens(host_id, purpose) WHERE status = 'active'")
            .execute(pool).await?;
    }

    // 结构性补丁（幂等）：results 去重 + (host_id, vmid) 唯一索引（并发扫描防重复行）
    if sqlx::query("SELECT 1 FROM sqlite_master WHERE type='table' AND name='results'")
        .fetch_optional(pool).await?.is_some()
    {
        let mut tx = pool.begin().await?;
        sqlx::query("DELETE FROM results WHERE id NOT IN (SELECT MAX(id) FROM results GROUP BY host_id, vmid)")
            .execute(&mut *tx).await?;
        sqlx::query("CREATE UNIQUE INDEX IF NOT EXISTS idx_results_host_vm ON results(host_id, vmid)")
            .execute(&mut *tx).await?;
        tx.commit().await?;
    }
    Ok(())
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::registry()
        .with(tracing_subscriber::EnvFilter::new("info"))
        .with(tracing_subscriber::fmt::layer())
        .init();

    let database_url = std::env::var("DATABASE_URL")
        .unwrap_or_else(|_| "sqlite:pve-advanced-tools.db?mode=rwc".to_string());

    let pool = SqlitePoolOptions::new()
        .max_connections(5)
        .connect(&database_url)
        .await?;

    // 运行数据库迁移
    run_migrations(&pool).await?;

    // 更新自检：迁移通过后清除更新标记（失败时进程已退出，可用 .bak 回滚）
    version::confirm_update_marker().await;

    // 内置管控模板种子（SMTP/BT 端口）
    seed_builtin(&pool).await;

    // 加密密钥：优先从环境变量读取，否则自动生成并打印
    let master_key = load_or_generate_master_key();

    // 环境变量引导创建管理员（服务器无外网隧道时的初始化通道）：
    // 能设置服务环境变量即拥有本机 root，不引入网络暴露面；仅当尚无管理员时生效
    bootstrap_admin_from_env(&pool).await;

    // 检查 TLS 配置
    let tls_cert = std::env::var("TLS_CERT").ok();
    let tls_key = std::env::var("TLS_KEY").ok();
    // TLS 启用条件：直接配置了证书，或位于 TLS 反代之后
    let behind_tls_proxy = std::env::var("BEHIND_TLS_PROXY").map(|v| v == "1" || v == "true").unwrap_or(false);
    let tls_enabled = (tls_cert.is_some() && tls_key.is_some()) || behind_tls_proxy;

    let static_dir = std::env::var("STATIC_DIR")
        .unwrap_or_else(|_| "static".to_string());
    if web_ui::FILES.is_empty() {
        tracing::info!("前端：从 {} 读取页面", static_dir);
    } else {
        tracing::info!("前端：使用内置页面（{} 个文件），不读取 STATIC_DIR", web_ui::FILES.len());
    }

    // index.html 不预读：每次请求现读磁盘。构建产物哈希随版本变化，
    // 内存缓存旧版 index 会引用不存在的资产导致白屏（事故教训 2026-10-10）

    // 平台数据目录：known_hosts 等运行时文件
    let data_dir = std::env::var("DATA_DIR").unwrap_or_else(|_| "data".to_string());
    let known_hosts_path = format!("{}/known_hosts", data_dir);

    let state = Arc::new(AppState {
        db: pool.clone(),
        master_key,
        tls_enabled,
        login_limiter: ratelimit::RateLimiter::new(5, 300), // 5次/5分钟
        static_dir: static_dir.clone(),
        known_hosts_path: known_hosts_path.clone(),
        job_locks: jobs::HostLocks::default(),
        ai: ai::AiRuntime::new(),
        integration_limiter: integration::KeyRateLimiter::default(),
    });

    // 启动时重建 known_hosts（所有已确认指纹的主机）
    match hostkey::write_known_hosts(&state.db, &state.known_hosts_path).await {
        Ok(n) => tracing::info!("known_hosts 已重建（{} 台已确认主机）", n),
        Err(e) => tracing::warn!("known_hosts 重建失败: {}", e),
    }

    // AI 助手重启对账（须在 known_hosts 重建之后：中断会话标 interrupted、清理残留 run_id、暂停进行中的金丝雀滚动）
    ai::reconcile_on_boot(state.clone()).await;

    // 平台重启对账：中断的 running 任务标记失败，queued 任务重新入队
    match jobs::reconcile_on_boot(&state.db).await {
        Ok(queued) => {
            for job_id in &queued {
                tracing::info!("重启后恢复任务 {}", job_id);
                jobs::resume_background(state.clone(), *job_id);
            }
        }
        Err(e) => tracing::warn!("任务对账失败: {}", e),
    }

    // 重启前没跑完的扫描不会再继续
    if let Err(e) = sqlx::query("UPDATE scans SET status='failed', error='平台重启，扫描已中断', completed_at=CURRENT_TIMESTAMP WHERE status IN ('pending','running')")
        .execute(&state.db)
        .await
    {
        tracing::warn!("扫描对账失败: {}", e);
    }

    // 启动定时任务调度器
    let scheduler_state = state.clone();
    tokio::spawn(async move {
        if let Err(e) = scheduler::start(scheduler_state).await {
            tracing::error!("Scheduler error: {}", e);
        }
    });

    // 启动时自动检查并重新部署检测脚本（版本不一致时）
    let deploy_state = state.clone();
    tokio::spawn(async move {
        tokio::time::sleep(tokio::time::Duration::from_secs(5)).await;
        if let Err(e) = deploy::redeploy_all(&deploy_state.db, &deploy_state.master_key, &deploy_state.known_hosts_path).await {
            tracing::warn!("Script auto-redeploy: {}", e);
        }
    });

    // 定期清理过期 session
    let cleanup_pool = pool.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(tokio::time::Duration::from_secs(3600)).await;
            auth::cleanup_sessions(&cleanup_pool).await;
        }
    });

    let port = std::env::var("PORT").unwrap_or_else(|_| "3210".to_string());
    let host = std::env::var("HOST").unwrap_or_else(|_| "0.0.0.0".to_string());

    // CORS：只允许同源
    let origin_str = if tls_enabled { "https" } else { "http" };
    let default_origin = format!("{}://{}:{}", origin_str, host, port);
    let cors_origin = std::env::var("CORS_ORIGIN").unwrap_or(default_origin);
    let origin: axum::http::HeaderValue = cors_origin.parse()
        .map_err(|e| anyhow::anyhow!("CORS_ORIGIN 格式错误: {}", e))?;

    let cors = CorsLayer::new()
        .allow_origin(AllowOrigin::exact(origin))
        .allow_methods(AllowMethods::list([
            axum::http::Method::GET,
            axum::http::Method::POST,
            axum::http::Method::PUT,
            axum::http::Method::DELETE,
        ]))
        .allow_headers(AllowHeaders::list([
            axum::http::header::CONTENT_TYPE,
            axum::http::header::COOKIE,
        ]))
        .allow_credentials(true);

    let app = Router::new()
        .nest("/api", api::routes(state.clone()))
        .fallback_service(tower::service_fn(move |req: axum::http::Request<axum::body::Body>| {
            let static_dir = state.static_dir.clone();
            async move {
                // 兜底保护：任何落到此处的 /api 或 /api/* 路径绝不回退到 SPA HTML
                let req_path = req.uri().path();
                if req_path == "/api" || req_path.starts_with("/api/") {
                    return Ok::<_, std::convert::Infallible>(
                        axum::response::Response::builder()
                            .status(404)
                            .header("content-type", "application/json")
                            .header("cache-control", "no-store")
                            .body(axum::body::Body::from(
                                r#"{"ok":false,"error":"接口不存在","code":"NOT_FOUND"}"#,
                            ))
                            .unwrap(),
                    );
                }
                // 内置页面优先：更新后的二进制不会读到磁盘上旧版本的页面
                if !web_ui::FILES.is_empty() {
                    return Ok::<_, std::convert::Infallible>(web_ui::response(web_ui::FILES, req.uri().path()));
                }
                // 每次现读（小文件，开销可忽略；正确性优先）
                let index_html = tokio::fs::read_to_string(format!("{}/index.html", static_dir))
                    .await
                    .unwrap_or_else(|_| "<h1>index.html not found</h1>".to_string());
                let path = req.uri().path().to_string();

                // 安全检查：拒绝路径穿越和空字节
                if path.contains("..") || path.contains('\0') {
                    return Ok::<_, std::convert::Infallible>(
                        axum::response::Response::builder()
                            .status(400)
                            .body(axum::body::Body::from("Bad Request"))
                            .unwrap()
                    );
                }

                // 规范化路径，确认在 static_dir 内
                let file_path = std::path::Path::new(&static_dir).join(path.trim_start_matches('/'));
                let canonical = match tokio::fs::canonicalize(&file_path).await {
                    Ok(p) => p,
                    Err(_) => {
                        // 资产缺失必须真 404——回退成 index.html 会让 JS 加载到 HTML 而白屏
                        if path.starts_with("/assets/") {
                            return Ok(axum::response::Response::builder()
                                .status(404)
                                .body(axum::body::Body::from("Not Found"))
                                .unwrap());
                        }
                        // 文件不存在，返回 index.html（SPA 路由）
                        // index.html 禁止缓存：引用带哈希的资产名，缓存旧版会导致白屏
                        return Ok(axum::response::Response::builder()
                            .header("content-type", "text/html; charset=utf-8")
                            .header("cache-control", "no-cache, no-store, must-revalidate")
                            .body(axum::body::Body::from(index_html))
                            .unwrap());
                    }
                };

                // 确认 canonical 路径仍在 static_dir 内
                let static_canonical = tokio::fs::canonicalize(&static_dir).await
                    .unwrap_or_else(|_| std::path::PathBuf::from(&static_dir));
                if !canonical.starts_with(&static_canonical) {
                    return Ok::<_, std::convert::Infallible>(
                        axum::response::Response::builder()
                            .status(403)
                            .body(axum::body::Body::from("Forbidden"))
                            .unwrap()
                    );
                }

                // 尝试返回静态文件
                if canonical.is_file() {
                    if let Ok(content) = tokio::fs::read(&canonical).await {
                        let mime = mime_guess::from_path(&canonical)
                            .first_or_octet_stream()
                            .to_string();
                        // 带 hash 的 assets 永久缓存；其他文件与 index.html 相同策略禁缓存
                        let is_hashed_asset = path.starts_with("/assets/");
                        let cache = if is_hashed_asset {
                            "public, max-age=31536000, immutable"
                        } else {
                            "no-cache, no-store, must-revalidate"
                        };
                        return Ok(axum::response::Response::builder()
                            .header("content-type", mime)
                            .header("cache-control", cache)
                            .body(axum::body::Body::from(content))
                            .unwrap());
                    }
                }

                // 非文件返回 index.html
                Ok(axum::response::Response::builder()
                    .header("content-type", "text/html; charset=utf-8")
                    .header("cache-control", "no-cache, no-store, must-revalidate")
                    .body(axum::body::Body::from(index_html))
                    .unwrap())
            }
        }))
        .layer(cors);

    let addr: std::net::SocketAddr = format!("{}:{}", host, port).parse()?;

    if let (Some(cert_path), Some(key_path)) = (&tls_cert, &tls_key) {
        tracing::info!("PVE-Advanced-Tools v{} running on https://{}:{} (TLS enabled)", version::VERSION, host, port);
        let tls_config = load_tls_config(cert_path, key_path).await?;
        axum_server::bind_rustls(addr, tls_config)
            .serve(app.into_make_service_with_connect_info::<std::net::SocketAddr>())
            .await?;
    } else {
        tracing::warn!("PVE-Advanced-Tools v{} running on http://{}:{} (无 TLS，建议配置 HTTPS)", version::VERSION, host, port);
        let listener = tokio::net::TcpListener::bind(&addr).await?;
        axum::serve(listener, app.into_make_service_with_connect_info::<std::net::SocketAddr>()).await?;
    }

    Ok(())
}

/// 首次启动经环境变量创建管理员：INITIAL_ADMIN_USERNAME / INITIAL_ADMIN_PASSWORD
/// 两个都设置且库中无管理员时生效；成功后请从服务配置中移除这两个变量
async fn bootstrap_admin_from_env(pool: &sqlx::SqlitePool) {
    let (Ok(user), Ok(pass)) = (std::env::var("INITIAL_ADMIN_USERNAME"), std::env::var("INITIAL_ADMIN_PASSWORD")) else {
        return;
    };
    if crate::auth::is_initialized(pool).await {
        tracing::warn!("INITIAL_ADMIN_* 已设置但管理员已存在，忽略（请从服务配置中移除这两个变量）");
        return;
    }
    match crate::auth::setup_admin(pool, user.trim(), &pass).await {
        Ok(_) => tracing::info!("已通过环境变量创建管理员「{}」。请立即从服务配置中移除 INITIAL_ADMIN_* 并重启", user.trim()),
        Err(e) => tracing::error!("环境变量创建管理员失败: {}", e),
    }
}

/// 加载或生成加密密钥
fn load_or_generate_master_key() -> Vec<u8> {
    if let Ok(key_hex) = std::env::var("MASTER_KEY") {
        // 从环境变量加载
        match hex_to_bytes(&key_hex) {
            Ok(key) if key.len() == 32 => {
                tracing::info!("已从环境变量加载加密密钥");
                return key;
            }
            _ => {
                tracing::error!("MASTER_KEY 环境变量格式错误，需要64位hex字符（32字节）");
                std::process::exit(1);
            }
        }
    }

    // 自动生成并打印
    use rand::RngCore;
    let mut key = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut key);
    let hex = bytes_to_hex(&key);

    eprintln!("");
    eprintln!("╔══════════════════════════════════════════════════╗");
    eprintln!("║           加密密钥已自动生成                      ║");
    eprintln!("╠══════════════════════════════════════════════════╣");
    eprintln!("║ MASTER_KEY={}", hex);
    eprintln!("║");
    eprintln!("║ 请保存此密钥！后续启动必须设置此环境变量。");
    eprintln!("║ 丢失密钥将无法解密已存储的凭据。");
    eprintln!("╚══════════════════════════════════════════════════╝");
    eprintln!("");

    key.to_vec()
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

fn hex_to_bytes(hex: &str) -> anyhow::Result<Vec<u8>> {
    if hex.len() % 2 != 0 || hex.len() != 64 {
        return Err(anyhow::anyhow!("长度错误"));
    }
    Ok((0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16))
        .collect::<Result<Vec<_>, _>>()?)
}

async fn load_tls_config(cert_path: &str, key_path: &str) -> anyhow::Result<axum_server::tls_rustls::RustlsConfig> {
    let config = axum_server::tls_rustls::RustlsConfig::from_pem_file(cert_path, key_path)
        .await
        .map_err(|e| anyhow::anyhow!("TLS 配置失败: {}", e))?;
    Ok(config)
}

/// 内置模板种子：SMTP/BT 端口封堵（幂等）
async fn seed_builtin(pool: &sqlx::SqlitePool) {
    let _ = sqlx::query(
        "INSERT OR IGNORE INTO netguard_ports (id, name, ports, enabled, builtin) VALUES (1, 'SMTP/BT 模板', '25,26,465,587,6880:6999', 1, 1)"
    ).execute(pool).await;
    // 默认告警规则（幂等）
    let rules: [(&str, &str, Option<i64>); 4] = [
        ("节点离线/巡检失败", "host_offline", None),
        ("任务执行失败", "job_failed", None),
        ("资源水位过高", "resource_high", Some(90)),
        ("管控组件失效", "inspect_failed", None),
    ];
    for (name, trigger, threshold) in rules {
        let _ = sqlx::query(
            "INSERT INTO alert_rules (name, trigger_type, threshold) \
             SELECT ?, ?, ? WHERE NOT EXISTS (SELECT 1 FROM alert_rules WHERE trigger_type = ?)"
        )
        .bind(name).bind(trigger).bind(threshold).bind(trigger)
        .execute(pool).await;
    }
    // 默认导入内置脱敏 PVE 运维 Skill（幂等，仅补齐缺失项，保留管理员后续定级/开关）
    if let Err(e) = crate::ai::builtin_skills::seed_builtin_skills(pool, false, "system-builtin").await {
        tracing::warn!("内置 PVE Skill 初始化失败: {}", e);
    }
}
