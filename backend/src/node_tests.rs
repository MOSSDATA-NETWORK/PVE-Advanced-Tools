//! 默认拦截域名迁移、ARP 名单与 ARP 降噪脚本的测试。读回名单的是真正的节点脚本
use std::process::Command;

use sqlx::SqlitePool;

use crate::api::arp::save_node_lists;
use crate::mfa_tests::memory_db;
use crate::scan_tests::Dir;

async fn sql(pool: &SqlitePool, sql: &str) {
    sqlx::raw_sql(sql).execute(pool).await.unwrap();
}

#[tokio::test]
async fn default_domains() {
    let pool = memory_db().await;
    let domains = || async {
        sqlx::query_scalar::<_, String>("SELECT domain || ' ' || enabled FROM netguard_domains ORDER BY domain").fetch_all(&pool).await.unwrap()
    };
    let current = ["fuckip.me 1", "shlii.io 1", "userlocations.googleapis.com 0"];
    assert_eq!(domains().await, current);

    // 从 0.0.2 升级：两个旧默认域名都启用，操作者自己还加过一个
    sql(&pool, "DELETE FROM _migrations WHERE name = '009_netguard_domains'; DELETE FROM netguard_domains; \
        INSERT INTO netguard_domains (domain) VALUES ('shlii.io'), ('userlocations.googleapis.com'), ('a.example')").await;
    crate::run_migrations(&pool).await.unwrap();
    assert_eq!(domains().await, [&["a.example 1"], &current[..]].concat());

    // 之后的删除和启用不会在重启时被改回
    sql(&pool, "DELETE FROM netguard_domains WHERE domain != 'userlocations.googleapis.com'; UPDATE netguard_domains SET enabled = 1").await;
    crate::run_migrations(&pool).await.unwrap();
    crate::seed_builtin(&pool).await;
    assert_eq!(domains().await, ["userlocations.googleapis.com 1"]);
}

#[tokio::test]
async fn arp_lists() {
    let pool = memory_db().await;
    sql(&pool, "INSERT INTO hosts (id, name, host) VALUES (1, 'a', 'a'), (2, 'b', 'b')").await;

    // 103.0 有一行无效，整个文件作废
    let node = "# 灰度\n101\n 102 \n103 # 行尾注释让这行匹配不到任何 VM\n\n==\n\
        /etc/pve/arpfilter/101.0.ips:10.0.0.1 # 主 IP\n/etc/pve/arpfilter/101.0.ips:\n/etc/pve/arpfilter/101.0.ips:10.0.0.2\n\
        /etc/pve/arpfilter/102.1.ips:10.0.0.3\n/etc/pve/arpfilter/103.0.ips:10.0.0.4\n/etc/pve/arpfilter/103.0.ips:oops\n/etc/pve/arpfilter/103.0.ips:10.0.0.5\n";
    assert_eq!(save_node_lists(&pool, 1, node).await.unwrap(), (2, 3));
    // 平台已有数据就不再导入
    assert_eq!(save_node_lists(&pool, 1, "999\n\n==\n/etc/pve/arpfilter/999.0.ips:10.0.0.9\n").await.unwrap(), (0, 0));
    // 有内容但没有有效 VMID，原来的含义是一台都不过滤；当成空表会变成全部过滤
    assert!(save_node_lists(&pool, 2, "101 # web\n\n==\n").await.is_err());
    assert!(save_node_lists(&pool, 2, "101\n").await.is_err(), "输出不完整");
    assert_eq!(save_node_lists(&pool, 2, "\n==\n").await.unwrap(), (0, 0));

    for (host, want) in [(1, "['101', '102'] {('101', '0'): ['10.0.0.1', '10.0.0.2'], ('102', '1'): ['10.0.0.3']}"), (2, "None {}")] {
        let dir = Dir::new(&[("whitelist", "旧内容"), ("maps", "旧内容")]);
        let lists = dir.0.to_str().unwrap();
        let cmd = crate::tasks::arp_lists_cmd(&pool, host).await.unwrap().replace("/etc/pve-arpfilter", lists);
        assert!(Command::new("sh").args(["-c", &cmd]).status().unwrap().success());
        let read = "import runpy, sys; m = runpy.run_path(sys.argv[1]); g = m['read_maps'].__globals__; \
            g['WHITELIST_FILE'], g['MAP_FILE'] = sys.argv[2] + '/whitelist', sys.argv[2] + '/maps'; \
            w = m['load_whitelist'](); print(w and sorted(w), m['read_maps']())";
        let out = Command::new("python3").args(["-B", "-c", read, concat!(env!("CARGO_MANIFEST_DIR"), "/scripts/pve-arpfilter-static.py"), lists]).output().unwrap();
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), want, "{}", String::from_utf8_lossy(&out.stderr));
    }
}

#[test]
fn arp_scripts() {
    let out = Command::new("python3").args(["-B", concat!(env!("CARGO_MANIFEST_DIR"), "/tests/arpfilter.py")]).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
}

#[tokio::test]
async fn host_sort_order() {
    use axum::body::Body;
    use axum::extract::ConnectInfo;
    use axum::http::{Request, StatusCode};
    use serde_json::{json, Value};
    use std::net::SocketAddr;
    use std::sync::Arc;
    use tower::ServiceExt;

    let pool = memory_db().await;

    // 模拟老库升级：已有 3 台主机，重新执行 010_host_sort_order 应保持原 id DESC 顺序
    sql(&pool, "DELETE FROM _migrations WHERE name = '010_host_sort_order'; \
        INSERT INTO hosts (id, name, host) VALUES (1, 'h1', '10.0.0.1'), (2, 'h2', '10.0.0.2'), (3, 'h3', '10.0.0.3')").await;
    crate::run_migrations(&pool).await.unwrap();
    let ids: Vec<i64> = crate::db::list_hosts(&pool).await.unwrap().into_iter().map(|h| h.id).collect();
    assert_eq!(ids, vec![3, 2, 1]);

    // 新增主机应追加在当前排序末尾
    let h4 = crate::db::create_host(&pool, crate::db::CreateHost {
        name: "h4".into(), host: "10.0.0.4".into(), cluster_id: None, port: None,
        username: None, auth_type: None, password: None, ssh_key_content: None, api_token: None,
    }, &[0u8; 32]).await.unwrap();
    let ids: Vec<i64> = crate::db::list_hosts(&pool).await.unwrap().into_iter().map(|h| h.id).collect();
    assert_eq!(ids, vec![3, 2, 1, h4.id]);

    // 校验错误输入不破坏原顺序
    assert!(crate::db::reorder_hosts(&pool, &[]).await.is_err());
    assert!(crate::db::reorder_hosts(&pool, &[1, 1, 2, 3]).await.is_err());
    assert!(crate::db::reorder_hosts(&pool, &[1, 999]).await.is_err());
    let ids: Vec<i64> = crate::db::list_hosts(&pool).await.unwrap().into_iter().map(|h| h.id).collect();
    assert_eq!(ids, vec![3, 2, 1, h4.id]);

    // 部分列表（例如另一标签页刚新增了 h4）：传入的按新顺序排前，未传入的保留在末尾
    crate::db::reorder_hosts(&pool, &[1, 3, 2]).await.unwrap();
    let ids: Vec<i64> = crate::db::list_hosts(&pool).await.unwrap().into_iter().map(|h| h.id).collect();
    assert_eq!(ids, vec![1, 3, 2, h4.id]);

    // 端到端 HTTP 接口：PUT /api/hosts/reorder 与 GET /api/hosts
    let state = Arc::new(crate::AppState {
        db: pool.clone(),
        master_key: vec![0u8; 32],
        tls_enabled: false,
        login_limiter: crate::ratelimit::RateLimiter::new(5, 300),
        static_dir: "static".into(),
        known_hosts_path: "data/known_hosts".into(),
        job_locks: crate::jobs::HostLocks::default(),
        ai: crate::ai::AiRuntime::new(),
        integration_limiter: crate::integration::KeyRateLimiter::default(),
    });
    let app = crate::api::routes(state);

    // 未认证请求应被拒绝
    let mut unauth_req = Request::builder()
        .method("PUT")
        .uri("/hosts/reorder")
        .header("content-type", "application/json")
        .body(Body::from(json!({"ids": [h4.id, 2, 1, 3]}).to_string()))
        .unwrap();
    unauth_req.extensions_mut().insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 3210))));
    let unauth_resp = app.clone().oneshot(unauth_req).await.unwrap();
    assert_eq!(unauth_resp.status(), StatusCode::UNAUTHORIZED);

    // 插入已完成二次验证的管理员会话
    sql(&pool, "INSERT INTO users (id, username, password_hash) VALUES (1, 'admin', 'x'); \
        INSERT INTO sessions (token, user_id, mfa_verified, expires_at) VALUES ('tok-reorder', 1, 1, datetime('now', '+1 day'))").await;

    let mut req = Request::builder()
        .method("PUT")
        .uri("/hosts/reorder")
        .header("content-type", "application/json")
        .header("cookie", "session=tok-reorder")
        .body(Body::from(json!({"ids": [h4.id, 2, 1, 3]}).to_string()))
        .unwrap();
    req.extensions_mut().insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 3210))));
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = serde_json::from_slice(&axum::body::to_bytes(resp.into_body(), 1024 * 1024).await.unwrap()).unwrap();
    assert_eq!(body["ok"], true, "{}", body);
    let returned: Vec<i64> = body["data"].as_array().unwrap().iter().map(|v| v["id"].as_i64().unwrap()).collect();
    assert_eq!(returned, vec![h4.id, 2, 1, 3]);

    // 确认 GET /hosts 持久化顺序一致且写入审计日志
    let mut req = Request::builder()
        .method("GET")
        .uri("/hosts")
        .header("cookie", "session=tok-reorder")
        .body(Body::empty())
        .unwrap();
    req.extensions_mut().insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 3210))));
    let resp = app.oneshot(req).await.unwrap();
    let body: Value = serde_json::from_slice(&axum::body::to_bytes(resp.into_body(), 1024 * 1024).await.unwrap()).unwrap();
    let listed: Vec<i64> = body["data"].as_array().unwrap().iter().map(|v| v["id"].as_i64().unwrap()).collect();
    assert_eq!(listed, vec![h4.id, 2, 1, 3]);

    let audit_cnt: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_log WHERE action = 'host.reorder'")
        .fetch_one(&pool).await.unwrap();
    assert_eq!(audit_cnt, 1);

    // 验证通知渠道审计日志记录真实登录用户（而非缺失），且 GET /audit 返回主机名称并支持 exclude_system
    let mut notif_req = Request::builder()
        .method("POST")
        .uri("/notifications")
        .header("content-type", "application/json")
        .header("cookie", "session=tok-reorder")
        .body(Body::from(json!({
            "type": "telegram",
            "enabled": true,
            "config": "{\"bot_token\":\"123456789:secret\",\"chat_id\":\"100\"}",
            "notify_level": "detected_and_cleaned"
        }).to_string()))
        .unwrap();
    notif_req.extensions_mut().insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 3210))));
    let app2 = {
        let state = Arc::new(crate::AppState {
            db: pool.clone(),
            master_key: vec![0u8; 32],
            tls_enabled: false,
            login_limiter: crate::ratelimit::RateLimiter::new(5, 300),
            static_dir: "static".into(),
            known_hosts_path: "data/known_hosts".into(),
            job_locks: crate::jobs::HostLocks::default(),
            ai: crate::ai::AiRuntime::new(),
            integration_limiter: crate::integration::KeyRateLimiter::default(),
        });
        crate::api::routes(state)
    };
    let notif_resp = app2.clone().oneshot(notif_req).await.unwrap();
    assert_eq!(notif_resp.status(), StatusCode::OK);

    // 写入一条系统定时任务审计记录，测试 exclude_system 与 host target_name
    crate::audit::log(&pool, "system", "job.create", Some("host"), Some(1), Some("job_id=7 kind=inspect.host seq=1"), None).await;

    let mut audit_all_req = Request::builder()
        .method("GET")
        .uri("/audit")
        .header("cookie", "session=tok-reorder")
        .body(Body::empty())
        .unwrap();
    audit_all_req.extensions_mut().insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 3210))));
    let audit_all_body: Value = serde_json::from_slice(
        &axum::body::to_bytes(app2.clone().oneshot(audit_all_req).await.unwrap().into_body(), 1024 * 1024).await.unwrap()
    ).unwrap();
    let rows = audit_all_body["data"].as_array().unwrap();
    let sys_row = rows.iter().find(|r| r["action"] == "job.create").unwrap();
    assert_eq!(sys_row["target_name"], "h1");
    let notif_row = rows.iter().find(|r| r["action"] == "notification.create").unwrap();
    assert_eq!(notif_row["actor"], "admin");
    assert_eq!(notif_row["target_type"], "notification");

    let mut audit_filtered_req = Request::builder()
        .method("GET")
        .uri("/audit?exclude_system=true")
        .header("cookie", "session=tok-reorder")
        .body(Body::empty())
        .unwrap();
    audit_filtered_req.extensions_mut().insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 3210))));
    let audit_filtered_body: Value = serde_json::from_slice(
        &axum::body::to_bytes(app2.clone().oneshot(audit_filtered_req).await.unwrap().into_body(), 1024 * 1024).await.unwrap()
    ).unwrap();
    assert!(audit_filtered_body["data"].as_array().unwrap().iter().all(|r| r["actor"] != "system"));

    // 验证批量下发特征库接口：空列表报错
    let mut empty_push = Request::builder()
        .method("POST")
        .uri("/signatures/push")
        .header("content-type", "application/json")
        .header("cookie", "session=tok-reorder")
        .body(Body::from(json!({"host_ids": []}).to_string()))
        .unwrap();
    empty_push.extensions_mut().insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 3210))));
    let empty_push_body: Value = serde_json::from_slice(
        &axum::body::to_bytes(app2.oneshot(empty_push).await.unwrap().into_body(), 1024 * 1024).await.unwrap()
    ).unwrap();
    assert_eq!(empty_push_body["ok"], false);
}

#[test]
fn component_probe_parsers() {
    use crate::probe::{parse_arp_probe, parse_netguard_probe};

    // 平台托管出网管控
    let ng_plat = parse_netguard_probe("c4=14\nc6=8\nfwd=1\nsvc=active\nen=enabled\ntimer=inactive\nscript=1\nconf=1\n");
    assert!(ng_plat.installed);
    assert_eq!(ng_plat.source, "platform");
    assert_eq!(ng_plat.rules_v4, 14);
    assert_eq!(ng_plat.rules_v6, 8);

    // 对接前手工部署（PVE-shell 上游版，无 /etc/vm-netguard.conf，有 FORWARD 规则和 gmail 定时器）
    let ng_ext = parse_netguard_probe("c4=0\nc6=0\nfwd=4\nsvc=active\nen=enabled\ntimer=active\nscript=1\nconf=0\n");
    assert!(ng_ext.installed);
    assert_eq!(ng_ext.source, "external");
    assert!(ng_ext.detail.contains("已有部署"));

    // 未部署出网管控
    let ng_none = parse_netguard_probe("c4=0\nc6=0\nfwd=0\nsvc=inactive\nen=disabled\ntimer=inactive\nscript=0\nconf=0\n");
    assert!(!ng_none.installed);
    assert_eq!(ng_none.source, "none");

    // 已有外部被动学习 ARP 降噪
    let arp_ext_passive = parse_arp_probe("psvc=active\nssvc=inactive\npunit=1\nsunit=0\npbin=1\nsbin=0\nnft_ok=1\nnics=37\npdir=0\n");
    assert!(arp_ext_passive.installed);
    assert_eq!(arp_ext_passive.mode.as_deref(), Some("passive"));
    assert_eq!(arp_ext_passive.source, "external");
    assert_eq!(arp_ext_passive.filtered_nics, 37);

    // 平台版静态映射 ARP 降噪
    let arp_plat_static = parse_arp_probe("psvc=inactive\nssvc=active\npunit=0\nsunit=1\npbin=0\nsbin=1\nnft_ok=1\nnics=12\npdir=1\n");
    assert!(arp_plat_static.installed);
    assert_eq!(arp_plat_static.mode.as_deref(), Some("static"));
    assert_eq!(arp_plat_static.source, "platform");

    // 未安装 ARP 降噪
    let arp_none = parse_arp_probe("psvc=inactive\nssvc=inactive\npunit=0\nsunit=0\npbin=0\nsbin=0\nnft_ok=0\nnics=0\npdir=0\n");
    assert!(!arp_none.installed);
    assert_eq!(arp_none.mode, None);
}

#[tokio::test]
async fn team_invites_and_rbac() {
    use axum::body::Body;
    use axum::extract::ConnectInfo;
    use axum::http::{Request, StatusCode};
    use serde_json::{json, Value};
    use std::net::SocketAddr;
    use std::sync::Arc;
    use tower::ServiceExt;

    let pool = memory_db().await;
    let state = Arc::new(crate::AppState {
        db: pool.clone(),
        master_key: vec![0u8; 32],
        tls_enabled: false,
        login_limiter: crate::ratelimit::RateLimiter::new(50, 300),
        static_dir: "static".into(),
        known_hosts_path: "data/known_hosts".into(),
        job_locks: crate::jobs::HostLocks::default(),
        ai: crate::ai::AiRuntime::new(),
        integration_limiter: crate::integration::KeyRateLimiter::default(),
    });
    let app = crate::api::routes(state);

    let send = |method: &str, uri: &str, body: &str, cookie: Option<&str>| {
        let app = app.clone();
        let method = method.to_string();
        let uri = uri.to_string();
        let body = body.to_string();
        let cookie = cookie.map(|s| s.to_string());
        async move {
            let mut b = Request::builder()
                .method(method.as_str())
                .uri(&uri)
                .header("content-type", "application/json");
            if let Some(c) = cookie {
                b = b.header("cookie", format!("session={}", c));
            }
            let mut req = b.body(Body::from(body)).unwrap();
            req.extensions_mut().insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 3210))));
            let resp = app.oneshot(req).await.unwrap();
            let status = resp.status();
            let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
            let json: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
            (status, json)
        }
    };

    // 1. 首个管理员由 setup_admin 创建为 super_admin
    let boss_id = crate::auth::setup_admin(&pool, "boss", "Password123!").await.unwrap();
    let boss_role: String = sqlx::query_scalar("SELECT role FROM users WHERE id = ?").bind(boss_id).fetch_one(&pool).await.unwrap();
    assert_eq!(boss_role, "super_admin");
    let boss_tok = crate::auth::create_session(&pool, boss_id, true, None).await.unwrap();

    // 2. 超级管理员创建 admin 邀请与 operator 邀请
    let (st, inv_admin) = send("POST", "/team/invites", &json!({"role": "admin", "note": "管理员小王", "expires_hours": 24}).to_string(), Some(&boss_tok)).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(inv_admin["ok"], true, "{}", inv_admin);
    let admin_invite_tok = inv_admin["data"]["token"].as_str().unwrap().to_string();

    // 确认数据库中不存明文 token
    let stored_hash: String = sqlx::query_scalar("SELECT token_hash FROM user_invites WHERE id = ?")
        .bind(inv_admin["data"]["id"].as_i64().unwrap()).fetch_one(&pool).await.unwrap();
    assert_ne!(stored_hash, admin_invite_tok);

    // 3. 公开核验并接受邀请（一次性消费，二次使用失败）
    let (st, inspect) = send("GET", &format!("/invites/{}", admin_invite_tok), "", None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(inspect["ok"], true);
    assert_eq!(inspect["data"]["role"], "admin");

    let (st, accepted) = send("POST", &format!("/invites/{}/accept", admin_invite_tok), &json!({"username": "wang", "password": "Password123!"}).to_string(), None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(accepted["ok"], true, "{}", accepted);
    assert_eq!(accepted["needs_enrollment"], true);

    let (_, reuse) = send("POST", &format!("/invites/{}/accept", admin_invite_tok), &json!({"username": "wang2", "password": "Password123!"}).to_string(), None).await;
    assert_eq!(reuse["ok"], false, "一次性邀请不可重复使用");

    // 给 admin 和 operator 创建已过 MFA 的会话
    let wang_id: i64 = sqlx::query_scalar("SELECT id FROM users WHERE username = 'wang'").fetch_one(&pool).await.unwrap();
    let wang_tok = crate::auth::create_session(&pool, wang_id, true, None).await.unwrap();

    // 普通管理员可以邀请运维员，但不能邀请普通管理员或超级管理员
    let (_, bad_inv) = send("POST", "/team/invites", &json!({"role": "admin"}).to_string(), Some(&wang_tok)).await;
    assert_eq!(bad_inv["ok"], false);
    let (_, op_inv) = send("POST", "/team/invites", &json!({"role": "operator", "note": "晚班运维"}).to_string(), Some(&wang_tok)).await;
    assert_eq!(op_inv["ok"], true, "{}", op_inv);
    let op_invite_tok = op_inv["data"]["token"].as_str().unwrap().to_string();
    let (_, op_acc) = send("POST", &format!("/invites/{}/accept", op_invite_tok), &json!({"username": "ops1", "password": "Password123!"}).to_string(), None).await;
    assert_eq!(op_acc["ok"], true);
    let ops_id: i64 = sqlx::query_scalar("SELECT id FROM users WHERE username = 'ops1'").fetch_one(&pool).await.unwrap();
    let ops_tok = crate::auth::create_session(&pool, ops_id, true, None).await.unwrap();

    // 4. 权限矩阵校验
    let (st, me_ops) = send("GET", "/auth/me", "", Some(&ops_tok)).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(me_ops["user"]["role"], "operator");

    // 运维员不能访问团队管理、不能修改平台设置、不能新增主机、不能触发系统更新
    assert_eq!(send("GET", "/team/users", "", Some(&ops_tok)).await.0, StatusCode::FORBIDDEN);
    assert_eq!(send("PUT", "/settings", &json!({"key": "platform_public_url", "value": "https://a.test"}).to_string(), Some(&ops_tok)).await.0, StatusCode::FORBIDDEN);
    assert_eq!(send("POST", "/hosts", &json!({"name": "n1", "host": "10.0.0.1"}).to_string(), Some(&ops_tok)).await.0, StatusCode::FORBIDDEN);
    assert_eq!(send("POST", "/version/update", "", Some(&ops_tok)).await.0, StatusCode::FORBIDDEN);
    // 运维员可以正常查看主机列表
    assert_eq!(send("GET", "/hosts", "", Some(&ops_tok)).await.0, StatusCode::OK);

    // 普通管理员不能修改全局平台设置或在线更新，但能查看团队成员
    assert_eq!(send("PUT", "/settings", &json!({"key": "platform_public_url", "value": "https://a.test"}).to_string(), Some(&wang_tok)).await.0, StatusCode::FORBIDDEN);
    assert_eq!(send("POST", "/version/update", "", Some(&wang_tok)).await.0, StatusCode::FORBIDDEN);
    assert_eq!(send("GET", "/team/users", "", Some(&wang_tok)).await.0, StatusCode::OK);

    // 超级管理员可以修改平台设置
    let (st, set_res) = send("PUT", "/settings", &json!({"key": "platform_public_url", "value": "https://a.test"}).to_string(), Some(&boss_tok)).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(set_res["ok"], true, "{}", set_res);

    // 5. 停用成员立即踢下线
    let (st, dis) = send("PUT", &format!("/team/users/{}/enabled", ops_id), &json!({"enabled": false}).to_string(), Some(&wang_tok)).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(dis["ok"], true, "{}", dis);
    assert_eq!(send("GET", "/hosts", "", Some(&ops_tok)).await.0, StatusCode::UNAUTHORIZED);

    // 不能停用自己
    let (_, self_dis) = send("PUT", &format!("/team/users/{}/enabled", boss_id), &json!({"enabled": false}).to_string(), Some(&boss_tok)).await;
    assert_eq!(self_dis["ok"], false);
}

#[tokio::test]
async fn schedule_disk_fallback_crud() {
    use axum::body::Body;
    use axum::extract::ConnectInfo;
    use axum::http::{Request, StatusCode};
    use serde_json::{json, Value};
    use std::net::SocketAddr;
    use std::sync::Arc;
    use tower::ServiceExt;

    let pool = memory_db().await;
    let state = Arc::new(crate::AppState {
        db: pool.clone(),
        master_key: vec![0u8; 32],
        tls_enabled: false,
        login_limiter: crate::ratelimit::RateLimiter::new(50, 300),
        static_dir: "static".into(),
        known_hosts_path: "data/known_hosts".into(),
        job_locks: crate::jobs::HostLocks::default(),
        ai: crate::ai::AiRuntime::new(),
        integration_limiter: crate::integration::KeyRateLimiter::default(),
    });
    let app = crate::api::routes(state);

    let uid = crate::auth::setup_admin(&pool, "sched_admin", "Password123!").await.unwrap();
    let tok = crate::auth::create_session(&pool, uid, true, None).await.unwrap();

    let send = |method: &str, path: &str, body: &str| {
        let app = app.clone();
        let tok = tok.clone();
        let method = method.to_string();
        let path = path.to_string();
        let body = body.to_string();
        async move {
            let mut req = Request::builder()
                .method(method.as_str())
                .uri(&path)
                .header("content-type", "application/json")
                .header("cookie", format!("session={}", tok))
                .body(Body::from(body))
                .unwrap();
            req.extensions_mut().insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 3210))));
            let resp = app.oneshot(req).await.unwrap();
            let status = resp.status();
            let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
            let v: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
            (status, v)
        }
    };

    // 1. 默认 disk_fallback = false
    let (st, c1) = send("POST", "/schedules", &json!({"host_id": null, "cron_expr": "0 3 * * *"}).to_string()).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(c1["ok"], true, "{}", c1);
    assert_eq!(c1["data"]["disk_fallback"], false);
    let id1 = c1["data"]["id"].as_i64().unwrap();
    let orig_next_run = c1["data"]["next_run"].clone();
    assert!(!orig_next_run.is_null());

    // 2. 仅切换 disk_fallback 应保留 enabled 和 next_run
    let (st, u1) = send("PUT", &format!("/schedules/{}", id1), &json!({"disk_fallback": true}).to_string()).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(u1["ok"], true, "{}", u1);
    assert_eq!(u1["data"]["disk_fallback"], true);
    assert_eq!(u1["data"]["enabled"], true);
    assert_eq!(u1["data"]["next_run"], orig_next_run);

    // 3. 停用定时扫描应清空 next_run，但保留 disk_fallback = true
    let (st, u2) = send("PUT", &format!("/schedules/{}", id1), &json!({"enabled": false}).to_string()).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(u2["ok"], true);
    assert_eq!(u2["data"]["enabled"], false);
    assert_eq!(u2["data"]["disk_fallback"], true);
    assert!(u2["data"]["next_run"].is_null());

    // 4. 空更新应报错
    let (_, empty_u) = send("PUT", &format!("/schedules/{}", id1), "{}").await;
    assert_eq!(empty_u["ok"], false);

    // 5. 新建时直接指定 disk_fallback = true
    let (st, c2) = send("POST", "/schedules", &json!({"host_id": null, "cron_expr": "0 */6 * * *", "disk_fallback": true}).to_string()).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(c2["ok"], true);
    assert_eq!(c2["data"]["disk_fallback"], true);
}

#[test]
fn netguard_select_host_action() {
    use std::collections::{HashMap, HashSet};
    use crate::api::netguard::{select_host_action, NetguardHostAction};

    let scope: HashMap<i64, bool> = [(1, true), (2, false), (3, true), (4, false)].into_iter().collect();
    let installed: HashSet<i64> = [2, 3, 5].into_iter().collect();

    // in-scope（未装 / 已装）→ Apply
    assert_eq!(select_host_action(&scope, &installed, 1), Some(NetguardHostAction::Apply));
    assert_eq!(select_host_action(&scope, &installed, 3), Some(NetguardHostAction::Apply));
    // out-of-scope 但已装（scope=false 或 scope 表无记录）→ Uninstall
    assert_eq!(select_host_action(&scope, &installed, 2), Some(NetguardHostAction::Uninstall));
    assert_eq!(select_host_action(&scope, &installed, 5), Some(NetguardHostAction::Uninstall));
    // 其它（不在范围且未装）→ None
    assert_eq!(select_host_action(&scope, &installed, 4), None);
    assert_eq!(select_host_action(&scope, &installed, 99), None);
}

#[tokio::test]
async fn netguard_check_job_spec_and_dry_run_api() {
    use axum::body::Body;
    use axum::extract::ConnectInfo;
    use axum::http::{Request, StatusCode};
    use serde_json::Value;
    use std::net::SocketAddr;
    use std::sync::Arc;
    use tower::ServiceExt;

    let pool = memory_db().await;
    sql(&pool, "INSERT INTO hosts (id, name, host) VALUES \
        (1, 'in-scope', '10.0.0.1'), \
        (2, 'out-installed', '10.0.0.2'), \
        (3, 'out-uninstalled', '10.0.0.3')").await;
    sql(&pool, "INSERT INTO netguard_scope (host_id, enabled) VALUES (1, 1), (2, 0), (3, 0)").await;
    sql(&pool, "INSERT INTO host_components (host_id, component, status, detail) VALUES (2, 'netguard', 'installed', 'netguard.install')").await;
    sql(&pool, "INSERT INTO netguard_whitelist (host_id, vmid, note) VALUES (1, 101, 'test')").await;
    sql(&pool, "INSERT OR REPLACE INTO settings (key, value) VALUES ('netguard_log_enabled', '1')").await;

    let state = Arc::new(crate::AppState {
        db: pool.clone(),
        master_key: vec![0u8; 32],
        tls_enabled: false,
        login_limiter: crate::ratelimit::RateLimiter::new(50, 300),
        static_dir: "static".into(),
        known_hosts_path: "data/known_hosts".into(),
        job_locks: crate::jobs::HostLocks::default(),
        ai: crate::ai::AiRuntime::new(),
        integration_limiter: crate::integration::KeyRateLimiter::default(),
    });

    // 1. netguard_check JobSpec 验证
    let spec = crate::tasks::netguard_check(&state, 1).await.unwrap();
    assert_eq!(spec.kind, "netguard.check");
    assert_eq!(spec.failure_policy, crate::jobs::POLICY_FAIL_OPEN);
    assert_eq!(spec.timeout_secs, 90);
    assert_eq!(spec.queue_ttl_secs, 600);
    assert_eq!(spec.steps.len(), 1);
    let cmd = &spec.steps[0].command;
    assert!(cmd.len() <= 65536, "步骤命令超过 64KB 上限: {}", cmd.len());
    assert!(cmd.contains("/tmp/vm-netguard.check.sh"), "应使用临时脚本路径");
    assert!(cmd.contains("/tmp/vm-netguard.conf.check"), "应使用临时配置路径");
    assert!(cmd.contains("bash /tmp/vm-netguard.check.sh check /tmp/vm-netguard.conf.check"));
    assert!(cmd.contains("rm -f /tmp/vm-netguard.check.sh"), "应清理临时脚本");
    assert!(cmd.contains("/tmp/vm-netguard.conf.check") && cmd.contains("exit $rc"), "应清理配置并保留退出码");
    assert!(!cmd.contains("/usr/local/sbin/vm-netguard.sh"), "不得写入或覆盖正式脚本路径");
    assert!(!cmd.contains("/etc/vm-netguard.conf"), "不得写入或覆盖正式配置路径");

    // 2. netguard_check_uninstall JobSpec 验证
    let un_spec = crate::tasks::netguard_check_uninstall();
    assert_eq!(un_spec.kind, "netguard.check");
    assert_eq!(un_spec.failure_policy, crate::jobs::POLICY_FAIL_OPEN);
    assert_eq!(un_spec.timeout_secs, 90);
    assert_eq!(un_spec.queue_ttl_secs, 600);
    assert_eq!(un_spec.steps.len(), 1);
    assert!(un_spec.steps[0].command.contains("CHANGE: 将卸载出网管控（该主机不在生效范围）"));
    assert!(un_spec.steps[0].command.contains("RESULT: warn"));

    // 3. post_job_hook 不得把 netguard.check 映射成安装或卸载
    let fake_job = |host_id: i64| crate::jobs::Job {
        id: 999,
        host_id,
        kind: "netguard.check".into(),
        payload: "{}".into(),
        signature: String::new(),
        seq: 1,
        status: "succeeded".into(),
        failure_policy: crate::jobs::POLICY_FAIL_OPEN.into(),
        checkpoint_step: 1,
        timeout_secs: 90,
        queue_ttl_secs: 600,
        error: None,
        created_by: None,
        created_at: None,
        started_at: None,
        finished_at: None,
    };
    crate::tasks::post_job_hook(&state, &fake_job(1)).await.unwrap();
    crate::tasks::post_job_hook(&state, &fake_job(2)).await.unwrap();
    let comps: Vec<i64> = sqlx::query_scalar("SELECT host_id FROM host_components WHERE component='netguard' ORDER BY host_id")
        .fetch_all(&pool).await.unwrap();
    assert_eq!(comps, vec![2], "netguard.check 不得改写 host_components");

    // 4. API 端到端：POST /netguard/dry-run 与 POST /netguard/dry-run/{host_id}
    let app = crate::api::routes(state.clone());
    let uid = crate::auth::setup_admin(&pool, "ng_admin", "Password123!").await.unwrap();
    let tok = crate::auth::create_session(&pool, uid, true, None).await.unwrap();

    let post = |path: &str| {
        let app = app.clone();
        let tok = tok.clone();
        let path = path.to_string();
        async move {
            let mut req = Request::builder()
                .method("POST")
                .uri(&path)
                .header("cookie", format!("session={}", tok))
                .body(Body::empty())
                .unwrap();
            req.extensions_mut().insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 4321))));
            let resp = app.oneshot(req).await.unwrap();
            let status = resp.status();
            let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
            let v: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
            (status, v)
        }
    };

    let (st, bulk) = post("/netguard/dry-run").await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(bulk["ok"], true, "{}", bulk);
    let jobs = bulk["jobs"].as_array().unwrap();
    assert_eq!(jobs.len(), 2, "应只为 in-scope 与 out-installed 创建任务: {}", bulk);
    let mut actions: Vec<(i64, String)> = jobs.iter()
        .map(|j| (j["host_id"].as_i64().unwrap(), j["action"].as_str().unwrap().to_string()))
        .collect();
    actions.sort_by_key(|x| x.0);
    assert_eq!(actions, vec![(1, "apply".to_string()), (2, "uninstall".to_string())]);

    // 审计记录只记任务数，不含配置内容
    let audit_detail: String = sqlx::query_scalar(
        "SELECT detail FROM audit_log WHERE action='netguard.dry_run' ORDER BY id DESC LIMIT 1"
    ).fetch_one(&pool).await.unwrap();
    assert_eq!(audit_detail, "2 个任务");

    // 单台：不在范围且未安装
    let (st, r3) = post("/netguard/dry-run/3").await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(r3["ok"], false);
    assert_eq!(r3["error"], "该主机不在生效范围且未安装");

    // 单台：in-scope 与 out-installed 均成功返回 job_id
    let (st, r1) = post("/netguard/dry-run/1").await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(r1["ok"], true, "{}", r1);
    assert!(r1["job_id"].as_i64().unwrap() > 0);

    let (st, r2) = post("/netguard/dry-run/2").await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(r2["ok"], true, "{}", r2);
    assert!(r2["job_id"].as_i64().unwrap() > 0);

    // 5. SshCommandError Display 兼容 is_transport_error 且保留原始输出与退出码
    let err255 = crate::deploy::SshCommandError {
        code: Some(255),
        stdout: String::new(),
        stderr: "ssh: connect to host 10.0.0.1: Connection refused".into(),
    };
    assert!(crate::deploy::is_transport_error(&err255.to_string()));
    let err2 = crate::deploy::SshCommandError {
        code: Some(2),
        stdout: "CHANGE: 新增域名 a.com\nCONFLICT: 规则校验失败(v4): bad port\nRESULT: conflict\n".into(),
        stderr: String::new(),
    };
    assert_eq!(err2.code, Some(2));
    assert!(err2.stdout.contains("RESULT: conflict"));
    assert!(err2.to_string().starts_with("命令退出码 Some(2):"));
}
