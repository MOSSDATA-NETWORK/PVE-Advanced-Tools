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
