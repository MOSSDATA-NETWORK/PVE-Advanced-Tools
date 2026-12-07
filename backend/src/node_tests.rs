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
