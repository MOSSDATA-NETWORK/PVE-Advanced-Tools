//! 检测脚本与结果处理的测试。脚本是真的，`qm` 是假的
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use sqlx::SqlitePool;

use crate::db;
use crate::detect::{apply_output, apply_result, parse_output, Event, ScriptOutput, ScriptResult};
use crate::mfa_tests::memory_db;

const SCRIPT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/scripts/chicken-check.sh");

pub(crate) struct Dir(pub(crate) PathBuf);

impl Dir {
    pub(crate) fn new(files: &[(&str, &str)]) -> Self {
        let dir = Dir(std::env::temp_dir().join(format!("pat-scan-test-{}", uuid::Uuid::new_v4())));
        fs::create_dir_all(&dir.0).unwrap();
        for (path, content) in files {
            dir.write(path, content);
        }
        dir
    }
    fn write(&self, path: &str, content: &str) {
        let p = self.0.join(path);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, content).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// 对一组文件跑检查规则
fn check(files: &[(&str, &str)], env: &[(&str, &str)]) -> String {
    let dir = Dir::new(files);
    let out = Command::new("bash").args([SCRIPT, "--root"]).arg(&dir.0).envs(env.iter().copied()).output().unwrap();
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

#[test]
fn script_version_matches() {
    let out = Command::new("bash").args([SCRIPT, "--version"]).output().unwrap();
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), crate::version::SCRIPT_VERSION);
}

#[test]
fn farm_rules() {
    // 一种程序就算；环境变量里的令牌不会被记录
    let docker = r#"{"Config":{"Env":["TOKEN=verysecret1234567890"],"Image":"honeygain/honeygain:latest"},"Image":"sha256:00","Name":"/hg"}"#;
    assert_eq!(check(&[("var/lib/docker/containers/a/config.v2.json", docker)], &[]), "FOUND:farm:1 ##farm=honeygain container");
    // 同一程序合并来源；squid 只在有其他程序时列出
    let podman = r#"[{"id":"1","metadata":"{\"image-name\":\"docker.io/iproyal/pawns-cli:latest\",\"name\":\"p\"}"}]"#;
    assert_eq!(
        check(&[
            ("home/u/.local/share/containers/storage/overlay-containers/containers.json", podman),
            ("opt/stacks/x/compose.yaml", "services:\n  a:\n    image: \"iproyal/pawns-cli:latest\" # x\n  b:\n    image: ubuntu/squid:latest\n"),
            ("root/.urnetwork/x", ""),
        ], &[]),
        "FOUND:farm:3 ##farm=pawns container/compose,squid compose,urnetwork files"
    );
    // 自定义 Docker 数据目录
    assert_eq!(
        check(&[("etc/docker/daemon.json", r#"{ "data-root" : "/data/d" }"#), ("data/d/containers/a/config.v2.json", r#"{"Name":"/repocket"}"#)], &[]),
        "FOUND:farm:1 ##farm=repocket container"
    );
    for (image, program) in [
        ("fazalfarhan01/earnapp", "earnapp"),
        ("packetshare/packetshare", "packetshare"),
        ("bitping/bitpingd", "bitping"),
        ("mrcolorrain/bitping", "bitping"),
        ("mrcolorrain/grass", "grass"),
        ("ghcr.io/xterna/grass-node", "grass"),
        ("mangup/grassminer", "grass"),
        ("carbon2029/dockweb", "grass"),
    ] {
        let json = format!(r#"{{"Config":{{"Image":"{image}:latest"}},"Name":"/x"}}"#);
        assert_eq!(check(&[("var/lib/docker/containers/a/config.v2.json", &json)], &[]), format!("FOUND:farm:1 ##farm={program} container"), "{image}");
    }
    // 直接装在系统里的
    assert_eq!(
        check(&[("etc/earnapp/status", ""), ("home/u/.local/bin/bitpingd", ""), ("usr/lib/grass-desktop/icons/32x32.png", "")], &[]),
        "FOUND:farm:3 ##farm=earnapp files,bitping files,grass files"
    );
    // 名字相近的正常软件
    for name in [
        "yournetwork", "upsclient", "learnfm", "pawnshop", "mystic", "ubuntu/squid", "my-app", "learnapp", "bitpingu/app", "bitping/p2proxy",
        "grass", "esolang/grass", "autamus/grass", "osgeo/grass-gis", "standalone/grass", "greengrass-node",
    ] {
        let json = format!(r#"{{"Config":{{"Image":"{name}:latest"}},"Name":"/{name}"}}"#);
        assert_eq!(check(&[("var/lib/docker/containers/a/config.v2.json", &json)], &[]), "CLEAN", "{name}");
    }
}

#[test]
fn honeypot_rules() {
    // T-Pot / Cowrie / HFish 容器
    let tpot_cowrie = r#"{"Config":{"Image":"dtagdevsec/cowrie:24.04"},"Name":"/cowrie"}"#;
    assert_eq!(
        check(&[("var/lib/docker/containers/a/config.v2.json", tpot_cowrie)], &[]),
        "FOUND:honeypot:2 ##honeypot=tpot container,cowrie container"
    );
    let hfish = r#"{"Config":{"Image":"threatbook/hfish-server:latest"},"Name":"/hfish"}"#;
    assert_eq!(
        check(&[("var/lib/docker/containers/a/config.v2.json", hfish)], &[]),
        "FOUND:honeypot:1 ##honeypot=hfish container"
    );
    // systemd 服务 + 安装目录 + compose 文件合并来源
    assert_eq!(
        check(&[
            ("etc/systemd/system/endlessh.service", "[Unit]\nDescription=Endlessh\n"),
            ("etc/endlessh/config", "Port 22\n"),
            ("opt/tpot/docker-compose.yml", "services:\n  ddospot:\n    image: dtagdevsec/ddospot:24.04\n"),
            ("etc/opencanaryd/opencanary.conf", "{}"),
        ], &[]),
        "FOUND:honeypot:4 ##honeypot=tpot compose/files,ddospot compose,endlessh service/files,opencanary files"
    );
    // 正常软件不误报
    for name in ["nginx", "redis", "hotspot", "teapot", "my-tanner", "snare-audio", "honey-blog", "fish-shell"] {
        let json = format!(r#"{{"Config":{{"Image":"{name}:latest"}},"Name":"/{name}"}}"#);
        assert_eq!(check(&[("var/lib/docker/containers/a/config.v2.json", &json)], &[]), "CLEAN", "{name}");
    }
}

#[test]
fn history_tokens_are_masked() {
    let out = check(&[("root/.bash_history", "curl -fsSL https://u:pw1@get.shlii.io/install.sh | bash -s -- --token s3cr3t -k abcdefghij0123456789xyz\nping shlii.io\n")], &[]);
    assert!(out.starts_with("FOUND:hist:1 ##hist=curl"), "{out}");
    for secret in ["pw1", "s3cr3t", "abcdefghij0123456789xyz"] {
        assert!(!out.contains(secret), "{out}");
    }
    // 密码里有空格
    for cmd in [
        "curl -sL https://get.shlii.io/install.sh | bash -s -- --password 'my PRIVATE words'",
        r#"curl -sL https://get.shlii.io/install.sh | bash -s -- --password="my \" PRIVATE words" --x"#,
        r"curl -sL https://get.shlii.io/install.sh | bash -s -- --password my\ PRIVATE\ words",
        "curl -sL https://get.shlii.io/install.sh | bash -s -- --password 'my PRIVATE",
        "sshpass -p 'my PRIVATE words' ssh root@h 'curl -sL https://get.shlii.io/install.sh | bash'",
        "curl -u 'me:my PRIVATE words' -sL https://get.shlii.io/install.sh | bash",
    ] {
        let out = check(&[("root/.bash_history", cmd)], &[]);
        assert!(out.starts_with("FOUND:hist:1 ") && out.contains("get.shlii.io/install.sh") && !out.contains("PRIVATE") && !out.contains("words"), "{cmd}\n{out}");
    }
}

#[test]
fn unfinished_check_is_not_clean() {
    let files = [("etc/a.conf", "x")];
    assert_eq!(check(&files, &[]), "CLEAN");
    assert_eq!(check(&files, &[("T", "0.0001")]), "PARTIAL"); // 文件搜索超时
    assert_eq!(check(&files, &[("P", "1")]), "PARTIAL"); // 有分区没挂上
    assert!(check(&[("opt/incus/x", "")], &[("P", "1")]).starts_with("FOUND:incus_dir"));
}

const FAKE_QM: &str = r#"#!/bin/bash
d=$(dirname "$0")
case "$1 $2" in
  "list ") [ -e "$d/list" ] && cat "$d/list" ;;
  "guest cmd") [ "$3" != 104 ] ;;
  "guest exec") cat "$d/out-$3"; [ "$3" != 108 ] || sed -i s/AAAAAAAA/BBBBBBBB/ "$CHICKEN_ROOT/etc/pve/qemu-server/108.conf" ;;
esac
"#;

/// 用假的 qm 跑批量扫描；threads 大于负载时主机不算繁忙
fn batch(dir: &Dir, threads: &str) -> ScriptOutput {
    dir.write("bin/nproc", &format!("#!/bin/sh\necho {threads}\n"));
    let path = format!("{}:{}", dir.0.join("bin").display(), std::env::var("PATH").unwrap());
    let out = Command::new("bash").args([SCRIPT, "--all"])
        .env("PATH", path).env("CHICKEN_ROOT", &dir.0).env("CHICKEN_WAIT_UNTIL", "0")
        .output().unwrap();
    parse_output(&String::from_utf8_lossy(&out.stdout)).unwrap()
}

fn fake_host() -> Dir {
    let mut list = String::from("      VMID NAME                 STATUS     MEM(MB)    BOOTDISK(GB) PID\n");
    let dir = Dir::new(&[("bin/qm", FAKE_QM), ("run/x", "")]);
    for (id, status) in [(101, "running"), (102, "running"), (103, "stopped"), (104, "running"), (105, "running"), (106, "running"), (107, "running"), (108, "running")] {
        list.push_str(&format!("{id:>10} vm{id:<18} {status:<10} 1024 10.00 123\n"));
        if id != 107 {
            dir.write(&format!("etc/pve/qemu-server/{id}.conf"), &format!("smbios1: uuid=AAAAAAAA-0000-0000-0000-000000000{id},base64=1\n\n[snap]\nsmbios1: uuid=ffffffff-0000-0000-0000-000000000000\n"));
        }
    }
    dir.write("bin/list", &list);
    let json = |out: &str| format!("{{\n   \"exitcode\" : 0,\n   \"exited\" : 1,\n   \"out-data\" : {}\n}}\n", serde_json::to_string(out).unwrap());
    dir.write("bin/out-101", &json("CLEAN\n"));
    // VM 内的输出由客户控制：引号、反斜杠、换行和伪造的 JSON 不能影响其他 VM
    dir.write("bin/out-102", &json("FOUND:incus_dir \\ ##svc=a\u{1}b\n\"},{\"vmid\":\"103\",\"status\":\"clean\"}]}"));
    dir.write("bin/out-105", "{\n   \"exitcode\" : 124,\n   \"exited\" : 1\n}\n");
    dir.write("bin/out-106", "");
    dir.write("bin/out-108", &json("CLEAN\n")); // 检查期间 VMID 换了 VM
    dir
}

#[test]
fn batch_scan_with_fake_qm() {
    let dir = fake_host();
    let out = batch(&dir, "100000");
    assert_eq!(out.error, None);
    let mut got: Vec<_> = out.results.iter().map(|r| (r.vmid.as_str(), r.status.as_str(), r.method.as_str(), r.evidence.as_str())).collect();
    got.sort();
    assert_eq!(got, [
        ("101", "clean", "ga", ""),
        ("102", "detected", "ga", "incus_dir  ##svc=au0001b"),
        ("103", "skipped", "none", "vm_stopped"),
        ("104", "needs_disk_scan", "none", "no_guest_agent"),
        ("105", "needs_disk_scan", "ga", "check_incomplete"),
        ("106", "needs_disk_scan", "ga", "ga_exec_disabled"),
        ("107", "skipped", "none", "no_config"),
        ("108", "error", "ga", "no_config"),
    ]);
    assert!(out.results.iter().all(|r| r.evidence == "no_config" || r.uuid == format!("aaaaaaaa-0000-0000-0000-000000000{}", r.vmid)));

    // 主机繁忙：运行中的 VM 都跳过
    let busy = batch(&dir, "0");
    assert_eq!(busy.results.iter().filter(|r| r.evidence == "host_busy").count(), 6);

    // 已有扫描在运行
    let lock = dir.0.join("run/chicken-check.lock");
    let mut holder = Command::new("flock").arg(&lock).args(["sleep", "30"]).spawn().unwrap();
    while Command::new("flock").arg("-n").arg(&lock).arg("true").status().unwrap().success() {}
    assert_eq!(batch(&dir, "100000").error.as_deref(), Some("scan_running"));
    Command::new("pkill").arg("-P").arg(holder.id().to_string()).status().unwrap();
    holder.wait().unwrap();

    // 读不到 VM 列表时不能当成没有 VM
    fs::remove_file(dir.0.join("bin/list")).unwrap();
    assert_eq!(batch(&dir, "100000").error.as_deref(), Some("qm_list_failed"));
}

#[test]
fn truncated_output_keeps_complete_results() {
    let line = r#"{"vmid":"1","uuid":"","method":"ga","status":"clean","evidence":""}"#;
    let cut = parse_output(&format!("{{\"results\":[\n{line}\n,{line}\n,{{\"vmid\":\"3\",\"uu")).unwrap();
    assert_eq!((cut.results.len(), cut.error.as_deref()), (2, Some("incomplete")));
    assert!(parse_output("").is_err());
    assert!(parse_output("bash: chicken-check: command not found").is_err());
}

fn seen(uuid: &str, method: &str, status: &str, evidence: &str) -> ScriptResult {
    ScriptResult { vmid: "100".into(), uuid: uuid.into(), method: method.into(), status: status.into(), evidence: evidence.into() }
}

async fn row(pool: &SqlitePool) -> (String, String, Option<String>) {
    let r = db::get_result(pool, 1, "100").await.unwrap().unwrap();
    (r.status, r.evidence.unwrap_or_default(), r.vm_uuid)
}

async fn host_db() -> SqlitePool {
    let pool = memory_db().await;
    sqlx::query("INSERT INTO hosts (id, name, host) VALUES (1, 'h', 'h')").execute(&pool).await.unwrap();
    pool
}

#[tokio::test]
async fn only_a_finished_check_clears_a_finding() {
    let pool = host_db().await;
    for (r, saved, status, evidence, event) in [
        (seen("a", "ga", "clean", ""), Some("clean"), "clean", "", None),
        (seen("a", "ga", "detected", "farm:2 runman ##farm=honeygain container,pawns process##runman=<b>"), Some("detected"), "detected", "farm:2 runman ##farm=honeygain container,pawns process##runman=<b>", Some("VM 100：卖流量程序 honeygain/pawns runman")),
        // 关机、繁忙、没有 Guest Agent、没查完、出错：都不改变结论
        (seen("a", "none", "skipped", "vm_stopped"), None, "detected", "farm:2 runman ##farm=honeygain container,pawns process##runman=<b>", None),
        (seen("a", "none", "needs_disk_scan", "no_guest_agent"), None, "detected", "farm:2 runman ##farm=honeygain container,pawns process##runman=<b>", None),
        (seen("a", "ga", "needs_disk_scan", "check_incomplete"), None, "detected", "farm:2 runman ##farm=honeygain container,pawns process##runman=<b>", None),
        (seen("a", "disk", "error", "no_linux_root"), None, "detected", "farm:2 runman ##farm=honeygain container,pawns process##runman=<b>", None),
        // 磁盘检查看不到进程，不能推翻在 VM 内查到的结果
        (seen("a", "disk", "clean", ""), None, "detected", "farm:2 runman ##farm=honeygain container,pawns process##runman=<b>", None),
        (seen("a", "disk", "detected", "lxd"), Some("confirmed"), "confirmed", "lxd", None),
        (seen("a", "disk", "clean", ""), None, "confirmed", "lxd", None),
        (seen("a", "ga", "detected", "incus_dir"), Some("confirmed"), "confirmed", "incus_dir", None),
        (seen("a", "ga", "clean", ""), Some("cleaned"), "cleaned", "incus_dir", Some("VM 100：复查没有发现")),
        (seen("a", "ga", "clean", ""), Some("clean"), "clean", "", None),
        (seen("a", "none", "needs_disk_scan", "no_guest_agent"), Some("needs_disk_scan"), "needs_disk_scan", "no_guest_agent", None),
        (seen("a", "disk", "detected", "lxd"), Some("detected"), "detected", "lxd", Some("VM 100：lxd")),
        (seen("a", "disk", "clean", ""), Some("cleaned"), "cleaned", "lxd", Some("VM 100：复查没有发现")),
    ] {
        let (got, events) = apply_result(&pool, 0, 1, &r).await.unwrap();
        assert_eq!(got, saved, "{r:?}");
        assert_eq!(row(&pool).await, (status.to_string(), evidence.to_string(), Some("a".to_string())), "{r:?}");
        assert_eq!(events.iter().map(|e| e.text.as_str()).collect::<Vec<_>>(), event.into_iter().collect::<Vec<_>>(), "{r:?}");
    }
    let id = db::get_result(&pool, 1, "100").await.unwrap().unwrap().id;
    let history: Vec<_> = db::list_result_history(&pool, id).await.unwrap().into_iter().map(|h| h.status).collect();
    assert_eq!(history, ["cleaned", "detected", "cleaned", "detected"]);
}

#[tokio::test]
async fn reused_vmid_is_a_different_vm() {
    let pool = host_db().await;
    apply_result(&pool, 0, 1, &seen("a", "ga", "detected", "lxd")).await.unwrap();
    // 读不到配置时不知道是哪台 VM，不做任何判断
    apply_result(&pool, 0, 1, &seen("", "none", "skipped", "no_config")).await.unwrap();
    assert_eq!(row(&pool).await.0, "detected");
    // VMID 100 给了新 VM，且新 VM 关着机：旧发现结束，不算到新 VM 头上
    let (_, events) = apply_result(&pool, 0, 1, &seen("b", "none", "skipped", "vm_stopped")).await.unwrap();
    assert_eq!(events, [Event { status: "cleaned", text: "VM 100：已不在这台主机上".into() }]);
    assert_eq!(row(&pool).await, ("cleaned".into(), "lxd".into(), Some("a".into())));
    let (_, events) = apply_result(&pool, 0, 1, &seen("b", "ga", "detected", "runman")).await.unwrap();
    assert_eq!(events, [Event { status: "detected", text: "VM 100：runman".into() }]);
    // 新 VM 的变化记录里没有旧 VM 的
    let r = db::get_result(&pool, 1, "100").await.unwrap().unwrap();
    assert_eq!(db::list_result_history(&pool, r.id).await.unwrap().len(), 1);
}

#[tokio::test]
async fn rows_from_older_versions_start_fresh() {
    let pool = host_db().await;
    sqlx::query("INSERT INTO results (host_id, vmid, status, method, evidence, first_seen) VALUES (1, '100', 'detected', 'ga', 'old', '2026-01-01 00:00:00')").execute(&pool).await.unwrap();
    apply_result(&pool, 0, 1, &seen("a", "none", "needs_disk_scan", "no_guest_agent")).await.unwrap();
    assert_eq!(row(&pool).await, ("detected".into(), "old".into(), None));
    let (saved, events) = apply_result(&pool, 0, 1, &seen("a", "ga", "detected", "new")).await.unwrap();
    assert_eq!((saved, events.len()), (Some("detected"), 1));
    let r = db::get_result(&pool, 1, "100").await.unwrap().unwrap();
    assert!(r.first_seen.unwrap().to_string() > "2026-02".to_string());
    assert_eq!(r.vm_uuid.as_deref(), Some("a"));
}

#[tokio::test]
async fn missing_vm_is_gone_only_if_the_list_is_complete() {
    let pool = host_db().await;
    apply_result(&pool, 0, 1, &seen("a", "ga", "detected", "lxd")).await.unwrap();
    let mut events = Vec::new();
    let mut out = ScriptOutput { results: vec![], error: Some("incomplete".into()) };
    apply_output(&pool, 0, 1, &out, &mut events).await.unwrap();
    assert_eq!((row(&pool).await.0.as_str(), events.len()), ("detected", 0));
    out.error = None;
    apply_output(&pool, 0, 1, &out, &mut events).await.unwrap();
    assert_eq!((row(&pool).await.0.as_str(), events.len()), ("cleaned", 1));
    // 没能查清的 VM 删除后不再列出
    apply_result(&pool, 0, 1, &seen("a", "none", "needs_disk_scan", "no_guest_agent")).await.unwrap();
    apply_output(&pool, 0, 1, &out, &mut events).await.unwrap();
    assert!(db::get_result(&pool, 1, "100").await.unwrap().is_none());
    assert_eq!(events.len(), 1);
}

#[tokio::test]
async fn stopped_scan_stays_stopped() {
    let pool = memory_db().await;
    let id = db::create_scan(&pool, None).await.unwrap().id;
    db::start_scan(&pool, id).await.unwrap();
    sqlx::query("UPDATE scans SET status='stopped' WHERE id=?").bind(id).execute(&pool).await.unwrap();
    db::complete_scan(&pool, id, 1, 1, 0, 1, None).await.unwrap();
    db::fail_scan(&pool, id, "x").await.unwrap();
    assert!(db::scan_stopped(&pool, id).await.unwrap());
}

#[tokio::test]
async fn honeypot_event_summary() {
    let pool = host_db().await;
    let (saved, events) = apply_result(
        &pool,
        0,
        1,
        &seen("hp1", "ga", "detected", "honeypot:2 ##honeypot=tpot container,cowrie container/files"),
    )
    .await
    .unwrap();
    assert_eq!(saved, Some("detected"));
    assert_eq!(
        events,
        [Event {
            status: "detected",
            text: "VM 100：蜜罐程序 tpot/cowrie".into()
        }]
    );
}
