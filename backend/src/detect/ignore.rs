//! 误报白名单：解析证据、按面板侧白名单剔除已确认的误报规则
//! 证据格式：`farm:2 runman ##farm=honeygain container##runman=/etc/runman-agent`
//! 空格分隔的是规则代码，`##key=明细` 是明细；计数代码（如 `jeeyio:20`）的明细键是冒号前的部分
use sqlx::SqlitePool;
use super::ScriptResult;

/// 不是「发现了什么」的代码，只说明检查没做完整
const NON_FINDING: [&str; 8] = ["vm_stopped", "no_guest_agent", "check_incomplete", "ga_exec_disabled", "io_pressure", "encrypted_disk", "routeros_vm", "timeline"];

pub struct Finding {
    pub token: String,
    pub detail: String,
}

fn detail_key(token: &str) -> &str {
    token.split(':').next().unwrap_or(token)
}

/// 解析证据，返回各规则代码及其明细（明细原样，多段同键用逗号连接）
pub fn parse_findings(evidence: &str) -> Vec<Finding> {
    let mut parts = evidence.split("##");
    let head = parts.next().unwrap_or("");
    let sections: Vec<(&str, &str)> = parts.filter_map(|s| s.split_once('=')).collect();
    head.split_whitespace()
        .map(|t| {
            let key = detail_key(t);
            let detail = sections.iter().filter(|(k, _)| *k == key).map(|(_, v)| *v).collect::<Vec<_>>().join(",");
            Finding { token: t.to_string(), detail }
        })
        .collect()
}

pub fn is_ignorable(token: &str) -> bool {
    !NON_FINDING.contains(&token)
}

/// 去掉 drop 里的规则代码及其明细，返回剩余证据
pub fn strip_tokens(evidence: &str, drop: &[&str]) -> String {
    let mut parts = evidence.split("##");
    let head = parts.next().unwrap_or("");
    let kept: Vec<&str> = head.split_whitespace().filter(|t| !drop.contains(t)).collect();
    let kept_keys: Vec<&str> = kept.iter().map(|t| detail_key(t)).collect();
    let mut out = kept.join(" ");
    for sec in parts {
        if sec.split_once('=').is_some_and(|(k, _)| kept_keys.contains(&k)) {
            out.push_str("##");
            out.push_str(sec);
        }
    }
    out
}

/// 剩余证据里是否还有真正的发现
pub fn has_finding(evidence: &str) -> bool {
    parse_findings(evidence).iter().any(|f| is_ignorable(&f.token))
}

/// 对「detected」结果套用白名单。没有命中白名单返回 None（原样使用）
pub async fn apply(pool: &SqlitePool, host_id: i64, r: &ScriptResult) -> anyhow::Result<Option<ScriptResult>> {
    // 没有 UUID 就分不清 VMID 复用后的另一台 VM，不套用白名单
    if r.uuid.is_empty() {
        return Ok(None);
    }
    let ignores: Vec<(String, String)> = sqlx::query_as(
        "SELECT token, detail FROM result_ignores WHERE host_id = ? AND vmid = ? AND vm_uuid = ?",
    )
    .bind(host_id).bind(&r.vmid).bind(&r.uuid)
    .fetch_all(pool).await?;
    if ignores.is_empty() {
        return Ok(None);
    }
    let findings = parse_findings(&r.evidence);
    let drop: Vec<&str> = findings
        .iter()
        .filter(|f| is_ignorable(&f.token) && ignores.iter().any(|(t, d)| *t == f.token && *d == f.detail))
        .map(|f| f.token.as_str())
        .collect();
    if drop.is_empty() {
        return Ok(None);
    }
    let rest = strip_tokens(&r.evidence, &drop);
    let (status, evidence) = if has_finding(&rest) { ("detected", rest) } else { ("clean", String::new()) };
    Ok(Some(ScriptResult {
        vmid: r.vmid.clone(),
        uuid: r.uuid.clone(),
        method: r.method.clone(),
        status: status.to_string(),
        evidence,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strip_keeps_other_rules_and_their_details() {
        let e = "jeeyio:20 panel_run farm:1##jeeyio=/a,/b##panel_run=/c##farm=honeygain container";
        assert_eq!(strip_tokens(e, &["jeeyio:20", "panel_run"]), "farm:1##farm=honeygain container");
        let f = parse_findings(e);
        assert_eq!(f[0].detail, "/a,/b");
        assert_eq!(f[1].detail, "/c");
        assert!(!has_finding(&strip_tokens("check_incomplete jeeyio:3##jeeyio=/x", &["jeeyio:3"])));
    }

    async fn setup() -> (SqlitePool, i64) {
        let pool = sqlx::sqlite::SqlitePoolOptions::new().max_connections(1).connect("sqlite::memory:").await.unwrap();
        crate::run_migrations(&pool).await.unwrap();
        let hid = sqlx::query("INSERT INTO hosts (name, host, port, username) VALUES ('h', '1.1.1.1', 22, 'root')")
            .execute(&pool).await.unwrap().last_insert_rowid();
        (pool, hid)
    }

    fn res(uuid: &str, evidence: &str) -> ScriptResult {
        ScriptResult { vmid: "9505".into(), uuid: uuid.into(), method: "ga".into(), status: "detected".into(), evidence: evidence.into() }
    }

    #[tokio::test]
    async fn ignored_rule_is_clean_but_changed_or_other_vm_still_alerts() {
        let (pool, hid) = setup().await;
        sqlx::query("INSERT INTO result_ignores (host_id, vmid, vm_uuid, token, detail) VALUES (?, '9505', 'u1', 'jeeyio:20', '/opt/noqjj/a')")
            .bind(hid).execute(&pool).await.unwrap();
        let ev = "jeeyio:20##jeeyio=/opt/noqjj/a";
        // 完全一致 → 视为正常
        let a = apply(&pool, hid, &res("u1", ev)).await.unwrap().unwrap();
        assert_eq!((a.status.as_str(), a.evidence.as_str()), ("clean", ""));
        // 命中数量或明细变化 → 仍然告警
        assert!(apply(&pool, hid, &res("u1", "jeeyio:21##jeeyio=/opt/noqjj/a,/opt/x")).await.unwrap().is_none());
        // UUID 为空 → 永不匹配
        sqlx::query("INSERT INTO result_ignores (host_id, vmid, vm_uuid, token, detail) VALUES (?, '9505', '', 'jeeyio:20', '/opt/noqjj/a')")
            .bind(hid).execute(&pool).await.unwrap();
        assert!(apply(&pool, hid, &res("", ev)).await.unwrap().is_none());
        // 同 VMID 但 UUID 不同（另一台 VM）→ 不继承
        assert!(apply(&pool, hid, &res("u2", ev)).await.unwrap().is_none());
        // 同时命中其他规则 → 只剔除被忽略的，仍是 detected
        let b = apply(&pool, hid, &res("u1", "jeeyio:20 runman##jeeyio=/opt/noqjj/a##runman=/etc/r")).await.unwrap().unwrap();
        assert_eq!((b.status.as_str(), b.evidence.as_str()), ("detected", "runman##runman=/etc/r"));
        // 经 apply_result 保存：结果行是 clean
        super::super::apply_result(&pool, 0, hid, &res("u1", ev)).await.unwrap();
        let st: String = sqlx::query_scalar("SELECT status FROM results WHERE host_id = ? AND vmid = '9505'")
            .bind(hid).fetch_one(&pool).await.unwrap();
        assert_eq!(st, "clean");
    }
}
