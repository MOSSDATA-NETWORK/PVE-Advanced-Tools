use axum::{extract::{Path, Query, State}, Json};
use axum_extra::extract::CookieJar;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::Arc;
use crate::{AppState, db};

#[derive(Serialize)]
struct ScanWithFindings {
    #[serde(flatten)]
    scan: db::Scan,
    found_items: Vec<db::ScanFindingItem>,
}

#[derive(Deserialize)]
pub struct CreateScanRequest {
    pub host_id: Option<i64>,
    #[serde(default)]
    pub disk_fallback: bool,
}

#[derive(Deserialize)]
pub struct ListParams {
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

pub async fn list(State(state): State<Arc<AppState>>, Query(params): Query<ListParams>) -> Json<Value> {
    let limit = params.limit.unwrap_or(20).min(100);
    let offset = params.offset.unwrap_or(0);

    let scans = db::list_scans(&state.db, limit, offset).await;
    let total = db::count_scans(&state.db).await;

    match (scans, total) {
        (Ok(scans), Ok(total)) => {
            let scan_ids: Vec<i64> = scans.iter().map(|s| s.id).collect();
            let mut findings_map = match db::list_scan_findings_map(&state.db, &scan_ids).await {
                Ok(m) => m,
                Err(e) => return Json(json!({"ok": false, "error": e.to_string()})),
            };
            let data: Vec<ScanWithFindings> = scans
                .into_iter()
                .map(|scan| {
                    let found_items = findings_map.remove(&scan.id).unwrap_or_default();
                    ScanWithFindings { scan, found_items }
                })
                .collect();
            Json(json!({
                "ok": true,
                "data": data,
                "total": total,
                "limit": limit,
                "offset": offset,
            }))
        }
        (Err(e), _) | (_, Err(e)) => Json(json!({"ok": false, "error": e.to_string()})),
    }
}

pub async fn get(State(state): State<Arc<AppState>>, Path(id): Path<i64>) -> Json<Value> {
    match sqlx::query_as::<_, db::Scan>("SELECT * FROM scans WHERE id = ?")
        .bind(id)
        .fetch_optional(&state.db)
        .await
    {
        Ok(Some(scan)) => {
            let mut findings_map = match db::list_scan_findings_map(&state.db, &[scan.id]).await {
                Ok(m) => m,
                Err(e) => return Json(json!({"ok": false, "error": e.to_string()})),
            };
            let found_items = findings_map.remove(&scan.id).unwrap_or_default();
            Json(json!({"ok": true, "data": ScanWithFindings { scan, found_items }}))
        }
        Ok(None) => Json(json!({"ok": false, "error": "扫描不存在"})),
        Err(e) => Json(json!({"ok": false, "error": e.to_string()})),
    }
}

pub async fn create(State(state): State<Arc<AppState>>, jar: CookieJar, Json(body): Json<CreateScanRequest>) -> Json<Value> {
    let actor = crate::audit::actor_from_cookie(&state.db, &jar).await;
    let scan = match db::create_scan(&state.db, body.host_id).await {
        Ok(s) => s,
        Err(e) => return Json(json!({"ok": false, "error": e.to_string()})),
    };

    let detail = match (body.host_id, body.disk_fallback) {
        (Some(h), true) => Some(format!("host_id={} disk_fallback=true", h)),
        (Some(h), false) => Some(format!("host_id={}", h)),
        (None, true) => Some("disk_fallback=true".to_string()),
        (None, false) => None,
    };
    crate::audit::log(&state.db, &actor, "scan.create", Some("scan"), Some(scan.id),
        detail.as_deref(), None).await;

    let state_clone = state.clone();
    let scan_id = scan.id;
    let host_id = body.host_id;
    let disk_fallback = body.disk_fallback;
    tokio::spawn(async move {
        if let Err(e) = crate::detect::run_scan_with_options(state_clone, scan_id, host_id, disk_fallback).await {
            tracing::error!("Scan {} failed: {}", scan_id, e);
        }
    });

    Json(json!({"ok": true, "data": scan, "message": "扫描已启动"}))
}

/// 继续中断（失败）的扫描：已扫完的主机跳过，其余主机接着扫
pub async fn resume(State(state): State<Arc<AppState>>, jar: CookieJar, Path(id): Path<i64>) -> Json<Value> {
    let actor = crate::audit::actor_from_cookie(&state.db, &jar).await;
    let row: Option<(Option<i64>, i64)> = sqlx::query_as("SELECT host_id, disk_fallback FROM scans WHERE id = ? AND status = 'failed'")
        .bind(id).fetch_optional(&state.db).await.ok().flatten();
    let Some((host_id, disk_fallback)) = row else {
        return Json(json!({"ok": false, "error": "只有失败（中断）的扫描可以继续"}));
    };
    // 条件更新防止并发重复继续
    match sqlx::query("UPDATE scans SET status='running', error=NULL, completed_at=NULL WHERE id=? AND status='failed'")
        .bind(id).execute(&state.db).await
    {
        Ok(r) if r.rows_affected() > 0 => {}
        Ok(_) => return Json(json!({"ok": false, "error": "扫描状态已变化，请刷新后重试"})),
        Err(e) => return Json(json!({"ok": false, "error": e.to_string()})),
    }
    crate::audit::log(&state.db, &actor, "scan.resume", Some("scan"), Some(id), None, None).await;
    let state_clone = state.clone();
    tokio::spawn(async move {
        if let Err(e) = crate::detect::run_scan_with_options(state_clone, id, host_id, disk_fallback != 0).await {
            tracing::error!("Scan {} resume failed: {}", id, e);
        }
    });
    Json(json!({"ok": true, "message": "扫描已继续"}))
}

pub async fn stop(State(state): State<Arc<AppState>>, Path(id): Path<i64>) -> Json<Value> {
    // 将扫描状态标记为 stopped，检测循环会检查此状态并退出
    match sqlx::query("UPDATE scans SET status='stopped', completed_at=CURRENT_TIMESTAMP WHERE id=? AND status='running'")
        .bind(id)
        .execute(&state.db)
        .await
    {
        Ok(r) => {
            if r.rows_affected() > 0 {
                Json(json!({"ok": true, "message": "扫描已停止"}))
            } else {
                Json(json!({"ok": false, "error": "扫描不存在或未在运行"}))
            }
        }
        Err(e) => Json(json!({"ok": false, "error": e.to_string()})),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mfa_tests::memory_db;

    #[tokio::test]
    async fn scan_findings_preserved_across_later_scans() {
        let pool = memory_db().await;
        sqlx::query("INSERT INTO hosts (id, name, host) VALUES (1, 'pve-a', '10.0.0.1')")
            .execute(&pool)
            .await
            .unwrap();

        let scan1 = db::create_scan(&pool, Some(1)).await.unwrap().id;
        let scan2 = db::create_scan(&pool, Some(1)).await.unwrap().id;

        // Scan 1 命中 VM 101 与 102
        db::save_result(&pool, scan1, 1, "101", Some("u1"), "detected", "ga", "lxd").await.unwrap();
        db::save_result(&pool, scan1, 1, "102", Some("u2"), "detected", "ga", "runman").await.unwrap();

        // Scan 2 覆写 results.scan_id：101 变为 confirmed，102 变为 clean，新增 103 detected
        db::save_result(&pool, scan2, 1, "101", Some("u1"), "confirmed", "ga", "lxd").await.unwrap();
        db::save_result(&pool, scan2, 1, "102", Some("u2"), "clean", "ga", "").await.unwrap();
        db::save_result(&pool, scan2, 1, "103", Some("u3"), "detected", "ga", "incus_dir").await.unwrap();
        // 同一 Scan 2 内先命中后被磁盘/重判改为非命中，应从 scan_findings 中清除
        db::save_result(&pool, scan2, 1, "104", Some("u4"), "detected", "ga", "lxd").await.unwrap();
        db::save_result(&pool, scan2, 1, "104", Some("u4"), "clean", "disk", "").await.unwrap();

        let map = db::list_scan_findings_map(&pool, &[scan1, scan2]).await.unwrap();

        // Scan 1 快照完整保留，不被 Scan 2 覆盖
        assert_eq!(
            map.get(&scan1).unwrap(),
            &vec![
                db::ScanFindingItem {
                    host_id: 1,
                    host_name: "pve-a".into(),
                    vmid: "101".into(),
                    status: "detected".into(),
                },
                db::ScanFindingItem {
                    host_id: 1,
                    host_name: "pve-a".into(),
                    vmid: "102".into(),
                    status: "detected".into(),
                },
            ]
        );

        // Scan 2 仅包含 Scan 2 实际命中的 101 与 103
        assert_eq!(
            map.get(&scan2).unwrap(),
            &vec![
                db::ScanFindingItem {
                    host_id: 1,
                    host_name: "pve-a".into(),
                    vmid: "101".into(),
                    status: "confirmed".into(),
                },
                db::ScanFindingItem {
                    host_id: 1,
                    host_name: "pve-a".into(),
                    vmid: "103".into(),
                    status: "detected".into(),
                },
            ]
        );
    }

    #[tokio::test]
    async fn scan_findings_sorting_host_names_and_serialization() {
        let pool = memory_db().await;
        sqlx::query("INSERT INTO hosts (id, name, host) VALUES (1, 'node-1', '10.0.0.1'), (2, 'node-2', '10.0.0.2')")
            .execute(&pool)
            .await
            .unwrap();

        let scan = db::create_scan(&pool, None).await.unwrap();
        let empty_scan = db::create_scan(&pool, None).await.unwrap();

        // 乱序写入多台主机与多台 VMID（测试数值优先排序：101 在 1002 之前）
        db::save_result(&pool, scan.id, 2, "1002", Some("u"), "detected", "ga", "lxd").await.unwrap();
        db::save_result(&pool, scan.id, 2, "abc", Some("u"), "detected", "ga", "lxd").await.unwrap();
        db::save_result(&pool, scan.id, 2, "101", Some("u"), "confirmed", "ga", "lxd").await.unwrap();
        db::save_result(&pool, scan.id, 1, "1000", Some("u"), "detected", "ga", "lxd").await.unwrap();
        db::save_result(&pool, scan.id, 1, "99", Some("u"), "detected", "ga", "lxd").await.unwrap();

        let mut map = db::list_scan_findings_map(&pool, &[scan.id, empty_scan.id]).await.unwrap();
        let items = map.remove(&scan.id).unwrap();
        let ordered: Vec<(i64, &str, &str, &str)> = items
            .iter()
            .map(|i| (i.host_id, i.host_name.as_str(), i.vmid.as_str(), i.status.as_str()))
            .collect();
        assert_eq!(
            ordered,
            vec![
                (1, "node-1", "99", "detected"),
                (1, "node-1", "1000", "detected"),
                (2, "node-2", "101", "confirmed"),
                (2, "node-2", "1002", "detected"),
                (2, "node-2", "abc", "detected"),
            ]
        );
        assert!(map.get(&empty_scan.id).is_none());

        // 验证包装结构体扁平化序列化保留原字段并附加 found_items
        let v = serde_json::to_value(ScanWithFindings {
            scan,
            found_items: items,
        })
        .unwrap();
        assert_eq!(v["status"], "pending");
        assert_eq!(v["found_items"].as_array().unwrap().len(), 5);
        assert_eq!(v["found_items"][0]["host_name"], "node-1");
        assert_eq!(v["found_items"][0]["vmid"], "99");

        let v_empty = serde_json::to_value(ScanWithFindings {
            scan: empty_scan,
            found_items: Vec::new(),
        })
        .unwrap();
        assert_eq!(v_empty["found_items"], json!([]));
    }

    #[tokio::test]
    async fn migration_023_idempotently_backfills_existing_results() {
        let pool = memory_db().await;
        sqlx::query("INSERT INTO hosts (id, name, host) VALUES (1, 'legacy-host', '10.0.0.9')")
            .execute(&pool)
            .await
            .unwrap();
        let scan1 = db::create_scan(&pool, Some(1)).await.unwrap().id;
        let scan2 = db::create_scan(&pool, Some(1)).await.unwrap().id;

        // 模拟老库升级前：尚无 scan_findings 表且 results 中已有历史记录
        sqlx::query("DROP TABLE scan_findings").execute(&pool).await.unwrap();
        sqlx::query("DELETE FROM _migrations WHERE name = '023_scan_findings'")
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO results (scan_id, host_id, vmid, status, method, evidence) VALUES
             (?, 1, '101', 'detected', 'ga', 'lxd'),
             (?, 1, '102', 'confirmed', 'ga', 'runman'),
             (?, 1, '103', 'clean', 'ga', ''),
             (NULL, 1, '104', 'detected', 'disk', 'lxd')"
        )
        .bind(scan1)
        .bind(scan2)
        .bind(scan1)
        .execute(&pool)
        .await
        .unwrap();

        // 首次应用 023 迁移：自动建表并回填 detected/confirmed 且 scan_id 非空的记录
        crate::run_migrations(&pool).await.unwrap();

        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM scan_findings")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(count, 2);

        let map = db::list_scan_findings_map(&pool, &[scan1, scan2]).await.unwrap();
        assert_eq!(
            map.get(&scan1).unwrap(),
            &vec![db::ScanFindingItem {
                host_id: 1,
                host_name: "legacy-host".into(),
                vmid: "101".into(),
                status: "detected".into(),
            }]
        );
        assert_eq!(
            map.get(&scan2).unwrap(),
            &vec![db::ScanFindingItem {
                host_id: 1,
                host_name: "legacy-host".into(),
                vmid: "102".into(),
                status: "confirmed".into(),
            }]
        );

        // 再次执行迁移 SQL（验证幂等性，不报错、不重复插入）
        sqlx::query("DELETE FROM _migrations WHERE name = '023_scan_findings'")
            .execute(&pool)
            .await
            .unwrap();
        crate::run_migrations(&pool).await.unwrap();

        let count_after: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM scan_findings")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(count_after, 2);
    }
}
