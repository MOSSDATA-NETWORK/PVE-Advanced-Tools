pub mod ai;
pub mod alerts;
pub mod arp;
pub mod audit;
pub mod auth;
pub mod dashboard;
pub mod hosts;
pub mod integration;
pub mod integration_keys;
pub mod jobs;
pub mod netguard;
pub mod notifications;
pub mod optimize;
pub mod passkey;
pub mod qos_service;
pub mod qos_inventory;
pub mod qos;
pub mod results;
pub mod scans;
pub mod schedules;
pub mod settings;
pub mod signatures;
pub mod team;
pub mod version;
pub mod vmqos;
pub mod vms;

use axum::{
    extract::Request,
    http::{header, HeaderValue, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post, put},
    Json, Router,
};
use std::sync::Arc;
use crate::AppState;

/// 显式 API 兜底 404：确保 api::routes 的 default_fallback = false，
/// 使外层 .nest("/api", ...) 保留内层 fallback_router（包含 /integration/v1 的 auth_middleware 与 404），
/// 防止未匹配的 /api/* 子路径落入前端 SPA 200 HTML
async fn api_not_found() -> Response {
    (
        StatusCode::NOT_FOUND,
        Json(serde_json::json!({
            "ok": false,
            "error": "接口不存在",
            "code": "NOT_FOUND",
        })),
    )
        .into_response()
}

/// 敏感接口的所有响应（包括鉴权失败、参数错误和不支持的方法）均禁止缓存。
async fn no_store_middleware(request: Request, next: Next) -> Response {
    let path = request.uri().path();
    let sensitive = path == "/integration-keys"
        || path.starts_with("/integration-keys/")
        || path == "/integration/v1"
        || path.starts_with("/integration/v1/")
        || path == "/qos/policies"
        || path.starts_with("/qos/policies/");
    let mut resp = next.run(request).await;
    if sensitive {
        resp.headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    resp
}

pub fn routes(state: Arc<AppState>) -> Router {
    // 公开路由
    let public = Router::new()
        .route("/auth/check", get(auth::check_auth))
        .route("/auth/setup", post(auth::setup))
        .route("/auth/login", post(auth::login))
        .route("/auth/verify-totp", post(auth::verify_totp))
        .route("/auth/logout", post(auth::logout))
        .route("/auth/totp/setup", post(auth::totp_setup))
        .route("/auth/totp/confirm", post(auth::totp_confirm))
        .route("/passkey/login/start", post(passkey::login_start))
        .route("/passkey/login/finish", post(passkey::login_finish))
        .route("/passkey/register/start", post(passkey::register_start))
        .route("/passkey/register/finish", post(passkey::register_finish))
        .route("/passkey/has", post(passkey::has_passkey))
        .route("/invites/{token}", get(team::inspect_invite))
        .route("/invites/{token}/accept", post(team::accept_invite))
        .route("/version", get(version::current))
        .route("/v1/native-qos/control", get(qos_service::control))
        .route("/v1/native-qos/inventory", get(qos_inventory::inventory))
        .route(
            "/v1/native-qos/telemetry",
            post(qos_service::telemetry)
                .layer(axum::extract::DefaultBodyLimit::max(2 * 1024 * 1024)),
        )
        .route("/v1/native-qos/{*unknown}", axum::routing::any(qos_service::not_found))
        // 仍使用 vmqos 的主机沿用原节点接口和凭据。
        .route("/v1/vmqos/snapshot", get(vmqos::snapshot))
        .route("/v1/vmqos/qos", get(vmqos::qos_entry).post(vmqos::qos_entry))
        .route("/v1/vmqos/qos/", get(vmqos::qos_entry).post(vmqos::qos_entry))
        .route("/v1/vmqos/intl", get(vmqos::intl_entry).post(vmqos::intl_entry))
        .route("/v1/vmqos/agent/{version}/{file}", get(vmqos::agent_download))
        .with_state(state.clone())
        .nest("/integration/v1", integration::router(state.clone()));

    // 需要认证的路由
    let protected = Router::new()
        .route("/hosts", get(hosts::list).post(hosts::create))
        .route("/hosts/reorder", put(hosts::reorder))
        .route("/hosts/{id}", get(hosts::get).put(hosts::update).delete(hosts::delete))
        .route("/hosts/{id}/test", post(hosts::test_connection))
        .route("/hosts/{id}/deploy", post(hosts::deploy))
        .route("/hosts/{id}/scan-vm", post(hosts::scan_vm))
        .route("/hosts/{id}/hostkey/scan", post(hosts::hostkey_scan))
        .route("/hosts/{id}/hostkey/confirm", post(hosts::hostkey_confirm))
        .route("/hosts/{id}/probe", post(hosts::probe))
        .route("/hosts/{id}/components", get(hosts::components))
        .route("/hosts/{id}/vms", get(vms::list))
        .route("/hosts/{id}/vms/sync", post(vms::sync))
        .route("/hosts/{id}/vm-events", get(vms::events))
        .route("/hosts/{id}/jobs", post(jobs::create_on_host))
        .route("/jobs", get(jobs::list))
        .route("/jobs/{id}", get(jobs::get))
        .route("/jobs/{id}/retry", post(jobs::retry))
        .route("/audit", get(audit::list))
        .route("/dashboard", get(dashboard::overview))
        .route("/netguard/ports", get(netguard::list_ports).post(netguard::create_port))
        .route("/netguard/ports/{id}", axum::routing::delete(netguard::delete_port))
        .route("/netguard/ports/{id}/toggle", post(netguard::toggle_port))
        .route("/netguard/domains", get(netguard::list_domains).post(netguard::create_domain))
        .route("/netguard/domains/import", post(netguard::import_domains))
        .route("/netguard/domains/{id}", axum::routing::delete(netguard::delete_domain))
        .route("/netguard/domains/{id}/toggle", post(netguard::toggle_domain))
        .route("/netguard/scope", get(netguard::get_scope).post(netguard::set_scope))
        .route("/netguard/whitelist", post(netguard::add_whitelist))
        .route("/netguard/whitelist/{id}", axum::routing::delete(netguard::del_whitelist))
        .route("/netguard/deploy", post(netguard::deploy))
        .route("/netguard/dry-run", post(netguard::dry_run))
        .route("/netguard/dry-run/{host_id}", post(netguard::dry_run_host))
        .route("/netguard/status", get(netguard::status))
        .route("/netguard/detect", post(netguard::detect_all))
        .route("/netguard/detect/{host_id}", post(netguard::detect_host))
        .route("/netguard/logs/{host_id}", post(netguard::logs))
        .route("/netguard/log-enabled", get(netguard::get_log_enabled).post(netguard::set_log_enabled))
        .route("/arp/modes", get(arp::list_modes))
        .route("/arp/detect", post(arp::detect_all))
        .route("/arp/detect/{host_id}", post(arp::detect_host))
        .route("/arp/mode/{host_id}", post(arp::set_mode))
        .route("/arp/uninstall/{host_id}", post(arp::uninstall))
        .route("/arp/sync/{host_id}", post(arp::sync))
        .route("/arp/whitelist", post(arp::whitelist_add))
        .route("/arp/whitelist/{id}", axum::routing::delete(arp::whitelist_del))
        .route("/arp/whitelist/{host_id}/list", get(arp::whitelist_list))
        .route("/arp/maps", post(arp::map_add))
        .route("/arp/maps/import", post(arp::map_import))
        .route("/arp/maps/{id}", axum::routing::delete(arp::map_del))
        .route("/arp/maps/{host_id}/list", get(arp::map_list))
        .route("/arp/stats/{host_id}", get(arp::stats_list).post(arp::stats_collect))
        .route("/optimize/init/{host_id}", post(optimize::init))
        .route("/optimize/upgrade/{host_id}", post(optimize::upgrade))
        .route("/optimize/batch", post(optimize::batch))
        .route("/optimize/tune/{host_id}", post(optimize::tune))
        .route("/optimize/rollback/{host_id}", post(optimize::rollback))
        .route("/optimize/status/{host_id}", post(optimize::status).get(optimize::latest_status))
        // Historical vmqos settings and events remain readable.
        .route("/qos/templates", get(qos::list_templates))
        .route("/qos/policies", get(qos::list_policies))
        .route("/qos/policies/import", post(qos_inventory::import))
        .route("/qos/policies/item", put(qos_inventory::upsert_item))
        .route("/qos/policies/whitelist", post(qos_inventory::add_whitelist))
        .route("/qos/policies/{id}", axum::routing::delete(qos_inventory::delete_item))
        .route("/qos/policies/{id}/enabled", put(qos_inventory::set_enabled))
        .route("/qos/events", get(qos::list_events))
        .route("/qos/nodes", get(qos::list_nodes))
        .route("/qos/hosts/{id}/tokens", get(qos::list_tokens))
        .route("/qos/clusters", get(qos::list_clusters))
        .route("/qos/native/settings", get(qos_service::settings).put(qos_service::save_settings))
        .route("/qos/native/nodes", get(qos_service::nodes))
        .route("/qos/native/vm-states", get(qos_service::vm_states))
        .route("/qos/native/nodes/{id}/install", post(qos_service::install))
        .route("/qos/native/nodes/{id}/enabled", post(qos_service::set_enabled))
        .route("/qos/native/nodes/{id}/uninstall", post(qos_service::uninstall))
        .route("/qos/native/nodes/{id}/rule", get(qos_service::node_rule).put(qos_service::save_node_rule).delete(qos_service::inherit_rule))
        .route("/qos/native/nodes/{id}/resources/{resource}", axum::routing::put(qos_service::set_resource))
        .route("/qos/native/{*unknown}", axum::routing::any(qos_service::not_found))
        .route("/alerts/rules", get(alerts::list_rules).post(alerts::create_rule))
        .route("/alerts/rules/{id}", axum::routing::delete(alerts::delete_rule))
        .route("/alerts/rules/{id}/toggle", post(alerts::toggle_rule))
        .route("/alerts/history", get(alerts::history))
        .route("/inspect/settings", get(alerts::get_inspect_settings).put(alerts::put_inspect_settings))
        .route("/settings", get(settings::get).put(settings::put))
        .route("/integration-keys", get(integration_keys::list).post(integration_keys::create))
        .route(
            "/integration-keys/{id}",
            put(integration_keys::update).delete(integration_keys::revoke),
        )
        .route("/integration-keys/{id}/rotate", post(integration_keys::rotate))
        .route("/inspect/{host_id}", post(alerts::inspect_now))
        .route("/signatures", get(signatures::list).post(signatures::create))
        .route("/signatures/{id}", axum::routing::delete(signatures::delete))
        .route("/signatures/{id}/toggle", post(signatures::toggle))
        .route("/signatures/push", post(signatures::push_batch))
        .route("/signatures/push/{host_id}", post(signatures::push))
        .route("/scans", get(scans::list).post(scans::create))
        .route("/scans/{id}", get(scans::get))
        .route("/scans/{id}/stop", post(scans::stop))
        .route("/scans/{id}/resume", post(scans::resume))
        .route("/schedules", get(schedules::list).post(schedules::create))
        .route("/schedules/{id}", put(schedules::update).delete(schedules::delete))
        .route("/results", get(results::list))
        .route("/results/stats", get(results::stats))
        .route("/results/{id}/history", get(results::history))
        .route("/results/{id}/false-positive", post(results::mark_false_positive))
        .route("/results/disk-scan-batch", get(results::disk_batch_status).post(results::disk_batch_start))
        .route("/results/disk-scan-batch/stop", post(results::disk_batch_stop))
        .route("/result-ignores", get(results::list_ignores))
        .route("/result-ignores/{id}", axum::routing::delete(results::delete_ignore))
        .route("/notifications", get(notifications::list).post(notifications::create))
        .route("/notifications/{id}", put(notifications::update))
        .route("/notifications/test", post(notifications::test))
        .route("/auth/me", get(auth::me))
        .route("/auth/password", post(auth::change_password))
        .route("/auth/disable-totp", post(auth::disable_totp))
        .route("/passkey/delete", post(passkey::delete))
        .route("/team/users", get(team::list_users))
        .route("/team/users/{id}/role", put(team::update_user_role))
        .route("/team/users/{id}/enabled", put(team::set_user_enabled))
        .route("/team/users/{id}/reset-mfa", post(team::reset_user_mfa))
        .route("/team/users/{id}", axum::routing::delete(team::delete_user))
        .route("/team/invites", get(team::list_invites).post(team::create_invite))
        .route("/team/invites/{id}", axum::routing::delete(team::revoke_invite))
        .route("/version/check", get(version::check))
        .route("/version/changelog", get(version::changelog))
        .route("/version/update", post(version::update))
        // AI 助手路由（权限均在 auth::required_role 显式登记）
        .route("/ai/settings", get(ai::get_settings).put(ai::put_settings))
        .route("/ai/providers", get(ai::list_providers))
        .route("/ai/providers/global", post(ai::create_global_provider))
        .route("/ai/providers/global/{id}", put(ai::update_global_provider).delete(ai::delete_global_provider))
        .route("/ai/providers/personal", post(ai::create_personal_provider))
        .route("/ai/providers/personal/{id}", put(ai::update_personal_provider).delete(ai::delete_personal_provider))
        .route("/ai/providers/test", post(ai::test_provider))
        .route("/ai/providers/models", post(ai::fetch_provider_models))
        .route("/ai/skills", get(ai::list_skills))
        .route("/ai/skills/{id}/files", get(ai::list_skill_files))
        .route(
            "/ai/skills/import",
            post(ai::import_skill_zip).layer(axum::extract::DefaultBodyLimit::max(16 * 1024 * 1024)),
        )
        .route("/ai/skills/import-github", post(ai::import_skill_github))
        .route("/ai/skills/seed-builtin", post(ai::seed_builtin_skills))
        .route("/ai/skills/{id}/toggle", put(ai::toggle_skill))
        .route("/ai/skills/{id}", axum::routing::delete(ai::delete_skill))
        .route("/ai/skills/scripts/{script_id}", put(ai::classify_script))
        .route("/ai/sessions", get(ai::list_sessions).post(ai::create_session))
        .route("/ai/sessions/{id}", get(ai::get_session).put(ai::update_session).delete(ai::delete_session))
        .route("/ai/sessions/{id}/messages", post(ai::send_message))
        .route("/ai/sessions/{id}/stop", post(ai::stop_session))
        .route("/ai/sessions/{id}/outputs/{output_id}", get(ai::get_tool_output))
        .route("/ai/approvals", get(ai::list_approvals))
        .route("/ai/approvals/{id}/decide", post(ai::decide_approval))
        .route("/ai/rollouts", get(ai::list_rollouts))
        .route("/ai/rollouts/{id}", get(ai::get_rollout))
        .route("/ai/rollouts/{id}/abort", post(ai::abort_rollout))
        .route("/ai/usage", get(ai::get_usage))
        .with_state(state.clone())
        .layer(middleware::from_fn_with_state(state.clone(), crate::auth::auth_middleware));

    public
        .merge(protected)
        .fallback(api_not_found)
        .layer(middleware::from_fn(no_store_middleware))
}
