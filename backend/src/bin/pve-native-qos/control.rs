use crate::{
    inventory::{read_json, Allocation, Inventory},
    policy::{endpoint_url, Policy, ResourceSwitches},
};
use anyhow::{anyhow, bail, Context, Result};
use reqwest::{Client, StatusCode};
use serde::{Deserialize, Serialize};
#[cfg(test)]
use serde_json::json;
#[cfg(test)]
use std::sync::atomic::{AtomicU64, Ordering};
use std::{
    collections::BTreeMap,
    fs, io,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::watch;
use url::Url;

#[derive(Deserialize)]
pub struct Bootstrap {
    pub panel_url: String,
    pub node_ip: String,
    pub token: String,
    pub pve_node: Option<String>,
    pub pve_ca: Option<PathBuf>,
    pub panel_ca: Option<PathBuf>,
    pub pve_token_file: Option<PathBuf>,
    pub source_endpoint: Option<String>,
    pub source_token_file: Option<PathBuf>,
}
impl Bootstrap {
    pub fn read(path: &Path) -> Result<Self> {
        let conf: Self = serde_json::from_str(
            &fs::read_to_string(path).context("cannot read node configuration")?,
        )
        .context("invalid node configuration")?;
        let u = endpoint_url(&conf.panel_url).map_err(|e| anyhow!(e))?;
        if u.path() != "/"
            || u.query().is_some()
            || conf.token.trim().is_empty()
            || conf.node_ip.trim().is_empty()
        {
            bail!("panel_url must be an origin, and node_ip and token must be set")
        }
        if conf.source_token_file.is_some() != conf.source_endpoint.is_some() {
            bail!("bind a source credential to its exact source_endpoint")
        }
        if let Some(u) = &conf.source_endpoint {
            endpoint_url(u).map_err(|e| anyhow!(e))?;
        }
        Ok(conf)
    }
    pub fn client(&self) -> Result<Client> {
        let mut b = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(15));
        if let Some(path) = &self.panel_ca {
            b = b.add_root_certificate(reqwest::Certificate::from_pem(&fs::read(path)?)?);
        }
        Ok(b.build()?)
    }
    fn panel(&self, path: &str) -> Url {
        Url::parse(&self.panel_url)
            .expect("validated panel origin")
            .join(path)
            .expect("static panel route")
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum Mode {
    Waiting,
    Paused,
    Contended,
    Active {
        policy: Policy,
        vms: BTreeMap<u32, Allocation>,
        resources: ResourceSwitches,
    },
}

/// Two independent limiters cannot own the same VM options. Checking procfs makes this a read-only preflight.
pub fn legacy_running() -> bool {
    let Ok(entries) = fs::read_dir("/proc") else {
        return true;
    };
    entries
        .flatten()
        .filter(|e| {
            e.file_name()
                .as_encoded_bytes()
                .iter()
                .all(u8::is_ascii_digit)
        })
        .any(
            |entry| match fs::read_to_string(entry.path().join("comm")) {
                Ok(s) => s.trim() == "vmqos",
                Err(e) => e.kind() == io::ErrorKind::PermissionDenied,
            },
        )
}
#[derive(Deserialize)]
struct CheckIn {
    #[allow(dead_code)]
    host_id: i64,
    enabled: bool,
    managed: bool,
    settings: Policy,
    bearer_token: Option<String>,
    resources: ResourceSwitches,
}
fn publish(out: &watch::Sender<Arc<Mode>>, next: Mode) {
    out.send_if_modified(|v| {
        if **v == next {
            false
        } else {
            *v = Arc::new(next);
            true
        }
    });
}

const WEBSITE_TIMEOUT: Duration = Duration::from_secs(45);

async fn fetch_source(
    client: &Client,
    cfg: &Bootstrap,
    url: &str,
    bearer_token: Option<&str>,
) -> Result<serde_json::Value> {
    let endpoint = endpoint_url(url).map_err(|e| anyhow!(e))?;
    // The panel client keeps its own timeout. Only this list waits 45s.
    let mut req = client
        .get(endpoint)
        .timeout(WEBSITE_TIMEOUT)
        .header(reqwest::header::ACCEPT, "application/json")
        .query(&[("node_ip", &cfg.node_ip)]);
    if let Some(token) = bearer_token.filter(|s| !s.is_empty()) {
        req = req.bearer_auth(token);
    } else if cfg.source_endpoint.as_deref() == Some(url) {
        if let Some(path) = &cfg.source_token_file {
            req = req.bearer_auth(fs::read_to_string(path)?.trim());
        }
    }
    let response = req.send().await.map_err(|e| e.without_url())?;
    if response.status() != StatusCode::OK {
        bail!("website list HTTP {}", response.status());
    }
    read_json(response).await
}

enum CheckFail {
    Transport(anyhow::Error),
    Rejected,
    Malformed,
}
fn idle_mode(managed: bool) -> Mode {
    if managed {
        Mode::Paused
    } else {
        Mode::Waiting
    }
}
fn retired_snapshot(cfg: &Bootstrap, endpoint: &str) -> bool {
    endpoint_url(endpoint)
        .ok()
        .is_some_and(|url| url == cfg.panel("/api/v1/native-qos/snapshot"))
}
async fn decode_check(
    response: Result<reqwest::Response, reqwest::Error>,
) -> Result<CheckIn, CheckFail> {
    let response = response.map_err(|e| CheckFail::Transport(e.without_url().into()))?;
    if matches!(
        response.status(),
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
    ) {
        return Err(CheckFail::Rejected);
    }
    if !response.status().is_success() {
        return Err(CheckFail::Transport(anyhow!(
            "panel check-in status {}",
            response.status()
        )));
    }
    let data = read_json(response)
        .await
        .map_err(|_| CheckFail::Malformed)?;
    if data.get("ok").and_then(|v| v.as_bool()) != Some(true) {
        return Err(CheckFail::Malformed);
    }
    let result: CheckIn =
        serde_json::from_value(data["data"].clone()).map_err(|_| CheckFail::Malformed)?;
    result
        .settings
        .validate()
        .map_err(|_| CheckFail::Malformed)?;
    Ok(result)
}
async fn cycle(
    cfg: &Bootstrap,
    client: &Client,
    cache: &Path,
    out: &watch::Sender<Arc<Mode>>,
    list: &mut Inventory,
    confirmed: &mut Option<Instant>,
    managed: &mut bool,
    prepared: bool,
) {
    let conflict = legacy_running();
    if conflict {
        publish(out, Mode::Contended);
    }
    let check = decode_check(
        client
            .get(cfg.panel("/api/v1/native-qos/control"))
            .bearer_auth(&cfg.token)
            .query(&[
                ("ready", prepared.to_string()),
                ("legacy_running", conflict.to_string()),
                ("resource_controls", "true".to_string()),
            ])
            .send()
            .await,
    )
    .await;
    let check = match check {
        Ok(v) => v,
        Err(CheckFail::Transport(e)) => {
            if confirmed.is_none_or(|t| t.elapsed() >= Duration::from_secs(120)) && !conflict {
                publish(out, idle_mode(*managed));
            }
            eprintln!("panel check-in: {e}");
            return;
        }
        Err(kind) => {
            if matches!(kind, CheckFail::Rejected) {
                *confirmed = None;
            }
            if !conflict {
                publish(out, idle_mode(*managed));
            }
            eprintln!("panel check-in rejected or malformed");
            return;
        }
    };
    *confirmed = Some(Instant::now());
    *managed = check.managed;
    if conflict {
        return;
    }
    // `managed` is installation history from the panel, including a deliberate pause.
    // A fresh process still releases owned caps. enabled without that history is not authority.
    if !check.managed
        || !check.enabled
        || check.settings.endpoint.is_empty()
        || retired_snapshot(cfg, &check.settings.endpoint)
    {
        publish(out, idle_mode(check.managed));
        return;
    }
    let endpoint = check.settings.endpoint.clone();
    if list.endpoint() != endpoint {
        publish(out, Mode::Waiting);
        *list = Inventory::load(cache, &endpoint, &cfg.node_ip);
    }
    match fetch_source(client, cfg, &endpoint, check.bearer_token.as_deref())
        .await
        .and_then(|value| list.update(&value))
    {
        Ok(()) => {
            if let Err(e) = list.save(cache) {
                eprintln!("inventory cache: {e}")
            }
        }
        Err(e) => eprintln!("inventory refresh: {e}"),
    }
    if !list.usable() {
        publish(out, idle_mode(*managed));
        return;
    }
    publish(
        out,
        Mode::Active {
            policy: check.settings,
            vms: list.vms(),
            resources: check.resources,
        },
    );
}
pub async fn poll(
    cfg: Arc<Bootstrap>,
    client: Client,
    state_dir: PathBuf,
    out: watch::Sender<Arc<Mode>>,
    mut ready: watch::Receiver<bool>,
) {
    let cache = state_dir.join("inventory.json");
    let mut list = Inventory::default();
    let mut confirmed = None::<Instant>;
    let mut managed = false;
    let mut timer = tokio::time::interval(Duration::from_secs(30));
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _ = timer.tick() => {},
            changed = ready.changed() => if changed.is_err() {return},
        }
        let prepared = *ready.borrow();
        cycle(
            &cfg,
            &client,
            &cache,
            &out,
            &mut list,
            &mut confirmed,
            &mut managed,
            prepared,
        )
        .await;
        #[cfg(test)]
        ITERATIONS.fetch_add(1, Ordering::SeqCst);
    }
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct TelemetryNetPort {
    pub stage: u8,
    pub points: f64,
    pub limit_mbps: f64,
    pub base_mbps: f64,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct TelemetryCpu {
    pub stage: u8,
    pub points: f64,
    pub limit_cores: f64,
    pub base_cores: f64,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct TelemetryDiskRates {
    pub mbps_rd: f64,
    pub mbps_wr: f64,
    pub iops_rd: f64,
    pub iops_wr: f64,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct TelemetryDisk {
    pub stage: u8,
    pub points: f64,
    pub limit: TelemetryDiskRates,
    pub base: TelemetryDiskRates,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct TelemetryVm {
    pub vmid: u32,
    pub service_id: i64,
    pub origin: &'static str,
    pub network: BTreeMap<String, TelemetryNetPort>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu: Option<TelemetryCpu>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disk: Option<TelemetryDisk>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct TelemetrySnapshot {
    pub reported_at: i64,
    pub vms: Vec<TelemetryVm>,
}

const TELEMETRY_TIMEOUT: Duration = Duration::from_secs(10);

async fn send_telemetry(cfg: &Bootstrap, client: &Client, snapshot: &TelemetrySnapshot) {
    let result = client
        .post(cfg.panel("/api/v1/native-qos/telemetry"))
        .bearer_auth(&cfg.token)
        .timeout(TELEMETRY_TIMEOUT)
        .json(snapshot)
        .send()
        .await;
    match result {
        Ok(resp) if resp.status().is_success() => {}
        Ok(resp) if resp.status() == StatusCode::NOT_FOUND => {
            // 老版面板未实现 /api/v1/native-qos/telemetry，静默兼容
        }
        Ok(resp) => {
            eprintln!("telemetry report HTTP {}", resp.status());
        }
        Err(e) => {
            eprintln!("telemetry report: {}", e.without_url());
        }
    }
}

/// 独立后台协程：接收最新 VM 积分/档位快照并异步上报面板，绝不阻塞采样与限速主循环
pub async fn report_telemetry(
    cfg: Arc<Bootstrap>,
    client: Client,
    mut rx: watch::Receiver<Option<Arc<TelemetrySnapshot>>>,
) {
    let initial = rx.borrow_and_update().clone();
    if let Some(snap) = initial {
        send_telemetry(&cfg, &client, &snap).await;
    }
    while rx.changed().await.is_ok() {
        let latest = rx.borrow_and_update().clone();
        if let Some(snap) = latest {
            send_telemetry(&cfg, &client, &snap).await;
        }
    }
}

#[cfg(test)]
static ITERATIONS: AtomicU64 = AtomicU64::new(0);

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        extract::State,
        http::{header::AUTHORIZATION, HeaderMap},
        routing::get,
        Json, Router,
    };
    use std::sync::Mutex;
    #[tokio::test]
    async fn the_pairing_credential_never_goes_to_the_vm_list() {
        let captured = Arc::new(Mutex::new(Vec::<Option<String>>::new()));
        async fn reply(
            State(received): State<Arc<Mutex<Vec<Option<String>>>>>,
            headers: HeaderMap,
        ) -> Json<serde_json::Value> {
            received.lock().unwrap().push(
                headers
                    .get(AUTHORIZATION)
                    .and_then(|h| h.to_str().ok())
                    .map(str::to_owned),
            );
            Json(json!({}))
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let app = Router::new()
            .route("/api/v1/native-qos/snapshot", get(reply))
            .route("/other", get(reply))
            .with_state(captured.clone());
        let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let dir = std::env::temp_dir().join(format!(
            "qos-source-token-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&dir).unwrap();
        let token_file = dir.join("source.token");
        fs::write(&token_file, "file-secret\n").unwrap();
        let bound = format!("{origin}/other");
        let config = Bootstrap {
            panel_url: origin.clone(),
            node_ip: "192.0.2.1".into(),
            token: "pairing-test".into(),
            pve_node: None,
            pve_ca: None,
            panel_ca: None,
            pve_token_file: None,
            source_endpoint: Some(bound.clone()),
            source_token_file: Some(token_file),
        };
        let client = config.client().unwrap();
        let snapshot = format!("{origin}/api/v1/native-qos/snapshot");
        fetch_source(&client, &config, &snapshot, Some("website-test"))
            .await
            .unwrap();
        fetch_source(&client, &config, &snapshot, None)
            .await
            .unwrap();
        fetch_source(&client, &config, &bound, None).await.unwrap();
        fetch_source(&client, &config, &bound, Some("website-test"))
            .await
            .unwrap();
        let seen = captured.lock().unwrap().clone();
        assert_eq!(
            seen,
            vec![
                Some("Bearer website-test".into()),
                None,
                Some("Bearer file-secret".into()),
                Some("Bearer website-test".into())
            ]
        );
        assert!(seen
            .iter()
            .all(|header| header.as_deref() != Some("Bearer pairing-test")));
        task.abort();
        let _ = fs::remove_dir_all(&dir);
    }

    #[derive(Clone, Debug)]
    struct Hit {
        method: String,
        path: String,
        query: String,
        auth: Option<String>,
        accept: Option<String>,
    }
    struct Harness {
        hits: Vec<Hit>,
        body: serde_json::Value,
    }

    fn envelope(enabled: bool, managed: bool, settings: serde_json::Value) -> serde_json::Value {
        json!({
            "ok": true,
            "data": {
                "host_id": 7,
                "enabled": enabled,
                "managed": managed,
                "settings": settings,
                "resources": {"net": true, "cpu": true, "disk": true}
            }
        })
    }

    fn snapshot() -> serde_json::Value {
        json!({
            "schema_version": 2,
            "node_ip": "192.0.2.1",
            "sources": {
                "domestic": {
                    "complete": true,
                    "counts": {"services": 1},
                    "services": [{
                        "service_id": 7,
                        "vmid": 101,
                        "report_target": {"type": "domestic"},
                        "ports": [
                            {"name": "net0", "initial_mbps": 100, "mac": null},
                            {"name": "net2", "initial_mbps": 0},
                            {"name": "net1", "initial_mbps": 5}
                        ],
                        "cpu": {"cores": 2.0},
                        "disk": {"iops_rd": 1.5, "iops_wr": 2, "mbps_rd": 3, "mbps_wr": 4},
                        "label": "ignored"
                    }]
                }
            }
        })
    }

    async fn serve(
        State(state): State<Arc<Mutex<Harness>>>,
        method: axum::http::Method,
        uri: axum::http::Uri,
        headers: HeaderMap,
    ) -> axum::response::Response {
        use axum::response::IntoResponse;
        let path = uri.path().to_owned();
        let query = uri.query().unwrap_or("").to_owned();
        let auth = headers
            .get(AUTHORIZATION)
            .and_then(|h| h.to_str().ok())
            .map(str::to_owned);
        let accept = headers
            .get(axum::http::header::ACCEPT)
            .and_then(|h| h.to_str().ok())
            .map(str::to_owned);
        let mut guard = state.lock().unwrap();
        guard.hits.push(Hit {
            method: method.to_string(),
            path: path.clone(),
            query,
            auth,
            accept,
        });
        let body = guard.body.clone();
        drop(guard);
        if method != axum::http::Method::GET {
            return (StatusCode::METHOD_NOT_ALLOWED, Json(json!({"ok": false}))).into_response();
        }
        if path == "/api/v1/native-qos/control" {
            return Json(body).into_response();
        }
        if path == "/inventory" {
            return Json(snapshot()).into_response();
        }
        StatusCode::NOT_FOUND.into_response()
    }

    fn poll_slot() -> &'static tokio::sync::Mutex<()> {
        static SLOT: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
        &SLOT
    }

    async fn wait_iters(n: u64) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while ITERATIONS.load(Ordering::SeqCst) < n {
            assert!(tokio::time::Instant::now() < deadline, "poll iteration {n}");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    #[tokio::test]
    async fn node_check_in_never_posts_and_empty_endpoint_skips_cached_inventory() {
        let _slot = poll_slot().lock().await;
        let state = Arc::new(Mutex::new(Harness {
            hits: Vec::new(),
            body: envelope(false, false, json!({"endpoint": ""})),
        }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let inventory = format!("{origin}/inventory");
        let app = Router::new().fallback(serve).with_state(state.clone());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let dir = std::env::temp_dir().join(format!(
            "qos-poll-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&dir).unwrap();
        let cached = serde_json::to_vec(&json!({
            "endpoint": inventory,
            "node_ip": "192.0.2.1",
            "sources": {"domestic": {"202": {
                "id": 9, "origin": "domestic", "ports": {"net0": 10.0}, "cores": 1, "disk": null
            }}}
        }))
        .unwrap();
        fs::write(dir.join("inventory.json"), &cached).unwrap();
        let config = Bootstrap {
            panel_url: origin,
            node_ip: "192.0.2.1".into(),
            token: "pairing-test".into(),
            pve_node: None,
            pve_ca: None,
            panel_ca: None,
            pve_token_file: None,
            source_endpoint: None,
            source_token_file: None,
        };
        let client = config.client().unwrap();
        let (mode_tx, mode_rx) = watch::channel(Arc::new(Mode::Waiting));
        let (ready_tx, ready_rx) = watch::channel(false);
        let started = ITERATIONS.load(Ordering::SeqCst);
        let poller = tokio::spawn(poll(
            Arc::new(config),
            client,
            dir.clone(),
            mode_tx,
            ready_rx,
        ));
        let step = |body: serde_json::Value, n: u64| {
            let state = state.clone();
            let ready_tx = ready_tx.clone();
            async move {
                state.lock().unwrap().body = body;
                if n > started + 1 {
                    ready_tx.send_replace(n % 2 == 0);
                }
                wait_iters(n).await;
            }
        };
        step(envelope(false, false, json!({"endpoint": ""})), started + 1).await;
        assert!(matches!(mode_rx.borrow().as_ref(), Mode::Waiting));
        assert_eq!(fs::read(dir.join("inventory.json")).unwrap(), cached);

        step(envelope(true, false, json!({"endpoint": ""})), started + 2).await;
        assert!(matches!(mode_rx.borrow().as_ref(), Mode::Waiting));
        assert_eq!(fs::read(dir.join("inventory.json")).unwrap(), cached);

        step(
            envelope(
                true,
                true,
                json!({
                    "endpoint": inventory,
                    "bandwidth_percent": [50, 20, 5],
                    "cpu_enabled": true,
                    "disk_enabled": true
                }),
            ),
            started + 3,
        )
        .await;
        match mode_rx.borrow().as_ref() {
            Mode::Active {
                policy,
                vms,
                resources,
            } => {
                assert_eq!(vms.keys().copied().collect::<Vec<_>>(), vec![101]);
                assert!(!vms.contains_key(&202));
                assert_eq!(vms[&101].service_id, 7);
                assert_eq!(
                    vms[&101].report_target,
                    crate::inventory::ReportTarget::Domestic
                );
                assert_eq!(vms[&101].ports.get("net0"), Some(&100));
                assert!(!vms[&101].ports.contains_key("net2"));
                assert_eq!(vms[&101].cores, Some(2.0));
                assert_eq!(vms[&101].disk, Some([1.5, 2.0, 3.0, 4.0]));
                assert_eq!(policy.rule.bandwidth_percent, [50.0, 20.0, 5.0]);
                assert_eq!(policy.rule.cpu_percent, [80.0, 40.0, 20.0]);
                assert_eq!(policy.endpoint, inventory);
                assert_eq!(*resources, crate::policy::ResourceSwitches::default());
            }
            other => panic!("expected the supplied VM only, got {other:?}"),
        }

        step(
            envelope(false, true, json!({"endpoint": inventory})),
            started + 4,
        )
        .await;
        assert!(matches!(mode_rx.borrow().as_ref(), Mode::Paused));

        step(envelope(true, true, json!({"endpoint": ""})), started + 5).await;
        assert!(matches!(mode_rx.borrow().as_ref(), Mode::Paused));

        step(json!({"ok": true, "data": {"enabled": true}}), started + 6).await;
        assert!(!matches!(mode_rx.borrow().as_ref(), Mode::Active { .. }));

        let hits = state.lock().unwrap().hits.clone();
        assert!(hits.iter().all(|hit| hit.method == "GET"), "{hits:?}");
        assert!(hits.iter().all(|hit| !hit.path.contains("report")));
        let controls: Vec<_> = hits
            .iter()
            .filter(|hit| hit.path == "/api/v1/native-qos/control")
            .collect();
        assert_eq!(controls.len(), 6);
        for hit in controls {
            let keys: Vec<_> = hit
                .query
                .split('&')
                .map(|part| part.split('=').next().unwrap_or(""))
                .collect();
            assert_eq!(keys, vec!["ready", "legacy_running", "resource_controls"]);
            assert!(hit
                .query
                .split('&')
                .any(|part| part == "resource_controls=true"));
            assert_eq!(hit.auth.as_deref(), Some("Bearer pairing-test"));
        }
        let lists: Vec<_> = hits.iter().filter(|hit| hit.path == "/inventory").collect();
        assert_eq!(lists.len(), 1);
        assert!(lists[0].auth.is_none());
        assert_eq!(lists[0].accept.as_deref(), Some("application/json"));
        assert!(lists[0]
            .query
            .split('&')
            .any(|part| part == "node_ip=192.0.2.1"));
        let saved: serde_json::Value =
            serde_json::from_slice(&fs::read(dir.join("inventory.json")).unwrap()).unwrap();
        assert_eq!(saved["schema_version"], 2);
        assert_eq!(saved["sources"]["domestic"]["101"]["ports"]["net0"], 100);
        assert!(saved["sources"]["domestic"]["101"].get("id").is_none());
        poller.abort();
        server.abort();
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn fresh_process_releases_when_panel_says_managed_even_with_a_cached_list() {
        let _slot = poll_slot().lock().await;
        let state = Arc::new(Mutex::new(Harness {
            hits: Vec::new(),
            body: envelope(true, true, json!({"endpoint": ""})),
        }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let inventory = format!("{origin}/inventory");
        let app = Router::new().fallback(serve).with_state(state.clone());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let dir = std::env::temp_dir().join(format!(
            "qos-restart-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&dir).unwrap();
        let cached = serde_json::to_vec(&json!({
            "endpoint": inventory,
            "node_ip": "192.0.2.1",
            "sources": {"domestic": {"202": {
                "id": 9, "origin": "domestic", "ports": {"net0": 10.0}, "cores": 1, "disk": null
            }}}
        }))
        .unwrap();
        fs::write(dir.join("inventory.json"), &cached).unwrap();
        let config = Bootstrap {
            panel_url: origin,
            node_ip: "192.0.2.1".into(),
            token: "pairing-test".into(),
            pve_node: None,
            pve_ca: None,
            panel_ca: None,
            pve_token_file: None,
            source_endpoint: None,
            source_token_file: None,
        };
        let client = config.client().unwrap();
        let (mode_tx, mode_rx) = watch::channel(Arc::new(Mode::Waiting));
        let (ready_tx, ready_rx) = watch::channel(false);
        let started = ITERATIONS.load(Ordering::SeqCst);
        let poller = tokio::spawn(poll(
            Arc::new(config),
            client,
            dir.clone(),
            mode_tx,
            ready_rx,
        ));
        let step = |body: serde_json::Value, n: u64| {
            let state = state.clone();
            let ready_tx = ready_tx.clone();
            async move {
                state.lock().unwrap().body = body;
                if n > started + 1 {
                    ready_tx.send_replace(n % 2 == 0);
                }
                wait_iters(n).await;
            }
        };
        step(envelope(true, true, json!({"endpoint": ""})), started + 1).await;
        assert!(
            matches!(mode_rx.borrow().as_ref(), Mode::Paused),
            "managed history must release owned caps on the first poll"
        );
        assert_eq!(fs::read(dir.join("inventory.json")).unwrap(), cached);

        step(
            json!({
                "ok": false,
                "data": {
                    "host_id": 7,
                    "enabled": true,
                    "managed": true,
                    "settings": {"endpoint": inventory}
                }
            }),
            started + 2,
        )
        .await;
        assert!(matches!(mode_rx.borrow().as_ref(), Mode::Paused));

        step(
            envelope(true, false, json!({"endpoint": inventory})),
            started + 3,
        )
        .await;
        assert!(
            matches!(mode_rx.borrow().as_ref(), Mode::Waiting),
            "enabled without managed history is not authority"
        );

        let hits = state.lock().unwrap().hits.clone();
        assert!(hits.iter().all(|hit| hit.method == "GET"));
        assert!(hits.iter().all(|hit| hit.path != "/inventory"));
        poller.abort();
        server.abort();
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn gates_retired_url_and_legacy_cache_do_not_silently_enforce() {
        let _slot = poll_slot().lock().await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let inventory = format!("{origin}/inventory");
        let missing = format!("{origin}/missing");
        let carried = format!("{origin}/carried");
        let kept = format!("{origin}/kept");
        let retired = format!("{origin}/api/v1/native-qos/snapshot");
        let state = Arc::new(Mutex::new(Harness {
            hits: Vec::new(),
            body: json!({
                "ok": true,
                "data": {
                    "host_id": 7,
                    "enabled": true,
                    "managed": true,
                    "settings": {"endpoint": inventory}
                }
            }),
        }));
        let app = Router::new().fallback(serve).with_state(state.clone());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let dir = std::env::temp_dir().join(format!(
            "qos-gates-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&dir).unwrap();
        let legacy = serde_json::to_vec(&json!({
            "endpoint": missing,
            "node_ip": "192.0.2.1",
            "sources": {"domestic": {"202": {
                "id": 9, "origin": "domestic", "ports": {"net0": 10.0}, "cores": 1, "disk": null
            }}}
        }))
        .unwrap();
        fs::write(dir.join("inventory.json"), &legacy).unwrap();
        let config = Bootstrap {
            panel_url: origin,
            node_ip: "192.0.2.1".into(),
            token: "pairing-test".into(),
            pve_node: None,
            pve_ca: None,
            panel_ca: None,
            pve_token_file: None,
            source_endpoint: None,
            source_token_file: None,
        };
        let client = config.client().unwrap();
        let (mode_tx, mode_rx) = watch::channel(Arc::new(Mode::Waiting));
        let (ready_tx, ready_rx) = watch::channel(false);
        let started = ITERATIONS.load(Ordering::SeqCst);
        let poller = tokio::spawn(poll(
            Arc::new(config),
            client,
            dir.clone(),
            mode_tx,
            ready_rx,
        ));
        let step = |body: serde_json::Value, n: u64| {
            let state = state.clone();
            let ready_tx = ready_tx.clone();
            async move {
                state.lock().unwrap().body = body;
                if n > started + 1 {
                    ready_tx.send_replace(n % 2 == 0);
                }
                wait_iters(n).await;
            }
        };
        step(
            json!({
                "ok": true,
                "data": {
                    "host_id": 7,
                    "enabled": true,
                    "managed": true,
                    "settings": {"endpoint": inventory}
                }
            }),
            started + 1,
        )
        .await;
        assert!(!matches!(mode_rx.borrow().as_ref(), Mode::Active { .. }));
        assert_eq!(fs::read(dir.join("inventory.json")).unwrap(), legacy);

        step(
            json!({
                "ok": true,
                "data": {
                    "host_id": 7,
                    "enabled": true,
                    "managed": true,
                    "settings": {"endpoint": inventory},
                    "resources": {"net": true}
                }
            }),
            started + 2,
        )
        .await;
        assert!(!matches!(mode_rx.borrow().as_ref(), Mode::Active { .. }));
        assert_eq!(fs::read(dir.join("inventory.json")).unwrap(), legacy);

        let retired_cache = serde_json::to_vec(&json!({
            "endpoint": retired,
            "node_ip": "192.0.2.1",
            "sources": {"domestic": {"303": {"id": 4, "origin": "domestic"}}}
        }))
        .unwrap();
        fs::write(dir.join("inventory.json"), &retired_cache).unwrap();
        step(
            envelope(true, true, json!({"endpoint": retired})),
            started + 3,
        )
        .await;
        assert!(matches!(mode_rx.borrow().as_ref(), Mode::Paused));
        assert_eq!(fs::read(dir.join("inventory.json")).unwrap(), retired_cache);

        fs::write(dir.join("inventory.json"), &legacy).unwrap();
        step(
            envelope(true, true, json!({"endpoint": missing})),
            started + 4,
        )
        .await;
        assert!(
            !matches!(mode_rx.borrow().as_ref(), Mode::Active { .. }),
            "an old rate-bearing cache must not enforce when the fetch fails"
        );
        assert_eq!(fs::read(dir.join("inventory.json")).unwrap(), legacy);

        let membership = serde_json::to_vec(&json!({
            "endpoint": carried,
            "node_ip": "192.0.2.1",
            "sources": {"domestic": {"404": {"id": 11, "origin": "domestic"}}}
        }))
        .unwrap();
        fs::write(dir.join("inventory.json"), &membership).unwrap();
        step(
            json!({
                "ok": true,
                "data": {
                    "host_id": 7,
                    "enabled": true,
                    "managed": true,
                    "settings": {"endpoint": carried},
                    "resources": {"net": true, "cpu": false, "disk": true}
                }
            }),
            started + 5,
        )
        .await;
        assert!(
            !matches!(mode_rx.borrow().as_ref(), Mode::Active { .. }),
            "membership cache must not authorize rates"
        );
        assert_eq!(fs::read(dir.join("inventory.json")).unwrap(), membership);

        let allocation = serde_json::to_vec(&json!({
            "schema_version": 2,
            "endpoint": kept,
            "node_ip": "192.0.2.1",
            "sources": {"domestic": {"404": {
                "service_id": 11,
                "report_target": {"type": "international", "cluster_id": 82},
                "ports": {"net0": 40, "net2": 5},
                "cores": 2,
                "disk": [10.0, 20.0, 3.5, 4.0]
            }}}
        }))
        .unwrap();
        fs::write(dir.join("inventory.json"), &allocation).unwrap();
        step(
            json!({
                "ok": true,
                "data": {
                    "host_id": 7,
                    "enabled": true,
                    "managed": true,
                    "settings": {"endpoint": kept},
                    "resources": {"net": true, "cpu": false, "disk": true}
                }
            }),
            started + 6,
        )
        .await;
        match mode_rx.borrow().as_ref() {
            Mode::Active { vms, resources, .. } => {
                assert_eq!(vms[&404].service_id, 11);
                assert_eq!(
                    vms[&404].report_target,
                    crate::inventory::ReportTarget::International { cluster_id: 82 }
                );
                assert_eq!(vms[&404].ports.get("net0"), Some(&40));
                assert_eq!(vms[&404].cores, Some(2.0));
                assert_eq!(vms[&404].disk, Some([10.0, 20.0, 3.5, 4.0]));
                assert!(!resources.cpu);
                assert!(resources.net && resources.disk);
            }
            other => panic!("allocation cache should carry forward, got {other:?}"),
        }
        assert_eq!(fs::read(dir.join("inventory.json")).unwrap(), allocation);

        let hits = state.lock().unwrap().hits.clone();
        assert!(hits.iter().all(|hit| hit.method == "GET"));
        assert!(hits
            .iter()
            .filter(|hit| hit.path != "/api/v1/native-qos/control")
            .all(|hit| hit.auth.is_none()
                && hit.accept.as_deref() == Some("application/json")
                && hit.query.split('&').any(|part| part == "node_ip=192.0.2.1")));
        assert!(!hits.iter().any(|hit| hit.path.contains("snapshot")));
        assert!(hits.iter().any(|hit| hit.path == "/missing"));
        assert!(hits.iter().any(|hit| hit.path == "/carried"));
        assert!(hits.iter().any(|hit| hit.path == "/kept"));
        assert!(hits.iter().all(|hit| hit.path != "/inventory"));
        poller.abort();
        server.abort();
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn website_list_is_exact_200_and_appends_node_ip() {
        use axum::response::IntoResponse;
        assert_eq!(WEBSITE_TIMEOUT, Duration::from_secs(45));
        #[derive(Clone)]
        struct Seen {
            path: String,
            query: String,
            accept: Option<String>,
            auth: Option<String>,
        }
        let seen = Arc::new(Mutex::new(Vec::<Seen>::new()));
        let recorded = seen.clone();
        let app = Router::new().fallback(
            move |method: axum::http::Method, uri: axum::http::Uri, headers: HeaderMap| {
                let recorded = recorded.clone();
                async move {
                    recorded.lock().unwrap().push(Seen {
                        path: uri.path().to_owned(),
                        query: uri.query().unwrap_or("").to_owned(),
                        accept: headers
                            .get(axum::http::header::ACCEPT)
                            .and_then(|h| h.to_str().ok())
                            .map(str::to_owned),
                        auth: headers
                            .get(AUTHORIZATION)
                            .and_then(|h| h.to_str().ok())
                            .map(str::to_owned),
                    });
                    if method != axum::http::Method::GET {
                        return StatusCode::METHOD_NOT_ALLOWED.into_response();
                    }
                    match uri.path() {
                        "/listed" => Json(json!({"schema_version": 2, "node_ip": "192.0.2.1"}))
                            .into_response(),
                        "/created" => {
                            (StatusCode::CREATED, Json(json!({"ok": true}))).into_response()
                        }
                        "/bounce" => (
                            StatusCode::FOUND,
                            [(axum::http::header::LOCATION, "/listed")],
                            Json(json!({"ok": true})),
                        )
                            .into_response(),
                        _ => StatusCode::NOT_FOUND.into_response(),
                    }
                }
            },
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let config = Bootstrap {
            panel_url: origin.clone(),
            node_ip: "192.0.2.1".into(),
            token: "pairing-test".into(),
            pve_node: None,
            pve_ca: None,
            panel_ca: None,
            pve_token_file: None,
            source_endpoint: None,
            source_token_file: None,
        };
        let client = config.client().unwrap();
        let listed = format!("{origin}/listed?lane=west");
        let body = fetch_source(&client, &config, &listed, Some("website-test"))
            .await
            .unwrap();
        assert_eq!(body["schema_version"], 2);
        let created = fetch_source(&client, &config, &format!("{origin}/created"), None)
            .await
            .unwrap_err()
            .to_string();
        assert!(created.contains("201"), "{created}");
        let bounced = fetch_source(&client, &config, &format!("{origin}/bounce"), None)
            .await
            .unwrap_err()
            .to_string();
        assert!(bounced.contains("302"), "{bounced}");
        let hits = seen.lock().unwrap().clone();
        assert_eq!(hits.iter().filter(|hit| hit.path == "/listed").count(), 1);
        assert_eq!(hits.iter().filter(|hit| hit.path == "/bounce").count(), 1);
        let first = &hits[0];
        assert_eq!(first.accept.as_deref(), Some("application/json"));
        assert_eq!(first.auth.as_deref(), Some("Bearer website-test"));
        assert!(first.query.split('&').any(|part| part == "lane=west"));
        assert!(first
            .query
            .split('&')
            .any(|part| part == "node_ip=192.0.2.1"));
        assert!(!first.query.contains("pairing-test"));
        assert!(!first.query.contains("website-test"));
        server.abort();
    }

    #[tokio::test]
    async fn report_telemetry_posts_bearer_payload_and_tolerates_404() {
        use axum::routing::post;
        let received = Arc::new(Mutex::new(Vec::<(Option<String>, serde_json::Value)>::new()));
        async fn ingest(
            State(store): State<Arc<Mutex<Vec<(Option<String>, serde_json::Value)>>>>,
            headers: HeaderMap,
            Json(body): Json<serde_json::Value>,
        ) -> StatusCode {
            let auth = headers
                .get(AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            store.lock().unwrap().push((auth, body));
            StatusCode::OK
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let app = Router::new()
            .route("/api/v1/native-qos/telemetry", post(ingest))
            .with_state(received.clone());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let cfg = Arc::new(Bootstrap {
            panel_url: origin.clone(),
            node_ip: "192.0.2.1".into(),
            token: "pair-secret".into(),
            pve_node: None,
            pve_ca: None,
            panel_ca: None,
            pve_token_file: None,
            source_endpoint: None,
            source_token_file: None,
        });
        let client = cfg.client().unwrap();
        let (tx, rx) = watch::channel(None);
        let worker = tokio::spawn(report_telemetry(cfg.clone(), client.clone(), rx));

        let snap = TelemetrySnapshot {
            reported_at: 1798822700,
            vms: vec![TelemetryVm {
                vmid: 200,
                service_id: 7,
                origin: "domestic",
                network: BTreeMap::from([(
                    "net0".into(),
                    TelemetryNetPort {
                        stage: 1,
                        points: -2.5,
                        limit_mbps: 400.0,
                        base_mbps: 1000.0,
                    },
                )]),
                cpu: None,
                disk: None,
            }],
        };
        tx.send_replace(Some(Arc::new(snap)));

        let deadline = Instant::now() + Duration::from_secs(5);
        while received.lock().unwrap().is_empty() {
            assert!(Instant::now() < deadline, "telemetry not received in time");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        {
            let guard = received.lock().unwrap();
            assert_eq!(guard[0].0.as_deref(), Some("Bearer pair-secret"));
            assert_eq!(guard[0].1["vms"][0]["vmid"], 200);
            assert_eq!(guard[0].1["vms"][0]["network"]["net0"]["stage"], 1);
        }

        worker.abort();
        server.abort();

        // 对老面板 404 静默容忍不崩溃
        let listener404 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin404 = format!("http://{}", listener404.local_addr().unwrap());
        let app404 = Router::new();
        let server404 = tokio::spawn(async move { axum::serve(listener404, app404).await.unwrap() });
        let cfg404 = Bootstrap {
            panel_url: origin404,
            node_ip: "192.0.2.1".into(),
            token: "pair-secret".into(),
            pve_node: None,
            pve_ca: None,
            panel_ca: None,
            pve_token_file: None,
            source_endpoint: None,
            source_token_file: None,
        };
        send_telemetry(
            &cfg404,
            &client,
            &TelemetrySnapshot {
                reported_at: 1798822701,
                vms: vec![],
            },
        )
        .await;
        server404.abort();
    }
}
