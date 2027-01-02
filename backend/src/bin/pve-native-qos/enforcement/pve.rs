//! Local Proxmox REST client. Connects only to 127.0.0.1:8006.
//!
//! TLS uses the node name and the configured CA. Redirects and proxies are off.
//! The API token is sent as a header and is never written into errors.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::header::{HeaderMap, HeaderValue, AUTHORIZATION};
use reqwest::{Certificate, Client, StatusCode};

use super::model::{self, Pend};

pub(crate) struct VmStatus {
    pub running: bool,
    pub template: bool,
}

pub(crate) enum ApiError {
    Auth(String),
    NotFound,
    Soft(String),
    Hard(String),
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Auth(text) | Self::Soft(text) | Self::Hard(text) => formatter.write_str(text),
            Self::NotFound => formatter.write_str("VM not found"),
        }
    }
}

struct Loopback {
    node: String,
}

impl Resolve for Loopback {
    fn resolve(&self, name: Name) -> Resolving {
        let allowed = name.as_str().eq_ignore_ascii_case(&self.node);
        Box::pin(async move {
            if !allowed {
                return Err("refusing a host that is not this node".into());
            }
            let addr: SocketAddr = "127.0.0.1:8006".parse().expect("loopback");
            let addrs: Addrs = Box::new(std::iter::once(addr));
            Ok(addrs)
        })
    }
}

pub(crate) struct Pve {
    node: String,
    token: String,
    client: Client,
}

impl Pve {
    pub(crate) fn new(node: &str, token: &str, ca_file: &Path) -> anyhow::Result<Self> {
        let node = node.to_string();
        if !valid_node(&node) {
            anyhow::bail!("node name must be a hostname");
        }
        let token = token
            .strip_prefix("PVEAPIToken=")
            .unwrap_or(token)
            .to_string();
        if token.is_empty()
            || token.len() > 512
            || token.bytes().any(|byte| !(32..127).contains(&byte))
        {
            anyhow::bail!("API token is empty or not a header value");
        }
        let pem = std::fs::read(ca_file).with_context(|| format!("read {}", ca_file.display()))?;
        let certs = Certificate::from_pem_bundle(&pem).context("parse CA bundle")?;
        if certs.is_empty() {
            anyhow::bail!("CA file has no certificate");
        }
        let header =
            HeaderValue::from_str(&format!("PVEAPIToken={token}")).context("API token header")?;
        let mut headers = HeaderMap::new();
        headers.insert(AUTHORIZATION, header);
        let mut builder = Client::builder()
            .default_headers(headers)
            .user_agent("pve-native-qos")
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .tls_built_in_root_certs(false)
            .min_tls_version(reqwest::tls::Version::TLS_1_2)
            .timeout(Duration::from_secs(20))
            .connect_timeout(Duration::from_secs(5))
            .dns_resolver(Arc::new(Loopback { node: node.clone() }))
            .resolve(&node, "127.0.0.1:8006".parse().expect("loopback socket"));
        for cert in certs {
            builder = builder.add_root_certificate(cert);
        }
        let client = builder.build().context("build HTTPS client")?;
        Ok(Self {
            node,
            token,
            client,
        })
    }

    /// Read-only authenticated GET of this node's status.
    pub(crate) async fn probe(&self) -> Result<(), ApiError> {
        let value = self.get(&probe_path(&self.node)).await?;
        if !value.is_object() {
            return Err(ApiError::Hard("node status was not an object".into()));
        }
        Ok(())
    }

    pub(crate) async fn vm_status(&self, vmid: u32) -> Result<VmStatus, ApiError> {
        let value = self
            .get(&format!("nodes/{}/qemu/{vmid}/status/current", self.node))
            .await?;
        let status = value
            .get("status")
            .and_then(|item| item.as_str())
            .unwrap_or("");
        Ok(VmStatus {
            running: status == "running" || status == "paused",
            template: flag_is_set(value.get("template")),
        })
    }

    pub(crate) async fn config(&self, vmid: u32) -> Result<BTreeMap<String, String>, ApiError> {
        let value = self
            .get_query(
                &format!("nodes/{}/qemu/{vmid}/config", self.node),
                &[("current", "1")],
            )
            .await?;
        model::parse_object_map(&value)
            .ok_or_else(|| ApiError::Hard(format!("VM {vmid} config was not an object")))
    }

    pub(crate) async fn pending(&self, vmid: u32) -> Result<Vec<Pend>, ApiError> {
        let value = self
            .get(&format!("nodes/{}/qemu/{vmid}/pending", self.node))
            .await?;
        model::parse_pending_list(&value)
            .ok_or_else(|| ApiError::Hard(format!("VM {vmid} pending list was not a list")))
    }

    pub(crate) async fn update(
        &self,
        vmid: u32,
        digest: &str,
        sets: &BTreeMap<String, String>,
        deletes: &[String],
    ) -> Result<(), ApiError> {
        let body = put_body(digest, sets, deletes);
        let path = format!("nodes/{}/qemu/{vmid}/config", self.node);
        let url = endpoint(&self.node, &path);
        let response = self
            .client
            .put(url)
            .json(&body)
            .send()
            .await
            .map_err(|error| ApiError::Hard(self.scrub(error.to_string())))?;
        self.finish(response).await.map(|_| ())
    }

    async fn get(&self, path: &str) -> Result<serde_json::Value, ApiError> {
        self.get_query(path, &[]).await
    }

    async fn get_query(
        &self,
        path: &str,
        query: &[(&str, &str)],
    ) -> Result<serde_json::Value, ApiError> {
        let url = endpoint(&self.node, path);
        let response = self
            .client
            .get(url)
            .query(query)
            .send()
            .await
            .map_err(|error| ApiError::Hard(self.scrub(error.to_string())))?;
        self.finish(response).await
    }

    async fn finish(&self, response: reqwest::Response) -> Result<serde_json::Value, ApiError> {
        let status = response.status();
        if status.is_redirection() {
            return Err(ApiError::Hard(format!("refused redirect ({status})")));
        }
        let bytes = response
            .bytes()
            .await
            .map_err(|error| ApiError::Hard(self.scrub(error.to_string())))?;
        if bytes.len() > 2_000_000 {
            return Err(ApiError::Hard("response is too large".into()));
        }
        let text = String::from_utf8_lossy(&bytes);
        let text = self.scrub(text);
        if !status.is_success() {
            return Err(classify(status, &api_message(&text)));
        }
        let value: serde_json::Value = serde_json::from_str(&text)
            .map_err(|_| ApiError::Hard(format!("VM API returned non-JSON ({status})")))?;
        Ok(value
            .get("data")
            .cloned()
            .unwrap_or(serde_json::Value::Null))
    }

    fn scrub(&self, text: impl AsRef<str>) -> String {
        text.as_ref().replace(&self.token, "[redacted]")
    }
}

pub(crate) fn probe_path(node: &str) -> String {
    format!("nodes/{node}/status")
}

pub(crate) fn endpoint(node: &str, path: &str) -> String {
    format!("https://{node}:8006/api2/json/{path}")
}

fn flag_is_set(value: Option<&serde_json::Value>) -> bool {
    match value {
        Some(serde_json::Value::Bool(flag)) => *flag,
        Some(serde_json::Value::Number(number)) => number.as_u64() == Some(1),
        Some(serde_json::Value::String(text)) => text == "1",
        _ => false,
    }
}

pub(crate) fn put_body(
    digest: &str,
    sets: &BTreeMap<String, String>,
    deletes: &[String],
) -> serde_json::Value {
    let mut body = serde_json::Map::new();
    body.insert(
        "digest".into(),
        serde_json::Value::String(digest.to_string()),
    );
    for (key, value) in sets {
        body.insert(key.clone(), serde_json::Value::String(value.clone()));
    }
    if !deletes.is_empty() {
        body.insert(
            "delete".into(),
            serde_json::Value::String(deletes.join(",")),
        );
    }
    serde_json::Value::Object(body)
}

fn valid_node(node: &str) -> bool {
    (1..=253).contains(&node.len())
        && !node.starts_with(['-', '.'])
        && !node.ends_with(['-', '.'])
        && !node.contains("..")
        && node
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'.')
}

fn api_message(body: &str) -> String {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(body) else {
        return body.to_owned();
    };
    let mut parts = Vec::new();
    if let Some(message) = value.get("message").and_then(|item| item.as_str()) {
        parts.push(message.to_string());
    }
    if let Some(errors) = value.get("errors") {
        parts.push(errors.to_string());
    }
    if parts.is_empty() {
        body.to_owned()
    } else {
        parts.join(" ")
    }
}

fn clip(text: &str) -> String {
    text.chars().take(300).collect()
}

pub(super) fn classify(status: StatusCode, message: &str) -> ApiError {
    let text = format!("{status}: {}", clip(message));
    if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
        ApiError::Auth(text)
    } else if status == StatusCode::NOT_FOUND {
        // A pmxcfs IPC failure can also report a missing config as HTTP 500.
        // Only a 404 may discard a guest's ownership record.
        ApiError::NotFound
    } else if status.is_redirection() {
        ApiError::Hard(format!("refused redirect ({status})"))
    } else {
        let folded = message.to_ascii_lowercase();
        if folded.contains("digest")
            || folded.contains("locked")
            || folded.contains("got lock timeout")
            || (folded.contains("can't lock file") && folded.contains("got timeout"))
            || folded.contains("got lock request timeout")
        {
            ApiError::Soft(text)
        } else {
            ApiError::Hard(text)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn node_names_keep_pve_case() {
        let dir = std::env::temp_dir().join(format!(
            "qos-node-case-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&dir).unwrap();
        let ca = dir.join("ca.pem");
        std::fs::write(&ca, super::super::tests::CA).unwrap();
        let pve = Pve::new("LAX1-SRV23", "user@pam!id=secret", &ca).unwrap();
        assert_eq!(pve.node, "LAX1-SRV23");
        assert_eq!(probe_path(&pve.node), "nodes/LAX1-SRV23/status");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn requests_stay_on_the_local_api_port() {
        let url = endpoint("pve1", "nodes/pve1/qemu/100/config");
        assert_eq!(
            url,
            "https://pve1:8006/api2/json/nodes/pve1/qemu/100/config"
        );
        assert_eq!(
            endpoint("pve1", &probe_path("pve1")),
            "https://pve1:8006/api2/json/nodes/pve1/status"
        );
        assert!(valid_node("pve1"));
        assert!(valid_node("node.example"));
        assert!(!valid_node("pve/../x"));
        assert!(!valid_node("http://pve"));
        assert!(!valid_node(""));
    }

    #[test]
    fn put_body_has_the_digest_and_not_the_token() {
        let mut sets = BTreeMap::new();
        sets.insert("net0".into(), "virtio=AA,rate=12.50002".into());
        let body = put_body("abc", &sets, &["cpulimit".into()]);
        let text = body.to_string();
        assert!(text.contains("\"digest\":\"abc\""));
        assert!(text.contains("12.50002"));
        assert!(text.contains("\"delete\":\"cpulimit\""));
        assert!(!text.contains("PVEAPIToken"));
        assert!(!text.contains("secret-token"));
    }

    #[test]
    fn missing_config_on_http_500_is_ambiguous_but_http_404_is_not_found() {
        let message = api_message(
            r#"{"message":"Configuration file 'nodes/LAX1-SRV23/qemu-server/374.conf' does not exist\n"}"#,
        );
        for message in [
            message.as_str(),
            "configuration file 'nodes/pve-1.example/qemu-server/999999999.conf' does not exist",
        ] {
            assert!(matches!(
                classify(StatusCode::INTERNAL_SERVER_ERROR, message),
                ApiError::Hard(_)
            ));
        }
        assert!(matches!(
            classify(StatusCode::NOT_FOUND, "no such VM"),
            ApiError::NotFound
        ));
        assert!(matches!(
            classify(StatusCode::BAD_GATEWAY, &message),
            ApiError::Hard(_)
        ));
    }

    #[test]
    fn other_internal_errors_do_not_clear_guest_ownership() {
        for message in [
            "ipcc_send_rec failed",
            "pmxcfs is not mounted",
            "storage error",
            "storage unavailable",
            "storage request timeout",
            "can't lock file '/var/lock/qemu-server/lock-374.conf' - permission denied",
            "got timeout",
            "Configuration file 'nodes/pve1/lxc/374.conf' does not exist",
            "Configuration file 'nodes/pve1/qemu-server/abc.conf' does not exist",
            "Configuration file 'nodes/pve1/qemu-server/001.conf' does not exist",
            "Configuration file 'nodes/pve1/qemu-server/1000000000.conf' does not exist",
            "Configuration file 'nodes/pve1/qemu-server/374.conf' does not exist: storage error",
            "pmxcfs error: Configuration file 'nodes/pve1/qemu-server/374.conf' does not exist",
            "Configuration file 'nodes/pve1/other/qemu-server/374.conf' does not exist",
        ] {
            assert!(
                matches!(
                    classify(StatusCode::INTERNAL_SERVER_ERROR, message),
                    ApiError::Hard(_)
                ),
                "{message}"
            );
        }
    }

    #[test]
    fn lock_timeout_and_digest_mismatch_are_retryable_on_http_500() {
        for message in [
            "got lock timeout",
            "digest mismatch",
            "can't lock file '/var/lock/qemu-server/lock-374.conf' - got timeout",
            "got lock request timeout",
        ] {
            assert!(
                matches!(
                    classify(StatusCode::INTERNAL_SERVER_ERROR, message),
                    ApiError::Soft(_)
                ),
                "{message}"
            );
        }
    }

    #[test]
    fn lock_errors_are_classified_before_clipping_the_log_message() {
        let prefix = "x".repeat(300);
        let message = format!("{prefix} got lock request timeout");
        let json = serde_json::json!({"message": message}).to_string();
        for body in [&message, &json] {
            let error = classify(StatusCode::INTERNAL_SERVER_ERROR, &api_message(body));
            assert!(matches!(error, ApiError::Soft(_)));
            assert_eq!(
                error.to_string(),
                format!("500 Internal Server Error: {prefix}")
            );
        }
    }

    #[test]
    fn digest_and_lock_failures_are_retries_and_auth_is_not() {
        let digest = classify(
            StatusCode::BAD_REQUEST,
            &api_message(r#"{"errors":{"digest":"detected changed data"}}"#),
        );
        assert!(matches!(digest, ApiError::Soft(_)));
        let locked = classify(StatusCode::INTERNAL_SERVER_ERROR, "VM is locked (backup)");
        assert!(matches!(locked, ApiError::Soft(_)));
        let auth = classify(StatusCode::UNAUTHORIZED, "invalid token");
        assert!(matches!(auth, ApiError::Auth(_)));
    }
}
