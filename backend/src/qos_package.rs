//! QoS agent package carried by the panel binary.
//!
//! `artifact` returns the Linux x86-64 `pve-native-qos` executable embedded when
//! `PVE_QOS_AGENT_ARTIFACT` is set at compile time. A normal `cargo build --bins`
//! does not download or embed it; the panel then reads the sibling file
//! `pve-native-qos` next to its own executable. Callers pass `frame` bytes to the
//! fixed install command on stdin. The command does not contain paths, URLs, or
//! secrets supplied by a request.

use anyhow::{anyhow, bail, Result};
use base64::Engine;
use serde_json::{Map, Value};
use sha2::Digest;
use std::{env, fs, path::Path};

include!(concat!(env!("OUT_DIR"), "/qos_agent.rs"));
const SERVICE_UNIT: &[u8] = include_bytes!("../../deploy/pve-native-qos.service");
const PACKAGE_VERSION: &str = env!("CARGO_PKG_VERSION");

const MAX_BOOTSTRAP: usize = 8192;
const MAX_UNIT: usize = 16384;
const MAX_TOKEN: usize = 4096;
const MAX_BINARY: usize = 128 * 1024 * 1024;
const MIN_BINARY: usize = 64;
const LOADER: &str = "import base64,sys; src=base64.b64decode(sys.argv[1]); g={\"__name__\":\"__main__\"}; sys.argv=[\"install-qos.py\",*sys.argv[2:]]; exec(compile(src,\"install-qos.py\",\"exec\"), g)";

pub fn checksum(bytes: &[u8]) -> String {
    format!("{:x}", sha2::Sha256::digest(bytes))
}

pub fn artifact() -> Result<Vec<u8>> {
    if let Some(bytes) = BUNDLED {
        validate_elf(bytes)?;
        return Ok(bytes.to_vec());
    }
    let exe = env::current_exe().map_err(|_| {
        anyhow!("QoS agent is not bundled and the panel executable path is unavailable")
    })?;
    let sibling = exe.parent().ok_or_else(|| {
        anyhow!("QoS agent is not bundled and the panel executable path is unavailable")
    })?;
    read_sibling(&sibling.join("pve-native-qos"))
}

pub fn preflight_command() -> String {
    command("preflight")
}

pub fn install_command() -> String {
    command("install")
}

/// Fixed installer invocation for one lifecycle action.
///
/// Only `restore`, `stop`, `start`, and `uninstall` are accepted. The result is
/// the same pinned Python command as installation, with that action as its only
/// extra argument. SSH stdin for these four actions is exactly 64 lowercase hex
/// bytes and no newline: the SHA-256 of that node's current panel pairing token.
/// Install and preflight do not read that value; install still takes the frame.
pub fn service_command(action: &str) -> Result<String> {
    if !matches!(action, "restore" | "stop" | "start" | "uninstall") {
        bail!("QoS service action is unsupported");
    }
    Ok(command(action))
}

/// Build the stdin frame. The header is ASCII, then one blank line, then raw bodies:
///
/// ```text
/// QOSPKG1
/// 1
/// <bootstrap_len>
/// <unit_len>
/// <token_len>
/// <binary_len>
/// <bootstrap_sha256>
/// <unit_sha256>
/// <token_sha256>
/// <binary_sha256>
///
/// <bootstrap><unit><token><binary>
/// ```
///
/// Lengths are decimal with no leading zeroes. Checksums are lowercase SHA-256.
/// An omitted credential has token length 0 and the SHA-256 of empty bytes. The
/// bootstrap body is compact JSON containing only `node_ip`, `panel_url`, and
/// `token`, with those keys sorted lexicographically.
pub fn frame(binary: &[u8], bootstrap: &Value, pve_token: Option<&str>) -> Result<Vec<u8>> {
    validate_elf(binary)?;
    let bootstrap = bootstrap_bytes(bootstrap)?;
    let unit = SERVICE_UNIT;
    let token = match pve_token {
        None => Vec::new(),
        Some(value) => {
            validate_credential(value)?;
            value.as_bytes().to_vec()
        }
    };
    if bootstrap.len() > MAX_BOOTSTRAP || unit.len() > MAX_UNIT || token.len() > MAX_TOKEN {
        bail!("QoS agent package exceeds its size limit");
    }
    let parts: [&[u8]; 4] = [&bootstrap, unit, &token, binary];
    let mut out = Vec::new();
    push_line(&mut out, "QOSPKG1");
    push_line(&mut out, "1");
    for part in &parts {
        push_line(&mut out, &part.len().to_string());
    }
    for part in &parts {
        push_line(&mut out, &checksum(part));
    }
    out.push(b'\n');
    for part in parts {
        out.extend_from_slice(part);
    }
    Ok(out)
}

fn embedded_script() -> String {
    include_str!("../scripts/install-qos.py")
        .replace("__QOS_UNIT_SHA256__", &checksum(SERVICE_UNIT))
        .replace("__QOS_PKG_VERSION__", PACKAGE_VERSION)
}

fn command(action: &str) -> String {
    assert!(matches!(
        action,
        "preflight" | "install" | "restore" | "stop" | "start" | "uninstall"
    ));
    let script = base64::engine::general_purpose::STANDARD.encode(embedded_script());
    format!(
        r#"if [ ! -x /usr/bin/python3 ]; then echo 'QOS_INSTALL_SYSTEMD: systemd and python3 are required' >&2; exit 1; fi
if [ "$(/usr/bin/id -u)" -eq 0 ]; then set --; else
  if [ ! -x /usr/bin/sudo ]; then echo 'QOS_INSTALL_PRIVILEGE: root is required' >&2; exit 1; fi
  set -- /usr/bin/sudo -n --
fi
exec "$@" /usr/bin/python3 -I -c '{LOADER}' {script} {action}"#
    )
}

fn read_sibling(path: &Path) -> Result<Vec<u8>> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(_) => {
            bail!("QoS agent is not bundled and the sibling pve-native-qos executable is absent")
        }
    };
    if !meta.is_file() {
        bail!("QoS agent artifact is not a regular file");
    }
    if meta.len() < MIN_BINARY as u64 || meta.len() > MAX_BINARY as u64 {
        bail!("QoS agent artifact size is unsuitable");
    }
    let bytes = fs::read(path).map_err(|_| anyhow!("QoS agent artifact could not be read"))?;
    validate_elf(&bytes)?;
    Ok(bytes)
}

fn validate_elf(bytes: &[u8]) -> Result<()> {
    if bytes.len() < MIN_BINARY || bytes.len() > MAX_BINARY || bytes.get(..4) != Some(b"\x7fELF") {
        bail!("QoS agent artifact is not an ELF executable");
    }
    if bytes[4] != 2 || bytes[5] != 1 || bytes[6] != 1 {
        bail!("QoS agent artifact is not a Linux x86-64 executable");
    }
    let kind = u16::from_le_bytes([bytes[16], bytes[17]]);
    let machine = u16::from_le_bytes([bytes[18], bytes[19]]);
    if machine != 62 {
        bail!("QoS agent artifact is not a Linux x86-64 executable");
    }
    if kind != 2 && kind != 3 {
        bail!("QoS agent artifact is not an ELF executable");
    }
    let ehsize = u16::from_le_bytes([bytes[52], bytes[53]]);
    let phentsize = u16::from_le_bytes([bytes[54], bytes[55]]);
    let phnum = u16::from_le_bytes([bytes[56], bytes[57]]) as usize;
    let phoff = u64::from_le_bytes(bytes[32..40].try_into().unwrap()) as usize;
    let ph_end = phoff
        .checked_add(
            phnum
                .checked_mul(56)
                .ok_or_else(|| anyhow!("QoS agent artifact is not an ELF executable"))?,
        )
        .ok_or_else(|| anyhow!("QoS agent artifact is not an ELF executable"))?;
    if ehsize < 64 || phentsize != 56 || phnum < 1 || phoff < 64 || ph_end > bytes.len() {
        bail!("QoS agent artifact is not an ELF executable");
    }
    let load = (0..phnum).any(|index| {
        let off = phoff + index * 56;
        u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap()) == 1
    });
    if !load {
        bail!("QoS agent artifact is not an ELF executable");
    }
    Ok(())
}

fn bootstrap_bytes(value: &Value) -> Result<Vec<u8>> {
    let obj = value
        .as_object()
        .ok_or_else(|| anyhow!("QoS bootstrap must be an object"))?;
    let panel_url = required(obj, "panel_url")?;
    let node_ip = required(obj, "node_ip")?;
    let token = required(obj, "token")?;
    plain(node_ip, 253)?;
    plain(token, 4096)?;
    origin(panel_url)?;
    let bytes = format!(
        "{{\"node_ip\":{},\"panel_url\":{},\"token\":{}}}",
        serde_json::to_string(&Value::String(node_ip.to_owned()))?,
        serde_json::to_string(&Value::String(panel_url.to_owned()))?,
        serde_json::to_string(&Value::String(token.to_owned()))?,
    )
    .into_bytes();
    if bytes.len() > MAX_BOOTSTRAP {
        bail!("QoS agent package exceeds its size limit");
    }
    Ok(bytes)
}

fn required<'a>(obj: &'a Map<String, Value>, key: &str) -> Result<&'a str> {
    obj.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("QoS bootstrap requires panel_url, node_ip, and token"))
}

fn plain(value: &str, limit: usize) -> Result<()> {
    if value.is_empty()
        || value.len() > limit
        || value
            .chars()
            .any(|char| char.is_control() || char.is_whitespace())
    {
        bail!("QoS bootstrap field is unsuitable");
    }
    Ok(())
}

fn origin(value: &str) -> Result<()> {
    if value.len() > 2048 {
        bail!("QoS bootstrap panel_url is not an origin");
    }
    let url =
        url::Url::parse(value).map_err(|_| anyhow!("QoS bootstrap panel_url is not an origin"))?;
    let local = match url.host() {
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        Some(url::Host::Domain(name)) => name.eq_ignore_ascii_case("localhost"),
        None => false,
    };
    if url.host().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.path() != "/"
        || !(url.scheme() == "https" || (url.scheme() == "http" && local))
    {
        bail!("QoS bootstrap panel_url is not an origin");
    }
    Ok(())
}

pub(crate) fn validate_credential(value: &str) -> Result<()> {
    if !value.is_ascii()
        || value.len() > MAX_TOKEN
        || value
            .chars()
            .any(|char| char.is_control() || char.is_whitespace())
        || value.matches('@').count() != 1
        || value.matches('!').count() != 1
        || !value.contains('=')
    {
        bail!("QoS node credential is unsuitable");
    }
    let Some((user, rest)) = value.split_once('@') else {
        bail!("QoS node credential is unsuitable");
    };
    let Some((realm, rest)) = rest.split_once('!') else {
        bail!("QoS node credential is unsuitable");
    };
    let Some((name, secret)) = rest.split_once('=') else {
        bail!("QoS node credential is unsuitable");
    };
    if user.is_empty() || realm.is_empty() || name.is_empty() || secret.is_empty() {
        bail!("QoS node credential is unsuitable");
    }
    Ok(())
}

fn push_line(out: &mut Vec<u8>, line: &str) {
    out.extend_from_slice(line.as_bytes());
    out.push(b'\n');
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn minimal_elf() -> Vec<u8> {
        let mut bytes = vec![0u8; 120];
        bytes[..4].copy_from_slice(b"\x7fELF");
        bytes[4] = 2;
        bytes[5] = 1;
        bytes[6] = 1;
        bytes[16] = 2;
        bytes[18] = 62;
        bytes[32..40].copy_from_slice(&64u64.to_le_bytes());
        bytes[52] = 64;
        bytes[54] = 56;
        bytes[56] = 1;
        bytes[64] = 1;
        bytes
    }

    fn bootstrap() -> Value {
        json!({
            "panel_url": "https://panel.example/",
            "node_ip": "10.0.0.8",
            "token": "pair-token",
            "ignored": "dropped"
        })
    }

    #[test]
    fn checksum_is_lowercase_sha256() {
        assert_eq!(
            checksum(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn frame_carries_only_the_pairing_object_unit_and_optional_credential() {
        let elf = minimal_elf();
        let packed = frame(&elf, &bootstrap(), Some("qos@pve!agent=secret")).unwrap();
        let header_end = packed.windows(2).position(|item| item == b"\n\n").unwrap();
        let header = std::str::from_utf8(&packed[..header_end]).unwrap();
        let mut lines = header.lines();
        assert_eq!(lines.next(), Some("QOSPKG1"));
        assert_eq!(lines.next(), Some("1"));
        let lengths: Vec<usize> = lines
            .by_ref()
            .take(4)
            .map(|line| line.parse().unwrap())
            .collect();
        let digests: Vec<&str> = lines.by_ref().take(4).collect();
        assert_eq!(lines.next(), None);
        let body = &packed[header_end + 2..];
        assert_eq!(body.len(), lengths.iter().sum::<usize>());
        let mut offset = 0;
        let mut parts = Vec::new();
        for (length, digest) in lengths.iter().zip(digests) {
            let chunk = &body[offset..offset + length];
            offset += length;
            assert_eq!(checksum(chunk), digest);
            parts.push(chunk);
        }
        assert_eq!(
            parts[0],
            br#"{"node_ip":"10.0.0.8","panel_url":"https://panel.example/","token":"pair-token"}"#
        );
        assert_eq!(
            parts[1],
            include_str!("../../deploy/pve-native-qos.service").as_bytes()
        );
        assert_eq!(parts[2], b"qos@pve!agent=secret");
        assert_eq!(parts[3], elf.as_slice());
        let omitted = frame(&elf, &bootstrap(), None).unwrap();
        assert!(omitted.windows(3).any(|item| item == b"\n0\n"));
        assert!(omitted.windows(64).any(
            |item| item == b"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        ));
    }

    #[test]
    fn frame_rejects_unsuitable_input_without_echoing_secrets() {
        let elf = minimal_elf();
        let secret = "not-a-credential";
        let err = frame(&elf, &bootstrap(), Some(secret)).unwrap_err();
        assert!(!err.to_string().contains(secret));
        assert!(frame(b"not-an-elf", &bootstrap(), None).is_err());
        let mut wrong = elf.clone();
        wrong[18] = 183;
        assert!(validate_elf(&wrong).is_err());
        assert!(frame(
            &elf,
            &json!({"panel_url": "http://10.1.1.1/", "node_ip": "10.0.0.8", "token": "t"}),
            None
        )
        .is_err());
        assert!(frame(
            &elf,
            &json!({"panel_url": "https://panel.example/api"}),
            None
        )
        .is_err());
    }

    #[test]
    fn commands_embed_the_script_and_no_request_data() {
        let source = embedded_script();
        let script = base64::engine::general_purpose::STANDARD.encode(&source);
        let install = install_command();
        let preflight = preflight_command();
        assert!(source.contains(&checksum(SERVICE_UNIT)));
        assert!(source.contains(PACKAGE_VERSION));
        assert!(!source.contains("__QOS_UNIT_SHA256__"));
        assert!(!source.contains("__QOS_PKG_VERSION__"));
        assert!(install.contains(&script));
        assert!(preflight.contains(&script));
        assert!(install.contains("/usr/bin/sudo -n --"));
        assert!(install.contains("/usr/bin/python3 -I -c"));
        assert!(install.ends_with(" install"));
        assert!(preflight.ends_with(" preflight"));
        assert!(install.contains("QOS_INSTALL_PRIVILEGE: root is required"));
        assert!(install.contains("QOS_INSTALL_SYSTEMD: systemd and python3 are required"));
        assert!(!script.contains('\''));
        assert!(!install.contains("QOS_INSTALL_TEST"));
        assert!(!install.contains("QOS_INSTALL_ROOT"));
        assert!(!install.contains("QOS_INSTALL_SYSTEMCTL"));
        assert!(!install.contains("panel_url"));
        assert_ne!(install, preflight);
    }

    #[test]
    fn service_command_is_only_the_fixed_lifecycle_invocation() {
        let install = install_command();
        let prefix = install.trim_end_matches(" install");
        assert!(prefix.len() < install.len());
        for action in ["restore", "stop", "start", "uninstall"] {
            let cmd = service_command(action).unwrap();
            assert_eq!(cmd, format!("{prefix} {action}"));
            assert!(cmd.ends_with(&format!(" {action}")));
            assert!(!cmd.contains("--force"));
            assert!(!cmd.contains("panel_url"));
            assert!(!cmd.contains("QOS_INSTALL_ROOT"));
        }
        let rejected = service_command("stop;token=secret").unwrap_err();
        assert!(!rejected.to_string().contains("secret"));
        assert!(service_command("install").is_err());
        assert!(service_command("preflight").is_err());
        assert!(service_command("").is_err());
        assert!(service_command("start --force").is_err());
    }

    #[test]
    fn artifact_comes_only_from_the_bundle_or_sibling() {
        match artifact() {
            Ok(bytes) => validate_elf(&bytes).expect("bundled QoS agent"),
            Err(err) => {
                let text = err.to_string();
                assert!(text.contains("QoS"), "{text}");
                assert!(
                    !text.contains("http://") && !text.contains("https://"),
                    "{text}"
                );
            }
        }
    }
}
