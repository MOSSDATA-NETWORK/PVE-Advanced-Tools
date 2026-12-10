//! Live Proxmox config and the caps observed from it.

use std::collections::BTreeMap;

use super::math::{self, DISK_FIELDS, DISK_SCALE};
use super::{Caps, Desired};

pub(crate) const NETS: [&str; 2] = ["net0", "net2"];

/// SMBIOS UUID when the config has one, otherwise the NIC and hard-disk ids.
pub(crate) fn vm_identity(opts: &BTreeMap<String, String>) -> String {
    if let Some(line) = opts.get("smbios1") {
        if let Some(uuid) = smbios_uuid(line) {
            return format!("uuid:{uuid}");
        }
    }
    let mut parts = Vec::new();
    for iface in NETS {
        if let Some(line) = opts.get(iface) {
            let id = math::identity(line);
            if !id.is_empty() {
                parts.push(format!("{iface}:{id}"));
            }
        }
    }
    let mut disks: Vec<String> = opts
        .iter()
        .filter(|(key, line)| math::is_hard_disk(key, line))
        .map(|(key, line)| format!("{key}:{}", math::identity(line)))
        .collect();
    disks.sort();
    parts.extend(disks);
    format!("devices:{}", parts.join("|"))
}

fn smbios_uuid(line: &str) -> Option<String> {
    for part in line.split(',') {
        let Some(rest) = part.trim().strip_prefix("uuid=") else {
            continue;
        };
        let uuid = rest.trim();
        if uuid.len() >= 32
            && uuid
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() || byte == b'-')
        {
            return Some(uuid.to_ascii_lowercase());
        }
    }
    None
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Pend {
    pub key: String,
    pub value: Option<String>,
    pub delete: u8,
}

#[derive(Clone, Debug)]
pub(crate) struct LiveVm {
    pub running: bool,
    pub digest: String,
    pub locked: bool,
    /// A pending disk removal, or a deletion Proxmox marked as forced.
    /// The REST pending list does not always keep the config-file `!` marker,
    /// so any pending delete of a hard-disk key holds the whole VM.
    pub force_hold: bool,
    pub opts: BTreeMap<String, String>,
    pub pending: Vec<Pend>,
}

pub(crate) fn prepare(
    running: bool,
    mut opts: BTreeMap<String, String>,
    pending: Vec<Pend>,
) -> LiveVm {
    let digest = opts.remove("digest").unwrap_or_default();
    let locked = opts.get("lock").is_some_and(|value| !value.is_empty());
    let force_hold = force_hold(&opts, &pending);
    LiveVm {
        running,
        digest,
        locked,
        force_hold,
        opts,
        pending,
    }
}

fn force_hold(opts: &BTreeMap<String, String>, pending: &[Pend]) -> bool {
    if opts.get("delete").is_some_and(|value| value.contains('!')) {
        return true;
    }
    pending.iter().any(|item| {
        let key = item.key.trim_start_matches('!');
        item.delete >= 2
            || item.key.starts_with('!')
            || (item.delete >= 1 && math::is_disk_key(key))
    })
}

pub(crate) fn json_string(value: &serde_json::Value) -> Option<String> {
    match value {
        serde_json::Value::String(text) => Some(text.clone()),
        serde_json::Value::Number(number) => Some(number.to_string()),
        serde_json::Value::Bool(flag) => Some(flag.to_string()),
        _ => None,
    }
}

pub(crate) fn parse_object_map(value: &serde_json::Value) -> Option<BTreeMap<String, String>> {
    let object = value.as_object()?;
    let mut map = BTreeMap::new();
    for (key, item) in object {
        if let Some(text) = json_string(item) {
            map.insert(key.clone(), text);
        }
    }
    Some(map)
}

pub(crate) fn parse_pending_list(value: &serde_json::Value) -> Option<Vec<Pend>> {
    let items = value.as_array()?;
    let mut pending = Vec::new();
    for item in items {
        let key = item.get("key")?.as_str()?.to_string();
        if key == "digest" {
            continue;
        }
        let value = item.get("pending").and_then(json_string);
        let delete = match item.get("delete") {
            Some(serde_json::Value::Bool(true)) => 1,
            Some(serde_json::Value::Number(number)) => number.as_u64().unwrap_or(1).min(255) as u8,
            _ => 0,
        };
        if value.is_none() && delete == 0 {
            continue;
        }
        pending.push(Pend { key, value, delete });
    }
    Some(pending)
}

#[cfg(test)]
fn data_of(body: &serde_json::Value) -> Option<&serde_json::Value> {
    body.get("data")
}

pub(crate) fn pending_of<'a>(live: &'a LiveVm, key: &str) -> Option<&'a Pend> {
    live.pending.iter().find(|item| item.key == key)
}

pub(crate) fn observe(opts: &BTreeMap<String, String>, desired: Option<&Desired>) -> Caps {
    let mut network = BTreeMap::new();
    for iface in NETS {
        let Some(line) = opts.get(iface) else {
            continue;
        };
        let mbps = math::rate_of(line)
            .and_then(|rate| rate.parse::<f64>().ok())
            .filter(|rate| rate.is_finite() && *rate > 0.0)
            .map(|rate| rate * 8.0);
        if let Some(mbps) = mbps {
            network.insert(iface.to_string(), mbps);
        } else if let Some(plan) = desired
            .and_then(|spec| spec.network.get(iface))
            .map(|(plan, _)| *plan)
            .filter(|plan| plan.is_finite() && *plan > 0.0)
        {
            network.insert(iface.to_string(), plan);
        }
    }
    let cpu = opts.get("cpulimit").and_then(|text| {
        let value: f64 = text.parse().ok()?;
        (value.is_finite() && value > 0.0).then_some(value)
    });
    Caps {
        network,
        cpu,
        disk: disk_caps(opts),
    }
}

fn disk_caps(opts: &BTreeMap<String, String>) -> Option<[f64; 4]> {
    let mut found: Option<[f64; 4]> = None;
    for (key, line) in opts {
        if !math::is_hard_disk(key, line) {
            continue;
        }
        let mut values = [0.0; 4];
        let mut complete = true;
        for index in 0..4 {
            let Some(raw) = math::option_value(line, DISK_FIELDS[index]) else {
                complete = false;
                break;
            };
            let Some(units) = math::parse_units(raw, DISK_SCALE[index]) else {
                complete = false;
                break;
            };
            values[index] = units as f64 / DISK_SCALE[index] as f64;
        }
        if !complete {
            continue;
        }
        found = Some(match found {
            None => values,
            Some(prev) => std::array::from_fn(|index| prev[index].min(values[index])),
        });
    }
    found
}

pub(crate) fn project(
    opts: &BTreeMap<String, String>,
    sets: &BTreeMap<String, String>,
    deletes: &[String],
) -> BTreeMap<String, String> {
    let mut projected = opts.clone();
    for key in deletes {
        projected.remove(key);
    }
    for (key, value) in sets {
        projected.insert(key.clone(), value.clone());
    }
    projected
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_config_and_pending_without_losing_types() {
        let body = json!({"data": {
            "digest": "abc",
            "net0": "virtio=AA,bridge=vmbr0,rate=12.5",
            "cpulimit": 0.81,
            "lock": "backup",
            "delete": "!scsi0"
        }});
        let map = parse_object_map(data_of(&body).unwrap()).unwrap();
        assert_eq!(map.get("cpulimit").map(String::as_str), Some("0.81"));
        let pending_body = json!({"data": [
            {"key": "digest", "value": "abc"},
            {"key": "net0", "value": "old", "pending": "virtio=AA,bridge=vmbr0,rate=1"},
            {"key": "scsi0", "delete": 1},
            {"key": "cpulimit", "delete": 2}
        ]});
        let pending = parse_pending_list(data_of(&pending_body).unwrap()).unwrap();
        assert_eq!(pending.len(), 3);
        assert_eq!(pending[1].delete, 1);
        assert_eq!(pending[2].delete, 2);
        let live = prepare(true, map, pending);
        assert!(live.locked);
        assert!(live.force_hold);
        assert_eq!(live.digest, "abc");
        assert!(!live.opts.contains_key("digest"));
    }

    #[test]
    fn observed_caps_use_plan_units() {
        let mut opts = BTreeMap::new();
        opts.insert("net0".into(), "virtio=AA,bridge=vmbr0,rate=12.50002".into());
        opts.insert("cpulimit".into(), "0.81".into());
        opts.insert(
            "scsi0".into(),
            "data:1/vm-1-disk-0.qcow2,iops_rd=961,iops_wr=482,mbps_rd=80.01,mbps_wr=40.02,iops_rd_max=2400,iops_wr_max=2400,mbps_rd_max=200,mbps_wr_max=200".into(),
        );
        opts.insert("ide2".into(), "none,media=cdrom".into());
        let caps = observe(&opts, None);
        assert!((caps.network["net0"] - 100.00016).abs() < 1e-6);
        assert!((caps.cpu.unwrap() - 0.81).abs() < 1e-9);
        let disk = caps.disk.unwrap();
        assert_eq!(disk[0], 961.0);
        assert_eq!(disk[1], 482.0);
        assert!((disk[2] - 80.01).abs() < 1e-9);
        assert!((disk[3] - 40.02).abs() < 1e-9);
    }
}
