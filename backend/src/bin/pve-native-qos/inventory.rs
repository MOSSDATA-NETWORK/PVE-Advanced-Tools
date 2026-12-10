//! Website VM list, schema 2. Each complete source replaces only itself.
//! Disk plans are read IOPS, write IOPS, read MiB/s, write MiB/s.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{collections::BTreeMap, fs, path::Path};

const DISK_PLAN: [&str; 4] = ["iops_rd", "iops_wr", "mbps_rd", "mbps_wr"];

/// Panel that owns the order. Either value may appear in either source.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum ReportTarget {
    Domestic,
    International { cluster_id: i64 },
}

/// One VM's website allocation. The map key is its PVE VMID.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Allocation {
    pub service_id: i64,
    pub report_target: ReportTarget,
    /// Positive `net0` and `net2` rates in Mbps. Other cards are omitted.
    pub ports: BTreeMap<String, u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cores: Option<f64>,
    /// `[iops_rd, iops_wr, mbps_rd, mbps_wr]`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk: Option<[f64; 4]>,
}

/// Cached allocations for one website URL and node. Schema 2 only.
#[derive(Clone, Serialize, Deserialize)]
pub struct Inventory {
    schema_version: u32,
    endpoint: String,
    node_ip: String,
    sources: BTreeMap<String, BTreeMap<u32, Allocation>>,
}

impl Default for Inventory {
    fn default() -> Self {
        Self {
            schema_version: 2,
            endpoint: String::new(),
            node_ip: String::new(),
            sources: BTreeMap::new(),
        }
    }
}

#[derive(Deserialize)]
struct WireService {
    service_id: i64,
    vmid: u32,
    report_target: ReportTarget,
    ports: Vec<WirePort>,
    #[serde(default)]
    cpu: Value,
    #[serde(default)]
    disk: Value,
}

#[derive(Deserialize)]
struct WirePort {
    name: String,
    initial_mbps: u32,
}

impl Inventory {
    /// A membership-only or other-URL file is ignored and left on disk.
    pub fn load(path: &Path, endpoint: &str, node_ip: &str) -> Self {
        fs::read(path)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Self>(&bytes).ok())
            .filter(|list| {
                list.schema_version == 2 && list.endpoint == endpoint && list.node_ip == node_ip
            })
            .unwrap_or_else(|| Self {
                schema_version: 2,
                endpoint: endpoint.into(),
                node_ip: node_ip.into(),
                sources: BTreeMap::new(),
            })
    }
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }
    pub fn usable(&self) -> bool {
        !self.sources.is_empty()
    }
    pub fn save(&self, path: &Path) -> Result<()> {
        let tmp = path.with_extension("tmp");
        fs::write(&tmp, serde_json::to_vec(self)?)?;
        fs::rename(tmp, path)?;
        Ok(())
    }
    /// Replaces each complete source. A bad record drops that source only.
    pub fn update(&mut self, value: &Value) -> Result<()> {
        if value["schema_version"].as_u64() != Some(2)
            || value["node_ip"].as_str() != Some(&self.node_ip)
        {
            bail!("snapshot version or node identity mismatch");
        }
        let mut count = 0;
        for name in ["domestic", "international"] {
            if let Some(src) = read_source(&value["sources"][name]) {
                self.sources.insert(name.into(), src);
                count += 1;
            }
        }
        if count == 0 {
            bail!("snapshot has no complete source")
        }
        Ok(())
    }
    /// Domestic replaces the whole VM when both sources list it.
    pub fn vms(&self) -> BTreeMap<u32, Allocation> {
        let mut result = self
            .sources
            .get("international")
            .cloned()
            .unwrap_or_default();
        if let Some(domestic) = self.sources.get("domestic") {
            result.extend(domestic.clone());
        }
        result
    }
}

fn read_source(value: &Value) -> Option<BTreeMap<u32, Allocation>> {
    let rows = value["services"].as_array()?;
    if value["complete"] != true || value["counts"]["services"].as_u64()? != rows.len() as u64 {
        return None;
    }
    let mut vms = BTreeMap::new();
    for row in rows {
        let service = WireService::deserialize(row).ok()?;
        vms.insert(service.vmid, allocation(service));
    }
    Some(vms)
}

fn allocation(service: WireService) -> Allocation {
    Allocation {
        service_id: service.service_id,
        report_target: service.report_target,
        ports: cards(&service.ports),
        cores: whole_cores(&service.cpu),
        disk: disk_plan(&service.disk),
    }
}

fn cards(ports: &[WirePort]) -> BTreeMap<String, u32> {
    let mut cards = BTreeMap::new();
    for port in ports.iter().filter(|port| port.initial_mbps > 0) {
        if port.name != "net0" && port.name != "net2" {
            continue;
        }
        cards.entry(port.name.clone()).or_insert(port.initial_mbps);
    }
    cards
}

fn whole_cores(cpu: &Value) -> Option<f64> {
    let cores = cpu.get("cores")?.as_f64()?;
    (cores.is_finite() && cores >= 1.0 && cores.fract() == 0.0).then_some(cores)
}

fn disk_plan(disk: &Value) -> Option<[f64; 4]> {
    let mut out = [0.0; 4];
    for (slot, name) in DISK_PLAN.iter().enumerate() {
        let rate = disk.get(*name)?.as_f64()?;
        if !(rate.is_finite() && rate > 0.0) {
            return None;
        }
        out[slot] = rate;
    }
    Some(out)
}

pub async fn read_json(response: reqwest::Response) -> Result<Value> {
    let mut response = response.error_for_status().map_err(|e| e.without_url())?;
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|e| e.without_url())? {
        if body.len() + chunk.len() > 8 * 1024 * 1024 {
            bail!("response exceeds 8 MiB")
        }
        body.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&body).context("invalid JSON response")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const FIXTURE: &str = r#"{
        "schema_version": 2,
        "node_ip": "192.0.2.1",
        "complete": true,
        "clusters": [78],
        "sources": {
            "domestic": {
                "status": "ok",
                "complete": true,
                "counts": {"services": 4},
                "services": [
                    {
                        "service_id": 1,
                        "vmid": 201,
                        "report_target": {"type": "domestic"},
                        "ports": [
                            {"name": "net0", "initial_mbps": 1000, "mac": null},
                            {"name": "net2", "initial_mbps": 500},
                            {"name": "net1", "initial_mbps": 9}
                        ],
                        "cpu": {"cores": 2, "sockets": 1},
                        "disk": {"iops_rd": 1.5, "iops_wr": 2, "mbps_rd": 3.5, "mbps_wr": 4, "burst": 1},
                        "note": "ignored"
                    },
                    {
                        "service_id": 4,
                        "vmid": 201,
                        "report_target": {"type": "domestic"},
                        "ports": [{"name": "net0", "initial_mbps": 1500}],
                        "cpu": {"cores": 2.0}
                    },
                    {
                        "service_id": 5,
                        "vmid": 203,
                        "report_target": {"type": "international", "cluster_id": 82},
                        "ports": [
                            {"name": "net0", "initial_mbps": 70},
                            {"name": "net0", "initial_mbps": 0},
                            {"name": "net2", "initial_mbps": 40}
                        ],
                        "cpu": {"cores": -1},
                        "disk": {"iops_rd": 0, "iops_wr": 1, "mbps_rd": 1, "mbps_wr": 1}
                    },
                    {
                        "service_id": -7,
                        "vmid": 204,
                        "report_target": {"type": "domestic"},
                        "ports": [],
                        "cpu": {"cores": "2"},
                        "disk": {"iops_rd": 9, "iops_wr": 9, "mbps_rd": 9, "mbps_wr": 1.25}
                    }
                ]
            },
            "international": {
                "complete": true,
                "counts": {"services": 2},
                "services": [
                    {
                        "service_id": 99,
                        "vmid": 201,
                        "report_target": {"type": "international", "cluster_id": -3},
                        "ports": [{"name": "net0", "initial_mbps": 1}],
                        "cpu": {"cores": 8},
                        "disk": {"iops_rd": 9, "iops_wr": 9, "mbps_rd": 9, "mbps_wr": 9}
                    },
                    {
                        "service_id": 7,
                        "vmid": 442,
                        "report_target": {"type": "domestic"},
                        "ports": [{"name": "net0", "initial_mbps": 1000}],
                        "cpu": {"cores": 1.5},
                        "disk": "surprise"
                    }
                ]
            }
        }
    }"#;

    fn list() -> Inventory {
        Inventory {
            node_ip: "192.0.2.1".into(),
            endpoint: "https://example.test/inventory".into(),
            ..Inventory::default()
        }
    }

    #[test]
    fn fixture_keeps_per_vm_resources_and_domestic_wins_the_whole_vm() {
        let mut list = list();
        let body: Value = serde_json::from_str(FIXTURE).unwrap();
        list.update(&body).unwrap();
        let vms = list.vms();
        let winner = &vms[&201];
        assert_eq!(winner.service_id, 4);
        assert_eq!(winner.report_target, ReportTarget::Domestic);
        assert_eq!(winner.ports.get("net0"), Some(&1500));
        assert!(!winner.ports.contains_key("net2"));
        assert_eq!(winner.cores, Some(2.0));
        assert_eq!(winner.disk, None);
        let stored = &list.sources["international"][&201];
        assert_eq!(
            stored.report_target,
            ReportTarget::International { cluster_id: -3 }
        );
        let mixed = &vms[&203];
        assert_eq!(
            mixed.report_target,
            ReportTarget::International { cluster_id: 82 }
        );
        assert_eq!(mixed.ports.get("net0"), Some(&70));
        assert_eq!(mixed.ports.get("net2"), Some(&40));
        assert_eq!((mixed.cores, mixed.disk), (None, None));
        let empty = &vms[&204];
        assert_eq!(empty.service_id, -7);
        assert!(empty.ports.is_empty());
        assert_eq!(empty.cores, None);
        assert_eq!(empty.disk, Some([9.0, 9.0, 9.0, 1.25]));
        let abroad = &vms[&442];
        assert_eq!(abroad.report_target, ReportTarget::Domestic);
        assert_eq!(abroad.ports.get("net0"), Some(&1000));
        assert_eq!((abroad.cores, abroad.disk), (None, None));
    }

    fn source(services: Value) -> Value {
        let n = services.as_array().unwrap().len();
        json!({"complete": true, "counts": {"services": n}, "services": services})
    }

    fn vm(vmid: u32, service_id: i64, mbps: u32) -> Value {
        json!({
            "service_id": service_id,
            "vmid": vmid,
            "report_target": {"type": "domestic"},
            "ports": [{"name": "net0", "initial_mbps": mbps}],
            "cpu": {"cores": 2},
            "disk": {"iops_rd": 10, "iops_wr": 10, "mbps_rd": 4, "mbps_wr": 4}
        })
    }

    #[test]
    fn a_bad_record_rejects_only_that_source_and_failure_keeps_the_previous_list() {
        let mut list = list();
        let mut body = json!({
            "schema_version": 2,
            "node_ip": "192.0.2.1",
            "sources": {
                "domestic": source(json!([vm(101, 1, 10)])),
                "international": source(json!([vm(202, 2, 20)]))
            }
        });
        list.update(&body).unwrap();
        body["sources"]["international"] = source(json!([
            vm(202, 2, 30),
            {
                "service_id": 8,
                "vmid": 300,
                "report_target": {"type": "international"},
                "ports": [{"name": "net0", "initial_mbps": 10.0}]
            }
        ]));
        body["sources"]["domestic"]["complete"] = false.into();
        assert!(list.update(&body).is_err());
        assert_eq!(list.vms()[&101].ports["net0"], 10);
        assert_eq!(list.vms()[&202].ports["net0"], 20);

        body["sources"]["domestic"] = source(json!([{
            "service_id": 3,
            "vmid": 8,
            "report_target": {"type": "domestic"},
            "ports": [{"name": "net0", "initial_mbps": 12}],
            "cpu": {"cores": 0},
            "disk": {"iops_rd": 1, "iops_wr": 1, "mbps_rd": 1}
        }]));
        body["sources"]["international"]["counts"]["services"] = json!(2.0);
        body["sources"]["international"]["services"] = json!([vm(202, 2, 30), vm(303, 3, 3)]);
        list.update(&body).unwrap();
        assert_eq!(list.vms()[&8].ports["net0"], 12);
        assert_eq!((list.vms()[&8].cores, list.vms()[&8].disk), (None, None));
        assert_eq!(list.vms()[&202].ports["net0"], 20);
        assert!(!list.vms().contains_key(&303));
        assert!(!list.vms().contains_key(&101));

        body["sources"]["domestic"] =
            json!({"complete": true, "counts": {"services": 0}, "services": []});
        body["sources"]["international"]["services"][0]["service_id"] = json!("7");
        list.update(&body).unwrap();
        assert!(!list.vms().contains_key(&8));
        assert_eq!(list.vms()[&202].service_id, 2);

        body["sources"]["international"] =
            json!({"complete": true, "counts": {"services": 0}, "services": []});
        list.update(&body).unwrap();
        assert!(list.vms().is_empty());
        assert!(list.usable());

        body["node_ip"] = json!("192.0.2.2");
        body["sources"]["domestic"] = source(json!([vm(1, 1, 1)]));
        assert!(list.update(&body).is_err());
        assert!(list.vms().is_empty());
        body["node_ip"] = json!("192.0.2.1");
        body["schema_version"] = json!(1);
        assert!(list.update(&body).is_err());
    }

    #[test]
    fn cache_requires_schema_url_and_node_and_ignores_membership() {
        let dir = std::env::temp_dir().join(format!(
            "qos-inventory-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("inventory.json");
        let endpoint = "https://example.test/inventory";
        let membership = serde_json::to_vec(&json!({
            "schema_version": 2,
            "endpoint": endpoint,
            "node_ip": "192.0.2.1",
            "sources": {"domestic": {"101": {"id": 9, "origin": "domestic"}}}
        }))
        .unwrap();
        fs::write(&path, &membership).unwrap();
        let ignored = Inventory::load(&path, endpoint, "192.0.2.1");
        assert!(!ignored.usable());
        assert!(ignored.vms().is_empty());
        assert_eq!(fs::read(&path).unwrap(), membership);

        let mut list = list();
        list.update(&json!({
            "schema_version": 2,
            "node_ip": "192.0.2.1",
            "sources": {"domestic": source(json!([{
                "service_id": 9,
                "vmid": 7,
                "report_target": {"type": "international", "cluster_id": 82},
                "ports": [{"name": "net0", "initial_mbps": 15}, {"name": "net2", "initial_mbps": 0}],
                "cpu": {"cores": 4294967296.0},
                "disk": {"iops_rd": 1.5, "iops_wr": 2.5, "mbps_rd": 3.5, "mbps_wr": 4.5}
            }]))}
        }))
        .unwrap();
        list.save(&path).unwrap();
        let raw: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(raw["schema_version"], 2);
        assert_eq!(
            raw["sources"]["domestic"]["7"]["disk"],
            json!([1.5, 2.5, 3.5, 4.5])
        );
        assert!(raw["sources"]["domestic"]["7"].get("id").is_none());
        let loaded = Inventory::load(&path, endpoint, "192.0.2.1");
        let vm = &loaded.vms()[&7];
        assert_eq!(vm.service_id, 9);
        assert_eq!(
            vm.report_target,
            ReportTarget::International { cluster_id: 82 }
        );
        assert_eq!(vm.ports.get("net0"), Some(&15));
        assert!(!vm.ports.contains_key("net2"));
        assert_eq!(vm.cores, Some(4294967296.0));
        assert_eq!(vm.disk, Some([1.5, 2.5, 3.5, 4.5]));
        let other = Inventory::load(&path, "https://example.test/other", "192.0.2.1");
        assert!(!other.usable());
        assert!(path.exists());
        let wrong_node = Inventory::load(&path, endpoint, "192.0.2.2");
        assert!(!wrong_node.usable());
        let _ = fs::remove_dir_all(&dir);
    }
}
