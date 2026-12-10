//! Read-only VM measurements for one sample.
//!
//! Network counters come from sysfs. `net0` and `net2` are read from
//! `tap{vmid}i0` and `tap{vmid}i2`; the tap name stays inside this module and
//! [`Usage::network`] is keyed by `net0` / `net2`. vCPU busy time comes from
//! the local QEMU pid file and `/proc` task stat, in clock ticks, without
//! running a helper. Disk totals come from the VM config's current drive
//! lines plus a QMP `query-blockstats` on the VM's Unix socket. The first
//! read, a missing source, a counter reset, or a change of identity produces
//! no rate.

use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::time::timeout;

const OP_TIMEOUT: Duration = Duration::from_millis(500);
/// Whole QMP conversation, including a stream of unrelated events.
const QMP_DEADLINE: Duration = Duration::from_millis(800);
const MAX_FRAME: usize = 1024 * 1024;
/// Linux reports `/proc` task times in USER_HZ, which is 100. No process is spawned.
const USER_HZ: u64 = 100;
const MIB: f64 = 1024.0 * 1024.0;

#[derive(Debug, Default, PartialEq)]
pub struct Usage {
    pub network: BTreeMap<String, f64>,
    pub cpu: Option<f64>,
    pub disk: Option<[f64; 4]>,
}

#[derive(Debug)]
struct NicBase {
    rx: u64,
    tx: u64,
    at: Instant,
}

#[derive(Debug)]
struct CpuBase {
    pid: u32,
    threads: BTreeMap<u32, u64>,
    at: Instant,
}

#[derive(Clone, Debug, PartialEq)]
struct DiskSnap {
    id: String,
    rd_ops: u64,
    wr_ops: u64,
    rd_bytes: u64,
    wr_bytes: u64,
}

#[derive(Debug)]
struct DiskBase {
    snap: DiskSnap,
    at: Instant,
}

pub struct Sampler {
    root: PathBuf,
    net: BTreeMap<u32, BTreeMap<String, NicBase>>,
    cpu: BTreeMap<u32, CpuBase>,
    disk: BTreeMap<u32, DiskBase>,
}

impl Sampler {
    pub fn new() -> Self {
        Self::from_root(PathBuf::from("/"))
    }

    fn from_root(root: PathBuf) -> Self {
        Self {
            root,
            net: BTreeMap::new(),
            cpu: BTreeMap::new(),
            disk: BTreeMap::new(),
        }
    }

    /// Drop network, CPU, and disk baselines for one VM.
    pub fn forget(&mut self, vmid: u32) {
        self.net.remove(&vmid);
        self.cpu.remove(&vmid);
        self.disk.remove(&vmid);
    }

    /// Sample `vmid`. `ports` selects cards (`net0`, `i0`, `0`, or the tap name);
    /// only indexes 0 and 2 are read, and the map keys are `net0` and `net2`.
    /// CPU and disk measurement can each be disabled independently of network sampling.
    pub async fn sample(
        &mut self,
        vmid: u32,
        ports: &[String],
        slow: bool,
        cpu: bool,
        disk: bool,
    ) -> Usage {
        let mut usage = Usage::default();
        if ports.is_empty() && !cpu && !disk {
            self.forget(vmid);
            return usage;
        }
        self.sample_network(vmid, ports, &mut usage.network).await;
        if !cpu {
            self.cpu.remove(&vmid);
        } else if slow {
            usage.cpu = self.sample_cpu(vmid).await;
        }
        if !disk {
            self.disk.remove(&vmid);
        } else if slow {
            usage.disk = self.sample_disk(vmid).await;
        }
        usage
    }

    async fn sample_network(
        &mut self,
        vmid: u32,
        ports: &[String],
        out: &mut BTreeMap<String, f64>,
    ) {
        let ports = selected_ports(vmid, ports);
        if ports.is_empty() {
            return;
        }
        let root = self.root.clone();
        let Some(observed) = blocking(move || read_nics(&root, &ports)).await else {
            return;
        };
        for (logical, rx, tx, at) in observed {
            if let Some(rate) = self.note_nic(vmid, &logical, rx, tx, at) {
                out.insert(logical, rate);
            }
        }
    }

    async fn sample_cpu(&mut self, vmid: u32) -> Option<f64> {
        let root = self.root.clone();
        let observed = blocking(move || read_cpu(&root, vmid)).await??;
        self.note_cpu(vmid, observed.pid, &observed.threads, observed.at, USER_HZ)
    }

    async fn sample_disk(&mut self, vmid: u32) -> Option<[f64; 4]> {
        let snap = query_disk(&self.root, vmid).await?;
        self.note_disk(vmid, snap, Instant::now())
    }

    fn note_nic(&mut self, vmid: u32, name: &str, rx: u64, tx: u64, at: Instant) -> Option<f64> {
        let vm = self.net.entry(vmid).or_default();
        let prev = vm.get(name).map(|base| (base.rx, base.tx, base.at));
        if let Some((prev_rx, prev_tx, prev_at)) = prev {
            let dt = at.saturating_duration_since(prev_at).as_secs_f64();
            if !(dt > 0.0) {
                return None;
            }
            if let Some(rate) = mbps(prev_rx, prev_tx, rx, tx, dt) {
                vm.insert(name.to_string(), NicBase { rx, tx, at });
                return Some(rate);
            }
            vm.insert(name.to_string(), NicBase { rx, tx, at });
            return None;
        }
        vm.insert(name.to_string(), NicBase { rx, tx, at });
        None
    }

    fn note_cpu(
        &mut self,
        vmid: u32,
        pid: u32,
        threads: &BTreeMap<u32, u64>,
        at: Instant,
        hz: u64,
    ) -> Option<f64> {
        let fresh = CpuBase {
            pid,
            threads: threads.clone(),
            at,
        };
        let Some(prev) = self.cpu.remove(&vmid) else {
            self.cpu.insert(vmid, fresh);
            return None;
        };
        let same = prev.pid == pid
            && prev.threads.len() == threads.len()
            && prev.threads.keys().eq(threads.keys());
        let dt = at.saturating_duration_since(prev.at).as_secs_f64();
        if !same {
            self.cpu.insert(vmid, fresh);
            return None;
        }
        if !(dt > 0.0) || hz == 0 {
            self.cpu.insert(vmid, prev);
            return None;
        }
        let mut delta = 0u64;
        for (tid, prev_busy) in &prev.threads {
            let now_busy = threads.get(tid).copied().unwrap_or(0);
            if now_busy < *prev_busy {
                self.cpu.insert(vmid, fresh);
                return None;
            }
            delta = delta.saturating_add(now_busy - *prev_busy);
        }
        self.cpu.insert(vmid, fresh);
        cores(delta, hz, dt)
    }

    fn note_disk(&mut self, vmid: u32, snap: DiskSnap, at: Instant) -> Option<[f64; 4]> {
        let Some(prev) = self.disk.remove(&vmid) else {
            self.disk.insert(vmid, DiskBase { snap, at });
            return None;
        };
        let dt = at.saturating_duration_since(prev.at).as_secs_f64();
        if !(dt > 0.0) {
            self.disk.insert(vmid, prev);
            return None;
        }
        if let Some(rates) = disk_rates(&prev.snap, &snap, dt) {
            self.disk.insert(vmid, DiskBase { snap, at });
            return Some(rates);
        }
        self.disk.insert(vmid, DiskBase { snap, at });
        None
    }
}

/// Logical `net0` / `net2` paired with the sysfs tap used to read them.
fn selected_ports(vmid: u32, ports: &[String]) -> Vec<(String, String)> {
    let mut names = BTreeMap::new();
    for port in ports {
        if let Some(index) = port_index(vmid, port.trim()) {
            names.insert(format!("net{index}"), format!("tap{vmid}i{index}"));
        }
    }
    names.into_iter().collect()
}

fn port_index(vmid: u32, port: &str) -> Option<u8> {
    if port.is_empty() {
        return None;
    }
    if port == format!("tap{vmid}i0") {
        return Some(0);
    }
    if port == format!("tap{vmid}i2") {
        return Some(2);
    }
    let index = port
        .strip_prefix("net")
        .or_else(|| port.strip_prefix('i'))
        .unwrap_or(port);
    match index {
        "0" => Some(0),
        "2" => Some(2),
        _ => None,
    }
}

fn read_nics(root: &Path, ports: &[(String, String)]) -> Vec<(String, u64, u64, Instant)> {
    let mut out = Vec::new();
    for (logical, tap) in ports {
        let dir = root.join("sys/class/net").join(tap).join("statistics");
        let Some(rx) = read_counter(&dir.join("rx_bytes")) else {
            continue;
        };
        let Some(tx) = read_counter(&dir.join("tx_bytes")) else {
            continue;
        };
        out.push((logical.clone(), rx, tx, Instant::now()));
    }
    out
}

fn read_counter(path: &Path) -> Option<u64> {
    let text = fs::read_to_string(path).ok()?;
    let text = text.trim();
    if text.is_empty() {
        return None;
    }
    text.parse().ok()
}

struct CpuObs {
    pid: u32,
    threads: BTreeMap<u32, u64>,
    at: Instant,
}

fn read_cpu(root: &Path, vmid: u32) -> Option<CpuObs> {
    let pid = read_qemu_pid(root, vmid)?;
    let task_dir = root.join(format!("proc/{pid}/task"));
    let mut threads = BTreeMap::new();
    for ent in fs::read_dir(&task_dir).ok()? {
        let ent = ent.ok()?;
        let tid: u32 = ent.file_name().to_str()?.parse().ok()?;
        let comm = fs::read_to_string(ent.path().join("comm")).ok()?;
        if !is_vcpu_comm(&comm) {
            continue;
        }
        let stat = fs::read_to_string(ent.path().join("stat")).ok()?;
        let busy = parse_task_stat(&stat)?;
        threads.insert(tid, busy);
    }
    if threads.is_empty() {
        return None;
    }
    Some(CpuObs {
        pid,
        threads,
        at: Instant::now(),
    })
}

fn read_qemu_pid(root: &Path, vmid: u32) -> Option<u32> {
    for rel in [
        format!("var/run/qemu-server/{vmid}.pid"),
        format!("run/qemu-server/{vmid}.pid"),
    ] {
        if let Some(pid) = fs::read_to_string(root.join(&rel))
            .ok()
            .and_then(|text| parse_pid(&text))
        {
            return Some(pid);
        }
    }
    None
}

fn parse_pid(text: &str) -> Option<u32> {
    let pid = text.trim().parse::<u32>().ok()?;
    if pid == 0 {
        None
    } else {
        Some(pid)
    }
}

fn is_vcpu_comm(comm: &str) -> bool {
    let comm = comm.trim();
    if let Some(rest) = comm.strip_prefix("CPU ") {
        let Some((num, kind)) = rest.split_once('/') else {
            return false;
        };
        return kind == "KVM" && !num.is_empty() && num.bytes().all(|b| b.is_ascii_digit());
    }
    let Some(num) = comm.strip_prefix("vcpu") else {
        return false;
    };
    !num.is_empty() && num.bytes().all(|b| b.is_ascii_digit())
}

/// `utime + stime` from `/proc/<pid>/task/<tid>/stat`. `comm` may contain spaces.
fn parse_task_stat(text: &str) -> Option<u64> {
    let end = text.rfind(')')?;
    let mut fields = text[end + 1..].split_whitespace();
    let _state = fields.next()?;
    for _ in 0..10 {
        fields.next()?;
    }
    let utime: u64 = fields.next()?.parse().ok()?;
    let stime: u64 = fields.next()?.parse().ok()?;
    Some(utime.saturating_add(stime))
}

fn mbps(prev_rx: u64, prev_tx: u64, rx: u64, tx: u64, dt: f64) -> Option<f64> {
    if !(dt > 0.0) || !dt.is_finite() || rx < prev_rx || tx < prev_tx {
        return None;
    }
    let bytes = (rx - prev_rx).max(tx - prev_tx);
    let rate = (bytes as f64) * 8.0 / dt / 1_000_000.0;
    if rate.is_finite() {
        Some(rate)
    } else {
        None
    }
}

fn cores(delta_ticks: u64, hz: u64, dt: f64) -> Option<f64> {
    if hz == 0 || !(dt > 0.0) || !dt.is_finite() {
        return None;
    }
    let used = delta_ticks as f64 / hz as f64 / dt;
    if used.is_finite() {
        Some(used)
    } else {
        None
    }
}

fn disk_rates(prev: &DiskSnap, next: &DiskSnap, dt: f64) -> Option<[f64; 4]> {
    if prev.id != next.id || !(dt > 0.0) || !dt.is_finite() {
        return None;
    }
    if next.rd_ops < prev.rd_ops
        || next.wr_ops < prev.wr_ops
        || next.rd_bytes < prev.rd_bytes
        || next.wr_bytes < prev.wr_bytes
    {
        return None;
    }
    let rates = [
        (next.rd_ops - prev.rd_ops) as f64 / dt,
        (next.wr_ops - prev.wr_ops) as f64 / dt,
        (next.rd_bytes - prev.rd_bytes) as f64 / dt / MIB,
        (next.wr_bytes - prev.wr_bytes) as f64 / dt / MIB,
    ];
    if rates.iter().all(|rate| rate.is_finite()) {
        Some(rates)
    } else {
        None
    }
}

async fn query_disk(root: &Path, vmid: u32) -> Option<DiskSnap> {
    let allowed = read_data_drives(root, vmid)?;
    let deadline = Instant::now() + QMP_DEADLINE;
    let returned = match timeout(QMP_DEADLINE, qmp_blockstats(root, vmid, deadline)).await {
        Ok(value) => value?,
        Err(_) => return None,
    };
    parse_blockstats(&returned, &allowed)
}

async fn qmp_blockstats(root: &Path, vmid: u32, deadline: Instant) -> Option<Value> {
    let mut stream = connect_qmp(root, vmid, deadline).await?;
    let mut buf = Vec::new();
    read_greeting(&mut stream, &mut buf, deadline).await?;
    send_execute(&mut stream, "qmp_capabilities", "cap", deadline).await?;
    read_reply(&mut stream, &mut buf, "cap", deadline).await?;
    send_execute(&mut stream, "query-blockstats", "disks", deadline).await?;
    let reply = read_reply(&mut stream, &mut buf, "disks", deadline).await?;
    reply.get("return").cloned()
}

async fn connect_qmp(root: &Path, vmid: u32, deadline: Instant) -> Option<UnixStream> {
    for rel in [
        format!("var/run/qemu-server/{vmid}.qmp"),
        format!("run/qemu-server/{vmid}.qmp"),
    ] {
        let Some(wait) = budget(deadline) else {
            return None;
        };
        if let Ok(Ok(stream)) = timeout(wait, UnixStream::connect(root.join(rel))).await {
            return Some(stream);
        }
    }
    None
}

async fn send_execute(
    stream: &mut UnixStream,
    execute: &str,
    id: &str,
    deadline: Instant,
) -> Option<()> {
    let wait = budget(deadline)?;
    let mut line =
        serde_json::to_string(&serde_json::json!({"execute": execute, "id": id})).ok()?;
    line.push('\n');
    timeout(wait, stream.write_all(line.as_bytes()))
        .await
        .ok()?
        .ok()?;
    Some(())
}

async fn read_greeting(
    stream: &mut UnixStream,
    buf: &mut Vec<u8>,
    deadline: Instant,
) -> Option<()> {
    while Instant::now() < deadline {
        let msg = read_value(stream, buf, deadline).await?;
        if msg.get("QMP").is_some() {
            return Some(());
        }
    }
    None
}

async fn read_reply(
    stream: &mut UnixStream,
    buf: &mut Vec<u8>,
    id: &str,
    deadline: Instant,
) -> Option<Value> {
    while Instant::now() < deadline {
        let msg = read_value(stream, buf, deadline).await?;
        if !id_matches(&msg, id) {
            continue;
        }
        if msg.get("error").is_some() {
            return None;
        }
        if msg.get("return").is_some() {
            return Some(msg);
        }
    }
    None
}

fn budget(deadline: Instant) -> Option<Duration> {
    let left = deadline.checked_duration_since(Instant::now())?;
    if left.is_zero() {
        None
    } else {
        Some(left.min(OP_TIMEOUT))
    }
}

fn id_matches(msg: &Value, id: &str) -> bool {
    match msg.get("id") {
        Some(value) => value.as_str() == Some(id),
        None => true,
    }
}

async fn read_value(
    stream: &mut UnixStream,
    buf: &mut Vec<u8>,
    deadline: Instant,
) -> Option<Value> {
    loop {
        match take_value(buf) {
            Take::Value(value) => return Some(value),
            Take::Bad => return None,
            Take::NeedMore => {}
        }
        if buf.len() >= MAX_FRAME {
            return None;
        }
        let wait = budget(deadline)?;
        let mut tmp = [0u8; 8192];
        let n = match timeout(wait, stream.read(&mut tmp)).await {
            Ok(Ok(n)) if n > 0 => n,
            _ => return None,
        };
        let room = MAX_FRAME - buf.len();
        buf.extend_from_slice(&tmp[..n.min(room)]);
    }
}

enum Take {
    Value(Value),
    NeedMore,
    Bad,
}

fn take_value(buf: &mut Vec<u8>) -> Take {
    if buf.is_empty() {
        return Take::NeedMore;
    }
    let parsed = {
        let mut stream = serde_json::Deserializer::from_slice(buf).into_iter::<Value>();
        match stream.next() {
            Some(Ok(value)) => Some((stream.byte_offset(), value)),
            Some(Err(err)) if err.is_eof() => return Take::NeedMore,
            Some(Err(_)) => return Take::Bad,
            None => return Take::NeedMore,
        }
    };
    match parsed {
        Some((n, value)) => {
            buf.drain(..n);
            Take::Value(value)
        }
        None => Take::NeedMore,
    }
}

fn read_data_drives(root: &Path, vmid: u32) -> Option<BTreeSet<String>> {
    let text = fs::read_to_string(root.join(format!("etc/pve/qemu-server/{vmid}.conf"))).ok()?;
    data_drives(&text)
}

/// Drive keys from the live config, stopping at `[PENDING]` or any snapshot section.
fn data_drives(conf: &str) -> Option<BTreeSet<String>> {
    let mut drives = BTreeSet::new();
    for line in conf.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') {
            break;
        }
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let key = key.trim();
        if !is_drive_key(key) {
            continue;
        }
        if is_attached_disk(value) {
            drives.insert(key.to_string());
        } else {
            drives.remove(key);
        }
    }
    if drives.is_empty() {
        None
    } else {
        Some(drives)
    }
}

fn is_drive_key(key: &str) -> bool {
    for bus in ["scsi", "ide", "sata", "virtio"] {
        if let Some(rest) = key.strip_prefix(bus) {
            return !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit());
        }
    }
    false
}

fn is_attached_disk(value: &str) -> bool {
    let lower = value.trim().to_ascii_lowercase();
    let mut parts = lower.split(',');
    let volume = parts.next().unwrap_or("").trim();
    if volume.is_empty() || volume == "none" || volume == "media=cdrom" {
        return false;
    }
    if volume.contains("cloudinit") || volume.contains("cloud-init") {
        return false;
    }
    for opt in parts {
        let opt = opt.trim();
        if opt == "media=cdrom" || opt.starts_with("media=cdrom") {
            return false;
        }
    }
    true
}

/// Sum QMP devices named exactly `drive-{key}` for keys still attached in the config.
/// A config disk with no matching device, or a device missing counters, is unknown.
fn parse_blockstats(returned: &Value, allowed: &BTreeSet<String>) -> Option<DiskSnap> {
    let entries = returned.as_array()?;
    let mut found: BTreeMap<String, [u64; 4]> = BTreeMap::new();
    for entry in entries {
        let Some(device) = entry.get("device").and_then(Value::as_str) else {
            continue;
        };
        let Some(key) = device.strip_prefix("drive-") else {
            continue;
        };
        if !allowed.contains(key) {
            continue;
        }
        if found.contains_key(key) {
            return None;
        }
        let Some(stats) = entry.get("stats") else {
            return None;
        };
        found.insert(
            key.to_string(),
            [
                field_u64(stats, "rd_operations")?,
                field_u64(stats, "wr_operations")?,
                field_u64(stats, "rd_bytes")?,
                field_u64(stats, "wr_bytes")?,
            ],
        );
    }
    if found.len() != allowed.len() {
        return None;
    }
    let mut snap = DiskSnap {
        id: String::new(),
        rd_ops: 0,
        wr_ops: 0,
        rd_bytes: 0,
        wr_bytes: 0,
    };
    for (i, (key, counters)) in found.iter().enumerate() {
        if i > 0 {
            snap.id.push('\n');
        }
        snap.id.push_str("drive-");
        snap.id.push_str(key);
        snap.rd_ops = snap.rd_ops.saturating_add(counters[0]);
        snap.wr_ops = snap.wr_ops.saturating_add(counters[1]);
        snap.rd_bytes = snap.rd_bytes.saturating_add(counters[2]);
        snap.wr_bytes = snap.wr_bytes.saturating_add(counters[3]);
    }
    Some(snap)
}

fn field_u64(stats: &Value, key: &str) -> Option<u64> {
    stats.get(key).and_then(Value::as_u64)
}

async fn blocking<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> Option<T> {
    let task = tokio::task::spawn_blocking(work);
    match timeout(OP_TIMEOUT, task).await {
        Ok(Ok(value)) => Some(value),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::process;
    use std::time::SystemTime;

    fn at(secs: u64) -> Instant {
        Instant::now() + Duration::from_secs(secs)
    }

    #[test]
    fn new_sampler_has_no_baselines() {
        let sampler = Sampler::new();
        assert!(sampler.net.is_empty());
        assert!(sampler.cpu.is_empty());
        assert!(sampler.disk.is_empty());
    }

    #[test]
    fn ports_only_select_this_vm_i0_and_i2() {
        let ports = vec![
            "net0".into(),
            "net1".into(),
            "net2".into(),
            "i0".into(),
            "2".into(),
            "tap4i0".into(),
            "tap9i0".into(),
            "../etc/passwd".into(),
            "tap4i1".into(),
            "".into(),
        ];
        assert_eq!(
            selected_ports(4, &ports),
            vec![
                ("net0".to_string(), "tap4i0".to_string()),
                ("net2".to_string(), "tap4i2".to_string()),
            ]
        );
    }

    #[test]
    fn network_rates_are_decimal_max_and_per_card() {
        assert_eq!(mbps(0, 0, 1_000_000, 100, 1.0), Some(8.0));
        assert_eq!(mbps(0, 0, 100, 1_000_000, 2.0), Some(4.0));
        assert_eq!(mbps(50, 10, 40, 10, 1.0), None);
        assert_eq!(mbps(0, 0, 0, 0, 0.0), None);

        let mut sampler = Sampler::from_root(PathBuf::from("/"));
        let t0 = Instant::now();
        let t1 = t0 + Duration::from_secs(1);
        assert!(sampler.note_nic(1, "tap1i0", 0, 0, t0).is_none());
        assert!(sampler.note_nic(1, "tap1i2", 80, 80, t0).is_none());
        assert!(sampler.note_nic(2, "tap2i0", 0, 0, t0).is_none());
        let card0 = sampler.note_nic(1, "tap1i0", 1_000_000, 10, t1).unwrap();
        let card2 = sampler.note_nic(1, "tap1i2", 80, 80, t1).unwrap();
        assert!((card0 - 8.0).abs() < 1e-9);
        assert!((card2 - 0.0).abs() < 1e-9);
        assert!(sampler
            .note_nic(1, "tap1i0", 10, 10, t1 + Duration::from_secs(1))
            .is_none());
        let again = sampler
            .note_nic(1, "tap1i0", 10 + 125_000, 10, t1 + Duration::from_secs(2))
            .unwrap();
        assert!((again - 1.0).abs() < 1e-9);
        assert!(sampler.note_nic(2, "tap2i0", 2_000_000, 0, t1).is_some());
    }

    #[test]
    fn cpu_cores_follow_vcpu_ticks_and_identity() {
        assert_eq!(cores(200, 100, 2.0), Some(1.0));
        assert_eq!(cores(1, 0, 1.0), None);
        let stat = "42 (CPU 0/KVM) R 10 10 10 0 -1 0 1 2 3 4 1000 2000 0 0\n";
        assert_eq!(parse_task_stat(stat), Some(3000));
        assert_eq!(parse_task_stat("42 (CPU 0/KVM) R 1\n"), None);
        assert!(is_vcpu_comm("CPU 12/KVM\n"));
        assert!(is_vcpu_comm("vcpu3"));
        assert!(!is_vcpu_comm("qemu-system-x86\n"));
        assert!(!is_vcpu_comm("CPU /KVM"));
        assert_eq!(parse_pid(" 91\n"), Some(91));
        assert_eq!(parse_pid("0\n"), None);

        let mut sampler = Sampler::from_root(PathBuf::from("/"));
        let t0 = Instant::now();
        let mut threads = BTreeMap::from([(5, 100u64), (7, 40u64)]);
        assert!(sampler.note_cpu(8, 91, &threads, t0, 100).is_none());
        threads.insert(5, 300);
        threads.insert(7, 140);
        let used = sampler
            .note_cpu(8, 91, &threads, t0 + Duration::from_secs(2), 100)
            .unwrap();
        assert!((used - 1.5).abs() < 1e-9);

        let mut hotplug = threads.clone();
        hotplug.insert(9, 1);
        assert!(sampler
            .note_cpu(8, 91, &hotplug, t0 + Duration::from_secs(3), 100)
            .is_none());
        hotplug.insert(9, 51);
        let used = sampler
            .note_cpu(8, 91, &hotplug, t0 + Duration::from_secs(4), 100)
            .unwrap();
        assert!((used - 0.5).abs() < 1e-9);

        hotplug.insert(9, 10);
        assert!(sampler
            .note_cpu(8, 91, &hotplug, t0 + Duration::from_secs(5), 100)
            .is_none());
        assert!(sampler
            .note_cpu(8, 92, &hotplug, t0 + Duration::from_secs(6), 100)
            .is_none());
    }

    #[test]
    fn disk_rates_and_blockstats_ignore_non_disks() {
        let prev = DiskSnap {
            id: "drive-scsi0".into(),
            rd_ops: 10,
            wr_ops: 4,
            rd_bytes: 100,
            wr_bytes: 50,
        };
        let mut next = prev.clone();
        next.rd_ops = 110;
        next.wr_ops = 54;
        next.rd_bytes = 100 + 2 * 1024 * 1024;
        next.wr_bytes = 50 + 1024 * 1024;
        assert_eq!(disk_rates(&prev, &next, 2.0), Some([50.0, 25.0, 1.0, 0.5]));
        next.rd_ops = 1;
        assert_eq!(disk_rates(&prev, &next, 2.0), None);
        next = prev.clone();
        next.id = "drive-scsi1".into();
        assert_eq!(disk_rates(&prev, &next, 2.0), None);

        let conf = "\
boot: order=scsi0
scsi0: local-lvm:vm-7-disk-0,size=32G
scsi1: local:iso/debian.iso,media=cdrom
ide2: local-lvm:vm-7-disk-1,size=8G
ide0: none,media=cdrom
scsi2: local-lvm:vm-7-cloudinit,media=cdrom
unused0: local-lvm:vm-7-disk-3
net0: virtio=AA:BB:CC:DD:EE:FF,bridge=vmbr0

[PENDING]
scsi3: local-lvm:vm-7-disk-9,size=1G

[snapshot-before]
ide1: local-lvm:vm-7-disk-8,size=1G
";
        let allowed = data_drives(conf).unwrap();
        assert_eq!(
            allowed,
            BTreeSet::from(["ide2".to_string(), "scsi0".to_string()])
        );
        let body = json!([
            {"device":"drive-scsi0","stats":{"rd_bytes":1048576,"wr_bytes":2097152,"rd_operations":10,"wr_operations":4},
             "parent":{"stats":{"rd_bytes":999,"wr_bytes":999,"rd_operations":100,"wr_operations":100}}},
            {"device":"drive-scsi1","stats":{"rd_bytes":9,"wr_bytes":9,"rd_operations":90,"wr_operations":90}},
            {"device":"drive-ide2","stats":{"rd_bytes":1024,"wr_bytes":0,"rd_operations":2,"wr_operations":1}},
            {"device":"drive-scsi3","stats":{"rd_bytes":1,"wr_bytes":1,"rd_operations":50,"wr_operations":50}},
            {"device":"drive-ide0","stats":{"rd_bytes":1,"wr_bytes":1,"rd_operations":1,"wr_operations":1}}
        ]);
        let snap = parse_blockstats(&body, &allowed).unwrap();
        assert_eq!(snap.id, "drive-ide2\ndrive-scsi0");
        assert_eq!(snap.rd_ops, 12);
        assert_eq!(snap.wr_ops, 5);
        assert_eq!(snap.rd_bytes, 1048576 + 1024);
        assert_eq!(snap.wr_bytes, 2097152);
        let mut missing_ide2 = body.as_array().unwrap().clone();
        missing_ide2.retain(|entry| entry["device"] != "drive-ide2");
        assert!(parse_blockstats(&Value::Array(missing_ide2), &allowed).is_none());
        assert!(parse_blockstats(&json!([]), &allowed).is_none());
        assert!(parse_blockstats(
            &json!([{"device":"drive-scsi0","stats":{"rd_bytes":1}}, {"device":"drive-ide2","stats":{"rd_bytes":1,"wr_bytes":1,"rd_operations":1,"wr_operations":1}}]),
            &allowed
        )
        .is_none());
        assert!(data_drives("[PENDING]\nscsi0: local-lvm:vm-1-disk-0,size=1G\n").is_none());
    }

    #[test]
    fn forget_drops_one_vm_without_touching_another() {
        let mut sampler = Sampler::from_root(PathBuf::from("/"));
        let t0 = Instant::now();
        let t1 = t0 + Duration::from_secs(1);
        assert!(sampler.note_nic(1, "tap1i0", 0, 0, t0).is_none());
        assert!(sampler.note_nic(2, "tap2i0", 0, 0, t0).is_none());
        let threads = BTreeMap::from([(1, 0u64)]);
        assert!(sampler.note_cpu(1, 10, &threads, t0, 100).is_none());
        assert!(sampler.note_cpu(2, 11, &threads, t0, 100).is_none());
        let disk = DiskSnap {
            id: "drive-scsi0".into(),
            rd_ops: 1,
            wr_ops: 1,
            rd_bytes: 1,
            wr_bytes: 1,
        };
        assert!(sampler.note_disk(1, disk.clone(), t0).is_none());
        assert!(sampler.note_disk(2, disk.clone(), t0).is_none());

        sampler.forget(1);
        assert!(sampler.note_nic(1, "tap1i0", 1_000_000, 0, t1).is_none());
        assert!(sampler.note_cpu(1, 10, &threads, t1, 100).is_none());
        assert!(sampler.note_disk(1, disk.clone(), t1).is_none());

        assert!((sampler.note_nic(2, "tap2i0", 1_000_000, 0, t1).unwrap() - 8.0).abs() < 1e-9);
        let mut later = threads.clone();
        later.insert(1, 100);
        assert!((sampler.note_cpu(2, 11, &later, t1, 100).unwrap() - 1.0).abs() < 1e-9);
        let mut disk_later = disk;
        disk_later.rd_ops = 3;
        let rates = sampler.note_disk(2, disk_later, t1).unwrap();
        assert!((rates[0] - 2.0).abs() < 1e-9);
    }

    #[test]
    fn qmp_frames_split_and_ignore_a_partial_value() {
        let mut buf = br#"{"QMP":{"version":1}}{"event":"STOP"}"#.to_vec();
        match take_value(&mut buf) {
            Take::Value(value) => assert!(value.get("QMP").is_some()),
            other => panic!(
                "expected a value, got a non-value ({})",
                matches!(other, Take::NeedMore)
            ),
        }
        match take_value(&mut buf) {
            Take::Value(value) => assert_eq!(value["event"], "STOP"),
            _ => panic!("expected the event frame"),
        }
        assert!(matches!(take_value(&mut buf), Take::NeedMore));
        buf.extend_from_slice(br#"{"return":{},"id":"cap"}"#);
        match take_value(&mut buf) {
            Take::Value(value) => assert!(value.get("return").is_some()),
            _ => panic!("expected the reply"),
        }
    }

    fn scratch(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let path =
            std::env::temp_dir().join(format!("native-qos-{label}-{}-{nanos}", process::id()));
        fs::create_dir_all(&path).unwrap();
        path
    }

    struct Scratch(PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn write(path: &Path, text: &str) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, text).unwrap();
    }

    #[test]
    fn proc_fixture_counts_only_vcpu_threads() {
        let dir = Scratch(scratch("cpu"));
        let vmid = 15u32;
        write(&dir.0.join("var/run/qemu-server/15.pid"), "77\n");
        write(&dir.0.join("proc/77/task/5/comm"), "CPU 0/KVM\n");
        write(
            &dir.0.join("proc/77/task/5/stat"),
            "5 (CPU 0/KVM) R 1 1 1 0 -1 0 0 0 0 0 10 15 0 0\n",
        );
        write(&dir.0.join("proc/77/task/6/comm"), "qemu-system-x86\n");
        write(
            &dir.0.join("proc/77/task/6/stat"),
            "6 (qemu-system-x86) S 1 1 1 0 -1 0 0 0 0 0 999 999 0 0\n",
        );
        write(&dir.0.join("proc/77/task/8/comm"), "CPU 1/KVM\n");
        write(
            &dir.0.join("proc/77/task/8/stat"),
            "8 (CPU 1/KVM) R 1 1 1 0 -1 0 0 0 0 0 3 2 0 0\n",
        );
        let obs = read_cpu(&dir.0, vmid).unwrap();
        assert_eq!(obs.pid, 77);
        assert_eq!(obs.threads.get(&5), Some(&25));
        assert_eq!(obs.threads.get(&8), Some(&5));
        assert!(!obs.threads.contains_key(&6));
        assert!(read_cpu(&dir.0, 16).is_none());
    }

    #[tokio::test]
    async fn sample_uses_fixtures_and_keeps_network_if_disk_is_odd() {
        let dir = Scratch(scratch("sample"));
        let vmid = 7u32;
        write(
            &dir.0.join("sys/class/net/tap7i0/statistics/rx_bytes"),
            "1000\n",
        );
        write(
            &dir.0.join("sys/class/net/tap7i0/statistics/tx_bytes"),
            "1000\n",
        );
        write(
            &dir.0.join("sys/class/net/tap7i2/statistics/rx_bytes"),
            "50\n",
        );
        write(
            &dir.0.join("sys/class/net/tap7i2/statistics/tx_bytes"),
            "50\n",
        );
        write(
            &dir.0.join("sys/class/net/tap7i1/statistics/rx_bytes"),
            "999999\n",
        );
        write(
            &dir.0.join("sys/class/net/tap7i1/statistics/tx_bytes"),
            "999999\n",
        );
        write(
            &dir.0.join("etc/pve/qemu-server/7.conf"),
            "scsi0: local-lvm:vm-7-disk-0,size=32G\n\
scsi1: local:iso/debian.iso,media=cdrom\n\
ide2: local-lvm:vm-7-disk-1,size=8G\n\
ide0: none,media=cdrom\n\
scsi2: local-lvm:vm-7-cloudinit,media=cdrom\n\
\n\
[PENDING]\n\
scsi3: local-lvm:vm-7-disk-9,size=1G\n",
        );
        write(&dir.0.join("run/qemu-server/7.pid"), "41\n");
        write(&dir.0.join("proc/41/task/3/comm"), "CPU 0/KVM\n");
        write(
            &dir.0.join("proc/41/task/3/stat"),
            "3 (CPU 0/KVM) R 1 1 1 0 -1 0 0 0 0 0 4 6 0 0\n",
        );

        let socket = dir.0.join("var/run/qemu-server/7.qmp");
        fs::create_dir_all(socket.parent().unwrap()).unwrap();
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let server = tokio::spawn(async move {
            let mut calls = 0u32;
            loop {
                let Ok(accepted) = listener.accept().await else {
                    break;
                };
                calls += 1;
                if serve_qmp(accepted.0, calls).await.is_err() {
                    break;
                }
            }
        });

        let ports = vec!["net0".into(), "net1".into(), "net2".into()];
        let mut sampler = Sampler::from_root(dir.0.clone());
        let first = sampler.sample(vmid, &ports, true, true, true).await;
        assert!(first.network.is_empty());
        assert_eq!(first.cpu, None);
        assert_eq!(first.disk, None);

        tokio::time::sleep(Duration::from_millis(80)).await;
        write(
            &dir.0.join("sys/class/net/tap7i0/statistics/rx_bytes"),
            "1001000\n",
        );
        let second = sampler.sample(vmid, &ports, true, true, true).await;
        let net0 = second.network.get("net0").copied().expect("net0");
        assert!(
            (1.0..2_000.0).contains(&net0),
            "net0 delta should be a measured nonzero Mbps, got {net0}"
        );
        assert_eq!(second.network.get("net2").copied(), Some(0.0));
        assert!(!second.network.contains_key("tap7i0"));
        assert!(!second.network.contains_key("tap7i2"));
        assert!(!second.network.contains_key("tap7i1"));
        assert!(!second.network.contains_key("net1"));
        assert_eq!(second.cpu, Some(0.0));
        let disk = second.disk.expect("disk");
        assert!(
            (20.0..10_000.0).contains(&disk[0]),
            "ide2 read iops counted, scsi cdrom excluded, got {}",
            disk[0]
        );
        assert_eq!(disk[1], 0.0);
        assert!(
            (0.2..100.0).contains(&disk[2]),
            "ide2 read MiB/s counted, got {}",
            disk[2]
        );
        assert_eq!(disk[3], 0.0);

        let started = Instant::now();
        let mut empty = Sampler::from_root(dir.0.join("missing"));
        let none = empty.sample(99, &ports, true, true, true).await;
        assert!(none.network.is_empty());
        assert_eq!(none.cpu, None);
        assert_eq!(none.disk, None);
        assert!(started.elapsed() < Duration::from_secs(2));

        server.abort();
    }

    async fn serve_qmp(mut sock: UnixStream, call: u32) -> std::io::Result<()> {
        write_msg(
            &mut sock,
            &json!({"QMP":{"version":{"qemu":{"major":8,"minor":2,"micro":0},"package":""},"capabilities":[]}}),
        )
        .await?;
        if !read_until(&mut sock, "qmp_capabilities").await {
            return Ok(());
        }
        write_msg(
            &mut sock,
            &json!({"timestamp":{"seconds":1,"microseconds":0},"event":"STOP"}),
        )
        .await?;
        write_msg(&mut sock, &json!({"return":{},"id":"cap"})).await?;
        if !read_until(&mut sock, "query-blockstats").await {
            return Ok(());
        }
        let cd_ops = if call == 1 { 0 } else { 1_000_000 };
        let cd_bytes = if call == 1 { 0 } else { 100 * 1024 * 1024 };
        let ide_ops = if call == 1 { 5 } else { 105 };
        let ide_bytes = if call == 1 { 0 } else { 1024 * 1024 };
        let parent_ops = if call == 1 { 0 } else { 500_000 };
        let pending_ops = if call == 1 { 0 } else { 80_000 };
        write_msg(
            &mut sock,
            &json!({
                "return": [
                    {
                        "device": "drive-scsi0",
                        "stats": {"rd_bytes": 0, "wr_bytes": 0, "rd_operations": 7, "wr_operations": 1},
                        "parent": {"stats": {"rd_bytes": 0, "wr_bytes": 0, "rd_operations": parent_ops, "wr_operations": 0}}
                    },
                    {
                        "device": "drive-scsi1",
                        "stats": {"rd_bytes": cd_bytes, "wr_bytes": 0, "rd_operations": cd_ops, "wr_operations": 0}
                    },
                    {
                        "device": "drive-ide2",
                        "stats": {"rd_bytes": ide_bytes, "wr_bytes": 0, "rd_operations": ide_ops, "wr_operations": 0}
                    },
                    {
                        "device": "drive-scsi3",
                        "stats": {"rd_bytes": 0, "wr_bytes": 0, "rd_operations": pending_ops, "wr_operations": 0}
                    }
                ],
                "id": "disks"
            }),
        )
        .await?;
        Ok(())
    }

    #[tokio::test]
    async fn qmp_event_flood_stops_at_the_deadline() {
        let dir = Scratch(scratch("flood"));
        write(
            &dir.0.join("etc/pve/qemu-server/4.conf"),
            "scsi0: local-lvm:vm-4-disk-0,size=4G\n",
        );
        let socket = dir.0.join("run/qemu-server/4.qmp");
        fs::create_dir_all(socket.parent().unwrap()).unwrap();
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let server = tokio::spawn(async move {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let _ = write_msg(
                &mut sock,
                &json!({"QMP":{"version":{"qemu":{"major":8,"minor":0,"micro":0},"package":""},"capabilities":[]}}),
            )
            .await;
            if !read_until(&mut sock, "qmp_capabilities").await {
                return;
            }
            let _ = write_msg(&mut sock, &json!({"return":{},"id":"cap"})).await;
            if !read_until(&mut sock, "query-blockstats").await {
                return;
            }
            let event = json!({"event":"STOP","timestamp":{"seconds":1,"microseconds":0}});
            loop {
                if write_msg(&mut sock, &event).await.is_err() {
                    break;
                }
            }
        });
        let started = Instant::now();
        let snap = query_disk(&dir.0, 4).await;
        let elapsed = started.elapsed();
        server.abort();
        assert!(snap.is_none());
        assert!(
            elapsed >= Duration::from_millis(400)
                && elapsed < QMP_DEADLINE + Duration::from_millis(700),
            "flood should be cut by the QMP deadline, elapsed {}ms",
            elapsed.as_millis()
        );
    }

    async fn write_msg(sock: &mut UnixStream, value: &Value) -> std::io::Result<()> {
        let mut line = serde_json::to_string(value).expect("fixture json");
        line.push('\n');
        sock.write_all(line.as_bytes()).await
    }

    async fn read_until(sock: &mut UnixStream, needle: &str) -> bool {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 1024];
        for _ in 0..8 {
            if String::from_utf8_lossy(&buf).contains(needle) {
                return true;
            }
            let Ok(Ok(n)) = timeout(Duration::from_secs(2), sock.read(&mut tmp)).await else {
                return false;
            };
            if n == 0 {
                return false;
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        String::from_utf8_lossy(&buf).contains(needle)
    }

    #[test]
    fn zero_elapsed_does_not_replace_a_baseline() {
        let mut sampler = Sampler::from_root(PathBuf::from("/"));
        let t0 = at(0);
        assert!(sampler.note_nic(3, "tap3i0", 0, 0, t0).is_none());
        assert!(sampler.note_nic(3, "tap3i0", 1_000_000, 0, t0).is_none());
        let rate = sampler
            .note_nic(3, "tap3i0", 1_000_000, 0, t0 + Duration::from_secs(1))
            .unwrap();
        assert!((rate - 8.0).abs() < 1e-9);
    }
}
