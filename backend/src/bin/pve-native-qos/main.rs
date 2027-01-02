mod control;
mod enforcement;
mod inventory;
mod lifecycle;
#[path = "../../qos_policy.rs"]
mod policy;
mod sampling;
mod score;

use anyhow::{bail, Context, Result};
use control::{
    Bootstrap, Mode, TelemetryCpu, TelemetryDisk, TelemetryDiskRates, TelemetryNetPort,
    TelemetrySnapshot, TelemetryVm,
};
use enforcement::{Caps, Desired, Enforcer, Level};
use inventory::{Allocation, ReportTarget};
use policy::{Policy, ResourceSwitches};
use sampling::Sampler;
use score::Score;
use std::{
    collections::BTreeMap,
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
use tokio::{
    sync::{watch, Semaphore},
    task::JoinSet,
};

fn transition_message(vmid: u32, resource: &str, previous: u8, score: &Score) -> Option<String> {
    if previous == score.stage {
        return None;
    }
    Some(format!(
        "vmid={vmid} resource={resource} stage={} previous_stage={} points={:.3}",
        score.stage, previous, score.points
    ))
}

struct Meter {
    order: (i64, ReportTarget),
    sampler: Sampler,
    network: BTreeMap<String, Score>,
    cpu: Score,
    disk: Score,
    start: Instant,
    seconds: u64,
    slow_seconds: Option<u64>,
    cpu_scored: u64,
    disk_scored: u64,
}
impl Meter {
    fn new(vm: &Allocation) -> Self {
        Self {
            order: (vm.service_id, vm.report_target),
            sampler: Sampler::new(),
            network: BTreeMap::new(),
            cpu: Score::default(),
            disk: Score::default(),
            start: Instant::now(),
            seconds: 0,
            slow_seconds: None,
            cpu_scored: 0,
            disk_scored: 0,
        }
    }
    async fn sample(
        &mut self,
        vmid: u32,
        policy: &Policy,
        vm: &Allocation,
        switches: ResourceSwitches,
        cap: Option<&Caps>,
    ) -> Desired {
        let now = self.start.elapsed().as_secs();
        let slow = self
            .slow_seconds
            .is_none_or(|previous| now - previous >= 10);
        let rule = &policy.rule;
        let (ports, cores, disk) = resources(vm, switches);
        let names = ports.keys().cloned().collect::<Vec<_>>();
        let sample = self
            .sampler
            .sample(vmid, &names, slow, cores.is_some(), disk.is_some())
            .await;
        let mut desired = Desired::default();
        self.network.retain(|name, _| ports.contains_key(name));
        let elapsed = now.saturating_sub(self.seconds);
        let enter = rule.enter_points;
        let leave = rule.leave_points;
        for (name, &rate) in &ports {
            let score = self.network.entry(name.clone()).or_default();
            let previous_stage = score.stage;
            score.align(enter, leave);
            let ceiling = cap
                .and_then(|c| c.network.get(name))
                .copied()
                .unwrap_or(rate);
            advance(
                score,
                rule.sustained_percent.network / 100.0,
                sample.network.get(name).copied().unwrap_or(0.0),
                rate,
                ceiling,
                true,
                elapsed,
            );
            if let Some(message) = transition_message(vmid, &name, previous_stage, score) {
                eprintln!("{message}");
            }
            desired.network.insert(
                name.clone(),
                (rate, level(score, &bands(rule.bandwidth_percent))),
            );
        }
        if let Some(cores) = cores {
            let previous_stage = self.cpu.stage;
            self.cpu.align(enter, leave);
            if slow && (sample.cpu.is_some() || now.saturating_sub(self.cpu_scored) > 60) {
                let capacity = cores;
                advance(
                    &mut self.cpu,
                    rule.sustained_percent.cpu / 100.0,
                    sample.cpu.unwrap_or_default() / capacity,
                    1.0,
                    cap.and_then(|c| c.cpu).unwrap_or(capacity) / capacity,
                    false,
                    now.saturating_sub(self.cpu_scored),
                );
                self.cpu_scored = now;
            }
            if let Some(message) = transition_message(vmid, "cpu", previous_stage, &self.cpu) {
                eprintln!("{message}");
            }
            desired.cpu = Some((cores, level(&self.cpu, &bands(rule.cpu_percent))));
        } else {
            self.cpu = Score::default();
            self.cpu_scored = now;
        }
        if let Some(plan) = disk {
            let previous_stage = self.disk.stage;
            self.disk.align(enter, leave);
            if slow && (sample.disk.is_some() || now.saturating_sub(self.disk_scored) > 60) {
                let limits = cap.and_then(|c| c.disk).unwrap_or(plan);
                let used = sample.disk.unwrap_or([0.0; 4]);
                let fraction = (0..4)
                    .map(|i| used[i].min(limits[i]) / plan[i])
                    .fold(0.0_f64, f64::max);
                let ceiling = (0..4).map(|i| limits[i] / plan[i]).fold(0.0_f64, f64::max);
                advance(
                    &mut self.disk,
                    rule.sustained_percent.disk / 100.0,
                    fraction,
                    1.0,
                    ceiling,
                    false,
                    now.saturating_sub(self.disk_scored),
                );
                self.disk_scored = now;
            }
            if let Some(message) = transition_message(vmid, "disk", previous_stage, &self.disk) {
                eprintln!("{message}");
            }
            desired.disk = Some((plan, level(&self.disk, &bands(rule.disk_percent))));
        } else {
            self.disk = Score::default();
            self.disk_scored = now;
        }
        self.seconds = now;
        if slow {
            self.slow_seconds = Some(now)
        }
        desired
    }
}

fn continue_meter(existing: Option<Meter>, vm: &Allocation) -> Meter {
    existing
        .filter(|meter| meter.order == (vm.service_id, vm.report_target))
        .unwrap_or_else(|| Meter::new(vm))
}

fn resources(
    vm: &Allocation,
    switches: ResourceSwitches,
) -> (BTreeMap<String, f64>, Option<f64>, Option<[f64; 4]>) {
    let mut ports = BTreeMap::new();
    if switches.net {
        for (name, &rate) in &vm.ports {
            if rate > 0 && (name == "net0" || name == "net2") {
                ports.insert(name.clone(), f64::from(rate));
            }
        }
    }
    let cores = if switches.cpu {
        vm.cores.filter(|cores| cores.is_finite() && *cores > 0.0)
    } else {
        None
    };
    let disk = if switches.disk {
        vm.disk
            .filter(|disk| disk.iter().all(|rate| rate.is_finite() && *rate > 0.0))
    } else {
        None
    };
    (ports, cores, disk)
}
fn advance(
    score: &mut Score,
    share: f64,
    used: f64,
    plan: f64,
    cap: f64,
    network: bool,
    seconds: u64,
) {
    // A long gap has no reliable CPU or disk reading. One day of rest can refill the balance.
    let measured = if !network && seconds > 60 { 0.0 } else { used };
    for _ in 0..seconds.min(2 * 86400) {
        score.tick(share, measured, plan, cap, network);
    }
}
fn bands(parts: [f64; 3]) -> [f64; 4] {
    [100.0, parts[0], parts[1], parts[2]]
}
fn level(score: &Score, percent: &[f64; 4]) -> Level {
    let target = percent[usize::from(score.stage)];
    Level {
        stage: score.stage,
        fraction: target / 100.0,
    }
}

type Targets = Option<(Arc<Mode>, Arc<BTreeMap<u32, Desired>>)>;
type ObservedCaps = Option<(Arc<Mode>, Arc<BTreeMap<u32, Caps>>)>;
type StageFingerprint = BTreeMap<u32, (BTreeMap<String, u8>, Option<u8>, Option<u8>)>;

fn unix_now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn origin_name(target: ReportTarget) -> &'static str {
    match target {
        ReportTarget::Domestic => "domestic",
        ReportTarget::International { .. } => "international",
    }
}

fn disk_rates_from_plan(plan: [f64; 4], fraction: f64) -> TelemetryDiskRates {
    // inventory::Allocation.disk 顺序为 [iops_rd, iops_wr, mbps_rd, mbps_wr]
    TelemetryDiskRates {
        mbps_rd: plan[2] * fraction,
        mbps_wr: plan[3] * fraction,
        iops_rd: plan[0] * fraction,
        iops_wr: plan[1] * fraction,
    }
}

fn build_telemetry_snapshot(
    meters: &BTreeMap<u32, Meter>,
    vms: &BTreeMap<u32, Allocation>,
    targets: &BTreeMap<u32, Desired>,
    reported_at: i64,
) -> (TelemetrySnapshot, StageFingerprint) {
    let mut list = Vec::with_capacity(targets.len());
    let mut stages = StageFingerprint::new();
    for (&vmid, desired) in targets {
        let (Some(meter), Some(vm)) = (meters.get(&vmid), vms.get(&vmid)) else {
            continue;
        };
        let mut net_map = BTreeMap::new();
        let mut net_stages = BTreeMap::new();
        for (port_name, &(base_mbps, level)) in &desired.network {
            let score = meter.network.get(port_name);
            let stage = score.map(|s| s.stage).unwrap_or(level.stage);
            let points = score.map(|s| s.points).unwrap_or(100.0);
            net_stages.insert(port_name.clone(), stage);
            net_map.insert(
                port_name.clone(),
                TelemetryNetPort {
                    stage,
                    points,
                    limit_mbps: base_mbps * level.fraction,
                    base_mbps,
                },
            );
        }
        let cpu = desired.cpu.map(|(base_cores, level)| TelemetryCpu {
            stage: meter.cpu.stage,
            points: meter.cpu.points,
            limit_cores: base_cores * level.fraction,
            base_cores,
        });
        let disk = desired.disk.map(|(base_plan, level)| TelemetryDisk {
            stage: meter.disk.stage,
            points: meter.disk.points,
            limit: disk_rates_from_plan(base_plan, level.fraction),
            base: disk_rates_from_plan(base_plan, 1.0),
        });
        stages.insert(
            vmid,
            (
                net_stages,
                cpu.as_ref().map(|c| c.stage),
                disk.as_ref().map(|d| d.stage),
            ),
        );
        list.push(TelemetryVm {
            vmid,
            service_id: vm.service_id,
            origin: origin_name(vm.report_target),
            network: net_map,
            cpu,
            disk,
        });
    }
    (
        TelemetrySnapshot {
            reported_at,
            vms: list,
        },
        stages,
    )
}

fn should_send_empty_telemetry(
    had_active: bool,
    last_telemetry: Option<Instant>,
    now: Instant,
) -> bool {
    had_active
        || last_telemetry
            .is_none_or(|prev| now.saturating_duration_since(prev) >= Duration::from_secs(30))
}

fn caps_for_mode(observed: &ObservedCaps, current: &Arc<Mode>) -> Option<Arc<BTreeMap<u32, Caps>>> {
    observed
        .as_ref()
        .filter(|(mode, _)| Arc::ptr_eq(mode, current))
        .map(|(_, caps)| caps.clone())
}

async fn measure(
    mode: watch::Receiver<Arc<Mode>>,
    caps: watch::Receiver<ObservedCaps>,
    desired: watch::Sender<Targets>,
    telemetry: watch::Sender<Option<Arc<TelemetrySnapshot>>>,
) {
    let mut meters = BTreeMap::<u32, Meter>::new();
    let mut last_stages: Option<StageFingerprint> = None;
    let mut last_telemetry: Option<Instant> = None;
    let slots = Arc::new(Semaphore::new(32));
    let mut ticks = tokio::time::interval(Duration::from_secs(1));
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        ticks.tick().await;
        let current = mode.borrow().clone();
        let Mode::Active {
            policy,
            vms,
            resources,
        } = current.as_ref()
        else {
            meters.clear();
            desired.send_replace(None);
            let had_active = last_stages.take().is_some();
            let now = Instant::now();
            if should_send_empty_telemetry(had_active, last_telemetry, now) {
                telemetry.send_replace(Some(Arc::new(TelemetrySnapshot {
                    reported_at: unix_now_secs(),
                    vms: Vec::new(),
                })));
                last_telemetry = Some(now);
            }
            continue;
        };
        let resources = *resources;
        let caps = caps_for_mode(&caps.borrow(), &current);
        let mut jobs = JoinSet::new();
        for (&id, vm) in vms {
            let vm = vm.clone();
            let mut meter = continue_meter(meters.remove(&id), &vm);
            let (slots, caps, policy, resources) =
                (slots.clone(), caps.clone(), policy.clone(), resources);
            jobs.spawn(async move {
                let _permit = slots.acquire().await.expect("sampler semaphore is open");
                let cap = caps.as_ref().and_then(|map| map.get(&id));
                let target = meter.sample(id, &policy, &vm, resources, cap).await;
                (id, meter, target)
            });
        }
        meters.clear();
        let mut targets = BTreeMap::new();
        let mut complete = true;
        while let Some(result) = jobs.join_next().await {
            match result {
                Ok((id, meter, target)) => {
                    meters.insert(id, meter);
                    targets.insert(id, target);
                }
                Err(e) => {
                    complete = false;
                    eprintln!("sampling task: {e}");
                }
            }
        }
        if complete && Arc::ptr_eq(&current, &mode.borrow()) {
            let (snapshot, stages) =
                build_telemetry_snapshot(&meters, vms, &targets, unix_now_secs());
            let stage_changed = last_stages.as_ref() != Some(&stages);
            let interval_due =
                last_telemetry.is_none_or(|t| t.elapsed() >= Duration::from_secs(30));
            if stage_changed || interval_due {
                telemetry.send_replace(Some(Arc::new(snapshot)));
                last_stages = Some(stages);
                last_telemetry = Some(Instant::now());
            }
            desired.send_replace(Some((current, Arc::new(targets))));
        }
    }
}

fn connect(cfg: &Bootstrap, dir: &Path) -> Result<Enforcer> {
    let local = fs::read_to_string("/etc/hostname")?;
    let node = cfg
        .pve_node
        .as_deref()
        .unwrap_or_else(|| local.trim().split('.').next().unwrap_or(""));
    let key_path = cfg
        .pve_token_file
        .as_deref()
        .unwrap_or(Path::new("/etc/pve-native-qos/pve.token"));
    let key = fs::read_to_string(key_path).context("cannot read local Proxmox API token file")?;
    let ca = cfg
        .pve_ca
        .as_deref()
        .unwrap_or(Path::new("/etc/pve/pve-root-ca.pem"));
    Enforcer::new(node, key.trim(), ca, dir)
}
async fn limits(
    cfg: Arc<Bootstrap>,
    dir: PathBuf,
    mut mode: watch::Receiver<Arc<Mode>>,
    mut desired: watch::Receiver<Targets>,
    ready: watch::Sender<bool>,
    caps: watch::Sender<ObservedCaps>,
    mut stop: watch::Receiver<bool>,
) -> Result<()> {
    let mut pve = None;
    let mut last_apply = None::<Instant>;
    let mut last_probe = None::<Instant>;
    let mut previous = Arc::new(Mode::Waiting);
    loop {
        if pve.is_none() {
            match connect(&cfg, &dir) {
                Ok(adapter) => pve = Some(adapter),
                Err(e) => eprintln!("node preflight: {e}"),
            }
        }
        if let Some(pve) = &mut pve {
            if last_probe.is_none_or(|at| at.elapsed() >= Duration::from_secs(30)) {
                let usable = match pve.probe().await {
                    Ok(()) => true,
                    Err(e) => {
                        eprintln!("Proxmox preflight: {e}");
                        false
                    }
                };
                ready.send_if_modified(|v| {
                    if *v == usable {
                        false
                    } else {
                        *v = usable;
                        true
                    }
                });
                last_probe = Some(Instant::now());
            }
            let current = mode.borrow_and_update().clone();
            let changed = !Arc::ptr_eq(&previous, &current);
            if changed || last_apply.is_none_or(|at| at.elapsed() >= Duration::from_secs(60)) {
                let want = match current.as_ref() {
                    Mode::Active { .. } => desired
                        .borrow_and_update()
                        .as_ref()
                        .filter(|(m, _)| Arc::ptr_eq(m, &current))
                        .map(|(_, v)| v.clone()),
                    Mode::Paused => Some(Arc::new(BTreeMap::new())),
                    Mode::Waiting | Mode::Contended => None,
                };
                if let Some(want) = want {
                    if !control::legacy_running() {
                        // Finish the HTTP write before looking at stop or mode. Cancelling
                        // here would drop enforcement.lock while the PUT can still land.
                        if *stop.borrow() {
                            break;
                        }
                        let is_current = || !*stop.borrow() && !mode.has_changed().unwrap_or(true);
                        let result = reconcile_holding_lock(&dir, pve, &want, is_current).await;
                        finish_reconciliation(&caps, &current, &want, result, is_current);
                        if *stop.borrow() {
                            break;
                        }
                        if mode.has_changed().unwrap_or(true) {
                            continue;
                        }
                    }
                    previous = current;
                    last_apply = Some(Instant::now());
                } else if !matches!(current.as_ref(), Mode::Active { .. }) {
                    previous = current;
                }
            }
        }
        if *stop.borrow() {
            break;
        }
        tokio::select! {
            _=tokio::time::sleep(Duration::from_secs(if pve.is_some(){1}else{10}))=>{},
            Ok(())=mode.changed()=>{},
            Ok(())=stop.changed()=>{},
        }
        if *stop.borrow() {
            break;
        }
    }
    if pve.is_none() {
        match connect(&cfg, &dir) {
            Ok(adapter) => pve = Some(adapter),
            Err(error) => eprintln!("node preflight: {error}"),
        }
    }
    // A cold process may inherit claims without ever seeing a managed heartbeat.
    // Ordinary shutdown does not arm service-off; that marker only blocks new caps.
    shutdown_release(&dir, pve.as_mut()).await?;
    Ok(())
}

fn finish_reconciliation(
    caps: &watch::Sender<ObservedCaps>,
    current: &Arc<Mode>,
    want: &BTreeMap<u32, Desired>,
    result: Result<enforcement::ReconcileOutcome>,
    is_current: impl Fn() -> bool,
) {
    let observed = match result {
        Ok(observed) => observed,
        Err(error) => {
            eprintln!("Proxmox reconciliation: {error}");
            return;
        }
    };
    for (vmid, error) in &observed.failures {
        eprintln!("Proxmox reconciliation: VM {vmid}: {error}");
    }
    if observed.completed && is_current() {
        publish_caps(caps, current, want, observed);
    }
}

fn publish_caps(
    caps: &watch::Sender<ObservedCaps>,
    current: &Arc<Mode>,
    want: &BTreeMap<u32, Desired>,
    mut observed: enforcement::ReconcileOutcome,
) {
    // A failed read can reuse an earlier observation only within the same mode.
    if let Some(previous) = caps_for_mode(&caps.borrow(), current) {
        for (vmid, _) in observed.failures {
            if want.contains_key(&vmid) && !observed.caps.contains_key(&vmid) {
                if let Some(cap) = previous.get(&vmid) {
                    observed.caps.insert(vmid, cap.clone());
                }
            }
        }
    }
    caps.send_replace(Some((current.clone(), Arc::new(observed.caps))));
}

async fn reconcile_holding_lock<T: enforcement::VmApi>(
    dir: &Path,
    pve: &mut Enforcer<T>,
    want: &BTreeMap<u32, Desired>,
    is_current: impl Fn() -> bool,
) -> Result<enforcement::ReconcileOutcome> {
    let _guard = lifecycle::lock_writers(dir).await?;
    if enforcement::store::service_blocked(dir)? {
        bail!("service-off is set");
    }
    pve.reconcile_while_outcome(want, is_current).await
}

#[cfg(test)]
async fn release_on_stop<T: enforcement::VmApi>(dir: &Path, pve: &mut Enforcer<T>) -> Result<()> {
    shutdown_release(dir, Some(pve)).await
}

/// Graceful stop. The service-off marker is not a receipt: still-owned limits are
/// released and read back under the writer lock. An empty or foreign-only journal
/// needs no API client. No marker is created here.
async fn shutdown_release<T: enforcement::VmApi>(
    dir: &Path,
    connected: Option<&mut Enforcer<T>>,
) -> Result<()> {
    let _guard = lifecycle::lock_writers(dir).await?;
    enforcement::store::service_blocked(dir)?;
    let owned = lifecycle::journal_has_owned(dir)?;
    if control::legacy_running() {
        if owned {
            bail!("competing limiter");
        }
        return Ok(());
    }
    if !owned {
        return Ok(());
    }
    let Some(pve) = connected else {
        bail!("cannot release owned limits");
    };
    pve.restore_owned(&AtomicBool::new(false)).await?;
    if lifecycle::journal_has_owned(dir)? {
        bail!("restore incomplete");
    }
    Ok(())
}

fn state_dir() -> PathBuf {
    std::env::var_os("PVE_QOS_STATE_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| "/var/lib/pve-native-qos".into())
}

fn write_restored_line(mut out: impl Write) -> io::Result<()> {
    writeln!(out, "QOS_RESTORED")
}

async fn restore_entry(dir: &Path, config: &Path, stop: &AtomicBool) -> Result<()> {
    lifecycle::arm_service_off(dir)?;
    if stop.load(Ordering::Relaxed) {
        bail!("restore interrupted");
    }
    let _guard = lifecycle::lock_writers_cancellable(dir, stop).await?;
    if stop.load(Ordering::Relaxed) {
        bail!("restore interrupted");
    }
    // A missing journal is empty. Unreadable or corrupt state stays an error.
    if !lifecycle::journal_has_owned(dir)? {
        return Ok(());
    }
    if stop.load(Ordering::Relaxed) {
        bail!("restore interrupted");
    }
    let cfg = Bootstrap::read(config)?;
    let mut enforcer = connect(&cfg, dir)?;
    enforcer.restore_owned(stop).await?;
    if lifecycle::journal_has_owned(dir)? {
        bail!("restore incomplete");
    }
    Ok(())
}

fn sanitize_failure(error: &anyhow::Error) -> String {
    let text = format!("{error:#}");
    let text = regex::Regex::new(r"PVEAPIToken=\S+")
        .expect("token pattern")
        .replace_all(&text, "PVEAPIToken=[redacted]")
        .into_owned();
    regex::Regex::new(r#""token"\s*:\s*"[^"]*""#)
        .expect("json token pattern")
        .replace_all(&text, r#""token":"[redacted]""#)
        .into_owned()
}

async fn restore_cli(
    dir: &Path,
    config: &Path,
    stop: &AtomicBool,
    out: &mut impl Write,
) -> Result<()> {
    if let Err(error) = restore_entry(dir, config, stop).await {
        bail!("{}", sanitize_failure(&error));
    }
    write_restored_line(out)?;
    Ok(())
}

async fn run(cfg: Bootstrap, dir: PathBuf) -> Result<()> {
    fs::create_dir_all(&dir)?;
    let lock = enforcement::store::open_nofollow(&dir.join("daemon.lock"), true)?;
    lock.try_lock()
        .context("another QoS process is using this state directory")?;
    let client = cfg.client()?;
    let cfg = Arc::new(cfg);
    let (mode_tx, mode_rx) = watch::channel(Arc::new(Mode::Waiting));
    let (target_tx, target_rx) = watch::channel(None);
    let (caps_tx, caps_rx) = watch::channel(None);
    let (ready_tx, ready_rx) = watch::channel(false);
    let (stop_tx, stop_rx) = watch::channel(false);
    let (telemetry_tx, telemetry_rx) = watch::channel(None);
    let control = tokio::spawn(control::poll(
        cfg.clone(),
        client.clone(),
        dir.clone(),
        mode_tx,
        ready_rx,
    ));
    let telemetry_reporter = tokio::spawn(control::report_telemetry(
        cfg.clone(),
        client,
        telemetry_rx,
    ));
    let sampling = tokio::spawn(measure(mode_rx.clone(), caps_rx, target_tx, telemetry_tx));
    let actuator = tokio::spawn(limits(
        cfg, dir, mode_rx, target_rx, ready_tx, caps_tx, stop_rx,
    ));
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    tokio::select! { _=tokio::signal::ctrl_c()=>{},_=term.recv()=>{} }
    stop_tx.send_replace(true);
    control.abort();
    telemetry_reporter.abort();
    sampling.abort();
    actuator.await??;
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let mut check = false;
    let mut restore = false;
    let mut file = PathBuf::from("/etc/pve-native-qos/node.json");
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--config" => file = args.next().context("--config requires a path")?.into(),
            "--check-config" => check = true,
            "--restore-limits" => restore = true,
            "--version" => {
                println!("pve-native-qos {}", env!("CARGO_PKG_VERSION"));
                return Ok(());
            }
            "--help" | "-h" => {
                println!(
                    "pve-native-qos [--config PATH] [--check-config] [--restore-limits] [--version]"
                );
                return Ok(());
            }
            _ => bail!("unknown option {arg}"),
        }
    }
    if restore {
        if check {
            bail!("--restore-limits cannot be combined with --check-config");
        }
        let dir = state_dir();
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        if let Ok(mut term) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            tokio::spawn(async move {
                tokio::select! {
                    _ = term.recv() => flag.store(true, Ordering::Relaxed),
                    result = tokio::signal::ctrl_c() => {
                        if result.is_ok() {
                            flag.store(true, Ordering::Relaxed);
                        }
                    }
                }
            });
        }
        restore_cli(&dir, &file, &stop, &mut io::stdout()).await?;
        return Ok(());
    }
    let cfg = Bootstrap::read(&file)?;
    if check {
        println!("node configuration valid");
        return Ok(());
    }
    run(cfg, state_dir()).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    #[test]
    fn transition_messages_include_resource_stage_and_points() {
        let mut score = Score::default();
        assert!(transition_message(200, "net0", 0, &score).is_none());
        score.points = -10.25;
        score.stage = 1;
        let message = transition_message(200, "net0", 0, &score).unwrap();
        assert!(message.contains("vmid=200"));
        assert!(message.contains("resource=net0"));
        assert!(message.contains("stage=1"));
        assert!(message.contains("points=-10.250"));
    }

    #[test]
    fn custom_percent_changes_the_enforcement_target_without_changing_credits() {
        let mut network = Score::default();
        for _ in 0..3600 {
            network.tick(0.04, 1.0, 1.0, 1.0, true);
            if network.stage == 1 {
                break;
            }
        }
        assert_eq!(network.stage, 1);
        let points = network.points;
        let default = level(&network, &[100., 40., 10., 2.5]);
        let changed = level(&network, &[100., 55., 15., 3.5]);
        assert_eq!((default.fraction, changed.fraction), (0.4, 0.55));
        assert_eq!(network.points, points);
        assert_eq!(changed.stage, 1);
    }

    fn seeded() -> Score {
        let mut score = Score::default();
        score.points = -10.0;
        score.stage = 0;
        score
    }

    fn quiet(meter: &mut Meter) {
        let tick = meter.start.elapsed().as_secs();
        meter.slow_seconds = Some(tick);
        meter.seconds = u64::MAX;
        meter.cpu_scored = u64::MAX;
        meter.disk_scored = u64::MAX;
    }

    fn guest(
        service_id: i64,
        ports: &[(&str, u32)],
        cores: Option<f64>,
        disk: Option<[f64; 4]>,
    ) -> Allocation {
        Allocation {
            service_id,
            report_target: ReportTarget::Domestic,
            ports: ports
                .iter()
                .map(|(name, rate)| ((*name).to_string(), *rate))
                .collect(),
            cores,
            disk,
        }
    }

    fn percents() -> Policy {
        let mut policy = Policy::default();
        policy.rule.bandwidth_percent = [55.0, 15.0, 4.0];
        policy.rule.cpu_percent = [70.0, 25.0, 8.0];
        policy.rule.disk_percent = [30.0, 12.0, 3.0];
        policy.rule.sustained_percent = policy::SustainedPercent {
            network: 8.0,
            cpu: 30.0,
            disk: 15.0,
        };
        policy
    }

    #[tokio::test]
    async fn non_default_rule_changes_caps_without_replaying_points_or_extra_ports() {
        let vm = guest(
            7,
            &[("net0", 80), ("net2", 30), ("net1", 9)],
            Some(6.0),
            Some([1000.0, 800.0, 50.0, 25.0]),
        );
        let policy = percents();
        let mut meter = Meter::new(&vm);
        quiet(&mut meter);
        meter.network.insert("net0".into(), seeded());
        meter.cpu = seeded();
        meter.disk = seeded();
        let open = policy::ResourceSwitches::default();
        let desired = meter.sample(101, &policy, &vm, open, None).await;
        let net = &desired.network["net0"];
        assert_eq!(net.0, 80.0);
        assert_eq!((net.1.stage, net.1.fraction), (2, 0.15));
        assert_eq!(desired.network["net2"].0, 30.0);
        assert!(!desired.network.contains_key("net1"));
        assert_eq!(desired.cpu.unwrap().0, 6.0);
        assert_eq!(desired.cpu.unwrap().1.fraction, 0.25);
        assert_eq!(desired.disk.unwrap().0, [1000.0, 800.0, 50.0, 25.0]);
        assert_eq!(desired.disk.unwrap().1.fraction, 0.12);
        assert_eq!(meter.network["net0"].points, -10.0);
        assert_eq!(meter.cpu.points, -10.0);
        assert_eq!(meter.disk.points, -10.0);

        let bare = guest(1, &[], None, None);
        let (ports, cores, disk) = resources(&bare, open);
        assert!(ports.is_empty());
        assert_eq!((cores, disk), (None, None));
        let mut closed = open;
        closed.net = false;
        closed.cpu = false;
        closed.disk = false;
        let (ports, cores, disk) = resources(&vm, closed);
        assert!(ports.is_empty());
        assert_eq!((cores, disk), (None, None));

        let mut cpu_off = open;
        cpu_off.cpu = false;
        let kept = meter.sample(101, &policy, &vm, cpu_off, None).await;
        assert!(kept.cpu.is_none());
        assert_eq!(kept.network["net0"].0, 80.0);
        assert_eq!(kept.disk.unwrap().0[0], 1000.0);
        assert_eq!(meter.network["net0"].points, -10.0);
        assert_eq!(meter.disk.points, -10.0);
        assert_eq!(meter.cpu.points, 100.0);

        let mut net2 = vm.clone();
        net2.ports.remove("net0");
        let mut dropped = Meter::new(&net2);
        quiet(&mut dropped);
        dropped.network.insert("net0".into(), seeded());
        dropped.network.insert("net2".into(), seeded());
        let cleared = dropped.sample(101, &policy, &net2, open, None).await;
        assert!(!cleared.network.contains_key("net0"));
        assert_eq!(cleared.network["net2"].0, 30.0);
        assert!(!dropped.network.contains_key("net0"));
        assert_eq!(dropped.network["net2"].points, -10.0);

        let mut forward = Score::default();
        forward.points = 50.0;
        let mut other = Score::default();
        other.points = 50.0;
        advance(&mut forward, 0.04, 0.5, 1.0, 1.0, false, 1);
        advance(&mut other, 0.08, 0.5, 1.0, 1.0, false, 1);
        assert!(other.points > forward.points);
        assert!(forward.points < 50.0);
    }

    #[tokio::test]
    async fn one_rule_keeps_two_vm_plans_and_the_same_order_keeps_score() {
        let policy = percents();
        let open = policy::ResourceSwitches::default();
        let mut left = guest(
            7,
            &[("net0", 80)],
            Some(2.0),
            Some([1000.0, 800.0, 50.0, 25.0]),
        );
        let right = guest(
            8,
            &[("net0", 400)],
            Some(8.0),
            Some([2000.0, 1600.0, 100.0, 80.0]),
        );
        let mut left_meter = Meter::new(&left);
        let mut right_meter = Meter::new(&right);
        quiet(&mut left_meter);
        quiet(&mut right_meter);
        left_meter.network.insert("net0".into(), seeded());
        left_meter.cpu = seeded();
        left_meter.disk = seeded();
        right_meter.network.insert("net0".into(), seeded());
        let left_now = left_meter.sample(101, &policy, &left, open, None).await;
        let right_now = right_meter.sample(102, &policy, &right, open, None).await;
        assert_eq!(left_now.network["net0"].0, 80.0);
        assert_eq!(right_now.network["net0"].0, 400.0);
        assert_eq!(
            left_now.network["net0"].1.fraction,
            right_now.network["net0"].1.fraction
        );
        assert_eq!(left_now.cpu.unwrap().0, 2.0);
        assert_eq!(right_now.cpu.unwrap().0, 8.0);
        assert_eq!(left_now.disk.unwrap().0[0], 1000.0);
        assert_eq!(right_now.disk.unwrap().0[0], 2000.0);

        left.ports.insert("net0".into(), 200);
        left.cores = Some(4.0);
        left.disk = Some([100.0, 90.0, 8.0, 7.0]);
        let mut kept = continue_meter(Some(left_meter), &left);
        let updated = kept.sample(101, &policy, &left, open, None).await;
        assert_eq!(updated.network["net0"].0, 200.0);
        assert_eq!(updated.cpu.unwrap().0, 4.0);
        assert_eq!(updated.disk.unwrap().0, [100.0, 90.0, 8.0, 7.0]);
        assert_eq!(kept.network["net0"].points, -10.0);
        assert_eq!(kept.cpu.points, -10.0);
        assert_eq!(kept.disk.points, -10.0);

        left.service_id = 9;
        let reset = continue_meter(Some(kept), &left);
        assert!(reset.network.is_empty());
        assert_eq!(reset.cpu.points, 100.0);

        left.service_id = 7;
        left.report_target = ReportTarget::International { cluster_id: 4 };
        let mut prior = Meter::new(&left);
        prior.network.insert("net0".into(), seeded());
        left.report_target = ReportTarget::International { cluster_id: 5 };
        let changed = continue_meter(Some(prior), &left);
        assert!(changed.network.is_empty());
        assert_eq!(
            changed.order,
            (7, ReportTarget::International { cluster_id: 5 })
        );

        let mut mixed = open;
        mixed.cpu = false;
        let masked = resources(&right, mixed);
        assert_eq!(masked.0.get("net0"), Some(&400.0));
        assert_eq!(masked.1, None);
        assert_eq!(masked.2.unwrap()[0], 2000.0);
    }

    fn owned_cpu(dir: &std::path::Path) {
        let mut store = enforcement::store::Store::empty();
        store.vms.insert(
            3,
            enforcement::store::VmRec {
                identity: "uuid:aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee".into(),
                cpu: Some(enforcement::store::Claim {
                    original: None,
                    confirmed: Some("0.2".into()),
                    intent: None,
                }),
                ..enforcement::store::VmRec::default()
            },
        );
        store.save(&enforcement::store::state_path(dir)).unwrap();
    }

    fn active_mode() -> Arc<Mode> {
        Arc::new(Mode::Active {
            policy: Policy::default(),
            vms: BTreeMap::from([(374, guest(1, &[], Some(2.0), None))]),
            resources: ResourceSwitches::default(),
        })
    }

    #[test]
    fn publish_caps_only_reuses_missing_readings_for_failed_targets() {
        let cap = |cpu| Caps {
            network: BTreeMap::new(),
            cpu: Some(cpu),
            disk: None,
        };
        let want = BTreeMap::from([374, 375, 376, 377].map(|id| (id, Desired::default())));
        let old = BTreeMap::from([374, 375, 376, 378].map(|id| (id, cap(1.0))));
        let current = active_mode();
        let (caps, rx) = watch::channel(Some((current.clone(), Arc::new(old))));
        let observed = enforcement::ReconcileOutcome {
            completed: true,
            caps: BTreeMap::from([(376, cap(0.8)), (377, cap(0.2))]),
            failures: vec![
                (375, "read failed".into()),
                (376, "write failed".into()),
                (378, "release failed".into()),
            ],
        };
        finish_reconciliation(&caps, &current, &want, Ok(observed), || true);

        // 374 is gone, 378 left the target set, and 376 has a fresh pre-write reading.
        let expected = BTreeMap::from([(375, cap(1.0)), (376, cap(0.8)), (377, cap(0.2))]);
        assert_eq!(
            caps_for_mode(&rx.borrow(), &current).as_deref(),
            Some(&expected)
        );
    }

    #[test]
    fn sampling_and_failed_reads_ignore_caps_from_an_earlier_mode() {
        let previous = active_mode();
        let current = active_mode();
        assert_eq!(current, previous);
        let cap = Caps {
            network: BTreeMap::new(),
            cpu: Some(0.8),
            disk: None,
        };
        let old = Arc::new(BTreeMap::from([(374, cap)]));
        let (caps, rx) = watch::channel(Some((previous.clone(), old.clone())));
        assert_eq!(caps_for_mode(&rx.borrow(), &previous), Some(old));
        assert!(caps_for_mode(&rx.borrow(), &current).is_none());

        let want = BTreeMap::from([(374, Desired::default())]);
        let observed = enforcement::ReconcileOutcome {
            completed: true,
            caps: BTreeMap::new(),
            failures: vec![(374, "read failed".into())],
        };
        finish_reconciliation(&caps, &current, &want, Ok(observed), || true);
        assert!(caps_for_mode(&rx.borrow(), &current).unwrap().is_empty());
        assert!(caps_for_mode(&rx.borrow(), &previous).is_none());
    }

    #[test]
    fn a_completed_batch_is_not_published_if_revoked_after_the_last_vm() {
        let current = active_mode();
        let (caps, rx) = watch::channel(None);
        let observed = enforcement::ReconcileOutcome {
            completed: true,
            caps: BTreeMap::new(),
            failures: vec![(374, "read failed".into())],
        };
        finish_reconciliation(&caps, &current, &BTreeMap::new(), Ok(observed), || false);
        assert!(!rx.has_changed().unwrap());
    }

    #[tokio::test]
    async fn auth_state_and_lock_errors_do_not_replace_published_caps() {
        let dir = lifecycle::scratch("global-errors");
        let api = enforcement::fixture::Scripted::new();
        api.insert(374, enforcement::fixture::Guest::new(true, BTreeMap::new()));
        let mut denied = enforcement::fixture::Guest::new(true, BTreeMap::new());
        denied.status_error = Some((reqwest::StatusCode::UNAUTHORIZED, "denied"));
        api.insert(375, denied);
        let mut enforcer = Enforcer::from_api(&dir, api);
        let want = BTreeMap::from([374, 375].map(|id| (id, Desired::default())));
        let current = active_mode();
        let (caps, rx) = watch::channel(None);
        let auth = reconcile_holding_lock(&dir, &mut enforcer, &want, || true).await;
        assert!(auth
            .as_ref()
            .unwrap_err()
            .to_string()
            .contains("VM 375: 401"));
        finish_reconciliation(&caps, &current, &want, auth, || true);
        assert!(!rx.has_changed().unwrap());

        std::fs::write(enforcement::store::state_path(&dir), "invalid").unwrap();
        let state = reconcile_holding_lock(&dir, &mut enforcer, &want, || true).await;
        assert!(state.as_ref().unwrap_err().to_string().contains("parse"));
        finish_reconciliation(&caps, &current, &want, state, || true);
        assert!(!rx.has_changed().unwrap());

        let lock =
            reconcile_holding_lock(&dir.join("missing"), &mut enforcer, &want, || true).await;
        assert!(lock.as_ref().unwrap_err().to_string().contains("missing"));
        finish_reconciliation(&caps, &current, &want, lock, || true);
        assert!(!rx.has_changed().unwrap());
    }

    #[tokio::test]
    async fn a_changed_mode_stops_the_batch_after_the_current_vm() {
        let dir = lifecycle::scratch("changed-mode");
        let api = enforcement::fixture::Scripted::new();
        let line = "virtio=BC:24:11:00:00:01,rate=250";
        let mut targets = BTreeMap::new();
        for vmid in [1, 2] {
            let config =
                BTreeMap::from([("digest".into(), "d0".into()), ("net0".into(), line.into())]);
            api.insert(vmid, enforcement::fixture::Guest::new(true, config));
            let mut target = Desired::default();
            target.network.insert(
                "net0".into(),
                (
                    1000.0,
                    Level {
                        stage: 1,
                        fraction: 0.4,
                    },
                ),
            );
            targets.insert(vmid, target);
        }
        let mut enforcer = Enforcer::from_api(&dir, api.clone());
        let current = active_mode();
        let previous = Arc::new(BTreeMap::new());
        let (caps, rx) = watch::channel(Some((current.clone(), previous.clone())));
        let observed = reconcile_holding_lock(&dir, &mut enforcer, &targets, || {
            api.attempts.lock().unwrap().is_empty()
        })
        .await
        .unwrap();
        assert!(api.config(1)["net0"].ends_with("rate=50"));
        assert_eq!(api.config(2)["net0"], line);
        assert!(!observed.completed);
        assert_eq!(observed.caps[&1].network["net0"], 400.0);
        // Even if the final check succeeds, an interrupted batch cannot be published.
        finish_reconciliation(&caps, &current, &targets, Ok(observed), || true);
        assert!(!rx.has_changed().unwrap());
        assert!(Arc::ptr_eq(&rx.borrow().as_ref().unwrap().1, &previous));
    }

    #[tokio::test]
    async fn a_mode_change_during_a_read_marks_the_batch_incomplete_before_writing() {
        let dir = lifecycle::scratch("changed-during-read");
        let api = enforcement::fixture::Scripted::new();
        let config = BTreeMap::from([("net0".into(), "virtio=BC:24:11:00:00:01,rate=250".into())]);
        api.insert(374, enforcement::fixture::Guest::new(true, config));
        let mut enforcer = Enforcer::from_api(&dir, api.clone());
        let mut target = Desired::default();
        target.network.insert(
            "net0".into(),
            (
                1000.0,
                Level {
                    stage: 1,
                    fraction: 0.4,
                },
            ),
        );
        let want = BTreeMap::from([(374, target)]);
        let first_check = AtomicBool::new(true);
        let observed = reconcile_holding_lock(&dir, &mut enforcer, &want, || {
            first_check.swap(false, Ordering::Relaxed)
        })
        .await
        .unwrap();
        assert!(!observed.completed);
        assert!(observed.caps.is_empty());
        assert!(api.attempts.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn empty_and_foreign_ledgers_restore_without_credentials() {
        let stop = AtomicBool::new(false);
        let missing = lifecycle::scratch("empty-config");
        let dir = lifecycle::scratch("empty");
        let mut out = Vec::new();
        restore_cli(&dir, &missing.join("no-such.json"), &stop, &mut out)
            .await
            .unwrap();
        assert_eq!(String::from_utf8(out).unwrap(), "QOS_RESTORED\n");
        let marker = enforcement::store::service_off_path(&dir);
        let mode = fs::metadata(&marker).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        assert_eq!(fs::read(&marker).unwrap(), b"service-off\n");

        let foreign_dir = lifecycle::scratch("foreign");
        let mut store = enforcement::store::Store::empty();
        store.vms.insert(
            8,
            enforcement::store::VmRec {
                network: BTreeMap::from([(
                    "net0".into(),
                    enforcement::store::NetRec {
                        identity: "virtio=AA".into(),
                        claim: None,
                        saw_foreign: true,
                        foreign_rate: Some("12.5".into()),
                    },
                )]),
                ..enforcement::store::VmRec::default()
            },
        );
        store
            .save(&enforcement::store::state_path(&foreign_dir))
            .unwrap();
        let mut out = Vec::new();
        restore_cli(&foreign_dir, &missing.join("no-such.json"), &stop, &mut out)
            .await
            .unwrap();
        assert_eq!(out, b"QOS_RESTORED\n");
        let kept =
            enforcement::store::Store::load(&enforcement::store::state_path(&foreign_dir)).unwrap();
        assert!(kept.vms[&8].network["net0"].saw_foreign);
        assert!(!enforcement::has_owned(&kept));
    }

    #[tokio::test]
    async fn corrupt_or_unreadable_state_is_not_an_empty_ledger() {
        let stop = AtomicBool::new(false);
        let dir = lifecycle::scratch("corrupt");
        fs::write(enforcement::store::state_path(&dir), "{").unwrap();
        let mut out = Vec::new();
        assert!(
            restore_cli(&dir, &dir.join("missing.json"), &stop, &mut out)
                .await
                .is_err()
        );
        assert!(out.is_empty());
        assert!(enforcement::store::service_blocked(&dir).unwrap());

        let io_dir = lifecycle::scratch("io");
        fs::create_dir(enforcement::store::state_path(&io_dir)).unwrap();
        let mut out = Vec::new();
        assert!(
            restore_cli(&io_dir, &io_dir.join("missing.json"), &stop, &mut out)
                .await
                .is_err()
        );
        assert!(out.is_empty());
        assert!(lifecycle::journal_has_owned(&io_dir).is_err());

        let owned = lifecycle::scratch("token");
        owned_cpu(&owned);
        let before = fs::read(enforcement::store::state_path(&owned)).unwrap();
        let cfg = owned.join("node.json");
        let missing_token = lifecycle::scratch("missing-token").join("no-token");
        fs::write(
            &cfg,
            format!(
                r#"{{"panel_url":"https://panel.example","node_ip":"10.0.0.8","token":"panel","pve_token_file":"{}"}}"#,
                missing_token.display()
            ),
        )
        .unwrap();
        let mut out = Vec::new();
        assert!(restore_cli(&owned, &cfg, &stop, &mut out).await.is_err());
        assert!(out.is_empty());
        assert_eq!(
            fs::read(enforcement::store::state_path(&owned)).unwrap(),
            before
        );
        assert!(enforcement::store::service_blocked(&owned).unwrap());
    }

    async fn capped_guest(dir: &std::path::Path) -> (enforcement::fixture::Scripted, String) {
        let api = enforcement::fixture::Scripted::new();
        let mut config: BTreeMap<String, String> = BTreeMap::new();
        config.insert(
            "smbios1".into(),
            "uuid=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee".into(),
        );
        config.insert(
            "net0".into(),
            "virtio=BC:24:11:00:00:01,bridge=vmbr0,rate=250".into(),
        );
        let original = config["net0"].clone();
        api.insert(1, enforcement::fixture::Guest::new(true, config));
        let mut enforcer = Enforcer::from_api(dir, api.clone());
        let mut desired = Desired::default();
        desired.network.insert(
            "net0".into(),
            (
                1000.0,
                Level {
                    stage: 1,
                    fraction: 0.4,
                },
            ),
        );
        enforcer
            .reconcile(&BTreeMap::from([(1, desired)]))
            .await
            .unwrap();
        assert!(api.config(1).get("net0").unwrap().contains("rate=50"));
        (api, original)
    }

    #[tokio::test]
    async fn shutdown_restores_owned_limits_even_when_service_off_exists() {
        let dir = lifecycle::scratch("stop-gate");
        let (api, original) = capped_guest(&dir).await;
        let mut enforcer = Enforcer::from_api(&dir, api.clone());
        let journal = enforcement::store::state_path(&dir);
        let owned = fs::read(&journal).unwrap();
        let attempts = api.attempts.lock().unwrap().len();
        fs::create_dir(enforcement::store::service_off_path(&dir)).unwrap();
        assert!(release_on_stop(&dir, &mut enforcer).await.is_err());
        assert_eq!(fs::read(&journal).unwrap(), owned);
        assert_eq!(api.attempts.lock().unwrap().len(), attempts);
        assert!(api.config(1).get("net0").unwrap().contains("rate=50"));

        fs::remove_dir(enforcement::store::service_off_path(&dir)).unwrap();
        enforcement::store::write_service_off(&dir).unwrap();
        release_on_stop(&dir, &mut enforcer).await.unwrap();
        assert_eq!(api.config(1).get("net0").unwrap(), &original);
        assert!(!enforcement::has_owned(
            &enforcement::store::Store::load(&journal).unwrap()
        ));
        assert!(enforcement::store::service_blocked(&dir).unwrap());
        assert!(api.attempts.lock().unwrap().len() > attempts);
    }

    #[tokio::test]
    async fn cold_shutdown_releases_inherited_claims_without_a_marker() {
        let dir = lifecycle::scratch("cold-stop");
        let (api, original) = capped_guest(&dir).await;
        let mut cold = Enforcer::from_api(&dir, api.clone());
        shutdown_release(&dir, Some(&mut cold)).await.unwrap();
        assert_eq!(api.config(1).get("net0").unwrap(), &original);
        assert!(!enforcement::has_owned(
            &enforcement::store::Store::load(&enforcement::store::state_path(&dir)).unwrap()
        ));
        assert!(!enforcement::store::service_blocked(&dir).unwrap());

        let ambiguous = lifecycle::scratch("ambiguous-stop");
        let (api, _) = capped_guest(&ambiguous).await;
        let journal = fs::read(enforcement::store::state_path(&ambiguous)).unwrap();
        let capped = api.config(1).get("net0").cloned().unwrap();
        api.set_option(1, "smbios1", "uuid=bbbbbbbb-bbbb-cccc-dddd-eeeeeeeeeeee");
        let mut enforcer = Enforcer::from_api(&ambiguous, api.clone());
        assert!(release_on_stop(&ambiguous, &mut enforcer).await.is_err());
        assert_eq!(
            fs::read(enforcement::store::state_path(&ambiguous)).unwrap(),
            journal
        );
        assert_eq!(api.config(1).get("net0").unwrap(), &capped);
    }

    #[tokio::test]
    async fn shutdown_without_owned_claims_does_not_need_credentials() {
        let empty = lifecycle::scratch("stop-empty");
        shutdown_release::<enforcement::fixture::Scripted>(&empty, None)
            .await
            .unwrap();
        assert!(!enforcement::store::service_blocked(&empty).unwrap());

        let foreign = lifecycle::scratch("stop-foreign");
        let mut store = enforcement::store::Store::empty();
        store.vms.insert(
            8,
            enforcement::store::VmRec {
                network: BTreeMap::from([(
                    "net0".into(),
                    enforcement::store::NetRec {
                        identity: "virtio=AA".into(),
                        claim: None,
                        saw_foreign: true,
                        foreign_rate: Some("12.5".into()),
                    },
                )]),
                ..enforcement::store::VmRec::default()
            },
        );
        store
            .save(&enforcement::store::state_path(&foreign))
            .unwrap();
        let bytes = fs::read(enforcement::store::state_path(&foreign)).unwrap();
        shutdown_release::<enforcement::fixture::Scripted>(&foreign, None)
            .await
            .unwrap();
        assert_eq!(
            fs::read(enforcement::store::state_path(&foreign)).unwrap(),
            bytes
        );
        assert!(!enforcement::store::service_blocked(&foreign).unwrap());

        let owned = lifecycle::scratch("stop-unconnected");
        owned_cpu(&owned);
        let before = fs::read(enforcement::store::state_path(&owned)).unwrap();
        assert!(
            shutdown_release::<enforcement::fixture::Scripted>(&owned, None)
                .await
                .is_err()
        );
        assert_eq!(
            fs::read(enforcement::store::state_path(&owned)).unwrap(),
            before
        );
        assert!(!enforcement::store::service_blocked(&owned).unwrap());
    }

    #[test]
    fn writer_lock_blocks_a_second_process_during_mode_change() {
        if let Ok(dir) = std::env::var("PVE_QOS_HOLD_WRITER_LOCK") {
            let _guard = lifecycle::lock_writers_blocking(std::path::Path::new(&dir)).unwrap();
            fs::write(std::path::Path::new(&dir).join("ready"), b"1").unwrap();
            while !std::path::Path::new(&dir).join("release").exists() {
                std::thread::sleep(Duration::from_millis(20));
            }
            drop(_guard);
            std::process::exit(0);
        }
        let dir = lifecycle::scratch("lock");
        let release = dir.join("release");
        struct Release(std::path::PathBuf);
        impl Drop for Release {
            fn drop(&mut self) {
                let _ = fs::write(&self.0, b"1");
            }
        }
        let _release = Release(release.clone());
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .env("PVE_QOS_HOLD_WRITER_LOCK", &dir)
            .args([
                "--exact",
                "tests::writer_lock_blocks_a_second_process_during_mode_change",
                "--test-threads=1",
            ])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::inherit())
            .spawn()
            .unwrap();
        let ready = dir.join("ready");
        let deadline = Instant::now() + Duration::from_secs(10);
        while !ready.exists() {
            if Instant::now() > deadline {
                let _ = child.kill();
                panic!("lock holder did not start");
            }
            if let Some(status) = child.try_wait().unwrap() {
                panic!("lock holder exited early: {status}");
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        lifecycle::arm_service_off(&dir).unwrap();
        let mode = Arc::new(std::sync::atomic::AtomicU8::new(1));
        let phase = Arc::new(std::sync::atomic::AtomicU8::new(0));
        let seen = Arc::new(std::sync::atomic::AtomicU8::new(0));
        let dir_lock = dir.clone();
        let mode_lock = Arc::clone(&mode);
        let phase_lock = Arc::clone(&phase);
        let seen_lock = Arc::clone(&seen);
        let handle = std::thread::spawn(move || {
            phase_lock.store(1, Ordering::Relaxed);
            let guard = lifecycle::lock_writers_blocking(&dir_lock).unwrap();
            seen_lock.store(mode_lock.load(Ordering::Relaxed), Ordering::Relaxed);
            phase_lock.store(2, Ordering::Relaxed);
            guard
        });
        while phase.load(Ordering::Relaxed) == 0 {
            if Instant::now() > deadline {
                panic!("writer did not reach the lock");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        std::thread::sleep(Duration::from_millis(150));
        assert_eq!(
            phase.load(Ordering::Relaxed),
            1,
            "second process did not block the writer"
        );
        mode.store(2, Ordering::Relaxed);
        fs::write(&release, b"1").unwrap();
        while phase.load(Ordering::Relaxed) != 2 {
            if Instant::now() > deadline + Duration::from_secs(10) {
                panic!("writer did not acquire the lock after release");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let _guard = handle.join().unwrap();
        assert_eq!(seen.load(Ordering::Relaxed), 2);
        assert!(enforcement::store::service_blocked(&dir).unwrap());
        let status = child.wait().unwrap();
        assert!(status.success());
    }

    #[test]
    fn restore_failures_do_not_echo_tokens() {
        let error = anyhow::anyhow!(
            "header PVEAPIToken=root@pam!qos=secret-value body {{\"token\":\"panel-secret\"}}"
        );
        let clean = sanitize_failure(&error);
        assert!(!clean.contains("secret-value"), "{clean}");
        assert!(!clean.contains("panel-secret"), "{clean}");
        assert!(clean.contains("PVEAPIToken=[redacted]"), "{clean}");
        assert!(clean.contains("\"token\":\"[redacted]\""), "{clean}");
    }

    #[test]
    fn writer_lock_does_not_follow_a_symlink() {
        let dir = lifecycle::scratch("lock-link");
        let victim = dir.join("victim");
        fs::write(&victim, b"keep").unwrap();
        std::os::unix::fs::symlink(&victim, dir.join(lifecycle::WRITER_LOCK)).unwrap();
        assert!(lifecycle::lock_writers_blocking(&dir).is_err());
        assert_eq!(fs::read(&victim).unwrap(), b"keep");
        let real = lifecycle::scratch("lock-real");
        let linked = dir.join("linked-state");
        std::os::unix::fs::symlink(&real, &linked).unwrap();
        assert!(lifecycle::lock_writers_blocking(&linked).is_err());
        assert!(!real.join(lifecycle::WRITER_LOCK).exists());
    }

    #[tokio::test]
    async fn mode_change_does_not_drop_the_writer_lock_during_update() {
        let dir = lifecycle::scratch("inflight");
        let api = enforcement::fixture::Scripted::new();
        let mut config = BTreeMap::new();
        config.insert(
            "net0".into(),
            "virtio=BC:24:11:00:00:01,bridge=vmbr0,rate=250".into(),
        );
        api.insert(1, enforcement::fixture::Guest::new(true, config));
        api.gate.store(true, Ordering::Relaxed);
        let mut enforcer = Enforcer::from_api(&dir, api.clone());
        let mut desired = Desired::default();
        desired.network.insert(
            "net0".into(),
            (
                1000.0,
                Level {
                    stage: 1,
                    fraction: 0.4,
                },
            ),
        );
        let want = BTreeMap::from([(1, desired)]);
        let dir_job = dir.clone();
        let job = tokio::spawn(async move {
            reconcile_holding_lock(&dir_job, &mut enforcer, &want, || true).await
        });
        let deadline = Instant::now() + Duration::from_secs(5);
        while api.attempts.lock().unwrap().is_empty() {
            if Instant::now() > deadline {
                panic!("update did not start");
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let dir_wait = dir.clone();
        let blocked = tokio::spawn(async move { lifecycle::lock_writers(&dir_wait).await });
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(
            !blocked.is_finished(),
            "writer lock was dropped while the update was still running"
        );
        api.gate.store(false, Ordering::Relaxed);
        job.await.unwrap().unwrap();
        blocked.await.unwrap().unwrap();
    }

    #[test]
    fn telemetry_snapshot_maps_disk_order_origin_and_stage_limits() {
        let vm = Allocation {
            service_id: 42,
            report_target: ReportTarget::International { cluster_id: 3 },
            ports: BTreeMap::from([("net0".into(), 1000)]),
            cores: Some(4.0),
            // [iops_rd, iops_wr, mbps_rd, mbps_wr]
            disk: Some([5000.0, 3000.0, 400.0, 200.0]),
        };
        let mut meter = Meter::new(&vm);
        let mut net_score = Score::default();
        net_score.stage = 1;
        net_score.points = -3.25;
        meter.network.insert("net0".into(), net_score);
        meter.cpu.stage = 2;
        meter.cpu.points = -12.0;
        meter.disk.stage = 1;
        meter.disk.points = -1.5;
        let desired = Desired {
            network: BTreeMap::from([(
                "net0".into(),
                (
                    1000.0,
                    Level {
                        stage: 1,
                        fraction: 0.4,
                    },
                ),
            )]),
            cpu: Some((
                4.0,
                Level {
                    stage: 2,
                    fraction: 0.25,
                },
            )),
            disk: Some((
                [5000.0, 3000.0, 400.0, 200.0],
                Level {
                    stage: 1,
                    fraction: 0.5,
                },
            )),
        };

        let meters = BTreeMap::from([(200, meter)]);
        let vms = BTreeMap::from([(200, vm)]);
        let targets = BTreeMap::from([(200, desired)]);
        let (snap, stages) = build_telemetry_snapshot(&meters, &vms, &targets, 1798822700);
        assert_eq!(snap.reported_at, 1798822700);
        assert_eq!(snap.vms.len(), 1);
        let item = &snap.vms[0];
        assert_eq!(item.vmid, 200);
        assert_eq!(item.service_id, 42);
        assert_eq!(item.origin, "international");
        assert_eq!(item.network["net0"].stage, 1);
        assert_eq!(item.network["net0"].points, -3.25);
        assert_eq!(item.network["net0"].limit_mbps, 400.0);
        assert_eq!(item.network["net0"].base_mbps, 1000.0);
        let cpu = item.cpu.as_ref().unwrap();
        assert_eq!(cpu.stage, 2);
        assert_eq!(cpu.limit_cores, 1.0);
        assert_eq!(cpu.base_cores, 4.0);
        let disk = item.disk.as_ref().unwrap();
        assert_eq!(disk.stage, 1);
        assert_eq!(disk.base.iops_rd, 5000.0);
        assert_eq!(disk.base.iops_wr, 3000.0);
        assert_eq!(disk.base.mbps_rd, 400.0);
        assert_eq!(disk.base.mbps_wr, 200.0);
        assert_eq!(disk.limit.iops_rd, 2500.0);
        assert_eq!(disk.limit.mbps_rd, 200.0);
        assert_eq!(stages[&200].1, Some(2));
        assert_eq!(stages[&200].2, Some(1));
    }

    #[test]
    fn non_active_mode_emits_empty_telemetry_immediately_and_every_30s() {
        let base = Instant::now();
        // 首次冷启动处于 Waiting/Paused：立刻发一次空快照清理重启前可能残留的旧状态
        assert!(should_send_empty_telemetry(false, None, base));
        // 刚发过空快照（未满 30 秒且非刚退出 Active）：不重复发送
        assert!(!should_send_empty_telemetry(false, Some(base), base + Duration::from_secs(29)));
        // 满 30 秒后周期补发空快照，防止单次丢包残留旧状态
        assert!(should_send_empty_telemetry(false, Some(base), base + Duration::from_secs(30)));
        // 刚从 Active 退出即使 1 秒前刚上报过，也立刻发送空快照
        assert!(should_send_empty_telemetry(true, Some(base), base + Duration::from_secs(1)));
    }
}
