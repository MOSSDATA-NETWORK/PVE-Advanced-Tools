//! Apply and lift VM network, CPU, and disk caps through the local Proxmox API.
//!
//! Reconciliation writes the caller's targets, and puts back the previous values
//! when a VM or a resource leaves the desired set. Only options this adapter
//! took ownership of are restored.

mod decide;
mod math;
mod model;
mod pve;
pub(crate) mod store;

use std::collections::BTreeMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use model::LiveVm;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Level {
    pub stage: u8,
    pub fraction: f64,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Desired {
    /// Interface name to (plan Mbps, target). Only `net0` and `net2` are written.
    pub network: BTreeMap<String, (f64, Level)>,
    /// Plan cores and target. The written cap is cores × fraction.
    pub cpu: Option<(f64, Level)>,
    /// Read IOPS, write IOPS, read MiB/s, write MiB/s, plus the target.
    pub disk: Option<([f64; 4], Level)>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Caps {
    /// Observed megabits per second. A card with no positive rate reports its plan.
    pub network: BTreeMap<String, f64>,
    pub cpu: Option<f64>,
    pub disk: Option<[f64; 4]>,
}

#[derive(Debug)]
pub struct ReconcileOutcome {
    /// False if a stop or mode change interrupted the batch, even after some writes.
    pub completed: bool,
    pub caps: BTreeMap<u32, Caps>,
    /// A failed write can still have a valid pre-write observation for this VM.
    pub failures: Vec<(u32, String)>,
}

pub(crate) trait VmApi: Send + Sync {
    fn probe(&self) -> impl Future<Output = Result<(), pve::ApiError>> + Send;
    fn vm_status(
        &self,
        vmid: u32,
    ) -> impl Future<Output = Result<pve::VmStatus, pve::ApiError>> + Send;
    fn config(
        &self,
        vmid: u32,
    ) -> impl Future<Output = Result<BTreeMap<String, String>, pve::ApiError>> + Send;
    fn pending(
        &self,
        vmid: u32,
    ) -> impl Future<Output = Result<Vec<model::Pend>, pve::ApiError>> + Send;
    fn update(
        &self,
        vmid: u32,
        digest: &str,
        sets: &BTreeMap<String, String>,
        deletes: &[String],
    ) -> impl Future<Output = Result<(), pve::ApiError>> + Send;
}

impl VmApi for pve::Pve {
    async fn probe(&self) -> Result<(), pve::ApiError> {
        pve::Pve::probe(self).await
    }
    async fn vm_status(&self, vmid: u32) -> Result<pve::VmStatus, pve::ApiError> {
        pve::Pve::vm_status(self, vmid).await
    }
    async fn config(&self, vmid: u32) -> Result<BTreeMap<String, String>, pve::ApiError> {
        pve::Pve::config(self, vmid).await
    }
    async fn pending(&self, vmid: u32) -> Result<Vec<model::Pend>, pve::ApiError> {
        pve::Pve::pending(self, vmid).await
    }
    async fn update(
        &self,
        vmid: u32,
        digest: &str,
        sets: &BTreeMap<String, String>,
        deletes: &[String],
    ) -> Result<(), pve::ApiError> {
        pve::Pve::update(self, vmid, digest, sets, deletes).await
    }
}

pub struct Enforcer<T = pve::Pve> {
    http: T,
    state_dir: PathBuf,
    state_path: PathBuf,
}

impl Enforcer<pve::Pve> {
    pub fn new(node: &str, token: &str, ca: &Path, state_dir: &Path) -> anyhow::Result<Self> {
        if !state_dir.is_dir() {
            anyhow::bail!("{} is not a directory", state_dir.display());
        }
        let http = pve::Pve::new(node, token, ca)?;
        Ok(Self::from_api(state_dir, http))
    }
}

impl<T> Enforcer<T> {
    pub(crate) fn from_api(state_dir: &Path, http: T) -> Self {
        Self {
            http,
            state_dir: state_dir.to_path_buf(),
            state_path: store::state_path(state_dir),
        }
    }
}

impl<T: VmApi> Enforcer<T> {
    fn refuse_service_off(&self) -> anyhow::Result<()> {
        if store::service_blocked(&self.state_dir)? {
            anyhow::bail!("service-off: refusing to apply caps");
        }
        Ok(())
    }

    /// Read-only authenticated GET of the local node status.
    pub async fn probe(&self) -> anyhow::Result<()> {
        self.http
            .probe()
            .await
            .map_err(|error| anyhow::anyhow!("{error}"))
    }

    #[cfg(test)]
    pub async fn reconcile(
        &mut self,
        desired: &BTreeMap<u32, Desired>,
    ) -> anyhow::Result<BTreeMap<u32, Caps>> {
        self.reconcile_while(desired, || true).await
    }

    #[cfg(test)]
    pub async fn reconcile_while(
        &mut self,
        desired: &BTreeMap<u32, Desired>,
        is_current: impl Fn() -> bool,
    ) -> anyhow::Result<BTreeMap<u32, Caps>> {
        let observed = self.reconcile_while_outcome(desired, is_current).await?;
        if let Some((vmid, error)) = observed.failures.first() {
            anyhow::bail!("VM {vmid}: {error}");
        }
        Ok(observed.caps)
    }

    /// Per-guest failures do not invalidate the observations from a completed batch.
    pub async fn reconcile_while_outcome(
        &mut self,
        desired: &BTreeMap<u32, Desired>,
        is_current: impl Fn() -> bool,
    ) -> anyhow::Result<ReconcileOutcome> {
        self.refuse_service_off()?;
        validate(desired)?;
        let mut saved = store::Store::load(&self.state_path)?;
        let mut ids: Vec<u32> = desired
            .keys()
            .copied()
            .chain(saved.vms.keys().copied())
            .collect();
        ids.sort_unstable();
        ids.dedup();

        let mut caps = BTreeMap::new();
        let mut dirty = false;
        let mut failures = Vec::new();
        let mut completed = true;

        for vmid in ids {
            if !is_current() {
                completed = false;
                break;
            }
            let observed = self.read_vm(vmid).await;
            // Finish an in-flight write and its readback, but never start another
            // guest's write using a policy revoked while the reads were in flight.
            if !is_current() {
                completed = false;
                break;
            }
            let outcome = match observed {
                Ok(View::Ready(live)) => live,
                Ok(View::Skip) => continue,
                Ok(View::Gone) => {
                    if saved.vms.remove(&vmid).is_some() {
                        dirty = true;
                    }
                    continue;
                }
                Err(pve::ApiError::Auth(error)) => {
                    return Err(anyhow::anyhow!("VM {vmid}: {error}"))
                }
                Err(pve::ApiError::NotFound) => {
                    if saved.vms.remove(&vmid).is_some() {
                        dirty = true;
                    }
                    continue;
                }
                Err(error) => {
                    failures.push((vmid, error.to_string()));
                    continue;
                }
            };
            let prior = saved.vms.get(&vmid).cloned();
            if !desired.contains_key(&vmid)
                && prior
                    .as_ref()
                    .is_some_and(|rec| decide::identity_blocks_release(rec, &outcome))
            {
                failures.push((vmid, "identity is ambiguous".into()));
                continue;
            }
            let decision =
                decide::decide(&outcome, desired.get(&vmid), saved.vms.get(&vmid).cloned());
            let writing = !decision.sets.is_empty() || !decision.deletes.is_empty();
            if decision.changed {
                install(&mut saved, vmid, decision.rec.clone());
                dirty = true;
            }
            if writing {
                if dirty {
                    saved.save(&self.state_path)?;
                    dirty = false;
                }
                self.refuse_service_off()?;
                match self
                    .http
                    .update(vmid, &outcome.digest, &decision.sets, &decision.deletes)
                    .await
                {
                    Ok(()) => {
                        let release = saved.vms.get(&vmid).is_some_and(decide::has_release_intent);
                        if release {
                            // A pause, a removed VM, or one class inside a mixed update.
                            // Do not ack a restoring claim until readback shows the journaled
                            // value; a bare HTTP 200 can lie. Pure cap updates still ack below.
                            if let Some(error) = self.confirm_release(vmid, &mut saved).await? {
                                failures.push((vmid, error));
                            } else if desired.contains_key(&vmid) {
                                caps.insert(vmid, decision.applied_caps.clone());
                            }
                        } else {
                            if let Some(rec) = saved.vms.get_mut(&vmid) {
                                decide::acknowledge(rec, &decision);
                                if decide::vacant(rec) {
                                    saved.vms.remove(&vmid);
                                }
                            }
                            saved.save(&self.state_path)?;
                            if desired.contains_key(&vmid) {
                                caps.insert(vmid, decision.applied_caps);
                            }
                        }
                    }
                    Err(pve::ApiError::Auth(error)) => {
                        return Err(anyhow::anyhow!("VM {vmid}: {error}"));
                    }
                    Err(pve::ApiError::NotFound) => {
                        saved.vms.remove(&vmid);
                        saved.save(&self.state_path)?;
                    }
                    Err(pve::ApiError::Soft(_)) => {
                        if desired.contains_key(&vmid) {
                            caps.insert(vmid, decision.live_caps);
                        }
                    }
                    Err(error) => {
                        failures.push((vmid, error.to_string()));
                        if desired.contains_key(&vmid) {
                            caps.insert(vmid, decision.live_caps);
                        }
                    }
                }
            } else if desired.contains_key(&vmid) {
                caps.insert(vmid, decision.live_caps);
            }
        }
        if dirty {
            saved.save(&self.state_path)?;
        }
        Ok(ReconcileOutcome {
            completed,
            caps,
            failures,
        })
    }

    async fn read_vm(&self, vmid: u32) -> Result<View, pve::ApiError> {
        let status = match self.http.vm_status(vmid).await {
            Ok(status) => status,
            Err(pve::ApiError::NotFound) => return Ok(View::Gone),
            Err(error) => return Err(error),
        };
        let config = match self.http.config(vmid).await {
            Ok(config) => config,
            Err(pve::ApiError::NotFound) => return Ok(View::Gone),
            Err(error) => return Err(error),
        };
        if status.template || config.get("template").is_some_and(|value| value == "1") {
            return Ok(View::Skip);
        }
        let pending = self.http.pending(vmid).await?;
        Ok(View::Ready(model::prepare(status.running, config, pending)))
    }

    /// Restore every still-owned field to its journaled pre-QoS value.
    /// Ownership is removed only after a later read shows that value.
    /// The caller holds the writer lock and has already created `service-off`.
    pub async fn restore_owned(&mut self, stop: &AtomicBool) -> anyhow::Result<()> {
        let mut saved = store::Store::load(&self.state_path)?;
        let mut ids: Vec<u32> = saved
            .vms
            .iter()
            .filter(|(_, rec)| decide::owns(rec))
            .map(|(id, _)| *id)
            .collect();
        ids.sort_unstable();
        for vmid in ids {
            if stop.load(Ordering::Relaxed) {
                anyhow::bail!("restore interrupted");
            }
            self.restore_vm(vmid, &mut saved).await?;
        }
        if has_owned(&saved) {
            anyhow::bail!("restore incomplete");
        }
        Ok(())
    }

    async fn restore_vm(&mut self, vmid: u32, saved: &mut store::Store) -> anyhow::Result<()> {
        let Some(original) = saved.vms.get(&vmid).cloned() else {
            return Ok(());
        };
        if !decide::owns(&original) {
            return Ok(());
        }
        let live = match self.read_vm(vmid).await {
            Ok(View::Ready(live)) => live,
            Ok(View::Skip | View::Gone) => {
                anyhow::bail!("VM {vmid} is not a restorable guest")
            }
            Err(pve::ApiError::Auth(error)) => return Err(anyhow::anyhow!("VM {vmid}: {error}")),
            Err(error) => anyhow::bail!("VM {vmid}: {error}"),
        };
        if live.locked || live.force_hold || live.digest.is_empty() {
            anyhow::bail!("VM {vmid} is blocked");
        }
        if decide::identity_blocks_release(&original, &live) {
            anyhow::bail!("VM {vmid} identity is ambiguous");
        }
        let decision = decide::decide(&live, None, Some(original));
        let writing = !decision.sets.is_empty() || !decision.deletes.is_empty();
        if !writing {
            if decision.rec.as_ref().is_none_or(|rec| !decide::owns(rec)) {
                install(saved, vmid, decision.rec.clone());
                saved.save(&self.state_path)?;
                return Ok(());
            }
            anyhow::bail!("VM {vmid} is blocked or pending");
        }
        install(saved, vmid, decision.rec.clone());
        saved.save(&self.state_path)?;
        let write_result = self
            .http
            .update(vmid, &live.digest, &decision.sets, &decision.deletes)
            .await;
        let readback = self.read_vm(vmid).await;
        if let Ok(View::Ready(after)) = readback {
            if let Some(rec) = saved.vms.get_mut(&vmid) {
                decide::prove_readback(rec, &after);
            }
            compact(saved, vmid);
            saved.save(&self.state_path)?;
        }
        match write_result {
            Ok(()) => {}
            Err(pve::ApiError::Auth(error)) => return Err(anyhow::anyhow!("VM {vmid}: {error}")),
            Err(error) => {
                if still_owned(saved, vmid) {
                    return Err(anyhow::anyhow!("VM {vmid}: {error}"));
                }
            }
        }
        if still_owned(saved, vmid) {
            anyhow::bail!("VM {vmid} restore was not verified");
        }
        Ok(())
    }

    async fn confirm_release(
        &mut self,
        vmid: u32,
        saved: &mut store::Store,
    ) -> anyhow::Result<Option<String>> {
        // The intent was saved before the PUT. Leave it intact if we cannot verify the guest.
        let after = match self.read_vm(vmid).await {
            Ok(View::Ready(after)) => after,
            Ok(View::Skip | View::Gone) => return Ok(Some("release was not verified".into())),
            Err(pve::ApiError::Auth(error)) => anyhow::bail!("VM {vmid}: {error}"),
            Err(error) => return Ok(Some(format!("release was not verified: {error}"))),
        };
        if let Some(rec) = saved.vms.get_mut(&vmid) {
            decide::prove_readback(rec, &after);
        }
        compact(saved, vmid);
        saved.save(&self.state_path)?;
        Ok(saved
            .vms
            .get(&vmid)
            .is_some_and(decide::has_release_intent)
            .then(|| "release was not verified".into()))
    }
}

enum View {
    Gone,
    Skip,
    Ready(LiveVm),
}

pub(crate) fn has_owned(store: &store::Store) -> bool {
    store.vms.values().any(decide::owns)
}

fn still_owned(store: &store::Store, vmid: u32) -> bool {
    store.vms.get(&vmid).is_some_and(decide::owns)
}

fn compact(store: &mut store::Store, vmid: u32) {
    if store.vms.get(&vmid).is_some_and(decide::vacant) {
        store.vms.remove(&vmid);
    }
}

fn install(store: &mut store::Store, vmid: u32, rec: Option<store::VmRec>) {
    match rec {
        Some(rec) if !decide::vacant(&rec) => {
            store.vms.insert(vmid, rec);
        }
        _ => {
            store.vms.remove(&vmid);
        }
    }
}

fn validate(desired: &BTreeMap<u32, Desired>) -> anyhow::Result<()> {
    for (vmid, spec) in desired {
        for (iface, (plan, level)) in &spec.network {
            check_level(*vmid, level)?;
            if !plan.is_finite() || *plan < 0.0 {
                anyhow::bail!("VM {vmid} {iface}: plan Mbps must be finite and >= 0");
            }
        }
        if let Some((_, level)) = &spec.cpu {
            check_level(*vmid, level)?;
        }
        if let Some((limits, level)) = &spec.disk {
            check_level(*vmid, level)?;
            if limits
                .iter()
                .any(|value| !value.is_finite() || *value < 0.0)
            {
                anyhow::bail!("VM {vmid}: disk plan must be finite and >= 0");
            }
        }
    }
    Ok(())
}

fn check_level(vmid: u32, level: &Level) -> anyhow::Result<()> {
    if level.stage > 9 || !level.fraction.is_finite() || level.fraction < 0.0 {
        anyhow::bail!("VM {vmid}: stage must be 0..=9 and fraction must be finite and >= 0");
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod fixture {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Copy, PartialEq, Eq)]
    pub(crate) enum Write {
        Apply,
        ApplyThenDenyRead,
        /// HTTP 200 while the guest config is left unchanged.
        OkNoApply,
        SoftNoApply,
        SoftApply,
        Hard,
    }

    #[derive(Clone)]
    pub(crate) struct Guest {
        pub running: bool,
        pub template: bool,
        pub missing: bool,
        pub status_error: Option<(reqwest::StatusCode, &'static str)>,
        pub config: BTreeMap<String, String>,
        pub pending: Vec<model::Pend>,
        pub write: Write,
        pub trip: Option<Arc<AtomicBool>>,
        generation: u64,
    }

    impl Guest {
        pub(crate) fn new(running: bool, config: BTreeMap<String, String>) -> Self {
            let mut config = config;
            config.entry("digest".into()).or_insert_with(|| "d0".into());
            Self {
                running,
                template: false,
                missing: false,
                status_error: None,
                config,
                pending: Vec::new(),
                write: Write::Apply,
                trip: None,
                generation: 0,
            }
        }
    }

    #[derive(Default)]
    struct World {
        vms: BTreeMap<u32, Guest>,
    }

    #[derive(Clone)]
    pub(crate) struct Scripted {
        world: Arc<Mutex<World>>,
        pub attempts: Arc<Mutex<Vec<u32>>>,
        /// While true, `update` waits after recording the attempt.
        pub gate: Arc<AtomicBool>,
    }

    impl Scripted {
        pub(crate) fn new() -> Self {
            Self {
                world: Arc::new(Mutex::new(World::default())),
                attempts: Arc::new(Mutex::new(Vec::new())),
                gate: Arc::new(AtomicBool::new(false)),
            }
        }
        pub(crate) fn insert(&self, vmid: u32, guest: Guest) {
            self.world.lock().expect("guest").vms.insert(vmid, guest);
        }
        pub(crate) fn config(&self, vmid: u32) -> BTreeMap<String, String> {
            self.world.lock().expect("guest").vms[&vmid].config.clone()
        }
        pub(crate) fn set_write(&self, vmid: u32, write: Write) {
            self.world
                .lock()
                .expect("guest")
                .vms
                .get_mut(&vmid)
                .unwrap()
                .write = write;
        }
        pub(crate) fn set_running(&self, vmid: u32, running: bool) {
            self.world
                .lock()
                .expect("guest")
                .vms
                .get_mut(&vmid)
                .unwrap()
                .running = running;
        }
        pub(crate) fn set_pending(&self, vmid: u32, pending: Vec<model::Pend>) {
            self.world
                .lock()
                .expect("guest")
                .vms
                .get_mut(&vmid)
                .unwrap()
                .pending = pending;
        }
        pub(crate) fn set_missing(&self, vmid: u32, missing: bool) {
            self.world
                .lock()
                .expect("guest")
                .vms
                .get_mut(&vmid)
                .unwrap()
                .missing = missing;
        }
        pub(crate) fn set_option(&self, vmid: u32, key: &str, value: &str) {
            self.world
                .lock()
                .expect("guest")
                .vms
                .get_mut(&vmid)
                .unwrap()
                .config
                .insert(key.to_string(), value.to_string());
        }
        pub(crate) fn set_trip(&self, vmid: u32, trip: Arc<AtomicBool>) {
            self.world
                .lock()
                .expect("guest")
                .vms
                .get_mut(&vmid)
                .unwrap()
                .trip = Some(trip);
        }
    }

    fn apply(guest: &mut Guest, sets: &BTreeMap<String, String>, deletes: &[String]) {
        for key in deletes {
            guest.config.remove(key);
        }
        for (key, value) in sets {
            guest.config.insert(key.clone(), value.clone());
        }
        guest.generation += 1;
        guest
            .config
            .insert("digest".into(), format!("d{}", guest.generation));
        guest.pending.retain(|pend| {
            let key = pend.key.trim_start_matches('!');
            !sets.contains_key(key) && !deletes.iter().any(|item| item == key)
        });
    }

    impl VmApi for Scripted {
        async fn probe(&self) -> Result<(), pve::ApiError> {
            Ok(())
        }
        async fn vm_status(&self, vmid: u32) -> Result<pve::VmStatus, pve::ApiError> {
            let world = self.world.lock().expect("guest");
            let guest = world.vms.get(&vmid).ok_or(pve::ApiError::NotFound)?;
            if let Some((status, message)) = guest.status_error {
                return Err(pve::classify(status, message));
            }
            if guest.missing {
                return Err(pve::ApiError::NotFound);
            }
            Ok(pve::VmStatus {
                running: guest.running,
                template: guest.template,
            })
        }
        async fn config(&self, vmid: u32) -> Result<BTreeMap<String, String>, pve::ApiError> {
            let world = self.world.lock().expect("guest");
            let guest = world.vms.get(&vmid).ok_or(pve::ApiError::NotFound)?;
            if guest.missing {
                return Err(pve::ApiError::NotFound);
            }
            Ok(guest.config.clone())
        }
        async fn pending(&self, vmid: u32) -> Result<Vec<model::Pend>, pve::ApiError> {
            let world = self.world.lock().expect("guest");
            let guest = world.vms.get(&vmid).ok_or(pve::ApiError::NotFound)?;
            if guest.missing {
                return Err(pve::ApiError::NotFound);
            }
            Ok(guest.pending.clone())
        }
        async fn update(
            &self,
            vmid: u32,
            digest: &str,
            sets: &BTreeMap<String, String>,
            deletes: &[String],
        ) -> Result<(), pve::ApiError> {
            self.attempts.lock().expect("attempts").push(vmid);
            while self.gate.load(Ordering::Relaxed) {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            let mut world = self.world.lock().expect("guest");
            let guest = world.vms.get_mut(&vmid).ok_or(pve::ApiError::NotFound)?;
            if let Some(flag) = guest.trip.clone() {
                flag.store(true, Ordering::Relaxed);
            }
            if guest.missing {
                return Err(pve::ApiError::NotFound);
            }
            if guest.config.get("digest").map(String::as_str) != Some(digest) {
                return Err(pve::ApiError::Soft("digest mismatch".into()));
            }
            match guest.write {
                Write::Hard => Err(pve::ApiError::Hard("write failed".into())),
                Write::OkNoApply => Ok(()),
                Write::SoftNoApply => Err(pve::ApiError::Soft("VM is locked (backup)".into())),
                Write::SoftApply => {
                    apply(guest, sets, deletes);
                    Err(pve::ApiError::Soft("detected changed data".into()))
                }
                Write::Apply | Write::ApplyThenDenyRead => {
                    apply(guest, sets, deletes);
                    if guest.write == Write::ApplyThenDenyRead {
                        guest.status_error = Some((reqwest::StatusCode::FORBIDDEN, "denied"));
                    }
                    Ok(())
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;

    pub(crate) const CA: &str = "-----BEGIN CERTIFICATE-----
MIIDBzCCAe+gAwIBAgIUIT50HO7pI6DgWbYLW8qNa/PjhtowDQYJKoZIhvcNAQEL
BQAwEzERMA8GA1UEAwwIcHZlLXRlc3QwHhcNMjYxMjA5MTAyMDI3WhcNMjYxMjEw
MTAyMDI3WjATMREwDwYDVQQDDAhwdmUtdGVzdDCCASIwDQYJKoZIhvcNAQEBBQAD
ggEPADCCAQoCggEBAN5cCRByjIyEPo+vk7EdejrTdLJ2rkDrXs/UtmL6fkc8T9ju
KJAHpXtQxNsUeZ/sO+ClfexXRUZ/nW4XfkDPuVrCpzEmBka41RU12s0dQcAxmMGo
2Pk5xakGaI+zB4+BZW+Z6RbqQF2uAcSbnjHjmnxGSnD04I1wLyprbrJOsgX2bYFM
JNscOFPKTsE6t/ASPpKEHqM/xpqNukJqSLFhKcg3Rrc1YIFYXBhZacbEwjGzXpGV
xIapBfZ8mTpX+2M/ILSmF2PFUSmQgbB6b6Imm4fwdYqRO3cptE32vyH8wnDrOgPj
WZSbFcLCp8n+qyGFUQqfKC9+AVeDdiglX498JUcCAwEAAaNTMFEwHQYDVR0OBBYE
FPQFC7UJHPn9X8c2WjT3zBAGbR0wMB8GA1UdIwQYMBaAFPQFC7UJHPn9X8c2WjT3
zBAGbR0wMA8GA1UdEwEB/wQFMAMBAf8wDQYJKoZIhvcNAQELBQADggEBAG2/uEND
s1/NwsqDXMnY2GO16EpCXAZfCQUz5syCePyX84PWkOrqEdpu25eoDkc+flKtTcuo
/WLZFOJkVzNDdccwrof10RGY7VVd9yiGG02VJQNy5a8OaQ1mQ1m5OPQ/+OFK6OJP
JIwTuLK1ZZB3mJJhe2ZmETpIJv9Ex8T2GsiwLe7a20/Hp3GxG9V4MWIzIcrRWG9n
XjorbJyHdd/p4vHJkg0flQ+QeYehUZB3HxO5oojwVb4zPgr13MZ3QOzb6m5gxz3c
q+Tq+weq9BUnuFUtbzT/wvrKGYkDrl0m/FCchT3RiqGvKgYOBJsKshwbYqjLXw/X
mPl/1reXPLGoMiI=
-----END CERTIFICATE-----
";

    fn scratch() -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "qos-enforcer-new-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&path).unwrap();
        path
    }

    #[test]
    fn new_rejects_a_bad_node_token_or_directory_and_accepts_a_ca() {
        let dir = scratch();
        let ca = dir.join("ca.pem");
        std::fs::write(&ca, CA).unwrap();
        let Err(error) = Enforcer::new("bad/node", "user@pam!id=secret", &ca, &dir) else {
            panic!("bad node was accepted");
        };
        assert!(error.to_string().contains("hostname"), "{error}");
        let Err(error) = Enforcer::new("pve1", "token\nwith-break", &ca, &dir) else {
            panic!("broken token was accepted");
        };
        assert!(error.to_string().contains("token"), "{error}");
        let missing = dir.join("absent");
        let Err(error) = Enforcer::new("pve1", "user@pam!id=secret", &ca, &missing) else {
            panic!("missing directory was accepted");
        };
        assert!(error.to_string().contains("directory"), "{error}");
        Enforcer::new("pve1", "PVEAPIToken=user@pam!id=secret", &ca, &dir).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    use super::fixture::{Guest, Scripted, Write};
    use std::sync::Arc;

    const NIC: &str = "virtio=BC:24:11:00:00:01,bridge=vmbr0,firewall=1";
    const NIC2: &str = "virtio=BC:24:11:00:00:02,bridge=vmbr0";
    const DISK: &str = "data:442/vm-442-disk-0.qcow2,cache=writeback,iops_rd=2400,iops_rd_max=2400,iops_wr=2400,iops_wr_max=2400,mbps_rd=200,mbps_rd_max=200,mbps_wr=200,mbps_wr_max=200,size=20G";

    fn qos_scratch(label: &str) -> std::path::PathBuf {
        crate::lifecycle::scratch(label)
    }

    fn caps(vmid: u32, spec: Desired) -> BTreeMap<u32, Desired> {
        BTreeMap::from([(vmid, spec)])
    }

    fn level(stage: u8, fraction: f64) -> Level {
        Level { stage, fraction }
    }

    fn desired(stage: u8, fraction: f64) -> Desired {
        let mut desired = Desired::default();
        let plan = level(stage, fraction);
        desired.network.insert("net0".into(), (1000.0, plan));
        desired.network.insert("net2".into(), (1000.0, plan));
        desired.cpu = Some((2.0, plan));
        desired.disk = Some(([2400.0, 2400.0, 200.0, 200.0], plan));
        desired
    }

    fn guest(running: bool) -> (Guest, BTreeMap<String, String>) {
        let config = BTreeMap::from([
            (
                "smbios1".into(),
                "uuid=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee".into(),
            ),
            ("net0".into(), format!("{NIC},rate=250")),
            ("net2".into(), NIC2.into()),
            ("scsi0".into(), DISK.into()),
        ]);
        (Guest::new(running, config.clone()), config)
    }

    fn line(api: &Scripted, vmid: u32, key: &str) -> Option<String> {
        api.config(vmid).get(key).cloned()
    }

    #[tokio::test]
    async fn restore_puts_back_journaled_fields_and_blocks_later_caps() {
        let dir = qos_scratch("fields");
        let api = Scripted::new();
        let (vm, original) = guest(false);
        api.insert(100, vm);
        let mut enforcer = Enforcer::from_api(&dir, api);
        let stop = AtomicBool::new(false);
        enforcer
            .reconcile(&caps(100, desired(1, 0.40)))
            .await
            .unwrap();
        assert!(line(&enforcer.http, 100, "net0")
            .unwrap()
            .ends_with("rate=50"));
        assert!(line(&enforcer.http, 100, "net2").unwrap().contains("rate="));
        assert!(line(&enforcer.http, 100, "cpulimit").is_some());
        let mild_disk = line(&enforcer.http, 100, "scsi0").unwrap();
        assert!(mild_disk.contains("iops_rd=960"), "{mild_disk}");

        enforcer
            .reconcile(&caps(100, desired(2, 0.10)))
            .await
            .unwrap();
        let harsh = line(&enforcer.http, 100, "net0").unwrap();
        assert!(harsh.ends_with("rate=12.5"), "{harsh}");
        let before_marker = enforcer.http.config(100);
        let attempts = enforcer.http.attempts.lock().unwrap().len();

        store::write_service_off(&dir).unwrap();
        let refused = enforcer.reconcile(&caps(100, desired(3, 0.025))).await;
        assert!(refused.unwrap_err().to_string().contains("service-off"));
        assert_eq!(enforcer.http.config(100), before_marker);
        assert_eq!(enforcer.http.attempts.lock().unwrap().len(), attempts);

        enforcer.restore_owned(&stop).await.unwrap();
        assert_eq!(
            line(&enforcer.http, 100, "net0").as_deref(),
            Some(original.get("net0").unwrap().as_str())
        );
        assert_eq!(line(&enforcer.http, 100, "net2").as_deref(), Some(NIC2));
        assert!(line(&enforcer.http, 100, "cpulimit").is_none());
        assert_eq!(line(&enforcer.http, 100, "scsi0").as_deref(), Some(DISK));
        let saved = store::Store::load(&store::state_path(&dir)).unwrap();
        assert!(!has_owned(&saved));
        assert!(store::service_blocked(&dir).unwrap());
        let again = enforcer.reconcile(&caps(100, desired(1, 0.40))).await;
        assert!(again.is_err());
        assert_eq!(
            line(&enforcer.http, 100, "net0").unwrap(),
            format!("{NIC},rate=250")
        );
    }

    #[tokio::test]
    async fn failed_restore_keeps_ownership_until_a_retry_proves_readback() {
        let dir = qos_scratch("retry");
        let api = Scripted::new();
        let (first, original) = guest(false);
        let (second, _) = guest(false);
        api.insert(1, first);
        api.insert(2, second);
        let mut enforcer = Enforcer::from_api(&dir, api);
        let both = desired(1, 0.40);
        let one = both.clone();
        enforcer
            .reconcile(&BTreeMap::from([(1, one.clone()), (2, both.clone())]))
            .await
            .unwrap();
        let capped = enforcer.http.config(2);
        enforcer.http.set_write(2, Write::Hard);
        let stop = AtomicBool::new(false);
        assert!(enforcer.restore_owned(&stop).await.is_err());
        assert_eq!(
            line(&enforcer.http, 1, "net0").as_deref(),
            Some(original["net0"].as_str())
        );
        assert!(line(&enforcer.http, 1, "cpulimit").is_none());
        assert_eq!(enforcer.http.config(2).get("net0"), capped.get("net0"));
        assert_eq!(
            enforcer.http.config(2).get("cpulimit"),
            capped.get("cpulimit")
        );
        let mid = store::Store::load(&store::state_path(&dir)).unwrap();
        assert!(mid.vms.get(&1).is_none_or(|rec| !decide::owns(rec)));
        assert!(decide::owns(mid.vms.get(&2).expect("vm 2")));
        assert!(
            store::service_off_path(&dir).exists() || !store::service_blocked(&dir).unwrap_or(true)
        );

        enforcer.http.set_write(2, Write::SoftNoApply);
        assert!(enforcer.restore_owned(&stop).await.is_err());
        assert_eq!(enforcer.http.config(2).get("net0"), capped.get("net0"));
        let held = store::Store::load(&store::state_path(&dir)).unwrap();
        assert!(decide::owns(held.vms.get(&2).expect("still owned")));

        enforcer.http.set_write(2, Write::SoftApply);
        enforcer.restore_owned(&stop).await.unwrap();
        assert_eq!(
            line(&enforcer.http, 2, "net0").as_deref(),
            Some(original["net0"].as_str())
        );
        assert!(line(&enforcer.http, 2, "cpulimit").is_none());
        assert_eq!(line(&enforcer.http, 2, "scsi0").as_deref(), Some(DISK));
        assert!(!has_owned(
            &store::Store::load(&store::state_path(&dir)).unwrap()
        ));
    }

    #[tokio::test]
    async fn pending_stopped_and_ambiguous_vms_keep_the_journal() {
        let dir = qos_scratch("pending");
        let api = Scripted::new();
        let (vm, _) = guest(true);
        api.insert(7, vm);
        let mut enforcer = Enforcer::from_api(&dir, api);
        enforcer
            .reconcile(&caps(7, desired(1, 0.40)))
            .await
            .unwrap();
        let capped = std::fs::read(store::state_path(&dir)).unwrap();
        let net = line(&enforcer.http, 7, "net0").unwrap();
        enforcer.http.set_running(7, false);
        enforcer.http.set_pending(
            7,
            vec![model::Pend {
                key: "memory".into(),
                value: Some("2048".into()),
                delete: 0,
            }],
        );
        let stop = AtomicBool::new(false);
        let error = enforcer.restore_owned(&stop).await.unwrap_err();
        assert!(
            error.to_string().contains("pending") || error.to_string().contains("blocked"),
            "{error}"
        );
        assert_eq!(
            line(&enforcer.http, 7, "net0").as_deref(),
            Some(net.as_str())
        );
        assert_eq!(std::fs::read(store::state_path(&dir)).unwrap(), capped);

        enforcer.http.set_running(7, true);
        enforcer.http.set_pending(7, Vec::new());
        enforcer.http.set_pending(
            7,
            vec![model::Pend {
                key: "cpulimit".into(),
                value: Some("9".into()),
                delete: 0,
            }],
        );
        assert!(enforcer.restore_owned(&stop).await.is_err());
        assert_eq!(
            line(&enforcer.http, 7, "net0").unwrap(),
            format!("{NIC},rate=250")
        );
        assert!(line(&enforcer.http, 7, "cpulimit").is_some());
        let partial = store::Store::load(&store::state_path(&dir)).unwrap();
        assert!(decide::owns(partial.vms.get(&7).expect("cpu still owned")));

        let mut alien = store::Store::empty();
        alien.vms.insert(
            9,
            store::VmRec {
                identity: "uuid:aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee".into(),
                cpu: Some(store::Claim {
                    original: None,
                    confirmed: Some("0.2".into()),
                    intent: None,
                }),
                ..store::VmRec::default()
            },
        );
        alien.save(&store::state_path(&dir)).unwrap();
        let bytes = std::fs::read(store::state_path(&dir)).unwrap();
        let (mut other, _) = guest(true);
        other.config.insert(
            "smbios1".into(),
            "uuid=bbbbbbbb-bbbb-cccc-dddd-eeeeeeeeeeee".into(),
        );
        other.config.insert("cpulimit".into(), "0.2".into());
        enforcer.http.insert(9, other);
        assert!(enforcer.restore_owned(&stop).await.is_err());
        assert_eq!(std::fs::read(store::state_path(&dir)).unwrap(), bytes);
        assert_eq!(line(&enforcer.http, 9, "cpulimit").as_deref(), Some("0.2"));
    }

    #[tokio::test]
    async fn interrupt_leaves_the_remaining_vm_owned() {
        let dir = qos_scratch("stop");
        let api = Scripted::new();
        let (first, original) = guest(false);
        let (second, _) = guest(false);
        api.insert(1, first);
        api.insert(2, second);
        let mut enforcer = Enforcer::from_api(&dir, api);
        enforcer
            .reconcile(&BTreeMap::from([
                (1, desired(1, 0.40)),
                (2, desired(1, 0.40)),
            ]))
            .await
            .unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        enforcer.http.set_trip(1, Arc::clone(&stop));
        assert!(enforcer.restore_owned(&stop).await.is_err());
        assert_eq!(
            line(&enforcer.http, 1, "net0").as_deref(),
            Some(original["net0"].as_str())
        );
        assert!(line(&enforcer.http, 2, "cpulimit").is_some());
        let saved = store::Store::load(&store::state_path(&dir)).unwrap();
        assert!(saved.vms.get(&1).is_none_or(|rec| !decide::owns(rec)));
        assert!(decide::owns(saved.vms.get(&2).expect("not reached")));
    }

    async fn reconcile_with_one_read_error(
        status: reqwest::StatusCode,
        message: &'static str,
    ) -> (ReconcileOutcome, store::Store) {
        let dir = qos_scratch("partial-read");
        let api = Scripted::new();
        let (mut broken, _) = guest(true);
        api.insert(374, broken.clone());
        let mut enforcer = Enforcer::from_api(&dir, api.clone());
        api.insert(375, guest(true).0);
        let want = BTreeMap::from([(374, desired(1, 0.40)), (375, desired(1, 0.40))]);
        enforcer.reconcile(&want).await.unwrap();
        let before = store::Store::load(&enforcer.state_path).unwrap();
        assert!(decide::owns(&before.vms[&374]));
        let bytes = std::fs::read(&enforcer.state_path).unwrap();

        broken.status_error = Some((status, message));
        api.insert(374, broken);
        let observed = enforcer
            .reconcile_while_outcome(&want, || true)
            .await
            .unwrap();
        assert!(observed.completed);
        assert_eq!(observed.caps.len(), 1);
        assert_eq!(observed.caps[&375].network["net0"], 400.0);
        assert!(api.config(375)["net0"].ends_with("rate=50"));
        if status == reqwest::StatusCode::INTERNAL_SERVER_ERROR {
            assert_eq!(std::fs::read(&enforcer.state_path).unwrap(), bytes);
        }
        let saved = store::Store::load(&enforcer.state_path).unwrap();
        assert!(decide::owns(&saved.vms[&375]));
        (observed, saved)
    }

    #[tokio::test]
    async fn ambiguous_missing_config_keeps_the_ledger_and_healthy_caps() {
        let (observed, saved) = reconcile_with_one_read_error(
            reqwest::StatusCode::INTERNAL_SERVER_ERROR,
            "Configuration file 'nodes/LAX1-SRV23/qemu-server/374.conf' does not exist",
        )
        .await;
        assert_eq!(observed.failures.len(), 1);
        assert_eq!(observed.failures[0].0, 374);
        assert!(observed.failures[0].1.contains("does not exist"));
        assert!(decide::owns(&saved.vms[&374]));
    }

    #[tokio::test]
    async fn http_404_clears_only_its_ledger_and_keeps_healthy_caps() {
        let (observed, saved) =
            reconcile_with_one_read_error(reqwest::StatusCode::NOT_FOUND, "no such VM").await;
        assert!(observed.failures.is_empty());
        assert!(!saved.vms.contains_key(&374));
    }

    #[tokio::test]
    async fn hard_read_failure_keeps_its_ledger_and_returns_healthy_caps() {
        let (observed, saved) = reconcile_with_one_read_error(
            reqwest::StatusCode::INTERNAL_SERVER_ERROR,
            "storage error",
        )
        .await;
        assert_eq!(observed.failures.len(), 1);
        assert_eq!(observed.failures[0].0, 374);
        assert!(observed.failures[0].1.contains("storage error"));
        assert!(decide::owns(&saved.vms[&374]));
    }

    #[tokio::test]
    async fn auth_failure_on_release_readback_aborts_the_batch_and_keeps_ownership() {
        let dir = qos_scratch("readback-auth");
        let api = Scripted::new();
        api.insert(374, guest(true).0);
        let mut enforcer = Enforcer::from_api(&dir, api.clone());
        enforcer
            .reconcile(&caps(374, desired(1, 0.40)))
            .await
            .unwrap();
        api.set_write(374, Write::ApplyThenDenyRead);

        let error = enforcer
            .reconcile_while_outcome(&BTreeMap::new(), || true)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("VM 374: 403"), "{error}");
        let saved = store::Store::load(&enforcer.state_path).unwrap();
        assert!(decide::has_release_intent(&saved.vms[&374]));
    }

    #[tokio::test]
    async fn a_missing_guest_is_not_treated_as_restored() {
        let dir = qos_scratch("missing");
        let api = Scripted::new();
        let (vm, _) = guest(true);
        api.insert(11, vm);
        let mut enforcer = Enforcer::from_api(&dir, api);
        enforcer
            .reconcile(&caps(11, desired(1, 0.40)))
            .await
            .unwrap();
        let bytes = std::fs::read(store::state_path(&dir)).unwrap();
        enforcer.http.set_missing(11, true);
        assert!(enforcer
            .restore_owned(&AtomicBool::new(false))
            .await
            .is_err());
        assert_eq!(std::fs::read(store::state_path(&dir)).unwrap(), bytes);
        assert!(has_owned(
            &store::Store::load(&store::state_path(&dir)).unwrap()
        ));
    }

    #[test]
    fn foreign_only_markers_are_not_owned() {
        let mut store = store::Store::empty();
        store.vms.insert(
            4,
            store::VmRec {
                network: BTreeMap::from([(
                    "net0".into(),
                    store::NetRec {
                        identity: "virtio=AA".into(),
                        claim: None,
                        saw_foreign: true,
                        foreign_rate: Some("12.5".into()),
                    },
                )]),
                ..store::VmRec::default()
            },
        );
        assert!(!has_owned(&store));
        store.vms.get_mut(&4).unwrap().cpu = Some(store::Claim {
            original: Some("1".into()),
            confirmed: Some("0.2".into()),
            intent: None,
        });
        assert!(has_owned(&store));
    }

    #[tokio::test]
    async fn pause_restores_owned_fields_only_after_readback() {
        let dir = qos_scratch("pause");
        let api = Scripted::new();
        let (vm, original) = guest(true);
        api.insert(5, vm);
        let mut enforcer = Enforcer::from_api(&dir, api);
        enforcer
            .reconcile(&caps(5, desired(1, 0.40)))
            .await
            .unwrap();
        let capped = line(&enforcer.http, 5, "net0").unwrap();
        enforcer.http.set_write(5, Write::OkNoApply);
        let missed = enforcer.reconcile(&BTreeMap::new()).await.unwrap_err();
        let missed = missed.to_string();
        assert!(missed.contains("release was not verified"), "{missed}");
        assert!(!missed.contains("rate="), "{missed}");
        assert_eq!(
            line(&enforcer.http, 5, "net0").as_deref(),
            Some(capped.as_str())
        );
        assert!(line(&enforcer.http, 5, "cpulimit").is_some());
        let held = store::Store::load(&store::state_path(&dir)).unwrap();
        assert!(decide::owns(held.vms.get(&5).expect("not cleared")));

        enforcer.http.set_write(5, Write::Apply);
        enforcer.reconcile(&BTreeMap::new()).await.unwrap();
        assert_eq!(
            line(&enforcer.http, 5, "net0").as_deref(),
            Some(original["net0"].as_str())
        );
        assert!(line(&enforcer.http, 5, "cpulimit").is_none());
        assert_eq!(line(&enforcer.http, 5, "scsi0").as_deref(), Some(DISK));
        assert!(!has_owned(
            &store::Store::load(&store::state_path(&dir)).unwrap()
        ));
    }

    #[tokio::test]
    async fn crash_intent_and_pending_config_keep_ownership() {
        let dir = qos_scratch("crash-intent");
        let api = Scripted::new();
        let (vm, _) = guest(true);
        api.insert(4, vm);
        let mut enforcer = Enforcer::from_api(&dir, api);
        enforcer
            .reconcile(&caps(4, desired(1, 0.40)))
            .await
            .unwrap();
        let capped = line(&enforcer.http, 4, "net0").unwrap();
        let mut saved = store::Store::load(&store::state_path(&dir)).unwrap();
        let claim = saved
            .vms
            .get_mut(&4)
            .unwrap()
            .network
            .get_mut("net0")
            .unwrap();
        let original = claim.claim.as_ref().unwrap().original.clone();
        claim.claim.as_mut().unwrap().intent = Some(store::Intent { value: original });
        saved.save(&store::state_path(&dir)).unwrap();
        enforcer.http.set_pending(
            4,
            vec![model::Pend {
                key: "net0".into(),
                value: Some(format!("{NIC},rate=999")),
                delete: 0,
            }],
        );
        let error = enforcer.reconcile(&BTreeMap::new()).await.unwrap_err();
        assert!(
            error.to_string().contains("release was not verified"),
            "{error}"
        );
        assert_eq!(
            line(&enforcer.http, 4, "net0").as_deref(),
            Some(capped.as_str())
        );
        let after = store::Store::load(&store::state_path(&dir)).unwrap();
        let kept = after.vms.get(&4).expect("still journaled");
        assert!(decide::owns(kept));
        assert!(kept.network["net0"]
            .claim
            .as_ref()
            .unwrap()
            .intent
            .is_some());
    }

    #[tokio::test]
    async fn release_does_not_clear_a_changed_vm_or_device() {
        let dir = qos_scratch("identity-release");
        let api = Scripted::new();
        let (vm, _) = guest(true);
        api.insert(6, vm);
        let mut enforcer = Enforcer::from_api(&dir, api);
        enforcer
            .reconcile(&caps(6, desired(1, 0.40)))
            .await
            .unwrap();
        let bytes = std::fs::read(store::state_path(&dir)).unwrap();
        let attempts = enforcer.http.attempts.lock().unwrap().len();
        let capped = line(&enforcer.http, 6, "net0").unwrap();
        enforcer
            .http
            .set_option(6, "smbios1", "uuid=bbbbbbbb-bbbb-cccc-dddd-eeeeeeeeeeee");
        let error = enforcer.reconcile(&BTreeMap::new()).await.unwrap_err();
        assert!(
            error.to_string().contains("identity is ambiguous"),
            "{error}"
        );
        assert_eq!(std::fs::read(store::state_path(&dir)).unwrap(), bytes);
        assert_eq!(enforcer.http.attempts.lock().unwrap().len(), attempts);
        assert_eq!(
            line(&enforcer.http, 6, "net0").as_deref(),
            Some(capped.as_str())
        );

        enforcer
            .http
            .set_option(6, "smbios1", "uuid=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee");
        enforcer.http.set_option(
            6,
            "net0",
            &format!("virtio=BC:24:11:00:00:99,bridge=vmbr0,firewall=1,rate=50"),
        );
        let error = enforcer.reconcile(&BTreeMap::new()).await.unwrap_err();
        assert!(
            error.to_string().contains("identity is ambiguous"),
            "{error}"
        );
        assert_eq!(std::fs::read(store::state_path(&dir)).unwrap(), bytes);
        assert_eq!(enforcer.http.attempts.lock().unwrap().len(), attempts);
        assert!(line(&enforcer.http, 6, "net0").unwrap().contains("00:99"));
    }

    #[tokio::test]
    async fn missing_net2_is_skipped_and_a_disabled_class_releases_alone() {
        let dir = qos_scratch("selective");
        let api = Scripted::new();
        let config = BTreeMap::from([
            (
                "smbios1".into(),
                "uuid=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee".into(),
            ),
            ("net0".into(), format!("{NIC},rate=250")),
            ("scsi0".into(), DISK.into()),
            ("onboot".into(), "1".into()),
        ]);
        api.insert(8, Guest::new(true, config));
        let mut enforcer = Enforcer::from_api(&dir, api);
        let mut both = Desired::default();
        let plan = level(1, 0.40);
        both.network.insert("net0".into(), (1000.0, plan));
        both.network.insert("net2".into(), (1000.0, plan));
        both.cpu = Some((2.0, plan));
        both.disk = Some(([2400.0, 2400.0, 200.0, 200.0], plan));
        enforcer.reconcile(&caps(8, both)).await.unwrap();
        assert!(line(&enforcer.http, 8, "net0")
            .unwrap()
            .ends_with("rate=50"));
        assert!(line(&enforcer.http, 8, "net2").is_none());
        assert!(line(&enforcer.http, 8, "cpulimit").is_some());
        assert_eq!(line(&enforcer.http, 8, "onboot").as_deref(), Some("1"));

        let mut net_only = Desired::default();
        net_only.network.insert("net0".into(), (1000.0, plan));
        enforcer.reconcile(&caps(8, net_only)).await.unwrap();
        assert!(line(&enforcer.http, 8, "net0")
            .unwrap()
            .ends_with("rate=50"));
        assert!(line(&enforcer.http, 8, "net2").is_none());
        assert!(line(&enforcer.http, 8, "cpulimit").is_none());
        assert_eq!(line(&enforcer.http, 8, "scsi0").as_deref(), Some(DISK));
        assert_eq!(line(&enforcer.http, 8, "onboot").as_deref(), Some("1"));
        assert!(line(&enforcer.http, 8, "net0")
            .unwrap()
            .contains("firewall=1"));
        let kept = store::Store::load(&store::state_path(&dir)).unwrap();
        let rec = kept.vms.get(&8).expect("net claim remains");
        assert!(rec.network["net0"].claim.is_some());
        assert!(rec.cpu.is_none());
        assert!(rec.disks.is_empty());
        assert!(!dir.join("service-off").exists());
    }

    #[tokio::test]
    async fn a_vm_removed_from_the_list_releases_without_touching_its_neighbor() {
        let dir = qos_scratch("removed-vm");
        let api = Scripted::new();
        let (first, _) = guest(true);
        let (second, original) = guest(true);
        api.insert(100, first);
        api.insert(101, second);
        api.set_option(101, "smbios1", "uuid=bbbbbbbb-bbbb-cccc-dddd-eeeeeeeeeeee");
        api.set_option(101, "onboot", "1");
        let mut enforcer = Enforcer::from_api(&dir, api);
        let mut both = BTreeMap::new();
        both.insert(100, desired(1, 0.40));
        both.insert(101, desired(1, 0.40));
        enforcer.reconcile(&both).await.unwrap();
        enforcer
            .reconcile(&caps(100, desired(1, 0.40)))
            .await
            .unwrap();
        assert!(line(&enforcer.http, 100, "net0")
            .unwrap()
            .ends_with("rate=50"));
        assert!(line(&enforcer.http, 100, "cpulimit").is_some());
        assert_eq!(
            line(&enforcer.http, 101, "net0").as_deref(),
            Some(original["net0"].as_str())
        );
        assert!(line(&enforcer.http, 101, "cpulimit").is_none());
        assert_eq!(line(&enforcer.http, 101, "scsi0").as_deref(), Some(DISK));
        assert_eq!(line(&enforcer.http, 101, "onboot").as_deref(), Some("1"));
        let kept = store::Store::load(&store::state_path(&dir)).unwrap();
        assert!(kept.vms.contains_key(&100));
        assert!(!kept.vms.contains_key(&101));
    }

    #[tokio::test]
    async fn mixed_cap_and_release_keeps_the_release_claim_until_readback() {
        let dir = qos_scratch("mixed-release");
        let api = Scripted::new();
        let (vm, _) = guest(true);
        api.insert(9, vm);
        let mut enforcer = Enforcer::from_api(&dir, api);
        enforcer
            .reconcile(&caps(9, desired(1, 0.40)))
            .await
            .unwrap();
        let before = enforcer.http.config(9);
        enforcer.http.set_write(9, Write::OkNoApply);
        let mut mixed = desired(2, 0.10);
        mixed.cpu = None;
        let missed = enforcer
            .reconcile(&caps(9, mixed.clone()))
            .await
            .unwrap_err();
        assert!(
            missed.to_string().contains("release was not verified"),
            "{missed}"
        );
        assert_eq!(enforcer.http.config(9), before);
        let held = store::Store::load(&store::state_path(&dir)).unwrap();
        let rec = held.vms.get(&9).expect("claims retained");
        assert!(rec.cpu.as_ref().unwrap().intent.is_some());
        assert!(rec.network["net0"].claim.as_ref().unwrap().intent.is_some());
        assert!(decide::owns(rec));

        enforcer.http.set_write(9, Write::Apply);
        enforcer.reconcile(&caps(9, mixed)).await.unwrap();
        assert!(line(&enforcer.http, 9, "net0")
            .unwrap()
            .ends_with("rate=12.5"));
        assert!(line(&enforcer.http, 9, "cpulimit").is_none());
        assert!(line(&enforcer.http, 9, "net0")
            .unwrap()
            .contains("firewall=1"));
        let after = store::Store::load(&store::state_path(&dir)).unwrap();
        let rec = after.vms.get(&9).expect("net claim remains");
        assert!(rec.cpu.is_none());
        assert!(rec.network["net0"].claim.is_some());
    }
}
