//! Decide which Proxmox options to write. Does not talk to the API.
//!
//! A value is ours only when this VM's identity matches and the journal's
//! last written or intended value still matches the live option. Staff caps,
//! including ones that look like an old stage mark, are left in place. A
//! network change records the exact previous rate and writes it back only
//! while that ownership still holds.

use std::collections::{BTreeMap, BTreeSet};

use super::math::{self, DISK_FIELDS, DISK_SCALE};
use super::model::{self, LiveVm, Pend};
use super::store::{Claim, DiskRec, FieldRec, Intent, NetRec, VmRec};
use super::{Caps, Desired, Level};

#[derive(Clone, Debug)]
pub(crate) struct Outcome {
    pub rec: Option<VmRec>,
    pub changed: bool,
    pub sets: BTreeMap<String, String>,
    pub deletes: Vec<String>,
    pub live_caps: Caps,
    pub applied_caps: Caps,
    pub ack_nets: Vec<String>,
    pub ack_cpu: bool,
    pub ack_disks: Vec<String>,
}

struct Draft {
    sets: BTreeMap<String, String>,
    deletes: Vec<String>,
    ack_nets: Vec<String>,
    ack_cpu: bool,
    ack_disks: Vec<String>,
}

enum Heal {
    Unchanged,
    Confirmed,
    Retry,
    Diverged,
}

fn heal<T>(
    confirmed: &T,
    original: &T,
    intent: &Option<T>,
    live: &T,
    eq: impl Fn(&T, &T) -> bool,
) -> Heal {
    if let Some(intent) = intent {
        if eq(intent, live) {
            Heal::Confirmed
        } else if eq(confirmed, live) || eq(original, live) {
            Heal::Retry
        } else {
            Heal::Diverged
        }
    } else if eq(confirmed, live) {
        Heal::Unchanged
    } else {
        Heal::Diverged
    }
}

fn rates_eq_opt(left: &Option<String>, right: &Option<String>) -> bool {
    match (left, right) {
        (None, None) => true,
        (Some(left), Some(right)) => math::rates_equal(left, right),
        _ => false,
    }
}

fn cpu_eq_opt(left: &Option<String>, right: &Option<String>) -> bool {
    match (left, right) {
        (None, None) => true,
        (Some(left), Some(right)) => math::cpu_equal(left, right),
        _ => false,
    }
}

fn normalize_rate(rate: Option<String>) -> Option<String> {
    rate.filter(|text| math::rate_key(text).is_some_and(|key| key > 0.0))
}

fn live_cpu(opts: &BTreeMap<String, String>) -> Option<String> {
    let text = opts.get("cpulimit")?;
    let value: f64 = text.parse().ok()?;
    (value.is_finite() && value > 0.0).then(|| text.clone())
}

fn claim_rate(claim: &Claim, rate: &str) -> bool {
    let hit = |value: &Option<String>| {
        value
            .as_ref()
            .is_some_and(|saved| math::rates_equal(saved, rate))
    };
    hit(&claim.original)
        || hit(&claim.confirmed)
        || claim
            .intent
            .as_ref()
            .is_some_and(|intent| hit(&intent.value))
}

fn net_pending_is_ours(current: &str, pending: &str, claim: Option<&Claim>) -> bool {
    if math::non_rate_parts(current) != math::non_rate_parts(pending) {
        return false;
    }
    match normalize_rate(math::rate_of(pending)) {
        None => claim.is_some_and(|claim| claim.original.is_none() || claim.confirmed.is_none()),
        Some(rate) => claim.is_some_and(|claim| claim_rate(claim, &rate)),
    }
}

fn pend_blocks_net(line: &str, proposed: &str, pend: Option<&Pend>, claim: Option<&Claim>) -> bool {
    let Some(pend) = pend else {
        return false;
    };
    if pend.delete > 0 {
        return true;
    }
    match &pend.value {
        None => false,
        Some(value) if value == proposed => false,
        Some(value) => !net_pending_is_ours(line, value, claim),
    }
}

pub(crate) fn decide(live: &LiveVm, desired: Option<&Desired>, rec: Option<VmRec>) -> Outcome {
    let original = rec.clone();
    if live.locked || live.force_hold || live.digest.is_empty() {
        return finish(
            &original,
            rec,
            Draft {
                sets: BTreeMap::new(),
                deletes: Vec::new(),
                ack_nets: Vec::new(),
                ack_cpu: false,
                ack_disks: Vec::new(),
            },
            &live.opts,
            desired,
        );
    }
    let mut rec = rec.unwrap_or_default();
    let managing = desired
        .is_some_and(|spec| spec.cpu.is_some() || spec.disk.is_some() || !spec.network.is_empty());
    if !bind_identity(live, &mut rec, managing) {
        return finish(
            &original,
            Some(rec),
            Draft {
                sets: BTreeMap::new(),
                deletes: Vec::new(),
                ack_nets: Vec::new(),
                ack_cpu: false,
                ack_disks: Vec::new(),
            },
            &live.opts,
            desired,
        );
    }
    let mut draft = Draft {
        sets: BTreeMap::new(),
        deletes: Vec::new(),
        ack_nets: Vec::new(),
        ack_cpu: false,
        ack_disks: Vec::new(),
    };
    for iface in model::NETS {
        reconcile_net(live, desired, &mut rec, &mut draft, iface);
    }
    reconcile_cpu(live, desired, &mut rec, &mut draft);
    reconcile_disks(live, desired, &mut rec, &mut draft);
    if !live.running && others_wait(live, &draft) {
        draft.sets.clear();
        draft.deletes.clear();
        draft.ack_nets.clear();
        draft.ack_cpu = false;
        draft.ack_disks.clear();
        // Intents for writes we are not sending must not stick, or the next
        // pass would treat a skipped plan as an in-flight write. Rebuild from
        // the pre-decision record and only keep crash-healing of old intents
        // by running again is wrong; drop intents that this call just created
        // by restoring the original record when the VM cannot accept a PUT.
        return finish(
            &original,
            original.clone(),
            Draft {
                sets: BTreeMap::new(),
                deletes: Vec::new(),
                ack_nets: Vec::new(),
                ack_cpu: false,
                ack_disks: Vec::new(),
            },
            &live.opts,
            desired,
        );
    }
    tidy(&mut rec);
    let kept = if vacant(&rec) { None } else { Some(rec) };
    finish(&original, kept, draft, &live.opts, desired)
}

fn others_wait(live: &LiveVm, draft: &Draft) -> bool {
    live.pending.iter().any(|pend| {
        let key = pend.key.trim_start_matches('!');
        let relevant = pend.delete > 0 || pend.value.is_some();
        relevant && !draft.sets.contains_key(key) && !draft.deletes.iter().any(|item| item == key)
    })
}

fn finish(
    original: &Option<VmRec>,
    rec: Option<VmRec>,
    draft: Draft,
    opts: &BTreeMap<String, String>,
    desired: Option<&Desired>,
) -> Outcome {
    let live_caps = model::observe(opts, desired);
    let projected = model::project(opts, &draft.sets, &draft.deletes);
    let applied_caps = if draft.sets.is_empty() && draft.deletes.is_empty() {
        live_caps.clone()
    } else {
        model::observe(&projected, desired)
    };
    Outcome {
        changed: rec != *original,
        rec,
        sets: draft.sets,
        deletes: draft.deletes,
        live_caps,
        applied_caps,
        ack_nets: draft.ack_nets,
        ack_cpu: draft.ack_cpu,
        ack_disks: draft.ack_disks,
    }
}

fn bind_identity(live: &LiveVm, rec: &mut VmRec, managing: bool) -> bool {
    let ident = model::vm_identity(&live.opts);
    if rec.identity.is_empty() {
        if managing || !vacant(rec) {
            rec.identity = ident;
        }
        return true;
    }
    if rec.identity == ident {
        return true;
    }
    rec.network.clear();
    rec.cpu = None;
    rec.disks.clear();
    rec.identity.clear();
    if !managing {
        return false;
    }
    rec.identity = ident;
    true
}

fn reconcile_net(
    live: &LiveVm,
    desired: Option<&Desired>,
    rec: &mut VmRec,
    draft: &mut Draft,
    iface: &str,
) {
    let Some(line) = live.opts.get(iface).cloned() else {
        rec.network.remove(iface);
        return;
    };
    let mut slot = rec.network.remove(iface).unwrap_or(NetRec {
        identity: String::new(),
        claim: None,
        saw_foreign: false,
        foreign_rate: None,
    });
    let ident = math::identity(&line);
    if slot.identity != ident {
        slot.identity = ident;
        slot.claim = None;
        slot.saw_foreign = false;
        slot.foreign_rate = None;
    }
    let live_rate = normalize_rate(math::rate_of(&line));
    if let Some(claim) = slot.claim.as_mut() {
        let intent = claim.intent.as_ref().map(|intent| intent.value.clone());
        match heal(
            &claim.confirmed,
            &claim.original,
            &intent,
            &live_rate,
            rates_eq_opt,
        ) {
            Heal::Confirmed => {
                let intent = claim.intent.take().expect("confirmed heal has intent");
                claim.confirmed = intent.value;
            }
            Heal::Diverged => {
                slot.claim = None;
                slot.saw_foreign = true;
                slot.foreign_rate = live_rate.clone();
                rec.network.insert(iface.to_string(), slot);
                return;
            }
            Heal::Retry | Heal::Unchanged => {}
        }
    }

    let managed = desired
        .and_then(|spec| spec.network.get(iface))
        .and_then(|(plan, level)| (*plan > 0.0 && plan.is_finite()).then_some((*plan, *level)));
    if let Some((plan, level)) = managed {
        enforce_net(iface, &line, live_rate, plan, level, &mut slot, live, draft);
    } else {
        recover_net(iface, &line, live_rate, &mut slot, live, draft);
    }
    if slot.claim.is_some() || slot.saw_foreign {
        rec.network.insert(iface.to_string(), slot);
    }
}

fn enforce_net(
    iface: &str,
    line: &str,
    live_rate: Option<String>,
    plan: f64,
    level: Level,
    slot: &mut NetRec,
    live: &LiveVm,
    draft: &mut Draft,
) {
    let Some(target) = math::network_rate(plan, level) else {
        return;
    };
    let proposed = math::with_rate(line, Some(&target));
    let target_rate = Some(target.clone());
    if slot.claim.is_none() && rates_eq_opt(&live_rate, &target_rate) {
        poke_net(iface, line, &proposed, &live_rate, None, live, draft);
        return;
    }
    if !ensure_net_owned(slot, &live_rate) {
        return;
    }
    let claim = slot.claim.as_mut().expect("owned");
    if pend_blocks_net(line, &proposed, model::pending_of(live, iface), Some(claim)) {
        return;
    }
    if rates_eq_opt(&live_rate, &target_rate) {
        claim.confirmed = target_rate;
        claim.intent = None;
        poke_net(
            iface,
            line,
            &proposed,
            &live_rate,
            slot.claim.as_ref(),
            live,
            draft,
        );
        return;
    }
    claim.intent = Some(Intent { value: target_rate });
    draft.sets.insert(iface.to_string(), proposed);
    draft.ack_nets.push(iface.to_string());
}

fn poke_net(
    iface: &str,
    line: &str,
    proposed: &str,
    live_rate: &Option<String>,
    claim: Option<&Claim>,
    live: &LiveVm,
    draft: &mut Draft,
) {
    let Some(pend) = model::pending_of(live, iface) else {
        return;
    };
    if pend.delete > 0 {
        return;
    }
    let Some(value) = pend.value.as_deref() else {
        return;
    };
    if value == proposed || !net_pending_is_ours(line, value, claim) {
        return;
    }
    let pending_rate = normalize_rate(math::rate_of(value));
    if rates_eq_opt(&pending_rate, live_rate) {
        return;
    }
    draft.sets.insert(iface.to_string(), proposed.to_string());
}

/// Returns false when a previous staff edit still owns the card.
fn ensure_net_owned(slot: &mut NetRec, live_rate: &Option<String>) -> bool {
    if slot.claim.is_some() {
        return true;
    }
    if slot.saw_foreign {
        slot.foreign_rate = live_rate.clone();
        return false;
    }
    slot.claim = Some(Claim {
        original: live_rate.clone(),
        confirmed: live_rate.clone(),
        intent: None,
    });
    true
}

fn recover_net(
    iface: &str,
    line: &str,
    live_rate: Option<String>,
    slot: &mut NetRec,
    live: &LiveVm,
    draft: &mut Draft,
) {
    if slot.claim.is_none() {
        slot.saw_foreign = false;
        slot.foreign_rate = None;
        return;
    }
    let claim = slot.claim.as_mut().expect("claim");
    if rates_eq_opt(&live_rate, &claim.original) {
        claim.confirmed = claim.original.clone();
        claim.intent = None;
        return;
    }
    let owns = rates_eq_opt(&live_rate, &claim.confirmed)
        || claim
            .intent
            .as_ref()
            .is_some_and(|intent| rates_eq_opt(&live_rate, &intent.value));
    if !owns {
        slot.claim = None;
        slot.saw_foreign = false;
        slot.foreign_rate = None;
        return;
    }
    let proposed = math::with_rate(line, claim.original.as_deref());
    if pend_blocks_net(line, &proposed, model::pending_of(live, iface), Some(claim)) {
        return;
    }
    let restored = claim.original.clone();
    claim.intent = Some(Intent { value: restored });
    draft.sets.insert(iface.to_string(), proposed);
    draft.ack_nets.push(iface.to_string());
}

fn reconcile_cpu(live: &LiveVm, desired: Option<&Desired>, rec: &mut VmRec, draft: &mut Draft) {
    let current = live_cpu(&live.opts);
    if let Some(claim) = rec.cpu.as_mut() {
        let intent = claim.intent.as_ref().map(|intent| intent.value.clone());
        match heal(
            &claim.confirmed,
            &claim.original,
            &intent,
            &current,
            cpu_eq_opt,
        ) {
            Heal::Confirmed => {
                let intent = claim.intent.take().expect("confirmed heal has intent");
                claim.confirmed = intent.value;
            }
            Heal::Diverged => {
                rec.cpu = None;
                return;
            }
            Heal::Retry | Heal::Unchanged => {}
        }
    }
    let managed = desired
        .and_then(|spec| spec.cpu)
        .filter(|(cores, level)| cores.is_finite() && *cores > 0.0 && level.stage > 0);
    if let Some((cores, level)) = managed {
        enforce_cpu(cores, level, current, rec, live, draft);
    } else {
        recover_cpu(current, rec, live, draft);
    }
}

fn cpu_pending_blocks(
    proposed: Option<&str>,
    current: &Option<String>,
    claim: Option<&Claim>,
    pend: Option<&Pend>,
) -> bool {
    let Some(pend) = pend else {
        return false;
    };
    if pend.delete > 0 {
        if current.is_none() {
            return true;
        }
        return proposed.is_some()
            && !claim.is_some_and(|claim| {
                current
                    .as_ref()
                    .is_some_and(|value| claim_cpu(claim, value))
            });
    }
    let Some(value) = pend.value.as_deref() else {
        return false;
    };
    if proposed.is_some_and(|proposed| math::cpu_equal(value, proposed)) {
        return false;
    }
    !claim.is_some_and(|claim| claim_cpu(claim, value))
}

fn claim_cpu(claim: &Claim, value: &str) -> bool {
    let hit = |saved: &Option<String>| {
        saved
            .as_ref()
            .is_some_and(|saved| math::cpu_equal(saved, value))
    };
    hit(&claim.original)
        || hit(&claim.confirmed)
        || claim
            .intent
            .as_ref()
            .is_some_and(|intent| hit(&intent.value))
}

fn enforce_cpu(
    cores: f64,
    level: Level,
    current: Option<String>,
    rec: &mut VmRec,
    live: &LiveVm,
    draft: &mut Draft,
) {
    let Some(target) = math::cpu_limit_text(cores, level) else {
        return;
    };
    if rec.cpu.is_none() {
        // Any existing cap belongs to staff until this journal records a write.
        if current.is_some() {
            return;
        }
        rec.cpu = Some(Claim {
            original: None,
            confirmed: None,
            intent: None,
        });
    }
    let claim = rec.cpu.as_mut().expect("cpu claim");
    if cpu_pending_blocks(
        Some(target.as_str()),
        &current,
        Some(claim),
        model::pending_of(live, "cpulimit"),
    ) {
        return;
    }
    if cpu_eq_opt(&current, &Some(target.clone())) {
        claim.confirmed = Some(target);
        claim.intent = None;
        return;
    }
    claim.intent = Some(Intent {
        value: Some(target.clone()),
    });
    draft.sets.insert("cpulimit".into(), target);
    draft.ack_cpu = true;
}

fn recover_cpu(current: Option<String>, rec: &mut VmRec, live: &LiveVm, draft: &mut Draft) {
    if rec.cpu.is_none() {
        return;
    }
    let claim = rec.cpu.as_mut().expect("cpu claim");
    if cpu_eq_opt(&current, &claim.original) {
        claim.confirmed = claim.original.clone();
        claim.intent = None;
        return;
    }
    let owns = cpu_eq_opt(&current, &claim.confirmed)
        || claim
            .intent
            .as_ref()
            .is_some_and(|intent| cpu_eq_opt(&current, &intent.value));
    if !owns {
        rec.cpu = None;
        return;
    }
    if cpu_pending_blocks(
        claim.original.as_deref(),
        &current,
        Some(claim),
        model::pending_of(live, "cpulimit"),
    ) {
        return;
    }
    let restored = claim.original.clone();
    claim.intent = Some(Intent {
        value: restored.clone(),
    });
    match restored {
        Some(value) => {
            draft.sets.insert("cpulimit".into(), value);
        }
        None => draft.deletes.push("cpulimit".into()),
    }
    draft.ack_cpu = true;
}

fn reconcile_disks(live: &LiveVm, desired: Option<&Desired>, rec: &mut VmRec, draft: &mut Draft) {
    let mut keys = BTreeSet::new();
    for (key, line) in &live.opts {
        if math::is_hard_disk(key, line) {
            keys.insert(key.clone());
        }
    }
    keys.extend(rec.disks.keys().cloned());
    for key in keys {
        reconcile_disk(&key, live, desired, rec, draft);
    }
}

fn reconcile_disk(
    key: &str,
    live: &LiveVm,
    desired: Option<&Desired>,
    rec: &mut VmRec,
    draft: &mut Draft,
) {
    let Some(line) = live.opts.get(key).cloned() else {
        rec.disks.remove(key);
        return;
    };
    if !math::is_hard_disk(key, &line) {
        rec.disks.remove(key);
        return;
    }
    let mut disk = rec.disks.remove(key).unwrap_or(DiskRec {
        identity: String::new(),
        fields: BTreeMap::new(),
    });
    let ident = math::identity(&line);
    if disk.identity != ident {
        disk.identity = ident.clone();
        disk.fields.clear();
    }
    let names: Vec<String> = disk.fields.keys().cloned().collect();
    for name in names {
        let live_value = math::option_value(&line, &name).map(str::to_string);
        let Some(live_value) = live_value else {
            disk.fields.remove(&name);
            continue;
        };
        let scale = field_scale(&name);
        let Some(field) = disk.fields.get_mut(&name) else {
            continue;
        };
        // A new, lower burst ceiling set by an administrator is the highest
        // baseline it is safe to restore.
        if let Some(burst) = math::option_value(&line, &format!("{name}_max")) {
            if let (Some(burst_units), Some(original)) = (
                math::parse_units(burst, scale),
                math::parse_units(&field.original, scale),
            ) {
                if burst_units > 0 && burst_units < original {
                    field.original = burst.to_string();
                }
            }
        }
        let eq = |left: &String, right: &String| math::units_equal(left, right, scale);
        let intent = field.intent.clone();
        match heal(&field.confirmed, &field.original, &intent, &live_value, eq) {
            Heal::Confirmed => {
                field.confirmed = field.intent.take().expect("intent");
            }
            Heal::Diverged => {
                disk.fields.remove(&name);
            }
            Heal::Retry | Heal::Unchanged => {}
        }
    }

    let mut updates: Vec<(String, String)> = Vec::new();
    for index in 0..4 {
        let target = desired
            .and_then(|spec| spec.disk)
            .map(|(plan, level)| (plan[index], level));
        if let Some(update) = want_disk_field(&line, &disk, index, target) {
            updates.push(update);
        }
    }
    if updates.is_empty() {
        if !disk.fields.is_empty() {
            rec.disks.insert(key.to_string(), disk);
        }
        return;
    }
    let mut applied = Vec::new();
    for (name, spelling) in updates {
        let scale = field_scale(&name);
        let live_value = math::option_value(&line, &name).unwrap_or("");
        if math::units_equal(live_value, &spelling, scale) {
            continue;
        }
        if let Some(field) = disk.fields.get(&name) {
            let intent_matches = field
                .intent
                .as_ref()
                .is_some_and(|intent| math::units_equal(intent, live_value, scale));
            let known = math::units_equal(&field.confirmed, live_value, scale)
                || math::units_equal(&field.original, live_value, scale)
                || intent_matches;
            if !known {
                continue;
            }
        }
        applied.push((name, spelling));
    }
    if applied.is_empty() {
        if !disk.fields.is_empty() {
            rec.disks.insert(key.to_string(), disk);
        }
        return;
    }
    let proposed = math::rewrite_limits(&line, &applied);
    if disk_pending_blocks(&line, &proposed, &disk, model::pending_of(live, key))
        || proposed == line
    {
        if !disk.fields.is_empty() {
            rec.disks.insert(key.to_string(), disk);
        }
        return;
    }
    for (name, spelling) in &applied {
        let live_value = math::option_value(&line, name).unwrap_or("").to_string();
        let field = disk.fields.entry(name.clone()).or_insert_with(|| FieldRec {
            original: live_value.clone(),
            confirmed: live_value,
            intent: None,
        });
        field.intent = Some(spelling.clone());
    }
    draft.sets.insert(key.to_string(), proposed);
    draft.ack_disks.push(key.to_string());
    rec.disks.insert(key.to_string(), disk);
}

fn field_scale(name: &str) -> i64 {
    DISK_FIELDS
        .iter()
        .position(|field| *field == name)
        .map(|index| DISK_SCALE[index])
        .unwrap_or(1)
}

fn want_disk_field(
    line: &str,
    disk: &DiskRec,
    index: usize,
    target: Option<(f64, Level)>,
) -> Option<(String, String)> {
    let name = DISK_FIELDS[index];
    let scale = DISK_SCALE[index];
    let live_raw = math::option_value(line, name)?;
    let live_units = math::parse_units(live_raw, scale)?;
    let burst_raw = math::option_value(line, &format!("{name}_max"))?;
    let burst_units = math::parse_units(burst_raw, scale)?;
    if burst_units <= 0 {
        return None;
    }
    let claim = disk.fields.get(name);
    let matches = |saved: &str| math::units_equal(saved, live_raw, scale);
    let owns_applied = claim.is_some_and(|field| {
        matches(&field.confirmed) || field.intent.as_ref().is_some_and(|intent| matches(intent))
    });
    let owns_baseline = claim.is_some_and(|field| matches(&field.original));
    let target = target.filter(|(plan, level)| {
        level.stage > 0 && burst_units >= (*plan * scale as f64).round() as i64
    });
    let Some((plan, level)) = target else {
        if !owns_applied {
            return None;
        }
        let field = claim?;
        if matches(&field.original) {
            return None;
        }
        return Some((name.to_string(), field.original.clone()));
    };
    if !owns_applied && !owns_baseline && live_units != burst_units {
        return None;
    }
    let wanted = math::disk_limit_units(plan, scale, level.fraction)?.min(burst_units);
    if wanted == live_units {
        return None;
    }
    let spelling = if let Some(field) = claim {
        if math::parse_units(&field.original, scale) == Some(wanted) {
            field.original.clone()
        } else if math::parse_units(burst_raw, scale) == Some(wanted) {
            burst_raw.to_string()
        } else {
            math::format_units(wanted, scale)
        }
    } else if math::parse_units(burst_raw, scale) == Some(wanted) {
        burst_raw.to_string()
    } else {
        math::format_units(wanted, scale)
    };
    Some((name.to_string(), spelling))
}

fn disk_pending_blocks(line: &str, proposed: &str, disk: &DiskRec, pend: Option<&Pend>) -> bool {
    let Some(pend) = pend else {
        return false;
    };
    if pend.delete > 0 {
        return true;
    }
    let Some(waiting) = pend.value.as_deref() else {
        return false;
    };
    if waiting == proposed || waiting == line {
        return false;
    }
    if math::other_disk_parts(line) != math::other_disk_parts(waiting) {
        return true;
    }
    for name in DISK_FIELDS {
        let scale = field_scale(name);
        let left = math::option_value(line, name);
        let right = math::option_value(waiting, name);
        if left == right {
            continue;
        }
        let tool = |raw: Option<&str>| {
            let raw = raw?;
            let units = math::parse_units(raw, scale)?;
            let burst = math::option_value(line, &format!("{name}_max"))
                .and_then(|text| math::parse_units(text, scale))?;
            if units == burst {
                return Some(());
            }
            let claim = disk.fields.get(name)?;
            (math::units_equal(&claim.original, raw, scale)
                || math::units_equal(&claim.confirmed, raw, scale)
                || claim
                    .intent
                    .as_ref()
                    .is_some_and(|intent| math::units_equal(intent, raw, scale)))
            .then_some(())
        };
        if tool(left).is_none() || tool(right).is_none() {
            return true;
        }
    }
    false
}

/// True when any journaled intent puts a class back to the value it replaced.
pub(crate) fn has_release_intent(rec: &VmRec) -> bool {
    let net = rec.network.values().any(|net| {
        net.claim.as_ref().is_some_and(|claim| {
            claim
                .intent
                .as_ref()
                .is_some_and(|intent| rates_eq_opt(&intent.value, &claim.original))
        })
    });
    let cpu = rec.cpu.as_ref().is_some_and(|claim| {
        claim
            .intent
            .as_ref()
            .is_some_and(|intent| cpu_eq_opt(&intent.value, &claim.original))
    });
    let disk = rec.disks.values().any(|disk| {
        disk.fields.iter().any(|(name, field)| {
            field
                .intent
                .as_ref()
                .is_some_and(|intent| math::units_equal(intent, &field.original, field_scale(name)))
        })
    });
    net || cpu || disk
}

/// Do not drop a journal when the guest or its devices are no longer the ones we owned.
pub(crate) fn identity_blocks_release(rec: &VmRec, live: &LiveVm) -> bool {
    if !rec.identity.is_empty() && rec.identity != model::vm_identity(&live.opts) {
        return true;
    }
    for (iface, net) in &rec.network {
        if net.claim.is_none() || net.identity.is_empty() {
            continue;
        }
        if let Some(line) = live.opts.get(iface) {
            if math::identity(line) != net.identity {
                return true;
            }
        }
    }
    for (key, disk) in &rec.disks {
        if disk.fields.is_empty() || disk.identity.is_empty() {
            continue;
        }
        if let Some(line) = live.opts.get(key) {
            if math::identity(line) != disk.identity {
                return true;
            }
        }
    }
    false
}

pub(crate) fn owns(rec: &VmRec) -> bool {
    rec.cpu.is_some()
        || rec.disks.values().any(|disk| !disk.fields.is_empty())
        || rec.network.values().any(|net| net.claim.is_some())
}

/// Clear claims only when the live config matches the journaled intent and
/// pending does not name a different value. `tidy` then drops proved claims.
pub(crate) fn prove_readback(rec: &mut VmRec, live: &LiveVm) {
    if identity_blocks_release(rec, live) {
        return;
    }
    for (iface, net) in rec.network.iter_mut() {
        let device = net.identity.clone();
        let Some(claim) = net.claim.as_mut() else {
            continue;
        };
        let Some(intent) = claim.intent.clone() else {
            continue;
        };
        let Some(line) = live.opts.get(iface) else {
            continue;
        };
        if !device.is_empty() && math::identity(line) != device {
            continue;
        }
        if net_pending_contradicts(live, iface, &intent.value) {
            continue;
        }
        let live_rate = normalize_rate(math::rate_of(line));
        if rates_eq_opt(&live_rate, &intent.value) {
            claim.confirmed = intent.value;
            claim.intent = None;
        }
    }
    if let Some(claim) = rec.cpu.as_mut() {
        if let Some(intent) = claim.intent.clone() {
            if !cpu_pending_contradicts(live, intent.value.as_deref())
                && cpu_eq_opt(&live_cpu(&live.opts), &intent.value)
            {
                claim.confirmed = intent.value;
                claim.intent = None;
            }
        }
    }
    let keys: Vec<String> = rec.disks.keys().cloned().collect();
    for key in keys {
        let Some(line) = live.opts.get(&key).cloned() else {
            continue;
        };
        let Some(disk) = rec.disks.get_mut(&key) else {
            continue;
        };
        let device = disk.identity.clone();
        if !device.is_empty() && math::identity(&line) != device {
            continue;
        }
        let names: Vec<String> = disk.fields.keys().cloned().collect();
        for name in names {
            let Some(field) = disk.fields.get_mut(&name) else {
                continue;
            };
            let Some(intent) = field.intent.clone() else {
                continue;
            };
            if disk_pending_contradicts(live, &key, &name, &intent) {
                continue;
            }
            let scale = field_scale(&name);
            if math::option_value(&line, &name)
                .is_some_and(|raw| math::units_equal(raw, &intent, scale))
            {
                field.confirmed = intent;
                field.intent = None;
            }
        }
    }
    tidy(rec);
}

fn net_pending_contradicts(live: &LiveVm, iface: &str, intent: &Option<String>) -> bool {
    let Some(pend) = model::pending_of(live, iface) else {
        return false;
    };
    if pend.delete > 0 {
        return true;
    }
    let Some(value) = pend.value.as_deref() else {
        return true;
    };
    let pending_rate = normalize_rate(math::rate_of(value));
    !rates_eq_opt(&pending_rate, intent)
}

fn cpu_pending_contradicts(live: &LiveVm, intent: Option<&str>) -> bool {
    let Some(pend) = model::pending_of(live, "cpulimit") else {
        return false;
    };
    if pend.delete > 0 {
        return intent.is_some();
    }
    match (pend.value.as_deref(), intent) {
        (None, None) => false,
        (Some(value), Some(intent)) => !math::cpu_equal(value, intent),
        _ => true,
    }
}

fn disk_pending_contradicts(live: &LiveVm, key: &str, name: &str, intent: &str) -> bool {
    let Some(pend) = model::pending_of(live, key) else {
        return false;
    };
    if pend.delete > 0 {
        return true;
    }
    let Some(value) = pend.value.as_deref() else {
        return true;
    };
    let scale = field_scale(name);
    !math::option_value(value, name).is_some_and(|raw| math::units_equal(raw, intent, scale))
}

pub(crate) fn vacant(rec: &VmRec) -> bool {
    rec.cpu.is_none()
        && rec.disks.is_empty()
        && rec
            .network
            .values()
            .all(|net| net.claim.is_none() && !net.saw_foreign)
}

fn tidy(rec: &mut VmRec) {
    rec.network.retain(|_, net| {
        if let Some(claim) = &net.claim {
            let keep = claim.intent.is_some() || !rates_eq_opt(&claim.original, &claim.confirmed);
            if !keep {
                net.claim = None;
            }
        }
        net.claim.is_some() || net.saw_foreign
    });
    if let Some(claim) = &rec.cpu {
        if claim.intent.is_none() && cpu_eq_opt(&claim.original, &claim.confirmed) {
            rec.cpu = None;
        }
    }
    rec.disks.retain(|_, disk| {
        disk.fields.retain(|name, field| {
            let scale = field_scale(name);
            field.intent.is_some() || !math::units_equal(&field.original, &field.confirmed, scale)
        });
        !disk.fields.is_empty()
    });
}

pub(crate) fn acknowledge(rec: &mut VmRec, outcome: &Outcome) {
    for name in &outcome.ack_nets {
        if let Some(net) = rec.network.get_mut(name) {
            if let Some(claim) = net.claim.as_mut() {
                if let Some(intent) = claim.intent.take() {
                    claim.confirmed = intent.value;
                }
            }
        }
    }
    if outcome.ack_cpu {
        if let Some(claim) = rec.cpu.as_mut() {
            if let Some(intent) = claim.intent.take() {
                claim.confirmed = intent.value;
            }
        }
    }
    for name in &outcome.ack_disks {
        if let Some(disk) = rec.disks.get_mut(name) {
            for field in disk.fields.values_mut() {
                if let Some(intent) = field.intent.take() {
                    field.confirmed = intent;
                }
            }
        }
    }
    tidy(rec);
}

#[cfg(test)]
mod tests {
    use super::super::model::prepare;
    use super::*;
    use std::collections::BTreeMap;

    fn level(stage: u8, fraction: f64) -> Level {
        Level { stage, fraction }
    }

    fn vm(running: bool, lines: &[(&str, &str)], pending: &[(&str, Option<&str>, u8)]) -> LiveVm {
        let opts = lines
            .iter()
            .map(|(key, value)| ((*key).to_string(), (*value).to_string()))
            .collect();
        let pending = pending
            .iter()
            .map(|(key, value, delete)| Pend {
                key: (*key).to_string(),
                value: value.map(str::to_string),
                delete: *delete,
            })
            .collect();
        let mut live = prepare(running, opts, pending);
        if live.digest.is_empty() {
            live.digest = "digest".into();
        }
        live
    }

    const NIC: &str = "virtio=BC:24:11:00:00:01,bridge=vmbr0,firewall=1";
    const DISK: &str = "data:442/vm-442-disk-0.qcow2,cache=writeback,iops_rd=2400,iops_rd_max=2400,iops_wr=2400,iops_wr_max=2400,mbps_rd=200,mbps_rd_max=200,mbps_wr=200,mbps_wr_max=200,size=20G";

    fn net_desired(stage: u8, fraction: f64) -> Desired {
        let mut desired = Desired::default();
        desired
            .network
            .insert("net0".into(), (1000.0, level(stage, fraction)));
        desired
    }

    #[test]
    fn sets_only_rate_and_restores_the_original_spelling() {
        let live = vm(true, &[("net0", &format!("{NIC},rate=250"))], &[]);
        let first = decide(&live, Some(&net_desired(1, 0.40)), None);
        let line = first.sets.get("net0").expect("rate");
        assert_eq!(line, &format!("{NIC},rate=50"));
        assert!(line.contains("firewall=1"));
        let original = first.rec.as_ref().unwrap().network["net0"]
            .claim
            .as_ref()
            .unwrap()
            .original
            .clone();
        assert_eq!(original.as_deref(), Some("250"));
        let mut rec = first.rec.clone().unwrap();
        acknowledge(&mut rec, &first);
        let slowed = vm(true, &[("net0", &format!("{NIC},rate=50"))], &[]);
        let gone = decide(&slowed, Some(&Desired::default()), Some(rec));
        assert_eq!(
            gone.sets.get("net0").map(String::as_str),
            Some(&format!("{NIC},rate=250")[..])
        );
    }

    #[test]
    fn unlisted_marker_like_vm_is_untouched() {
        let disk = DISK.replace("iops_rd=2400,", "iops_rd=961,");
        let live = vm(
            true,
            &[
                ("net0", &format!("{NIC},rate=12.50002")),
                ("cpulimit", "0.81"),
                ("scsi0", disk.as_str()),
            ],
            &[],
        );
        let outcome = decide(&live, None, None);
        assert!(outcome.sets.is_empty());
        assert!(outcome.deletes.is_empty());
    }

    #[test]
    fn another_admins_later_marker_is_not_restored() {
        let smbios = "uuid=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
        let mut rec = VmRec {
            identity: "uuid:aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee".into(),
            ..VmRec::default()
        };
        rec.network.insert(
            "net0".into(),
            NetRec {
                identity: "virtio=BC:24:11:00:00:01".into(),
                claim: Some(Claim {
                    original: Some("250".into()),
                    confirmed: Some("50".into()),
                    intent: None,
                }),
                saw_foreign: false,
                foreign_rate: None,
            },
        );
        rec.cpu = Some(Claim {
            original: None,
            confirmed: Some("0.2".into()),
            intent: None,
        });
        let live = vm(
            true,
            &[
                ("smbios1", smbios),
                ("net0", &format!("{NIC},rate=12.50002")),
                ("cpulimit", "0.81"),
            ],
            &[],
        );
        let outcome = decide(&live, None, Some(rec));
        assert!(outcome.sets.is_empty(), "{:?}", outcome.sets);
        assert!(outcome.deletes.is_empty(), "{:?}", outcome.deletes);
    }

    #[test]
    fn custom_network_percentages_round_trip() {
        let rate = math::network_rate(1000.0, level(2, 0.333)).unwrap();
        assert_eq!(rate, "41.625");
        let live = vm(true, &[("net0", &format!("{NIC},rate=250"))], &[]);
        let first = decide(&live, Some(&net_desired(2, 0.333)), None);
        assert!(first.sets["net0"].ends_with(&format!("rate={rate}")));
        let mut rec = first.rec.clone().unwrap();
        acknowledge(&mut rec, &first);
        let slowed = vm(true, &[("net0", &format!("{NIC},rate={rate}"))], &[]);
        let gone = decide(&slowed, Some(&Desired::default()), Some(rec));
        assert_eq!(gone.sets["net0"], format!("{NIC},rate=250"));
    }

    #[test]
    fn changed_uuid_does_not_restore_the_old_cpu_cap() {
        let mut owned = VmRec {
            identity: "uuid:aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee".into(),
            ..VmRec::default()
        };
        owned.cpu = Some(Claim {
            original: None,
            confirmed: Some("0.2".into()),
            intent: None,
        });
        let reused = vm(
            true,
            &[
                ("smbios1", "uuid=bbbbbbbb-bbbb-cccc-dddd-eeeeeeeeeeee"),
                ("cpulimit", "0.2"),
            ],
            &[],
        );
        let outcome = decide(&reused, None, Some(owned.clone()));
        assert!(outcome.sets.is_empty());
        assert!(outcome.deletes.is_empty());

        let same = vm(
            true,
            &[
                ("smbios1", "uuid=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"),
                ("cpulimit", "0.2"),
            ],
            &[],
        );
        let restored = decide(&same, None, Some(owned));
        assert!(restored.deletes.iter().any(|key| key == "cpulimit"));
    }

    #[test]
    fn does_not_write_a_replaced_nic_or_disk() {
        let mut rec = VmRec::default();
        rec.network.insert(
            "net0".into(),
            NetRec {
                identity: "virtio=AA".into(),
                claim: Some(Claim {
                    original: Some("125".into()),
                    confirmed: Some("12.50002".into()),
                    intent: None,
                }),
                saw_foreign: false,
                foreign_rate: None,
            },
        );
        rec.disks.insert(
            "scsi0".into(),
            DiskRec {
                identity: "data:old/vol".into(),
                fields: BTreeMap::from([(
                    "iops_rd".into(),
                    FieldRec {
                        original: "2400".into(),
                        confirmed: "961".into(),
                        intent: None,
                    },
                )]),
            },
        );
        let live = vm(
            true,
            &[("net0", &format!("{NIC},rate=10")), ("scsi0", DISK)],
            &[],
        );
        let outcome = decide(&live, None, Some(rec));
        assert!(outcome.sets.is_empty());
        assert!(outcome.deletes.is_empty());
    }

    #[test]
    fn full_credit_vm_keeps_its_original_cpu_and_disk_settings() {
        let live = vm(
            true,
            &[
                ("smbios1", "uuid=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"),
                ("scsi0", DISK),
            ],
            &[],
        );
        let mut desired = Desired::default();
        desired.cpu = Some((2.0, level(0, 1.0)));
        desired.disk = Some(([2400., 2400., 200., 200.], level(0, 1.0)));
        let baseline = decide(&live, Some(&desired), None);
        assert!(baseline.sets.is_empty() && baseline.deletes.is_empty());
    }

    #[test]
    fn cpu_and_disk_staff_caps_stay_and_ours_come_back() {
        let staff = vm(
            true,
            &[
                ("cpulimit", "0.81"),
                ("scsi0", &DISK.replace("iops_rd=2400,", "iops_rd=961,")),
            ],
            &[],
        );
        let mut desired = Desired::default();
        desired.cpu = Some((1.0, level(3, 0.20)));
        desired.disk = Some(([2400.0, 2400.0, 200.0, 200.0], level(1, 0.40)));
        let outcome = decide(&staff, Some(&desired), None);
        assert!(!outcome.sets.contains_key("cpulimit"));
        assert!(!outcome.deletes.contains(&"cpulimit".to_string()));
        let disk = outcome.sets.get("scsi0").unwrap();
        assert!(disk.contains("iops_rd=961"), "{disk}");
        assert!(disk.contains("iops_rd_max=2400"), "{disk}");
        assert!(disk.contains("mbps_rd=80,"), "{disk}");
        assert!(disk.contains("cache=writeback"), "{disk}");

        let ours = vm(
            true,
            &[
                ("smbios1", "uuid=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"),
                ("scsi0", DISK),
            ],
            &[],
        );
        let down = decide(&ours, Some(&desired), None);
        assert_eq!(down.sets.get("cpulimit").map(String::as_str), Some("0.2"));
        let mut rec = down.rec.clone().unwrap();
        acknowledge(&mut rec, &down);
        let slowed = vm(
            true,
            &[
                ("smbios1", "uuid=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"),
                ("cpulimit", "0.2"),
                ("scsi0", DISK),
            ],
            &[],
        );
        let back = decide(&slowed, None, Some(rec));
        assert!(back.deletes.iter().any(|key| key == "cpulimit"));
    }

    #[test]
    fn crash_retries_then_adopts_a_completed_write() {
        let live = vm(true, &[("net0", &format!("{NIC},rate=125"))], &[]);
        let started = decide(&live, Some(&net_desired(2, 0.10)), None);
        assert!(started.sets["net0"].ends_with("rate=12.5"));
        let retry = decide(&live, Some(&net_desired(2, 0.10)), started.rec.clone());
        assert!(retry.sets["net0"].ends_with("rate=12.5"));
        let landed = vm(true, &[("net0", &format!("{NIC},rate=12.5"))], &[]);
        let adopted = decide(&landed, Some(&net_desired(2, 0.10)), started.rec);
        assert!(adopted.sets.is_empty());
        let claim = &adopted.rec.unwrap().network["net0"].claim;
        assert!(rates_eq_opt(
            &claim.as_ref().unwrap().confirmed,
            &Some("12.5".into())
        ));
        assert!(claim.as_ref().unwrap().intent.is_none());
    }

    #[test]
    fn a_foreign_pending_marker_is_not_cleared() {
        let pending = format!("{NIC},rate=12.50002");
        let live = vm(
            true,
            &[("net0", &format!("{NIC},rate=125"))],
            &[("net0", Some(pending.as_str()), 0)],
        );
        let outcome = decide(&live, Some(&net_desired(0, 1.0)), None);
        assert!(outcome.sets.is_empty());
    }

    #[test]
    fn a_burst_below_the_plan_is_preserved_while_other_fields_can_be_limited() {
        let small = DISK.replace("=2400", "=1000");
        let live = vm(true, &[("scsi0", small.as_str())], &[]);
        let mut desired = Desired::default();
        desired.disk = Some(([2400.0, 2400.0, 200.0, 200.0], level(1, 0.40)));
        let outcome = decide(&live, Some(&desired), None);
        let line = outcome.sets.get("scsi0").expect("burst share");
        assert!(line.contains("iops_rd=1000,"), "{line}");
        assert!(line.contains("iops_wr=1000,"), "{line}");
        assert!(line.contains("iops_rd_max=1000"), "{line}");
        assert!(line.contains("mbps_rd=80,"), "{line}");
    }

    #[test]
    fn skips_locked_pending_and_stopped_guests() {
        let locked = vm(
            true,
            &[("net0", &format!("{NIC},rate=125")), ("lock", "backup")],
            &[],
        );
        assert!(decide(&locked, Some(&net_desired(3, 0.025)), None)
            .sets
            .is_empty());

        let pending = vm(
            true,
            &[("net0", &format!("{NIC},rate=125"))],
            &[("net0", Some("virtio=AA,bridge=vmbr1"), 0)],
        );
        assert!(decide(&pending, Some(&net_desired(3, 0.025)), None)
            .sets
            .is_empty());

        let deleting = vm(
            true,
            &[("net0", &format!("{NIC},rate=125")), ("scsi0", DISK)],
            &[("scsi0", None, 1)],
        );
        assert!(decide(&deleting, Some(&net_desired(3, 0.025)), None)
            .sets
            .is_empty());

        let stopped = vm(
            false,
            &[("net0", &format!("{NIC},rate=125")), ("memory", "1024")],
            &[("memory", Some("2048"), 0)],
        );
        assert!(decide(&stopped, Some(&net_desired(3, 0.025)), None)
            .sets
            .is_empty());
    }

    #[test]
    fn disk_stage_three_lowers_every_field_and_stage_zero_restores_bursts() {
        let live = vm(
            true,
            &[
                ("scsi0", DISK),
                ("ide2", "none,media=cdrom"),
                ("ide0", "local:vm-1-cloudinit,media=cdrom"),
            ],
            &[],
        );
        let mut desired = Desired::default();
        desired.disk = Some(([2400.0, 2400.0, 200.0, 200.0], level(3, 0.10)));
        let down = decide(&live, Some(&desired), None);
        assert_eq!(down.sets.len(), 1);
        let line = &down.sets["scsi0"];
        assert!(
            line.contains("iops_rd=240,") && line.contains("iops_wr=240,"),
            "{line}"
        );
        assert!(
            line.contains("mbps_rd=20,") && line.contains("mbps_wr=20,"),
            "{line}"
        );
        assert!(
            line.contains("iops_rd_max=2400") && line.contains("mbps_wr_max=200"),
            "{line}"
        );
        let mut rec = down.rec.clone().unwrap();
        acknowledge(&mut rec, &down);
        let slowed_line = line.clone();
        let slowed = vm(true, &[("scsi0", &slowed_line)], &[]);
        desired.disk = Some(([2400.0, 2400.0, 200.0, 200.0], level(0, 1.0)));
        let up = decide(&slowed, Some(&desired), Some(rec));
        let restored = &up.sets["scsi0"];
        assert!(restored.contains("iops_rd=2400"), "{restored}");
        assert!(restored.contains("mbps_rd=200"), "{restored}");
        assert!(!restored.contains("iops_rd=240,"), "{restored}");
    }

    #[test]
    fn two_vms_use_their_allocations_when_the_burst_is_larger() {
        let live = vm(
            true,
            &[("net0", &format!("{NIC},rate=125")), ("scsi0", DISK)],
            &[],
        );
        let stage = level(1, 0.40);
        let mut small = Desired::default();
        small.network.insert("net0".into(), (80.0, stage));
        small.cpu = Some((2.0, stage));
        small.disk = Some(([1000.0, 800.0, 50.0, 25.0], stage));
        let mut large = Desired::default();
        large.network.insert("net0".into(), (400.0, stage));
        large.cpu = Some((8.0, stage));
        large.disk = Some(([2000.0, 1600.0, 100.0, 80.0], stage));
        let left = decide(&live, Some(&small), None);
        let right = decide(&live, Some(&large), None);
        assert!(
            left.sets["net0"].ends_with("rate=4"),
            "{}",
            left.sets["net0"]
        );
        assert!(
            right.sets["net0"].ends_with("rate=20"),
            "{}",
            right.sets["net0"]
        );
        assert_eq!(left.sets.get("cpulimit").map(String::as_str), Some("0.8"));
        assert_eq!(right.sets.get("cpulimit").map(String::as_str), Some("3.2"));
        let left_disk = &left.sets["scsi0"];
        let right_disk = &right.sets["scsi0"];
        assert!(left_disk.contains("iops_rd=400,"), "{left_disk}");
        assert!(left_disk.contains("iops_wr=320,"), "{left_disk}");
        assert!(left_disk.contains("mbps_rd=20,"), "{left_disk}");
        assert!(left_disk.contains("mbps_wr=10,"), "{left_disk}");
        assert!(right_disk.contains("iops_rd=800,"), "{right_disk}");
        assert!(right_disk.contains("iops_wr=640,"), "{right_disk}");
        assert!(right_disk.contains("mbps_rd=40,"), "{right_disk}");
        assert!(right_disk.contains("mbps_wr=32,"), "{right_disk}");
        for line in [left_disk, right_disk] {
            assert!(line.contains("iops_rd_max=2400"), "{line}");
            assert!(line.contains("mbps_wr_max=200"), "{line}");
            assert!(!line.contains("iops_rd=960"), "{line}");
        }
    }
}
