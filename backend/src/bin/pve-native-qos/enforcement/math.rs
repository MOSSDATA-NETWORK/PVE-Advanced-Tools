//! Rate, CPU, and disk figures written into a Proxmox VM config.
//!
//! The configured fraction is the cap. Network `rate` is decimal MB/s
//! (plan Mbps / 8 × fraction). CPU `cpulimit` is cores × fraction. Disk
//! steady limits are the website allocation × fraction, in that field's unit.
//! A positive request is never written as zero. Nothing in the number
//! identifies the writer; ownership lives in the local journal.

use super::Level;

/// Desired disk order: read IOPS, write IOPS, read MiB/s, write MiB/s.
pub(crate) const DISK_FIELDS: [&str; 4] = ["iops_rd", "iops_wr", "mbps_rd", "mbps_wr"];
pub(crate) const DISK_SCALE: [i64; 4] = [1, 1, 100, 100];

pub(crate) fn network_rate(plan_mbps: f64, level: Level) -> Option<String> {
    if level.stage > 9 || !plan_mbps.is_finite() || plan_mbps <= 0.0 {
        return None;
    }
    if !level.fraction.is_finite() || level.fraction <= 0.0 {
        return None;
    }
    format_share(plan_mbps / 8.0 * level.fraction)
}

fn round_decimal(value: f64, places: usize) -> f64 {
    if value.fract() == 0.0 {
        return value;
    }
    let scale = 10_f64.powi(places as i32);
    (value * scale).round() / scale
}

/// Positive decimal, trailing zeros removed. Five places is the normal
/// Proxmox rate precision; smaller positive values use more places and
/// never collapse to 0.
pub(crate) fn format_share(value: f64) -> Option<String> {
    if !value.is_finite() || value <= 0.0 {
        return None;
    }
    for places in 5_usize..=8 {
        let rounded = round_decimal(value, places);
        if rounded <= 0.0 {
            continue;
        }
        let text = format!("{rounded:.places$}");
        let trimmed = text.trim_end_matches('0').trim_end_matches('.');
        if !trimmed.is_empty() && trimmed != "0" {
            return Some(trimmed.to_string());
        }
    }
    Some("0.00000001".to_string())
}

pub(crate) fn rate_key(text: &str) -> Option<f64> {
    let value: f64 = text.parse().ok()?;
    if !value.is_finite() {
        return None;
    }
    Some(round_decimal(value, 5))
}

pub(crate) fn rates_equal(a: &str, b: &str) -> bool {
    match (rate_key(a), rate_key(b)) {
        (Some(a), Some(b)) => a == b,
        _ => a == b,
    }
}

pub(crate) fn cpu_limit_text(cores: f64, level: Level) -> Option<String> {
    if level.stage > 9 || !cores.is_finite() || cores <= 0.0 {
        return None;
    }
    if !level.fraction.is_finite() || level.fraction <= 0.0 {
        return None;
    }
    format_share(cores * level.fraction)
}

pub(crate) fn cpu_equal(a: &str, b: &str) -> bool {
    match (rate_key(a), rate_key(b)) {
        (Some(a), Some(b)) => a == b,
        _ => a == b,
    }
}

/// Allocation × fraction in this field's units. Nearest unit, and at least one
/// when the share is positive.
pub(crate) fn disk_limit_units(plan: f64, scale: i64, fraction: f64) -> Option<i64> {
    if scale <= 0 || !plan.is_finite() || plan <= 0.0 || !fraction.is_finite() || fraction <= 0.0 {
        return None;
    }
    let share = plan * (scale as f64) * fraction;
    if !share.is_finite() || share <= 0.0 {
        return None;
    }
    let mut units = share.round() as i64;
    if units <= 0 {
        units = 1;
    }
    let allocation = (plan * scale as f64).round() as i64;
    if allocation > 0 && units > allocation {
        units = allocation;
    }
    Some(units)
}

pub(crate) fn parse_units(raw: &str, scale: i64) -> Option<i64> {
    if scale <= 0 {
        return None;
    }
    let value: f64 = raw.parse().ok()?;
    if !value.is_finite() {
        return None;
    }
    let units = value * scale as f64;
    if (units - units.round()).abs() > 1e-3 {
        return None;
    }
    Some(units.round() as i64)
}

pub(crate) fn format_units(units: i64, scale: i64) -> String {
    if scale == 100 {
        let neg = if units < 0 { "-" } else { "" };
        let units = units.abs();
        let whole = units / 100;
        let frac = units % 100;
        if frac == 0 {
            format!("{neg}{whole}")
        } else {
            format!("{neg}{whole}.{frac:02}")
        }
    } else {
        units.to_string()
    }
}

pub(crate) fn units_equal(a: &str, b: &str, scale: i64) -> bool {
    match (parse_units(a, scale), parse_units(b, scale)) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    }
}

pub(crate) fn option_value<'a>(line: &'a str, name: &str) -> Option<&'a str> {
    line.split(',').find_map(|part| {
        let (key, value) = part.split_once('=')?;
        (key == name).then_some(value)
    })
}

pub(crate) fn rate_of(line: &str) -> Option<String> {
    option_value(line, "rate")
        .filter(|value| !value.is_empty())
        .map(str::to_string)
}

pub(crate) fn with_rate(line: &str, rate: Option<&str>) -> String {
    let mut parts: Vec<String> = line
        .split(',')
        .filter(|part| !part.is_empty() && !part.starts_with("rate="))
        .map(str::to_string)
        .collect();
    if let Some(rate) = rate {
        parts.push(format!("rate={rate}"));
    }
    parts.join(",")
}

pub(crate) fn non_rate_parts(line: &str) -> Vec<&str> {
    line.split(',')
        .filter(|part| !part.is_empty() && !part.starts_with("rate="))
        .collect()
}

pub(crate) fn rewrite_limits(line: &str, updates: &[(String, String)]) -> String {
    line.split(',')
        .map(|part| {
            let Some((key, _)) = part.split_once('=') else {
                return part.to_string();
            };
            match updates.iter().find(|(name, _)| name == key) {
                Some((_, value)) => format!("{key}={value}"),
                None => part.to_string(),
            }
        })
        .collect::<Vec<_>>()
        .join(",")
}

pub(crate) fn other_disk_parts(line: &str) -> Vec<&str> {
    line.split(',')
        .filter(|part| {
            part.split_once('=')
                .map(|(key, _)| !DISK_FIELDS.contains(&key))
                .unwrap_or(true)
        })
        .collect()
}

pub(crate) fn identity(line: &str) -> String {
    line.split(',').next().unwrap_or("").to_string()
}

pub(crate) fn is_hard_disk(key: &str, line: &str) -> bool {
    let numeric = |bus: &str| {
        key.strip_prefix(bus)
            .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
    };
    if !["ide", "sata", "scsi", "virtio"]
        .iter()
        .any(|bus| numeric(bus))
    {
        return false;
    }
    if line.split(',').any(|part| part == "media=cdrom") {
        return false;
    }
    let file = line.split(',').next().unwrap_or("");
    let file = file.rsplit([':', '/']).next().unwrap_or("");
    let stem = file.split('.').next().unwrap_or("");
    if stem == "cloudinit" || (stem.starts_with("vm-") && stem.ends_with("-cloudinit")) {
        return false;
    }
    true
}

pub(crate) fn is_disk_key(key: &str) -> bool {
    ["ide", "sata", "scsi", "virtio"].iter().any(|bus| {
        key.strip_prefix(bus)
            .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn level(stage: u8, fraction: f64) -> Level {
        Level { stage, fraction }
    }

    #[test]
    fn network_rates_are_the_fraction_at_proxmox_precision() {
        let rates = [
            network_rate(1000.0, level(0, 1.0)),
            network_rate(1000.0, level(1, 0.40)),
            network_rate(1000.0, level(2, 0.10)),
            network_rate(1000.0, level(3, 0.025)),
        ];
        assert_eq!(
            rates.map(|rate| rate.unwrap()),
            ["125", "50", "12.5", "3.125"]
        );
        assert_eq!(network_rate(100.0, level(0, 1.0)).as_deref(), Some("12.5"));
        assert_eq!(
            network_rate(1000.0, level(4, 0.333)).as_deref(),
            Some("41.625")
        );
        let custom = network_rate(1000.0, level(1, 1.0 / 3.0)).unwrap();
        assert_eq!(
            network_rate(1000.0, level(9, 1.0 / 3.0)).as_deref(),
            Some(custom.as_str())
        );
        assert!(rates_equal(&custom, &custom));
        assert!(network_rate(1000.0, level(1, 0.0)).is_none());
        assert!(network_rate(0.0, level(0, 1.0)).is_none());
        let tiny = network_rate(1e-6, level(1, 1e-4)).unwrap();
        assert_ne!(tiny, "0");
        assert!(tiny.parse::<f64>().unwrap() > 0.0);
        assert!(rates_equal("125", "125.00"));
        assert!(!rates_equal("12.5", "12.50002"));
    }

    #[test]
    fn cpu_limit_is_cores_times_fraction() {
        let large = cpu_limit_text(1e308, level(1, 0.8)).unwrap();
        assert_eq!(large.parse::<f64>().unwrap(), 1e308 * 0.8);
        assert!(!cpu_equal("1000000000000000", "2000000000000000"));
        assert_eq!(cpu_limit_text(1.0, level(1, 0.80)).as_deref(), Some("0.8"));
        assert_eq!(cpu_limit_text(1.0, level(2, 0.40)).as_deref(), Some("0.4"));
        assert_eq!(cpu_limit_text(1.0, level(3, 0.20)).as_deref(), Some("0.2"));
        assert_eq!(cpu_limit_text(2.0, level(1, 0.80)).as_deref(), Some("1.6"));
        assert_eq!(cpu_limit_text(4.0, level(0, 1.0)).as_deref(), Some("4"));
        assert_eq!(
            cpu_limit_text(4294967296.0, level(1, 0.5)).as_deref(),
            Some("2147483648")
        );
        assert_eq!(
            cpu_limit_text(1.0, level(3, 0.025)).as_deref(),
            Some("0.025")
        );
        assert!(cpu_equal("0.20", "0.2"));
        assert!(!cpu_equal("0.20", "0.21"));
        assert!(cpu_limit_text(0.0, level(1, 0.20)).is_none());
        let tiny = cpu_limit_text(1.0, level(1, 1e-12)).unwrap();
        assert_ne!(tiny, "0");
        assert!(tiny.parse::<f64>().unwrap() > 0.0);
    }

    #[test]
    fn disk_limits_follow_the_allocation_and_keep_their_unit() {
        let iops = |fraction| disk_limit_units(2400.0, 1, fraction).unwrap();
        let mb = |fraction| disk_limit_units(200.0, 100, fraction).unwrap();
        assert_eq!(
            (iops(0.40), format_units(mb(0.40), 100)),
            (960, "80".into())
        );
        assert_eq!(
            (iops(0.20), format_units(mb(0.20), 100)),
            (480, "40".into())
        );
        assert_eq!(
            (iops(0.10), format_units(mb(0.10), 100)),
            (240, "20".into())
        );
        assert_eq!(disk_limit_units(2400.0, 1, 1.0), Some(2400));
        assert_eq!(disk_limit_units(10.0, 1, 0.01), Some(1));
        assert_eq!(disk_limit_units(1000.0, 1, 0.40), Some(400));
        assert_eq!(disk_limit_units(3.0, 1, 0.5), Some(2));
        assert_eq!(disk_limit_units(1.5, 1, 0.4), Some(1));
        assert!(disk_limit_units(0.0, 1, 0.40).is_none());
        assert_eq!(format_units(20000, 100), "200");
        assert!(units_equal("200", "200.00", 100));
        assert!(!units_equal("80.01", "200", 100));
        assert!(!units_equal("80", "80.01", 100));
        assert_eq!(parse_units("20.031", 100), None);
    }

    #[test]
    fn line_edits_keep_unrelated_parameters_and_bursts() {
        let net = "virtio=BC:24:11:00:00:01,bridge=vmbr0,firewall=1,rate=125";
        assert_eq!(
            with_rate(net, Some("12.5")),
            "virtio=BC:24:11:00:00:01,bridge=vmbr0,firewall=1,rate=12.5"
        );
        assert_eq!(
            with_rate(net, None),
            "virtio=BC:24:11:00:00:01,bridge=vmbr0,firewall=1"
        );
        assert_eq!(identity(net), "virtio=BC:24:11:00:00:01");
        let disk = "data:442/vm-442-disk-0.qcow2,cache=writeback,iops_rd=2400,iops_rd_max=2400,mbps_rd=200,mbps_rd_max=200,size=20G";
        let updated = rewrite_limits(
            disk,
            &[
                ("iops_rd".into(), "960".into()),
                ("mbps_rd".into(), "80".into()),
            ],
        );
        assert!(updated.contains("cache=writeback"));
        assert!(updated.contains("iops_rd_max=2400"));
        assert!(updated.contains("mbps_rd_max=200"));
        assert!(updated.contains("iops_rd=960"));
        assert!(updated.contains("mbps_rd=80"));
        assert!(updated.contains("size=20G"));
        assert!(!is_hard_disk("scsihw", disk));
        assert!(!is_hard_disk("ide2", "none,media=cdrom"));
        assert!(!is_hard_disk("ide0", "local:vm-442-cloudinit,media=cdrom"));
        assert!(!is_hard_disk(
            "sata0",
            "data:442/vm-442-cloudinit.qcow2,iops_rd=1"
        ));
        assert!(is_hard_disk("scsi0", disk));
        assert!(is_hard_disk("virtio0", disk));
    }
}
