use serde::{Deserialize, Serialize};
use url::{Host, Url};

fn bandwidth() -> [f64; 3] {
    [40.0, 10.0, 2.5]
}
fn cpu_percent() -> [f64; 3] {
    [80.0, 40.0, 20.0]
}
fn disk_percent() -> [f64; 3] {
    [40.0, 20.0, 10.0]
}
fn enter_points() -> [f64; 3] {
    [0.0, -10.0, -20.0]
}
fn leave_points() -> [f64; 3] {
    [3.0, -7.0, -17.0]
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct SustainedPercent {
    pub network: f64,
    pub cpu: f64,
    pub disk: f64,
}

impl Default for SustainedPercent {
    fn default() -> Self {
        Self {
            network: 4.0,
            cpu: 20.0,
            disk: 10.0,
        }
    }
}

/// Thresholds and stage percentages shared by the VMs using this rule.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Rule {
    #[serde(default = "bandwidth")]
    pub bandwidth_percent: [f64; 3],
    #[serde(default = "cpu_percent")]
    pub cpu_percent: [f64; 3],
    #[serde(default = "disk_percent")]
    pub disk_percent: [f64; 3],
    #[serde(default)]
    pub sustained_percent: SustainedPercent,
    #[serde(default = "enter_points")]
    pub enter_points: [f64; 3],
    #[serde(default = "leave_points")]
    pub leave_points: [f64; 3],
}

impl Default for Rule {
    fn default() -> Self {
        Self {
            bandwidth_percent: bandwidth(),
            cpu_percent: cpu_percent(),
            disk_percent: disk_percent(),
            sustained_percent: SustainedPercent::default(),
            enter_points: enter_points(),
            leave_points: leave_points(),
        }
    }
}

/// Per-node gates. A supplied mask must include every field; `Default` is all
/// enabled and is not applied to a partial mask.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceSwitches {
    pub net: bool,
    pub cpu: bool,
    pub disk: bool,
}

impl Default for ResourceSwitches {
    fn default() -> Self {
        Self {
            net: true,
            cpu: true,
            disk: true,
        }
    }
}

fn decreasing_percents(value: [f64; 3]) -> bool {
    let [a, b, c] = value;
    a.is_finite() && b.is_finite() && c.is_finite() && 100.0 > a && a > b && b > c && c > 0.0
}

fn stage_points(value: [f64; 3]) -> bool {
    let [a, b, c] = value;
    [a, b, c]
        .iter()
        .all(|n| n.is_finite() && (-20.0..=100.0).contains(n))
        && a > b
        && b > c
}

impl Rule {
    pub fn validate(&self) -> Result<(), &'static str> {
        if !decreasing_percents(self.bandwidth_percent) {
            return Err("三档带宽百分比须在 0 与 100 之间并严格递减");
        }
        if !decreasing_percents(self.cpu_percent) {
            return Err("三档 CPU 百分比须在 0 与 100 之间并严格递减");
        }
        if !decreasing_percents(self.disk_percent) {
            return Err("三档磁盘百分比须在 0 与 100 之间并严格递减");
        }
        let sustained = [
            self.sustained_percent.network,
            self.sustained_percent.cpu,
            self.sustained_percent.disk,
        ];
        if !sustained
            .iter()
            .all(|n| n.is_finite() && *n > 0.0 && *n <= 100.0)
        {
            return Err("持续占用百分比须大于 0 且不超过 100");
        }
        if !stage_points(self.enter_points) || !stage_points(self.leave_points) {
            return Err("进出分须在 -20 与 100 之间并严格递减");
        }
        let enter = self.enter_points;
        let leave = self.leave_points;
        if !(enter[0] < leave[0]
            && enter[1] < leave[1]
            && enter[2] < leave[2]
            && leave[1] < enter[0]
            && leave[2] < enter[1])
        {
            return Err("离开分须高于本档进入分，且下一档离开分须低于上一档进入分");
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Policy {
    #[serde(default)]
    pub endpoint: String,
    #[serde(flatten)]
    pub rule: Rule,
}

/// Credentials are carried in headers. Plain HTTP is only useful for a local installation or test.
pub fn endpoint_url(value: &str) -> Result<Url, &'static str> {
    let url = Url::parse(value).map_err(|_| "请输入有效的完整 API 地址")?;
    let local = match url.host() {
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        Some(Host::Domain(name)) => name.eq_ignore_ascii_case("localhost"),
        None => false,
    };
    if value.len() > 2048
        || url.host().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || !(url.scheme() == "https" || url.scheme() == "http" && local)
    {
        return Err("API 地址须使用 HTTPS（本机可使用 HTTP），且不可包含用户凭据或片段");
    }
    Ok(url)
}

impl Policy {
    pub fn validate(&self) -> Result<(), &'static str> {
        self.rule.validate()?;
        if !self.endpoint.is_empty() {
            endpoint_url(&self.endpoint)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_settings_decode_flat_with_reference_defaults() {
        let raw = r#"{"endpoint":"","bandwidth_percent":[40,10,2.5],"cpu_enabled":true,"disk_enabled":false,"initial_mbps":100,"net2_mbps":20,"cores":6,"disk":{"mbps_rd":100}}"#;
        let policy: Policy = serde_json::from_str(raw).unwrap();
        assert_eq!(policy.endpoint, "");
        assert_eq!(policy.rule.bandwidth_percent, [40.0, 10.0, 2.5]);
        assert_eq!(policy.rule.cpu_percent, Rule::default().cpu_percent);
        assert_eq!(policy.rule.disk_percent, Rule::default().disk_percent);
        assert_eq!(policy.rule.sustained_percent, SustainedPercent::default());
        assert_eq!(policy.rule.enter_points, Rule::default().enter_points);
        assert_eq!(policy.rule.leave_points, Rule::default().leave_points);
        policy.validate().unwrap();
        let value = serde_json::to_value(&policy).unwrap();
        assert!(value.get("rule").is_none());
        assert!(value.get("cpu_enabled").is_none());
        assert!(value.get("disk_enabled").is_none());
        assert_eq!(value["cpu_percent"], serde_json::json!([80.0, 40.0, 20.0]));
        for obsolete in ["initial_mbps", "net2_mbps", "cores", "disk"] {
            assert!(value.get(obsolete).is_none());
        }
        let mut expected = Policy::default();
        expected.rule.bandwidth_percent = [40.0, 10.0, 2.5];
        assert_eq!(policy, expected);
    }

    #[test]
    fn resource_switches_require_every_field_and_default_all_on() {
        assert_eq!(
            ResourceSwitches::default(),
            ResourceSwitches {
                net: true,
                cpu: true,
                disk: true
            }
        );
        let off: ResourceSwitches =
            serde_json::from_str(r#"{"net":false,"cpu":true,"disk":false}"#).unwrap();
        assert_eq!(
            off,
            ResourceSwitches {
                net: false,
                cpu: true,
                disk: false
            }
        );
        assert!(serde_json::from_str::<ResourceSwitches>(r#"{"net":true}"#).is_err());
        assert!(serde_json::from_str::<ResourceSwitches>("{}").is_err());
        assert!(serde_json::from_str::<ResourceSwitches>("null").is_err());
    }

    #[test]
    fn rule_rejects_unordered_stages_and_invalid_thresholds() {
        let mut rule = Rule::default();
        rule.bandwidth_percent = [40.0, 40.0, 2.5];
        assert!(rule.validate().is_err());
        rule = Rule::default();
        rule.sustained_percent.network = 0.0;
        assert!(rule.validate().is_err());
        rule = Rule::default();
        rule.leave_points = [3.0, -7.0, -10.0];
        assert!(rule.validate().is_err());
        let mut policy = Policy::default();
        policy.endpoint = "http://example.test/inventory".into();
        assert!(policy.validate().is_err());
    }
}
