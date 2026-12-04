//! Time Domain Reflectometry (TDR) Ethernet cable diagnostics and pair fault detection (`cable-tdr`).
//!
//! Parses `ethtool --cable-test <iface>` and `ethtool <iface>` link telemetry to
//! report per-twisted-pair physical status (OK, Open, Short, Impedance Mismatch)
//! and distance-to-fault in meters and centimeters.
//!
//! Cross-checks PHY link speed against advertised capabilities to detect "pinched
//! pair" faults where damage to pairs C or D forces a 1000BASE-T link to downshift
//! to 100BASE-TX.
//!
//! DISRUPTIVE: cable testing drops the physical link during measurement. Live execution
//! requires `--authorize-disruptive` and root privilege on Linux. Offline fixture mode
//! is supported on all platforms.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

/// Physical status of a twisted pair on an Ethernet cable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CablePairStatus {
    /// Pair is electrically continuous and properly terminated.
    Ok,
    /// Open circuit detected (broken wire, loose pin, or unplugged port).
    Open,
    /// Short circuit detected within the pair or across pairs.
    Short,
    /// Reflection detected from an impedance discontinuity (kink, poor splice, pinch).
    ImpedanceMismatch,
    /// Excessive electrical or RF interference prevented measurement.
    Noise,
    /// TDR resolution limit reached or fault beyond measurement distance.
    ResolutionNotPossible,
    /// Unclassified or unknown PHY status response.
    Unknown,
}

impl CablePairStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            CablePairStatus::Ok => "OK",
            CablePairStatus::Open => "Open Circuit",
            CablePairStatus::Short => "Short",
            CablePairStatus::ImpedanceMismatch => "Impedance Mismatch",
            CablePairStatus::Noise => "Noise",
            CablePairStatus::ResolutionNotPossible => "Resolution Not Possible",
            CablePairStatus::Unknown => "Unknown",
        }
    }
}

/// Detailed diagnostic status for a single cable pair.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CablePairReport {
    /// Standard pair identifier (e.g. "Pair A", "Pair B", "Pair C", "Pair D").
    pub pair: String,
    /// Classified electrical status.
    pub status: CablePairStatus,
    /// Fault distance in meters, if reported by PHY reflectometry.
    pub fault_distance_m: Option<f64>,
    /// Fault distance in centimeters, if reported by PHY reflectometry.
    pub fault_distance_cm: Option<u32>,
    /// Exact raw status string from ethtool.
    pub raw_status: String,
}

/// Overall qualification verdict of the cable test.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CableTestVerdict {
    /// All pairs healthy and no link speed degradation observed.
    Pass,
    /// Physical fault detected on one or more pairs or link downshift detected.
    Fail,
    /// Insufficient evidence: PHY/driver unsupported, refusal, or unparseable telemetry.
    NoEvidence,
}

/// Link negotiation parameters parsed from `ethtool <iface>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct EthtoolLinkInfo {
    /// Negotiated operational link speed in Mbps (e.g. 100, 1000).
    pub speed_mbps: Option<u64>,
    /// Duplex setting (e.g. "Full", "Half").
    pub duplex: Option<String>,
    /// Autonegotiation state.
    pub autoneg: Option<bool>,
    /// Highest advertised link speed supported by the local PHY in Mbps.
    pub max_advertised_speed_mbps: Option<u64>,
    /// Whether physical carrier link was detected.
    pub link_detected: Option<bool>,
}

/// Actionable finding generated from cable reflectometry or link cross-checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CableTdrFinding {
    /// Rule or category identifier (e.g. "Pinched Cable Pair", "Pair Fault").
    pub rule: String,
    /// Finding severity level ("Critical", "Warning", "Info").
    pub severity: String,
    /// Human-readable explanation and impact assessment.
    pub description: String,
}

/// Complete diagnostic report emitted by `cable-tdr`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CableTdrReport {
    /// Execution status ("completed", "refusal", "unsupported").
    pub status: String,
    /// Overall qualification verdict.
    pub verdict: CableTestVerdict,
    /// Tested interface name.
    pub interface: Option<String>,
    /// Per-pair reflectometry measurements.
    pub pairs: Vec<CablePairReport>,
    /// Link configuration and negotiation state.
    pub link_info: Option<EthtoolLinkInfo>,
    /// Identified physical defects and downshift findings.
    pub findings: Vec<CableTdrFinding>,
    /// Reason string for refusals or unsupported PHY/driver conditions.
    pub reason: Option<String>,
    /// Truncated preview of captured raw output.
    pub raw_output_sample: Option<String>,
}

/// Checks whether raw ethtool output indicates an unsupported PHY or driver.
pub fn is_unsupported_driver_output(text: &str) -> bool {
    let lower = text.to_lowercase();
    lower.contains("operation not supported")
        || lower.contains("not supported")
        || lower.contains("no such device")
        || lower.contains("no phy found")
        || lower.contains("cannot start cable test")
        || lower.contains("cannot execute cable test")
        || lower.contains("netlink error: operation not supported")
}

/// Normalizes pair strings like "Pair A", "Pair: 0", "Pair 0", "A" into "Pair A".
pub fn normalize_pair_name(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches(':').trim();
    let token = if let Some(stripped) = trimmed.strip_prefix("Pair") {
        stripped.trim().trim_start_matches(':').trim()
    } else {
        trimmed
    };

    match token {
        "0" | "A" | "a" => "Pair A".to_string(),
        "1" | "B" | "b" => "Pair B".to_string(),
        "2" | "C" | "c" => "Pair C".to_string(),
        "3" | "D" | "d" => "Pair D".to_string(),
        other => {
            if other.starts_with("Pair ") {
                other.to_string()
            } else {
                format!("Pair {other}")
            }
        }
    }
}

/// Classifies pair status string into structured enum.
pub fn classify_pair_status(raw: &str) -> CablePairStatus {
    let lower = raw.trim().to_lowercase();
    if lower.contains("open") {
        CablePairStatus::Open
    } else if lower.contains("short") {
        CablePairStatus::Short
    } else if lower.contains("impedance") {
        CablePairStatus::ImpedanceMismatch
    } else if lower.contains("ok") {
        CablePairStatus::Ok
    } else if lower.contains("noise") {
        CablePairStatus::Noise
    } else if lower.contains("resolution") {
        CablePairStatus::ResolutionNotPossible
    } else {
        CablePairStatus::Unknown
    }
}

/// Parses distance string (e.g. "14.50m", "1450cm", "10m") into (meters, centimeters).
pub fn parse_distance(raw: &str) -> (Option<f64>, Option<u32>) {
    let trimmed = raw.trim();
    if let Some(num_str) = trimmed.strip_suffix("cm") {
        if let Ok(cm_val) = num_str.trim().parse::<f64>() {
            let cm = cm_val.round() as u32;
            let m = cm_val / 100.0;
            return (Some(m), Some(cm));
        }
    } else if let Some(num_str) = trimmed.strip_suffix('m') {
        if let Ok(m_val) = num_str.trim().parse::<f64>() {
            let cm = (m_val * 100.0).round() as u32;
            return (Some(m_val), Some(cm));
        }
    } else if let Ok(val) = trimmed.parse::<f64>() {
        let cm = (val * 100.0).round() as u32;
        return (Some(val), Some(cm));
    }
    (None, None)
}

/// Parses the text output of `ethtool --cable-test <iface>`.
///
/// Guaranteed not to panic on malformed or garbage inputs.
pub fn parse_cable_test_output(text: &str) -> Result<Vec<CablePairReport>, String> {
    if is_unsupported_driver_output(text) {
        return Err("ethtool cable-test is not supported by the network interface driver or PHY".to_string());
    }

    let mut map: BTreeMap<String, CablePairReport> = BTreeMap::new();

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with("Cable test started")
            || trimmed.starts_with("Cable test completed")
            || trimmed.starts_with("Cable test for")
        {
            continue;
        }

        // Pattern 1: Fault length line
        // "Pair A, fault length: 14.50m"
        // "Pair: 2, fault length: 14.40m"
        if let Some(idx) = trimmed.find("fault length:") {
            let pair_part = &trimmed[..idx].trim().trim_end_matches(',');
            let length_part = &trimmed[idx + "fault length:".len()..].trim();

            let pair_name = normalize_pair_name(pair_part);
            let (dist_m, dist_cm) = parse_distance(length_part);

            let entry = map.entry(pair_name.clone()).or_insert_with(|| CablePairReport {
                pair: pair_name,
                status: CablePairStatus::Unknown,
                fault_distance_m: None,
                fault_distance_cm: None,
                raw_status: String::new(),
            });

            entry.fault_distance_m = dist_m;
            entry.fault_distance_cm = dist_cm;
            continue;
        }

        // Pattern 2: Pair status line
        // "Pair A code OK"
        // "Pair C code Open Circuit"
        // "Pair: 0, result: OK"
        // "Pair 1 result: Short within Pair"
        if let Some(idx) = trimmed.find(" code ") {
            let pair_part = &trimmed[..idx];
            let status_part = &trimmed[idx + " code ".len()..];
            let pair_name = normalize_pair_name(pair_part);
            let status = classify_pair_status(status_part);

            let entry = map.entry(pair_name.clone()).or_insert_with(|| CablePairReport {
                pair: pair_name,
                status: CablePairStatus::Unknown,
                fault_distance_m: None,
                fault_distance_cm: None,
                raw_status: String::new(),
            });

            entry.status = status;
            entry.raw_status = status_part.trim().to_string();
            continue;
        }

        if let Some(idx) = trimmed.find("result:") {
            let pair_part = &trimmed[..idx].trim().trim_end_matches(',');
            let status_part = &trimmed[idx + "result:".len()..];
            let pair_name = normalize_pair_name(pair_part);
            let status = classify_pair_status(status_part);

            let entry = map.entry(pair_name.clone()).or_insert_with(|| CablePairReport {
                pair: pair_name,
                status: CablePairStatus::Unknown,
                fault_distance_m: None,
                fault_distance_cm: None,
                raw_status: String::new(),
            });

            entry.status = status;
            entry.raw_status = status_part.trim().to_string();
            continue;
        }
    }

    if map.is_empty() {
        return Err("empty or unparseable cable test output: no pair records identified".to_string());
    }

    Ok(map.into_values().collect())
}

/// Parses `ethtool <iface>` output for speed, duplex, autoneg, and advertised modes.
///
/// Guaranteed not to panic on malformed or garbage inputs.
pub fn parse_ethtool_link_info(text: &str) -> Result<EthtoolLinkInfo, String> {
    let mut info = EthtoolLinkInfo::default();
    let mut in_advertised = false;
    let mut in_supported = false;
    let mut max_adv_speed: Option<u64> = None;
    let mut max_supp_speed: Option<u64> = None;

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let (header, value) = if let Some(colon) = trimmed.find(':') {
            let h = trimmed[..colon].trim();
            let v = trimmed[colon + 1..].trim();
            (Some(h), v)
        } else {
            (None, trimmed)
        };

        if let Some(h) = header {
            if h.contains("Advertised link modes") {
                in_advertised = true;
                in_supported = false;
            } else if h.contains("Supported link modes") {
                in_supported = true;
                in_advertised = false;
            } else {
                in_advertised = false;
                in_supported = false;
            }

            if h == "Speed" {
                let s = value.trim().trim_end_matches("Mb/s").trim_end_matches("Gb/s").trim();
                if let Ok(val) = s.parse::<u64>() {
                    if value.contains("Gb/s") {
                        info.speed_mbps = Some(val * 1000);
                    } else {
                        info.speed_mbps = Some(val);
                    }
                }
            } else if h == "Duplex" {
                info.duplex = Some(value.to_string());
            } else if h == "Auto-negotiation" {
                info.autoneg = Some(value.eq_ignore_ascii_case("on"));
            } else if h == "Link detected" {
                info.link_detected = Some(value.eq_ignore_ascii_case("yes"));
            }
        }

        if in_advertised || in_supported {
            for token in value.split_whitespace() {
                let speed = if token.contains("10000base") || token.contains("10g") {
                    Some(10000)
                } else if token.contains("5000base") || token.contains("5g") {
                    Some(5000)
                } else if token.contains("2500base") || token.contains("2.5g") {
                    Some(2500)
                } else if token.contains("1000base") || token.contains("1g") {
                    Some(1000)
                } else if token.contains("100base") {
                    Some(100)
                } else if token.contains("10base") {
                    Some(10)
                } else {
                    None
                };

                if let Some(s) = speed {
                    if in_advertised {
                        max_adv_speed = Some(max_adv_speed.map_or(s, |m| m.max(s)));
                    }
                    if in_supported {
                        max_supp_speed = Some(max_supp_speed.map_or(s, |m| m.max(s)));
                    }
                }
            }
        }
    }

    info.max_advertised_speed_mbps = max_adv_speed.or(max_supp_speed);
    Ok(info)
}

/// Evaluates cable TDR diagnostics and cross-checks link status for pinched pair faults.
pub fn evaluate_cable_tdr(
    cable_test_text: &str,
    ethtool_link_text: Option<&str>,
    interface: Option<&str>,
) -> CableTdrReport {
    if is_unsupported_driver_output(cable_test_text) {
        return CableTdrReport {
            status: "unsupported".to_string(),
            verdict: CableTestVerdict::NoEvidence,
            interface: interface.map(str::to_string),
            pairs: Vec::new(),
            link_info: None,
            findings: Vec::new(),
            reason: Some("PHY or network driver does not support cable testing (Operation not supported)".to_string()),
            raw_output_sample: Some(cable_test_text.lines().take(10).collect::<Vec<_>>().join("\n")),
        };
    }

    let pairs = match parse_cable_test_output(cable_test_text) {
        Ok(p) => p,
        Err(e) => {
            return CableTdrReport {
                status: "refusal".to_string(),
                verdict: CableTestVerdict::NoEvidence,
                interface: interface.map(str::to_string),
                pairs: Vec::new(),
                link_info: None,
                findings: Vec::new(),
                reason: Some(e),
                raw_output_sample: Some(cable_test_text.lines().take(10).collect::<Vec<_>>().join("\n")),
            };
        }
    };

    let link_info = ethtool_link_text.and_then(|t| parse_ethtool_link_info(t).ok());

    let mut findings = Vec::new();
    let mut has_pair_fault = false;

    // Evaluate pair-level health
    for p in &pairs {
        if p.status != CablePairStatus::Ok {
            has_pair_fault = true;
            let dist_suffix = match (p.fault_distance_m, p.fault_distance_cm) {
                (Some(m), Some(cm)) => format!(" at {:.2}m ({}cm)", m, cm),
                (Some(m), None) => format!(" at {:.2}m", m),
                (None, Some(cm)) => format!(" at {}cm", cm),
                (None, None) => String::new(),
            };
            findings.push(CableTdrFinding {
                rule: "Pair Fault".to_string(),
                severity: "Warning".to_string(),
                description: format!("{}: {}{}", p.pair, p.status.as_str(), dist_suffix),
            });
        }
    }

    // Grimlin 6: Pinched cable pair cross-check
    // If negotiated link speed is below the PHY's max advertised speed AND any pair is broken
    let mut pinched_pair_detected = false;
    if let Some(ref link) = link_info {
        if let (Some(negotiated), Some(max_adv)) = (link.speed_mbps, link.max_advertised_speed_mbps) {
            if negotiated < max_adv && has_pair_fault {
                pinched_pair_detected = true;
                let faulty_pairs: Vec<String> = pairs
                    .iter()
                    .filter(|p| p.status != CablePairStatus::Ok)
                    .map(|p| p.pair.clone())
                    .collect();

                findings.push(CableTdrFinding {
                    rule: "Pinched Cable Pair".to_string(),
                    severity: "Critical".to_string(),
                    description: format!(
                        "Pinched cable pair detected: negotiated {} Mbps below maximum advertised {} Mbps due to damaged pair(s) ({})",
                        negotiated,
                        max_adv,
                        faulty_pairs.join(", ")
                    ),
                });
            }
        }
    }

    let verdict = if has_pair_fault || pinched_pair_detected {
        CableTestVerdict::Fail
    } else {
        CableTestVerdict::Pass
    };

    CableTdrReport {
        status: "completed".to_string(),
        verdict,
        interface: interface.map(str::to_string),
        pairs,
        link_info,
        findings,
        reason: None,
        raw_output_sample: Some(cable_test_text.lines().take(10).collect::<Vec<_>>().join("\n")),
    }
}

/// Helper to load fixture files from a directory.
pub fn load_fixture_dir(dir: &Path) -> Result<(String, Option<String>), String> {
    if !dir.is_dir() {
        return Err(format!("fixture path '{}' is not a directory", dir.display()));
    }

    let cable_test_candidates = [
        "cable_test.txt",
        "cable-test.txt",
        "cable_test_pinched_open.txt",
        "cable_test_clean.txt",
        "cable_test_short.txt",
        "cable_test_unsupported.txt",
        "cable_test_numeric_pairs.txt",
        "cable_test_malformed.txt",
    ];

    let mut cable_text = None;
    for cand in &cable_test_candidates {
        let p = dir.join(cand);
        if p.is_file() {
            if let Ok(c) = std::fs::read_to_string(&p) {
                cable_text = Some(c);
                break;
            }
        }
    }

    let cable_text = cable_text.ok_or_else(|| {
        format!("no cable test fixture file found in '{}'", dir.display())
    })?;

    let ethtool_candidates = [
        "ethtool.txt",
        "ethtool_link.txt",
        "ethtool_downgraded_100m.txt",
        "ethtool_gigabit_link.txt",
    ];

    let mut ethtool_text = None;
    for cand in &ethtool_candidates {
        let p = dir.join(cand);
        if p.is_file() {
            if let Ok(c) = std::fs::read_to_string(&p) {
                ethtool_text = Some(c);
                break;
            }
        }
    }

    Ok((cable_text, ethtool_text))
}

#[cfg(test)]
mod tests {
    use super::*;

    const CLEAN_OUTPUT: &str = "\
Cable test started for device eth0.
Cable test completed for device eth0.
Pair A code OK
Pair B code OK
Pair C code OK
Pair D code OK
";

    const PINCHED_OPEN_OUTPUT: &str = "\
Cable test started for device eth0.
Cable test completed for device eth0.
Pair A code OK
Pair B code OK
Pair C code Open Circuit
Pair D code Open Circuit
Pair C, fault length: 14.50m
Pair D, fault length: 14.50m
";

    const SHORT_IMPEDANCE_OUTPUT: &str = "\
Cable test completed for device eth1.
Pair A code OK
Pair B code Short within Pair
Pair B, fault length: 2.10m
Pair C code Impedance Mismatch
Pair C, fault length: 5.30m
Pair D code OK
";

    const NUMERIC_TURRIS_OUTPUT: &str = "\
Cable test for device lan2.
Pair: 0, result: OK
Pair: 1, result: OK
Pair: 2, result: Open Circuit
Pair: 3, result: Open Circuit
Pair: 2, fault length: 14.40m
Pair: 3, fault length: 15.20m
";

    const UNSUPPORTED_OUTPUT: &str = "\
netlink error: Operation not supported
Cannot start cable test: Operation not supported
";

    const ETHTOOL_GIGABIT: &str = "\
Settings for eth0:
	Supported ports: [ TP ]
	Supported link modes:   10baseT/Half 10baseT/Full
	                        100baseT/Half 100baseT/Full
	                        1000baseT/Full
	Advertised link modes:  10baseT/Half 10baseT/Full
	                        100baseT/Half 100baseT/Full
	                        1000baseT/Full
	Speed: 1000Mb/s
	Duplex: Full
	Auto-negotiation: on
	Link detected: yes
";

    const ETHTOOL_DOWNGRADED_100M: &str = "\
Settings for eth0:
	Supported ports: [ TP ]
	Supported link modes:   10baseT/Half 10baseT/Full
	                        100baseT/Half 100baseT/Full
	                        1000baseT/Full
	Advertised link modes:  10baseT/Half 10baseT/Full
	                        100baseT/Half 100baseT/Full
	                        1000baseT/Full
	Speed: 100Mb/s
	Duplex: Full
	Auto-negotiation: on
	Link detected: yes
";

    #[test]
    fn test_clean_cable_passes() {
        let report = evaluate_cable_tdr(CLEAN_OUTPUT, Some(ETHTOOL_GIGABIT), Some("eth0"));
        assert_eq!(report.verdict, CableTestVerdict::Pass);
        assert_eq!(report.pairs.len(), 4);
        for p in &report.pairs {
            assert_eq!(p.status, CablePairStatus::Ok);
        }
        assert!(report.findings.is_empty());
    }

    #[test]
    fn test_pinched_open_detects_downgrade() {
        let report = evaluate_cable_tdr(PINCHED_OPEN_OUTPUT, Some(ETHTOOL_DOWNGRADED_100M), Some("eth0"));
        assert_eq!(report.verdict, CableTestVerdict::Fail);
        assert_eq!(report.pairs.len(), 4);

        let pair_c = report.pairs.iter().find(|p| p.pair == "Pair C").unwrap();
        assert_eq!(pair_c.status, CablePairStatus::Open);
        assert_eq!(pair_c.fault_distance_m, Some(14.50));
        assert_eq!(pair_c.fault_distance_cm, Some(1450));

        let pair_d = report.pairs.iter().find(|p| p.pair == "Pair D").unwrap();
        assert_eq!(pair_d.status, CablePairStatus::Open);
        assert_eq!(pair_d.fault_distance_m, Some(14.50));

        // Grimlin 6: Cross-check must produce Pinched Cable Pair finding
        let pinched = report.findings.iter().find(|f| f.rule == "Pinched Cable Pair");
        assert!(pinched.is_some(), "expected Pinched Cable Pair finding");
        assert!(pinched.unwrap().description.contains("negotiated 100 Mbps below maximum advertised 1000 Mbps"));
    }

    #[test]
    fn test_short_and_impedance_mismatch() {
        let report = evaluate_cable_tdr(SHORT_IMPEDANCE_OUTPUT, None, Some("eth1"));
        assert_eq!(report.verdict, CableTestVerdict::Fail);

        let pair_b = report.pairs.iter().find(|p| p.pair == "Pair B").unwrap();
        assert_eq!(pair_b.status, CablePairStatus::Short);
        assert_eq!(pair_b.fault_distance_m, Some(2.10));

        let pair_c = report.pairs.iter().find(|p| p.pair == "Pair C").unwrap();
        assert_eq!(pair_c.status, CablePairStatus::ImpedanceMismatch);
        assert_eq!(pair_c.fault_distance_m, Some(5.30));
    }

    #[test]
    fn test_numeric_pair_normalization() {
        let report = evaluate_cable_tdr(NUMERIC_TURRIS_OUTPUT, None, Some("lan2"));
        assert_eq!(report.verdict, CableTestVerdict::Fail);
        assert_eq!(report.pairs.len(), 4);

        assert_eq!(report.pairs[0].pair, "Pair A");
        assert_eq!(report.pairs[0].status, CablePairStatus::Ok);
        assert_eq!(report.pairs[1].pair, "Pair B");
        assert_eq!(report.pairs[1].status, CablePairStatus::Ok);
        assert_eq!(report.pairs[2].pair, "Pair C");
        assert_eq!(report.pairs[2].status, CablePairStatus::Open);
        assert_eq!(report.pairs[2].fault_distance_m, Some(14.40));
        assert_eq!(report.pairs[3].pair, "Pair D");
        assert_eq!(report.pairs[3].status, CablePairStatus::Open);
        assert_eq!(report.pairs[3].fault_distance_m, Some(15.20));
    }

    #[test]
    fn test_unsupported_driver_is_no_evidence() {
        let report = evaluate_cable_tdr(UNSUPPORTED_OUTPUT, None, Some("eth0"));
        assert_eq!(report.verdict, CableTestVerdict::NoEvidence);
        assert_eq!(report.status, "unsupported");
        assert!(report.reason.unwrap().contains("Operation not supported"));
    }

    #[test]
    fn test_garbage_and_malformed_input_never_panics() {
        let garbage = [
            "",
            "   \n\n\t",
            "random junk without any colons or pair keywords",
            "Pair without code or result",
            "Pair A, fault length: invalid_number_xyz",
            "Pair: 999999999999999999999999999999999, result: bizarre",
            "!@#$%^&*()_+~`|}{[]:;?><,./",
            "Speed: 1000Mb/s\nDuplex: Full",
        ];

        for g in &garbage {
            let _ = parse_cable_test_output(g);
            let _ = parse_ethtool_link_info(g);
            let report = evaluate_cable_tdr(g, Some(g), Some("dummy0"));
            // Parser must safely return a report without panicking
            assert!(!report.status.is_empty());
        }
    }

    #[test]
    fn test_distance_units() {
        let (m1, cm1) = parse_distance("14.50m");
        assert_eq!(m1, Some(14.50));
        assert_eq!(cm1, Some(1450));

        let (m2, cm2) = parse_distance("2500cm");
        assert_eq!(m2, Some(25.0));
        assert_eq!(cm2, Some(2500));

        let (m3, cm3) = parse_distance("0.80m");
        assert_eq!(m3, Some(0.80));
        assert_eq!(cm3, Some(80));
    }
}
