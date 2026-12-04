//! Classification of EOS and Palo Alto syslog lines against the log-signatures table.
//! Computes per-signature counts, per-device groupings, and detects mass events
//! (>=3 distinct devices with the same signature class within N seconds).
//! Unknown lines are counted as unclassified, not dropped. Never claims cause.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use chrono::{DateTime, NaiveDateTime, TimeZone, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureClass {
    Ztp,
    LinksStpMlag,
    PowerReboot,
    ChangeActivity,
    Reachability,
    PaloNgfw,
    Unclassified,
}

impl SignatureClass {
    pub fn as_str(&self) -> &'static str {
        match self {
            SignatureClass::Ztp => "ztp",
            SignatureClass::LinksStpMlag => "links_stp_mlag",
            SignatureClass::PowerReboot => "power_reboot",
            SignatureClass::ChangeActivity => "change_activity",
            SignatureClass::Reachability => "reachability",
            SignatureClass::PaloNgfw => "palo_ngfw",
            SignatureClass::Unclassified => "unclassified",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureInfo {
    pub class: SignatureClass,
    pub signature_id: &'static str,
    pub meaning: &'static str,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClassifiedLine {
    pub timestamp_ns: Option<i64>,
    pub timestamp_utc: Option<String>,
    pub device: String,
    pub raw_line: String,
    pub class: SignatureClass,
    pub signature_id: String,
    pub meaning: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MassEventRecord {
    pub signature_class: String,
    pub device_count: usize,
    pub devices: Vec<String>,
    pub start_time_utc: Option<String>,
    pub end_time_utc: Option<String>,
    pub duration_seconds: f64,
    pub event_count: usize,
    pub observation: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DeviceSignatureSummary {
    pub total_events: usize,
    pub signature_counts: BTreeMap<String, usize>,
    pub class_counts: BTreeMap<String, usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InfraSignaturesReport {
    pub verdict: String,
    pub total_lines: usize,
    pub classified_lines: usize,
    pub unclassified_lines: usize,
    pub per_signature_counts: BTreeMap<String, usize>,
    pub per_class_counts: BTreeMap<String, usize>,
    pub per_device_summary: BTreeMap<String, DeviceSignatureSummary>,
    pub mass_events: Vec<MassEventRecord>,
    pub notes: Vec<String>,
}

/// Classify a single line message.
pub fn classify_message(msg: &str) -> SignatureInfo {
    // 1. ZTP / Provisioning
    if msg.contains("ZTP-6-INIT") || msg.contains("No startup-config found") {
        return SignatureInfo {
            class: SignatureClass::Ztp,
            signature_id: "ztp_init",
            meaning: "Booted with no startup config and started ZTP",
        };
    }
    if msg.contains("ZTP-6-RETRY") {
        return SignatureInfo {
            class: SignatureClass::Ztp,
            signature_id: "ztp_retry",
            meaning: "ZTP restarting from beginning",
        };
    }
    if msg.contains("ZTP-6-DHCPv4_CHOSEN") {
        return SignatureInfo {
            class: SignatureClass::Ztp,
            signature_id: "ztp_dhcpv4_chosen",
            meaning: "DHCP server option 67 boot file chosen",
        };
    }
    if msg.contains("ZTP-4-CONFIG_DOWNLOAD_FAIL") {
        return SignatureInfo {
            class: SignatureClass::Ztp,
            signature_id: "ztp_config_download_fail",
            meaning: "Boot URL not listening or unreachable",
        };
    }
    if msg.contains("cv-prod-") && (msg.contains("HTTP response code said error") || msg.contains("reject")) {
        return SignatureInfo {
            class: SignatureClass::Ztp,
            signature_id: "ztp_cv_redirect_error",
            meaning: "Redirected to CloudVision cluster that rejects device",
        };
    }
    if msg.contains("ZTP-4-EXEC_SCRIPT_TIMEOUT") || (msg.contains("EXEC_SCRIPT") && msg.contains("NTP daemon")) {
        return SignatureInfo {
            class: SignatureClass::Ztp,
            signature_id: "ztp_exec_script_timeout",
            meaning: "Bootstrap script timed out waiting for NTP",
        };
    }
    if msg.contains("ZTP-4-DHCP_NO_INTERFACES_AVAILABLE") {
        return SignatureInfo {
            class: SignatureClass::Ztp,
            signature_id: "ztp_dhcp_no_interfaces",
            meaning: "No interface has link, ZTP cannot send DHCP",
        };
    }
    if msg.contains("DHCPRELEASE") {
        return SignatureInfo {
            class: SignatureClass::Ztp,
            signature_id: "ztp_dhcprelease",
            meaning: "ZTP releases DHCP lease on retry",
        };
    }
    if msg.contains("Received HTTP status code 200 from CloudVision") {
        return SignatureInfo {
            class: SignatureClass::Ztp,
            signature_id: "ztp_cv_connected",
            meaning: "Reached CloudVision via HTTP 200",
        };
    }
    if msg.contains("ZTP-6-EXEC_SCRIPT:") || msg.contains("ZTP-6-EXEC_SCRIPT") {
        return SignatureInfo {
            class: SignatureClass::Ztp,
            signature_id: "ztp_exec_script",
            meaning: "Executing ZTP bootstrap script",
        };
    }
    if msg.contains("Successfully requested CloudVision for config") {
        return SignatureInfo {
            class: SignatureClass::Ztp,
            signature_id: "ztp_cv_request_success",
            meaning: "Successfully requested CloudVision for config",
        };
    }

    // 2. Links, STP, MLAG
    if msg.contains("LINEPROTO-5-UPDOWN") {
        return SignatureInfo {
            class: SignatureClass::LinksStpMlag,
            signature_id: "lineproto_updown",
            meaning: "Link protocol state change",
        };
    }
    if msg.contains("LLDP-5-NEIGHBOR_NEW") {
        return SignatureInfo {
            class: SignatureClass::LinksStpMlag,
            signature_id: "lldp_neighbor_new",
            meaning: "LLDP neighbor discovery",
        };
    }
    if msg.contains("SPANTREE-6-STABLE_CHANGE") {
        return SignatureInfo {
            class: SignatureClass::LinksStpMlag,
            signature_id: "spantree_stable_change",
            meaning: "STP topology stability change",
        };
    }
    if msg.contains("SPANTREE-6-INTERFACE_DEL") || msg.contains("SPANTREE-6-INTERFACE_ADD") {
        return SignatureInfo {
            class: SignatureClass::LinksStpMlag,
            signature_id: "spantree_interface_change",
            meaning: "MLAG peer port joined or left STP",
        };
    }
    if msg.contains("MLAG-4-INTF_INACTIVE_LOCAL") || msg.contains("MLAG-4-INTF_INACTIVE_PEER") {
        return SignatureInfo {
            class: SignatureClass::LinksStpMlag,
            signature_id: "mlag_intf_inactive",
            meaning: "MLAG port-channel inactive locally or on peer",
        };
    }
    if msg.contains("LACP-5-FALLBACK_INDIVIDUAL") {
        return SignatureInfo {
            class: SignatureClass::LinksStpMlag,
            signature_id: "lacp_fallback_individual",
            meaning: "LACP port-channel members falling back to individual ports",
        };
    }
    if msg.contains("ETH-4-ERRDISABLE") {
        return SignatureInfo {
            class: SignatureClass::LinksStpMlag,
            signature_id: "eth_errdisable",
            meaning: "Interface errdisabled due to speed or optic mismatch",
        };
    }
    if msg.contains("ETH-4-PORT_MODE_INCOMPATIBLE_IN_SPEED_GROUP") {
        return SignatureInfo {
            class: SignatureClass::LinksStpMlag,
            signature_id: "eth_port_mode_incompatible",
            meaning: "Port speed incompatible with speed group",
        };
    }
    if msg.contains("FRU-6-TRANSCEIVER_INSERTED") || msg.contains("FRU-6-TRANSCEIVER_REMOVED") {
        return SignatureInfo {
            class: SignatureClass::LinksStpMlag,
            signature_id: "fru_transceiver",
            meaning: "Transceiver physically inserted or removed",
        };
    }

    // 3. Power and reboot
    if msg.contains("ReloadCauseAgent") || msg.contains("Reload Cause") {
        return SignatureInfo {
            class: SignatureClass::PowerReboot,
            signature_id: "reload_cause_power_loss",
            meaning: "Device reload due to power loss or cold boot",
        };
    }
    if msg.contains("PWRMGMT-4-INPUT_POWER_LOSS") || msg.contains("PWRMGMT-4-INPUT_POWER_OK") {
        return SignatureInfo {
            class: SignatureClass::PowerReboot,
            signature_id: "pwrmgmt_input_power",
            meaning: "Power supply input feed lost or restored",
        };
    }
    if msg.contains("Reload requested by the user") {
        return SignatureInfo {
            class: SignatureClass::PowerReboot,
            signature_id: "reload_user_requested",
            meaning: "Device reload requested by user",
        };
    }

    // 4. Change activity
    if msg.contains("CONFIG_SESSION_COMMIT_TIMER_STARTED") {
        return SignatureInfo {
            class: SignatureClass::ChangeActivity,
            signature_id: "config_commit_timer_started",
            meaning: "CloudVision config push with confirm timer started",
        };
    }
    if msg.contains("CONFIG_SESSION_COMMIT_SUCCESS") || msg.contains("COMMIT_TIMER_COMPLETED") {
        return SignatureInfo {
            class: SignatureClass::ChangeActivity,
            signature_id: "config_commit_completed",
            meaning: "Config session committed and confirmed",
        };
    }
    if msg.contains("CONFIG_SESSION_COMMIT_TIMER_TIMEDOUT") {
        return SignatureInfo {
            class: SignatureClass::ChangeActivity,
            signature_id: "config_commit_timer_timedout",
            meaning: "Config session unconfirmed; timer timed out and rolled back",
        };
    }
    if msg.contains("CONFIG_I") || msg.contains("CONFIG_STARTUP") {
        return SignatureInfo {
            class: SignatureClass::ChangeActivity,
            signature_id: "config_interactive",
            meaning: "Interactive configuration modified via console or VTY",
        };
    }
    if (msg.contains("event_name = commit") || msg.contains("event_name = \"commit\"") || msg.contains("Submitted"))
        && msg.contains("commit")
    {
        return SignatureInfo {
            class: SignatureClass::ChangeActivity,
            signature_id: "palo_config_commit",
            meaning: "Palo Alto NGFW commit submitted",
        };
    }

    // 5. Reachability
    if msg.contains("CONNECTIVITYMON-5-HOST_UNREACHABLE") || msg.contains("CONNECTIVITYMON-5-HOST_REACHABLE") {
        return SignatureInfo {
            class: SignatureClass::Reachability,
            signature_id: "connectivity_mon",
            meaning: "Connectivity monitor target host reachability state change",
        };
    }
    if msg.contains("rsyslogd: cannot connect to") {
        return SignatureInfo {
            class: SignatureClass::Reachability,
            signature_id: "rsyslogd_unreachable",
            meaning: "Remote syslog server destination unreachable",
        };
    }
    if msg.contains("DHCP-4-ADDRESS_ASSIGNMENT_FAIL") {
        return SignatureInfo {
            class: SignatureClass::Reachability,
            signature_id: "dhcp_address_assignment_fail",
            meaning: "DHCP address assignment failed on interface",
        };
    }

    // 6. Palo Alto NGFW
    if msg.contains("Moved from state Active to state Suspended") || msg.contains("Active to state Suspended") {
        return SignatureInfo {
            class: SignatureClass::PaloNgfw,
            signature_id: "palo_ha_active_to_suspended",
            meaning: "Firewall transitioned from Active to Suspended",
        };
    }
    if msg.contains("Moved from state Passive to state Active") || msg.contains("Passive to state Active") {
        return SignatureInfo {
            class: SignatureClass::PaloNgfw,
            signature_id: "palo_ha_passive_to_active",
            meaning: "Firewall transitioned from Passive to Active",
        };
    }
    if msg.contains("connect-change: HA1") || msg.contains("HA heartbeat backup is being used") {
        return SignatureInfo {
            class: SignatureClass::PaloNgfw,
            signature_id: "palo_ha1_degraded",
            meaning: "Firewall HA1 control link down; backup heartbeat active",
        };
    }
    if msg.contains("ha2-link-change") || msg.contains("link-change Port HA2") {
        return SignatureInfo {
            class: SignatureClass::PaloNgfw,
            signature_id: "palo_ha2_link_change",
            meaning: "Firewall HA2 data synchronization link changed state",
        };
    }
    if msg.contains("pair-detected") || msg.contains("ssh-bootup-keygen") {
        return SignatureInfo {
            class: SignatureClass::PaloNgfw,
            signature_id: "palo_reboot",
            meaning: "Firewall cold boot or reboot sequence detected",
        };
    }

    // Default: Unclassified
    SignatureInfo {
        class: SignatureClass::Unclassified,
        signature_id: "unclassified",
        meaning: "Unclassified log entry",
    }
}

/// Parse a log line into timestamp, device, and message.
pub fn parse_log_line(raw: &str) -> (Option<i64>, Option<String>, String, String) {
    let raw = raw.trim();
    if raw.is_empty() {
        return (None, None, "unknown".to_string(), String::new());
    }

    // Format A: <epoch_ns>\t<rest_of_line>
    if let Some((ns_str, rest)) = raw.split_once('\t') {
        if let Ok(ns) = ns_str.parse::<i64>() {
            let dt = Utc.timestamp_nanos(ns);
            let (device, msg) = extract_device_and_msg(rest);
            return (Some(ns), Some(dt.to_rfc3339()), device, msg);
        }
    }

    // Format B: RFC3339 prefix: e.g. "2026-12-03T10:14:22Z sw-access-01 %LINEPROTO..."
    let tokens: Vec<&str> = raw.split_whitespace().collect();
    if !tokens.is_empty() {
        if let Ok(dt) = DateTime::parse_from_rfc3339(tokens[0]) {
            let utc_dt = dt.with_timezone(&Utc);
            let device = if tokens.len() > 1 {
                tokens[1].to_string()
            } else {
                "unknown".to_string()
            };
            let msg = if tokens.len() > 2 {
                tokens[2..].join(" ")
            } else {
                raw.to_string()
            };
            return (Some(utc_dt.timestamp_nanos_opt().unwrap_or(0)), Some(utc_dt.to_rfc3339()), device, msg);
        }
    }

    // Format C: Standard syslog prefix: e.g. "Dec  3 10:14:22 sw-access-01 %LINEPROTO..."
    if tokens.len() >= 4 {
        let candidate = format!("{} {} {} 2026", tokens[0], tokens[1], tokens[2]);
        if let Ok(ndt) = NaiveDateTime::parse_from_str(&candidate, "%b %d %H:%M:%S %Y") {
            let utc_dt = DateTime::<Utc>::from_naive_utc_and_offset(ndt, Utc);
            let device = tokens[3].to_string();
            let msg = tokens[4..].join(" ");
            return (Some(utc_dt.timestamp_nanos_opt().unwrap_or(0)), Some(utc_dt.to_rfc3339()), device, msg);
        }
    }

    // Fallback: no recognizable timestamp header
    let (device, msg) = extract_device_and_msg(raw);
    (None, None, device, msg)
}

fn extract_device_and_msg(line: &str) -> (String, String) {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    if tokens.is_empty() {
        return ("unknown".to_string(), String::new());
    }
    // Check if first token looks like a device hostname
    if tokens.len() > 1 && !tokens[0].starts_with('%') && !tokens[0].contains(':') {
        (tokens[0].to_string(), tokens[1..].join(" "))
    } else {
        ("unknown".to_string(), line.to_string())
    }
}

/// Analyze a slice of raw lines and produce an InfraSignaturesReport.
pub fn analyze_lines(lines: &[String], window_secs: u64) -> InfraSignaturesReport {
    let mut classified = Vec::with_capacity(lines.len());
    let mut per_sig = BTreeMap::new();
    let mut per_class = BTreeMap::new();
    let mut per_device = BTreeMap::new();

    let mut classified_count = 0;
    let mut unclassified_count = 0;

    for line in lines {
        let (ts_ns, ts_utc, device, msg) = parse_log_line(line);
        let sig = classify_message(&msg);

        if sig.class == SignatureClass::Unclassified {
            unclassified_count += 1;
        } else {
            classified_count += 1;
        }

        *per_sig.entry(sig.signature_id.to_string()).or_insert(0) += 1;
        *per_class.entry(sig.class.as_str().to_string()).or_insert(0) += 1;

        let dev_summary = per_device.entry(device.clone()).or_insert_with(DeviceSignatureSummary::default);
        dev_summary.total_events += 1;
        *dev_summary.signature_counts.entry(sig.signature_id.to_string()).or_insert(0) += 1;
        *dev_summary.class_counts.entry(sig.class.as_str().to_string()).or_insert(0) += 1;

        classified.push(ClassifiedLine {
            timestamp_ns: ts_ns,
            timestamp_utc: ts_utc,
            device,
            raw_line: line.clone(),
            class: sig.class,
            signature_id: sig.signature_id.to_string(),
            meaning: sig.meaning.to_string(),
        });
    }

    // Detect mass events: >= 3 distinct devices with same signature class inside window_secs
    let mass_events = detect_mass_events(&classified, window_secs);

    let verdict = if lines.is_empty() {
        "NoEvidence".to_string()
    } else {
        "Pass".to_string()
    };

    let mut notes = Vec::new();
    if !mass_events.is_empty() {
        notes.push(format!("Identified {} mass event(s) across distinct infrastructure devices", mass_events.len()));
    }
    if unclassified_count > 0 {
        notes.push(format!("{} log line(s) were unclassified", unclassified_count));
    }

    InfraSignaturesReport {
        verdict,
        total_lines: lines.len(),
        classified_lines: classified_count,
        unclassified_lines: unclassified_count,
        per_signature_counts: per_sig,
        per_class_counts: per_class,
        per_device_summary: per_device,
        mass_events,
        notes,
    }
}

fn detect_mass_events(records: &[ClassifiedLine], window_secs: u64) -> Vec<MassEventRecord> {
    let window_ns = (window_secs as i64) * 1_000_000_000;
    let mut valid_events: Vec<&ClassifiedLine> = records
        .iter()
        .filter(|r| r.timestamp_ns.is_some() && r.class != SignatureClass::Unclassified)
        .collect();

    valid_events.sort_by_key(|r| r.timestamp_ns.unwrap());

    let mut mass_events = Vec::new();
    let n = valid_events.len();

    let mut i = 0;
    while i < n {
        let t_start = valid_events[i].timestamp_ns.unwrap();
        let target_class = valid_events[i].class;

        let mut devices = BTreeSet::new();
        let mut count = 0;
        let mut max_t = t_start;
        let mut j = i;

        while j < n {
            let t_curr = valid_events[j].timestamp_ns.unwrap();
            if t_curr - t_start > window_ns {
                break;
            }
            if valid_events[j].class == target_class {
                devices.insert(valid_events[j].device.clone());
                count += 1;
                max_t = t_curr;
            }
            j += 1;
        }

        if devices.len() >= 3 {
            let duration_s = (max_t - t_start) as f64 / 1_000_000_000.0;
            let start_utc = valid_events[i].timestamp_utc.clone();
            let end_utc = Utc.timestamp_nanos(max_t).to_rfc3339();

            mass_events.push(MassEventRecord {
                signature_class: target_class.as_str().to_string(),
                device_count: devices.len(),
                devices: devices.into_iter().collect(),
                start_time_utc: start_utc,
                end_time_utc: Some(end_utc),
                duration_seconds: duration_s,
                event_count: count,
                observation: format!(
                    "coincides across {} distinct devices inside {:.1}s window",
                    count, duration_s
                ),
            });
            i = j; // Advance past this window to avoid duplicate reporting
        } else {
            i += 1;
        }
    }

    mass_events
}

/// Load lines from file path or fallback to default fixture.
pub fn load_lines_from_path_or_fixture(file: Option<&Path>, fixture_name: Option<&str>) -> Result<Vec<String>, String> {
    if let Some(p) = file {
        let content = std::fs::read_to_string(p)
            .map_err(|e| format!("failed to read log file {}: {e}", p.display()))?;
        return Ok(content.lines().map(|s| s.to_string()).collect());
    }

    if let Some(fix) = fixture_name {
        if fix != "default" && !fix.is_empty() {
            let p = Path::new(fix);
            if p.exists() {
                let content = std::fs::read_to_string(p)
                    .map_err(|e| format!("failed to read fixture {}: {e}", p.display()))?;
                return Ok(content.lines().map(|s| s.to_string()).collect());
            }
        }
        // Use default bundled fixture
        let bundled = include_str!("../../harness/fixtures/infra-ops/eos_sample.log");
        return Ok(bundled.lines().map(|s| s.to_string()).collect());
    }

    Err("missing input: specify --log-file <path> or --fixture".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_signature_classification() {
        let info = classify_message("%ZTP-6-INIT: No startup-config found");
        assert_eq!(info.class, SignatureClass::Ztp);
        assert_eq!(info.signature_id, "ztp_init");

        let info = classify_message("%LINEPROTO-5-UPDOWN: Line protocol on Interface Ethernet1, changed state to down");
        assert_eq!(info.class, SignatureClass::LinksStpMlag);
        assert_eq!(info.signature_id, "lineproto_updown");

        let info = classify_message("%ReloadCauseAgent: Reload Cause 1: Power Loss");
        assert_eq!(info.class, SignatureClass::PowerReboot);
        assert_eq!(info.signature_id, "reload_cause_power_loss");

        let info = classify_message("%CONFIG_SESSION_COMMIT_TIMER_TIMEDOUT: commit-timer rollback");
        assert_eq!(info.class, SignatureClass::ChangeActivity);
        assert_eq!(info.signature_id, "config_commit_timer_timedout");

        let info = classify_message("%CONNECTIVITYMON-5-HOST_UNREACHABLE: Host 10.0.0.1 is unreachable");
        assert_eq!(info.class, SignatureClass::Reachability);
        assert_eq!(info.signature_id, "connectivity_mon");

        let info = classify_message("state-change: Moved from state Active to state Suspended");
        assert_eq!(info.class, SignatureClass::PaloNgfw);
        assert_eq!(info.signature_id, "palo_ha_active_to_suspended");

        // Unclassified
        let info = classify_message("RANDOM_UNCLASSIFIED_LINE");
        assert_eq!(info.class, SignatureClass::Unclassified);
        assert_eq!(info.signature_id, "unclassified");
    }

    #[test]
    fn test_mass_events_and_malformed_lines() {
        let lines = vec![
            "2026-12-03T10:14:22Z sw-access-01 %CONNECTIVITYMON-5-HOST_UNREACHABLE: Host 10.0.0.1 is unreachable".to_string(),
            "2026-12-03T10:14:23Z sw-access-02 %CONNECTIVITYMON-5-HOST_UNREACHABLE: Host 10.0.0.1 is unreachable".to_string(),
            "2026-12-03T10:14:24Z sw-access-03 %CONNECTIVITYMON-5-HOST_UNREACHABLE: Host 10.0.0.1 is unreachable".to_string(),
            "%%%MALFORMED LINE WITHOUT TIMESTAMP%%%".to_string(),
        ];

        let report = analyze_lines(&lines, 5);
        assert_eq!(report.verdict, "Pass");
        assert_eq!(report.total_lines, 4);
        assert_eq!(report.classified_lines, 3);
        assert_eq!(report.unclassified_lines, 1);
        assert_eq!(report.mass_events.len(), 1);
        assert_eq!(report.mass_events[0].device_count, 3);
        assert!(!report.mass_events[0].observation.contains("caused"));
    }
}
