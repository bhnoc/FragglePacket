//! Telemetry drift and deterministic fault detection engine.
//!
//! Evaluates ingested telemetry exports against deterministic fault detection
//! rules and compares intended-state JSON (e.g. NetBox / Nautobot export)
//! against observed switch telemetry.
//!
//! Rule substantiation discipline:
//! - Rules are pure functions over typed input returning `Finding`.
//! - Every rule WITHHOLDS when its required fields are absent and reports
//!   which fields were missing.
//! - Withheld rules name the missing evidence rather than guessing defaults.

use std::collections::{BTreeMap, BTreeSet};
use serde::{Deserialize, Serialize};

use crate::network_tests::telemetry_ingest::{
    ApRadioRecord, ClientTableRecord, DeviceSystemRecord, DhcpScopeRecord,
    MacTableRecord, PoeBudgetRecord, StpStateRecord, SwitchPortRecord,
    SyslogEventRecord, match_syslog_record,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingSeverity {
    Info,
    Warning,
    Critical,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    pub rule: String,
    pub severity: FindingSeverity,
    pub entity: String,
    pub message: String,
    pub evidence: BTreeMap<String, serde_json::Value>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub withheld_reasons: Vec<String>,
}

impl Finding {
    pub fn is_withheld(&self) -> bool {
        !self.withheld_reasons.is_empty()
    }
}

// ---------------------------------------------------------------------------
// 1. Duplex mismatch & FCS without link flap
// ---------------------------------------------------------------------------

pub fn audit_duplex_and_fcs(port: &SwitchPortRecord) -> Vec<Finding> {
    let mut findings = Vec::new();
    let entity = port.port_id.clone().unwrap_or_else(|| "unknown_port".into());

    // Rule 1: duplex mismatch
    let mut evidence = BTreeMap::new();
    if let Some(d) = &port.duplex {
        evidence.insert("duplex".into(), serde_json::json!(d));
    }
    if let Some(c) = port.late_collisions {
        evidence.insert("late_collisions".into(), serde_json::json!(c));
    }

    if port.duplex.is_none() && port.late_collisions.is_none() {
        findings.push(Finding {
            rule: "duplex_mismatch".into(),
            severity: FindingSeverity::Info,
            entity: entity.clone(),
            message: "Duplex audit withheld: missing duplex and late_collisions fields".into(),
            evidence: evidence.clone(),
            withheld_reasons: vec!["missing required fields: [duplex, late_collisions]".into()],
        });
    } else if port.late_collisions.unwrap_or(0) > 0 {
        findings.push(Finding {
            rule: "duplex_mismatch".into(),
            severity: FindingSeverity::Critical,
            entity: entity.clone(),
            message: format!(
                "Late collisions detected ({}); duplex mismatch suspected on port",
                port.late_collisions.unwrap()
            ),
            evidence: evidence.clone(),
            withheld_reasons: Vec::new(),
        });
    } else if port.duplex.as_deref() == Some("half") {
        findings.push(Finding {
            rule: "duplex_mismatch".into(),
            severity: FindingSeverity::Warning,
            entity: entity.clone(),
            message: "Port negotiated half duplex; throughput collapse risk".into(),
            evidence: evidence.clone(),
            withheld_reasons: Vec::new(),
        });
    }

    // Rule 2: FCS errors without link flap (physical corruption)
    let mut fcs_evidence = BTreeMap::new();
    let mut missing_fcs = Vec::new();
    if let Some(f) = port.fcs_errors {
        fcs_evidence.insert("fcs_errors".into(), serde_json::json!(f));
    } else {
        missing_fcs.push("fcs_errors");
    }
    if let Some(l) = port.last_link_flap_seconds_ago {
        fcs_evidence.insert("last_link_flap_seconds_ago".into(), serde_json::json!(l));
    } else {
        missing_fcs.push("last_link_flap_seconds_ago");
    }

    if !missing_fcs.is_empty() {
        findings.push(Finding {
            rule: "fcs_errors_without_flap".into(),
            severity: FindingSeverity::Info,
            entity: entity.clone(),
            message: format!(
                "FCS audit withheld: missing required fields [{}]",
                missing_fcs.join(", ")
            ),
            evidence: fcs_evidence,
            withheld_reasons: vec![format!("missing required fields: [{}]", missing_fcs.join(", "))],
        });
    } else {
        let fcs = port.fcs_errors.unwrap();
        let last_flap = port.last_link_flap_seconds_ago.unwrap();
        if fcs > 0 && last_flap >= 86400 {
            findings.push(Finding {
                rule: "fcs_errors_without_flap".into(),
                severity: FindingSeverity::Critical,
                entity,
                message: format!(
                    "FCS errors ({fcs}) observed with zero link flaps in {last_flap}s; silent physical corruption (cable/optics)",
                ),
                evidence: fcs_evidence,
                withheld_reasons: Vec::new(),
            });
        }
    }

    findings
}

// ---------------------------------------------------------------------------
// 2. STP Root change & Topology Change Storm
// ---------------------------------------------------------------------------

pub fn audit_stp_state(stp: &StpStateRecord, expected_root_mac: Option<&str>) -> Vec<Finding> {
    let mut findings = Vec::new();
    let entity = format!(
        "stp_vlan_{}",
        stp.vlan_id.map_or("unknown".to_string(), |v| v.to_string())
    );

    // Rule: STP topology change storm
    let mut tcn_evidence = BTreeMap::new();
    let mut missing_tcn = Vec::new();
    if let Some(tc) = stp.topology_change_count {
        tcn_evidence.insert("topology_change_count".into(), serde_json::json!(tc));
    } else {
        missing_tcn.push("topology_change_count");
    }
    if let Some(ts) = stp.time_since_last_tcn_seconds {
        tcn_evidence.insert("time_since_last_tcn_seconds".into(), serde_json::json!(ts));
    } else {
        missing_tcn.push("time_since_last_tcn_seconds");
    }

    if !missing_tcn.is_empty() {
        findings.push(Finding {
            rule: "stp_topology_change_storm".into(),
            severity: FindingSeverity::Info,
            entity: entity.clone(),
            message: format!(
                "STP TCN storm audit withheld: missing required fields [{}]",
                missing_tcn.join(", ")
            ),
            evidence: tcn_evidence,
            withheld_reasons: vec![format!("missing required fields: [{}]", missing_tcn.join(", "))],
        });
    } else {
        let tcn_count = stp.topology_change_count.unwrap();
        let time_since = stp.time_since_last_tcn_seconds.unwrap();
        if time_since <= 30 || tcn_count > 100 {
            findings.push(Finding {
                rule: "stp_topology_change_storm".into(),
                severity: FindingSeverity::Critical,
                entity: entity.clone(),
                message: format!(
                    "STP topology change storm: {tcn_count} TCNs, last TCN {time_since}s ago; MAC aging reduced to 15s causing flooding",
                ),
                evidence: tcn_evidence,
                withheld_reasons: Vec::new(),
            });
        }
    }

    // Rule: STP root displacement
    let mut root_evidence = BTreeMap::new();
    if let Some(r) = &stp.root_bridge_mac {
        root_evidence.insert("root_bridge_mac".into(), serde_json::json!(r));
    }
    if let Some(exp) = expected_root_mac {
        root_evidence.insert("expected_root_mac".into(), serde_json::json!(exp));
    }

    if stp.root_bridge_mac.is_none() {
        findings.push(Finding {
            rule: "stp_root_change".into(),
            severity: FindingSeverity::Info,
            entity,
            message: "STP root audit withheld: missing root_bridge_mac field".into(),
            evidence: root_evidence,
            withheld_reasons: vec!["missing required field: root_bridge_mac".into()],
        });
    } else if let Some(exp) = expected_root_mac {
        let root_mac = stp.root_bridge_mac.as_deref().unwrap();
        if !root_mac.eq_ignore_ascii_case(exp) {
            findings.push(Finding {
                rule: "stp_root_change".into(),
                severity: FindingSeverity::Critical,
                entity,
                message: format!(
                    "STP root bridge displaced: observed {root_mac}, expected root {exp}; rogue root suspected",
                ),
                evidence: root_evidence,
                withheld_reasons: Vec::new(),
            });
        }
    }

    findings
}

// ---------------------------------------------------------------------------
// 3. MAC Flap & MAC Table Capacity
// ---------------------------------------------------------------------------

pub fn audit_mac_table(mac_entry: &MacTableRecord) -> Vec<Finding> {
    let mut findings = Vec::new();
    let entity = mac_entry
        .mac_address
        .clone()
        .unwrap_or_else(|| "unknown_mac".into());

    // Rule: MAC flap
    let mut flap_evidence = BTreeMap::new();
    if let Some(flaps) = mac_entry.flap_count_last_300s {
        flap_evidence.insert("flap_count_last_300s".into(), serde_json::json!(flaps));
    }
    if let Some(p) = &mac_entry.current_port {
        flap_evidence.insert("current_port".into(), serde_json::json!(p));
    }
    if let Some(p) = &mac_entry.previous_port {
        flap_evidence.insert("previous_port".into(), serde_json::json!(p));
    }

    if mac_entry.flap_count_last_300s.is_none() {
        findings.push(Finding {
            rule: "mac_flap".into(),
            severity: FindingSeverity::Info,
            entity: entity.clone(),
            message: "MAC flap audit withheld: missing flap_count_last_300s field".into(),
            evidence: flap_evidence,
            withheld_reasons: vec!["missing required field: flap_count_last_300s".into()],
        });
    } else {
        let flaps = mac_entry.flap_count_last_300s.unwrap();
        if flaps > 3 {
            findings.push(Finding {
                rule: "mac_flap".into(),
                severity: FindingSeverity::Critical,
                entity: entity.clone(),
                message: format!(
                    "MAC flap detected: {flaps} migrations in last 300s between ports; Layer 2 loop hazard",
                ),
                evidence: flap_evidence,
                withheld_reasons: Vec::new(),
            });
        }
    }

    // Rule: MAC table capacity
    let mut cap_evidence = BTreeMap::new();
    let mut missing_cap = Vec::new();
    if let Some(tot) = mac_entry.total_table_entries {
        cap_evidence.insert("total_table_entries".into(), serde_json::json!(tot));
    } else {
        missing_cap.push("total_table_entries");
    }
    if let Some(cap) = mac_entry.table_capacity {
        cap_evidence.insert("table_capacity".into(), serde_json::json!(cap));
    } else {
        missing_cap.push("table_capacity");
    }

    if !missing_cap.is_empty() {
        findings.push(Finding {
            rule: "mac_table_capacity".into(),
            severity: FindingSeverity::Info,
            entity: entity.clone(),
            message: format!(
                "MAC table capacity audit withheld: missing required fields [{}]",
                missing_cap.join(", ")
            ),
            evidence: cap_evidence,
            withheld_reasons: vec![format!("missing required fields: [{}]", missing_cap.join(", "))],
        });
    } else {
        let total = mac_entry.total_table_entries.unwrap();
        let cap = mac_entry.table_capacity.unwrap();
        if cap > 0 && total >= cap {
            findings.push(Finding {
                rule: "mac_table_capacity".into(),
                severity: FindingSeverity::Critical,
                entity,
                message: format!(
                    "MAC table full: {total} / {cap} entries (100%); switch falling back to unknown unicast flooding",
                ),
                evidence: cap_evidence,
                withheld_reasons: Vec::new(),
            });
        } else if cap > 0 && (total as f64 / cap as f64) >= 0.90 {
            findings.push(Finding {
                rule: "mac_table_capacity".into(),
                severity: FindingSeverity::Warning,
                entity,
                message: format!(
                    "MAC table near capacity: {total} / {cap} entries ({:.1}% utilized)",
                    (total as f64 / cap as f64) * 100.0
                ),
                evidence: cap_evidence,
                withheld_reasons: Vec::new(),
            });
        }
    }

    findings
}

// ---------------------------------------------------------------------------
// 4. PoE Budget Exhaustion & Deny Events
// ---------------------------------------------------------------------------

pub fn audit_poe_budget(poe: &PoeBudgetRecord) -> Vec<Finding> {
    let mut findings = Vec::new();
    let entity = poe.chassis_id.clone().unwrap_or_else(|| "poe_chassis".into());

    let mut evidence = BTreeMap::new();
    let mut missing = Vec::new();
    if let Some(c) = poe.consumed_power_watts {
        evidence.insert("consumed_power_watts".into(), serde_json::json!(c));
    } else {
        missing.push("consumed_power_watts");
    }
    if let Some(p) = poe.power_supply_watts {
        evidence.insert("power_supply_watts".into(), serde_json::json!(p));
    } else {
        missing.push("power_supply_watts");
    }
    if let Some(d) = poe.power_denied_events_count {
        evidence.insert("power_denied_events_count".into(), serde_json::json!(d));
    } else {
        missing.push("power_denied_events_count");
    }

    if !missing.is_empty() {
        findings.push(Finding {
            rule: "poe_budget_exhaustion".into(),
            severity: FindingSeverity::Info,
            entity,
            message: format!(
                "PoE budget audit withheld: missing required fields [{}]",
                missing.join(", ")
            ),
            evidence,
            withheld_reasons: vec![format!("missing required fields: [{}]", missing.join(", "))],
        });
    } else {
        let consumed = poe.consumed_power_watts.unwrap();
        let supply = poe.power_supply_watts.unwrap();
        let denied = poe.power_denied_events_count.unwrap();

        if denied > 0 {
            findings.push(Finding {
                rule: "poe_budget_exhaustion".into(),
                severity: FindingSeverity::Critical,
                entity: entity.clone(),
                message: format!(
                    "PoE power denied events ({denied}) recorded; power supply capacity exceeded",
                ),
                evidence: evidence.clone(),
                withheld_reasons: Vec::new(),
            });
        } else if supply > 0.0 && (consumed / supply) >= 0.90 {
            findings.push(Finding {
                rule: "poe_budget_exhaustion".into(),
                severity: FindingSeverity::Warning,
                entity,
                message: format!(
                    "PoE budget near exhaustion: {consumed:.1}W / {supply:.1}W ({:.1}% consumed); brownout hazard",
                    (consumed / supply) * 100.0
                ),
                evidence,
                withheld_reasons: Vec::new(),
            });
        }
    }

    findings
}

// ---------------------------------------------------------------------------
// 5. DHCP Scope Exhaustion
// ---------------------------------------------------------------------------

pub fn audit_dhcp_scope(scope: &DhcpScopeRecord) -> Vec<Finding> {
    let mut findings = Vec::new();
    let entity = scope.scope_name.clone().unwrap_or_else(|| "dhcp_scope".into());

    let mut evidence = BTreeMap::new();
    let mut missing = Vec::new();
    if let Some(e) = scope.exhaustion_percentage {
        evidence.insert("exhaustion_percentage".into(), serde_json::json!(e));
    } else {
        missing.push("exhaustion_percentage");
    }
    if let Some(f) = scope.free_ips {
        evidence.insert("free_ips".into(), serde_json::json!(f));
    } else {
        missing.push("free_ips");
    }

    if !missing.is_empty() {
        findings.push(Finding {
            rule: "dhcp_scope_exhaustion".into(),
            severity: FindingSeverity::Info,
            entity,
            message: format!(
                "DHCP scope audit withheld: missing required fields [{}]",
                missing.join(", ")
            ),
            evidence,
            withheld_reasons: vec![format!("missing required fields: [{}]", missing.join(", "))],
        });
    } else {
        let pct = scope.exhaustion_percentage.unwrap();
        let free = scope.free_ips.unwrap();

        if free == 0 || pct >= 98.0 {
            findings.push(Finding {
                rule: "dhcp_scope_exhaustion".into(),
                severity: FindingSeverity::Critical,
                entity,
                message: format!(
                    "DHCP scope exhausted: {pct:.1}% utilized, {free} free IPs; client IP starvation",
                ),
                evidence,
                withheld_reasons: Vec::new(),
            });
        }
    }

    findings
}

// ---------------------------------------------------------------------------
// 6. Ghost Clients
// ---------------------------------------------------------------------------

pub fn audit_ghost_client(client: &ClientTableRecord) -> Vec<Finding> {
    let mut findings = Vec::new();
    let entity = client
        .client_mac
        .clone()
        .unwrap_or_else(|| "unknown_client".into());

    let mut evidence = BTreeMap::new();
    let mut missing = Vec::new();
    if let Some(rx) = client.rx_packets {
        evidence.insert("rx_packets".into(), serde_json::json!(rx));
    } else {
        missing.push("rx_packets");
    }
    if let Some(tx) = client.tx_packets {
        evidence.insert("tx_packets".into(), serde_json::json!(tx));
    } else {
        missing.push("tx_packets");
    }
    if let Some(cs) = client.connected_seconds {
        evidence.insert("connected_seconds".into(), serde_json::json!(cs));
    } else {
        missing.push("connected_seconds");
    }

    if !missing.is_empty() {
        findings.push(Finding {
            rule: "ghost_clients".into(),
            severity: FindingSeverity::Info,
            entity,
            message: format!(
                "Ghost client audit withheld: missing required fields [{}]",
                missing.join(", ")
            ),
            evidence,
            withheld_reasons: vec![format!("missing required fields: [{}]", missing.join(", "))],
        });
    } else {
        let rx = client.rx_packets.unwrap();
        let tx = client.tx_packets.unwrap();
        let conn = client.connected_seconds.unwrap();
        let candidate = client.is_ghost_candidate.unwrap_or(false);

        if (rx == 0 && tx > 100 && conn > 600) || candidate {
            findings.push(Finding {
                rule: "ghost_clients".into(),
                severity: FindingSeverity::Warning,
                entity,
                message: format!(
                    "Ghost client detected: rx_packets=0, tx_packets={tx}, connected {conn}s; wasting AP airtime slices",
                ),
                evidence,
                withheld_reasons: Vec::new(),
            });
        }
    }

    findings
}

// ---------------------------------------------------------------------------
// 7. Firmware Version Skew across AP Inventory
// ---------------------------------------------------------------------------

pub fn audit_firmware_skew(radios: &[ApRadioRecord]) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut versions_by_ap: BTreeMap<String, String> = BTreeMap::new();
    let mut missing_aps = Vec::new();

    for r in radios {
        let ap = r.ap_id.clone().unwrap_or_else(|| "unknown_ap".into());
        match &r.firmware_version {
            Some(fw) => {
                versions_by_ap.insert(ap, fw.clone());
            }
            None => {
                missing_aps.push(ap);
            }
        }
    }

    if !missing_aps.is_empty() {
        let mut evidence = BTreeMap::new();
        evidence.insert("missing_aps".into(), serde_json::json!(missing_aps));
        findings.push(Finding {
            rule: "firmware_version_skew".into(),
            severity: FindingSeverity::Info,
            entity: "ap_inventory".into(),
            message: format!(
                "Firmware version skew audit withheld for APs missing firmware_version: [{}]",
                missing_aps.join(", ")
            ),
            evidence,
            withheld_reasons: vec![format!("missing firmware_version for APs: [{}]", missing_aps.join(", "))],
        });
    }

    let distinct_versions: BTreeSet<&String> = versions_by_ap.values().collect();
    if distinct_versions.len() > 1 {
        let mut evidence = BTreeMap::new();
        evidence.insert(
            "versions_detected".into(),
            serde_json::json!(distinct_versions),
        );
        evidence.insert("ap_count".into(), serde_json::json!(versions_by_ap.len()));

        findings.push(Finding {
            rule: "firmware_version_skew".into(),
            severity: FindingSeverity::Warning,
            entity: "ap_inventory".into(),
            message: format!(
                "Firmware version skew detected across AP fleet: {} distinct versions ({:?})",
                distinct_versions.len(),
                distinct_versions
            ),
            evidence,
            withheld_reasons: Vec::new(),
        });
    }

    findings
}

// ---------------------------------------------------------------------------
// 8. Device Clock Offset
// ---------------------------------------------------------------------------

pub fn audit_device_clock(sys: &DeviceSystemRecord) -> Vec<Finding> {
    let mut findings = Vec::new();
    let entity = sys.hostname.clone().unwrap_or_else(|| "device_system".into());

    let mut evidence = BTreeMap::new();
    let mut missing = Vec::new();
    if let Some(c) = sys.clock_offset_seconds {
        evidence.insert("clock_offset_seconds".into(), serde_json::json!(c));
    } else {
        missing.push("clock_offset_seconds");
    }
    if let Some(n) = sys.ntp_synchronized {
        evidence.insert("ntp_synchronized".into(), serde_json::json!(n));
    } else {
        missing.push("ntp_synchronized");
    }

    if !missing.is_empty() {
        findings.push(Finding {
            rule: "device_clock_offset".into(),
            severity: FindingSeverity::Info,
            entity,
            message: format!(
                "Device clock audit withheld: missing required fields [{}]",
                missing.join(", ")
            ),
            evidence,
            withheld_reasons: vec![format!("missing required fields: [{}]", missing.join(", "))],
        });
    } else {
        let offset = sys.clock_offset_seconds.unwrap();
        let synced = sys.ntp_synchronized.unwrap();

        if !synced || offset.abs() > 1.0 {
            findings.push(Finding {
                rule: "device_clock_offset".into(),
                severity: FindingSeverity::Critical,
                entity,
                message: format!(
                    "Device clock drift detected: offset {offset:.3}s (threshold 1.0s), ntp_synchronized={synced}; 802.1X/TLS risk",
                ),
                evidence,
                withheld_reasons: Vec::new(),
            });
        }
    }

    findings
}

// ---------------------------------------------------------------------------
// 9. Syslog Event Rules
// ---------------------------------------------------------------------------

pub fn audit_syslog_event(event: &SyslogEventRecord) -> Vec<Finding> {
    let mut findings = Vec::new();
    let matches = match_syslog_record(event);
    for m in matches {
        let mut evidence = BTreeMap::new();
        evidence.insert("raw_line".into(), serde_json::json!(m.raw_line));
        evidence.insert("mnemonic".into(), serde_json::json!(m.mnemonic));
        evidence.insert("category".into(), serde_json::json!(m.category));

        let entity = m.affected_interface.clone().unwrap_or_else(|| "syslog".into());

        findings.push(Finding {
            rule: format!("syslog_{}", m.category),
            severity: FindingSeverity::Critical,
            entity,
            message: format!("{}: {}", m.mnemonic, m.description),
            evidence,
            withheld_reasons: Vec::new(),
        });
    }
    findings
}

// ---------------------------------------------------------------------------
// 10. Intended-State vs. Observed-State Drift
// ---------------------------------------------------------------------------

/// Intended port state exported by operator from NetBox/Nautobot or config repo.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct IntendedInterface {
    pub port_id: Option<String>,
    pub admin_status: Option<String>,
    pub enabled: Option<bool>,
    pub access_vlan: Option<u16>,
    pub untagged_vlan: Option<u16>,
    pub trunk_allowed_vlans: Option<Vec<u16>>,
    pub tagged_vlans: Option<Vec<u16>>,
    pub mtu: Option<u32>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct IntendedState {
    pub schema_version: Option<String>,
    pub device_id: Option<String>,
    #[serde(default)]
    pub interfaces: Vec<IntendedInterface>,
}

pub fn parse_intended_state(json_str: &str) -> Result<IntendedState, String> {
    let val: serde_json::Value = serde_json::from_str(json_str)
        .map_err(|e| format!("Failed to parse intent JSON: {e}"))?;

    let obj = val.as_object().ok_or_else(|| "Intent JSON root must be an object".to_string())?;

    let schema_version = obj.get("schema_version").and_then(|v| v.as_str()).map(|s| s.to_string());
    let device_id = obj.get("device_id").and_then(|v| v.as_str()).map(|s| s.to_string());

    let mut interfaces = Vec::new();

    // Case A: standard intent schema with "interfaces"
    if let Some(serde_json::Value::Array(arr)) = obj.get("interfaces") {
        for item in arr {
            if let Ok(iface) = serde_json::from_value::<IntendedInterface>(item.clone()) {
                interfaces.push(iface);
            }
        }
    }
    // Case B: fragglepacket-telemetry-v1 with records array
    else if let Some(serde_json::Value::Array(arr)) = obj.get("records") {
        for item in arr {
            if let Ok(port) = serde_json::from_value::<SwitchPortRecord>(item.clone()) {
                interfaces.push(IntendedInterface {
                    port_id: port.port_id,
                    admin_status: port.admin_status,
                    enabled: None,
                    access_vlan: port.access_vlan,
                    untagged_vlan: None,
                    trunk_allowed_vlans: port.trunk_allowed_vlans,
                    tagged_vlans: None,
                    mtu: port.mtu,
                });
            }
        }
    }

    Ok(IntendedState {
        schema_version,
        device_id,
        interfaces,
    })
}

pub fn audit_port_intent_drift(
    intent: &IntendedInterface,
    observed: &SwitchPortRecord,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    let entity = intent
        .port_id
        .as_deref()
        .or(observed.port_id.as_deref())
        .unwrap_or("unknown_port")
        .to_string();

    // 1. Access VLAN drift
    let intent_vlan = intent.access_vlan.or(intent.untagged_vlan);
    let obs_vlan = observed.access_vlan;

    let mut vlan_evidence = BTreeMap::new();
    if let Some(iv) = intent_vlan {
        vlan_evidence.insert("intent_access_vlan".into(), serde_json::json!(iv));
    }
    if let Some(ov) = obs_vlan {
        vlan_evidence.insert("observed_access_vlan".into(), serde_json::json!(ov));
    }

    if intent_vlan.is_none() || obs_vlan.is_none() {
        let mut missing = Vec::new();
        if intent_vlan.is_none() {
            missing.push("intent.access_vlan");
        }
        if obs_vlan.is_none() {
            missing.push("observed.access_vlan");
        }
        findings.push(Finding {
            rule: "access_vlan_drift".into(),
            severity: FindingSeverity::Info,
            entity: entity.clone(),
            message: format!(
                "Access VLAN drift audit withheld: missing [{}]",
                missing.join(", ")
            ),
            evidence: vlan_evidence,
            withheld_reasons: vec![format!("missing required fields: [{}]", missing.join(", "))],
        });
    } else {
        let iv = intent_vlan.unwrap();
        let ov = obs_vlan.unwrap();
        if iv != ov {
            findings.push(Finding {
                rule: "access_vlan_drift".into(),
                severity: FindingSeverity::Critical,
                entity: entity.clone(),
                message: format!(
                    "Access VLAN drift: intended VLAN {iv}, observed VLAN {ov}; traffic leakage or isolation breach",
                ),
                evidence: vlan_evidence,
                withheld_reasons: Vec::new(),
            });
        }
    }

    // 2. Trunk allowed VLANs drift
    let intent_trunks = intent.trunk_allowed_vlans.as_ref().or(intent.tagged_vlans.as_ref());
    let obs_trunks = observed.trunk_allowed_vlans.as_ref();

    let mut trunk_evidence = BTreeMap::new();
    if let Some(it) = intent_trunks {
        trunk_evidence.insert("intent_trunk_vlans".into(), serde_json::json!(it));
    }
    if let Some(ot) = obs_trunks {
        trunk_evidence.insert("observed_trunk_vlans".into(), serde_json::json!(ot));
    }

    if intent_trunks.is_none() || obs_trunks.is_none() {
        let mut missing = Vec::new();
        if intent_trunks.is_none() {
            missing.push("intent.trunk_allowed_vlans");
        }
        if obs_trunks.is_none() {
            missing.push("observed.trunk_allowed_vlans");
        }
        findings.push(Finding {
            rule: "trunk_allowed_vlans_drift".into(),
            severity: FindingSeverity::Info,
            entity: entity.clone(),
            message: format!(
                "Trunk allowed VLANs audit withheld: missing [{}]",
                missing.join(", ")
            ),
            evidence: trunk_evidence,
            withheld_reasons: vec![format!("missing required fields: [{}]", missing.join(", "))],
        });
    } else {
        let set_intent: BTreeSet<u16> = intent_trunks.unwrap().iter().copied().collect();
        let set_obs: BTreeSet<u16> = obs_trunks.unwrap().iter().copied().collect();
        if set_intent != set_obs {
            let missing_from_obs: Vec<u16> = set_intent.difference(&set_obs).copied().collect();
            let extra_in_obs: Vec<u16> = set_obs.difference(&set_intent).copied().collect();
            findings.push(Finding {
                rule: "trunk_allowed_vlans_drift".into(),
                severity: FindingSeverity::Warning,
                entity: entity.clone(),
                message: format!(
                    "Trunk allowed VLAN drift: missing from observed={missing_from_obs:?}, extra in observed={extra_in_obs:?}",
                ),
                evidence: trunk_evidence,
                withheld_reasons: Vec::new(),
            });
        }
    }

    // 3. MTU drift
    let mut mtu_evidence = BTreeMap::new();
    if let Some(im) = intent.mtu {
        mtu_evidence.insert("intent_mtu".into(), serde_json::json!(im));
    }
    if let Some(om) = observed.mtu {
        mtu_evidence.insert("observed_mtu".into(), serde_json::json!(om));
    }

    if intent.mtu.is_none() || observed.mtu.is_none() {
        let mut missing = Vec::new();
        if intent.mtu.is_none() {
            missing.push("intent.mtu");
        }
        if observed.mtu.is_none() {
            missing.push("observed.mtu");
        }
        findings.push(Finding {
            rule: "mtu_drift".into(),
            severity: FindingSeverity::Info,
            entity: entity.clone(),
            message: format!("MTU drift audit withheld: missing [{}]", missing.join(", ")),
            evidence: mtu_evidence,
            withheld_reasons: vec![format!("missing required fields: [{}]", missing.join(", "))],
        });
    } else {
        let im = intent.mtu.unwrap();
        let om = observed.mtu.unwrap();
        if im != om {
            findings.push(Finding {
                rule: "mtu_drift".into(),
                severity: FindingSeverity::Warning,
                entity: entity.clone(),
                message: format!(
                    "MTU drift: intended {im}, observed {om}; risk of PMTUD black hole",
                ),
                evidence: mtu_evidence,
                withheld_reasons: Vec::new(),
            });
        }
    }

    // 4. Port admin state / rogue active port drift
    let intent_enabled = intent
        .enabled
        .or_else(|| intent.admin_status.as_deref().map(|s| s.eq_ignore_ascii_case("up")));

    let obs_oper = observed
        .oper_status
        .as_deref()
        .map(|s| s.eq_ignore_ascii_case("up"));

    let obs_admin = observed
        .admin_status
        .as_deref()
        .map(|s| s.eq_ignore_ascii_case("up"));

    let mut admin_evidence = BTreeMap::new();
    if let Some(ie) = intent_enabled {
        admin_evidence.insert("intent_enabled".into(), serde_json::json!(ie));
    }
    if let Some(oa) = obs_admin {
        admin_evidence.insert("observed_admin_up".into(), serde_json::json!(oa));
    }
    if let Some(oo) = obs_oper {
        admin_evidence.insert("observed_oper_up".into(), serde_json::json!(oo));
    }

    if intent_enabled.is_none() || (obs_admin.is_none() && obs_oper.is_none()) {
        let mut missing = Vec::new();
        if intent_enabled.is_none() {
            missing.push("intent.enabled");
        }
        if obs_admin.is_none() && obs_oper.is_none() {
            missing.push("observed.status");
        }
        findings.push(Finding {
            rule: "port_admin_state_drift".into(),
            severity: FindingSeverity::Info,
            entity,
            message: format!(
                "Port admin state drift withheld: missing [{}]",
                missing.join(", ")
            ),
            evidence: admin_evidence,
            withheld_reasons: vec![format!("missing required fields: [{}]", missing.join(", "))],
        });
    } else {
        let ie = intent_enabled.unwrap();
        if !ie && obs_oper == Some(true) {
            findings.push(Finding {
                rule: "port_admin_state_drift".into(),
                severity: FindingSeverity::Critical,
                entity,
                message: "Rogue active port: intended state is disabled/down, but port is operationally up".into(),
                evidence: admin_evidence,
                withheld_reasons: Vec::new(),
            });
        } else if let Some(oa) = obs_admin {
            if ie != oa {
                findings.push(Finding {
                    rule: "port_admin_state_drift".into(),
                    severity: FindingSeverity::Warning,
                    entity,
                    message: format!(
                        "Port admin status drift: intended enabled={ie}, observed admin_up={oa}",
                    ),
                    evidence: admin_evidence,
                    withheld_reasons: Vec::new(),
                });
            }
        }
    }

    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_duplex_mismatch_from_late_collisions() {
        let port = SwitchPortRecord {
            port_id: Some("Gi1/0/1".into()),
            duplex: Some("full".into()),
            late_collisions: Some(15),
            fcs_errors: Some(0),
            last_link_flap_seconds_ago: Some(90000),
            ..Default::default()
        };

        let findings = audit_duplex_and_fcs(&port);
        assert!(findings.iter().any(|f| f.rule == "duplex_mismatch" && f.severity == FindingSeverity::Critical));
    }

    #[test]
    fn detects_fcs_errors_without_flap() {
        let port = SwitchPortRecord {
            port_id: Some("Gi1/0/2".into()),
            duplex: Some("full".into()),
            late_collisions: Some(0),
            fcs_errors: Some(250),
            last_link_flap_seconds_ago: Some(100000),
            ..Default::default()
        };

        let findings = audit_duplex_and_fcs(&port);
        assert!(findings.iter().any(|f| f.rule == "fcs_errors_without_flap" && f.severity == FindingSeverity::Critical));
    }

    #[test]
    fn withholds_when_required_fields_absent() {
        let empty_port = SwitchPortRecord::default();
        let findings = audit_duplex_and_fcs(&empty_port);
        assert_eq!(findings.len(), 2);
        assert!(findings[0].is_withheld());
        assert!(findings[1].is_withheld());
        assert!(findings[0].withheld_reasons[0].contains("missing required fields"));
    }

    #[test]
    fn detects_vlan_and_mtu_intent_drift() {
        let intent = IntendedInterface {
            port_id: Some("Gi1/0/1".into()),
            access_vlan: Some(100),
            mtu: Some(1500),
            enabled: Some(true),
            ..Default::default()
        };
        let observed = SwitchPortRecord {
            port_id: Some("Gi1/0/1".into()),
            access_vlan: Some(200),
            mtu: Some(9000),
            admin_status: Some("up".into()),
            oper_status: Some("up".into()),
            ..Default::default()
        };

        let findings = audit_port_intent_drift(&intent, &observed);
        assert!(findings.iter().any(|f| f.rule == "access_vlan_drift"));
        assert!(findings.iter().any(|f| f.rule == "mtu_drift"));
    }

    #[test]
    fn detects_ghost_client() {
        let ghost = ClientTableRecord {
            client_mac: Some("aa:bb:cc:dd:ee:ff".into()),
            rx_packets: Some(0),
            tx_packets: Some(250),
            connected_seconds: Some(1200),
            ..Default::default()
        };
        let findings = audit_ghost_client(&ghost);
        assert!(findings.iter().any(|f| f.rule == "ghost_clients" && f.severity == FindingSeverity::Warning));
    }
}
