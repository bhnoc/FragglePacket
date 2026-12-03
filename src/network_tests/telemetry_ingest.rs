//! State-in-point device telemetry ingest and schema validation.
//!
//! Conforms to schema `fragglepacket-telemetry-v1`. Ingests operator-supplied
//! JSON exports across ten device classes:
//! - switch_port
//! - ap_radio
//! - client_table
//! - dhcp_scope
//! - poe_budget
//! - stp_state
//! - mac_table
//! - arp_nd_table
//! - syslog_events
//! - device_system
//!
//! Offline ingest only. Read-only, credential-free, no live queries.
//! Substantiation rule: every field is `Option<T>`; a missing field produces
//! a withheld verdict naming the missing field, never a default or guess.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::network_tests::freshness::{check_freshness, Freshness, InputTiming};

pub const SCHEMA_VERSION: &str = "fragglepacket-telemetry-v1";

/// Recognised device classes under `fragglepacket-telemetry-v1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceClass {
    SwitchPort,
    ApRadio,
    ClientTable,
    DhcpScope,
    PoeBudget,
    StpState,
    MacTable,
    ArpNdTable,
    SyslogEvents,
    DeviceSystem,
}

impl DeviceClass {
    pub fn as_str(&self) -> &'static str {
        match self {
            DeviceClass::SwitchPort => "switch_port",
            DeviceClass::ApRadio => "ap_radio",
            DeviceClass::ClientTable => "client_table",
            DeviceClass::DhcpScope => "dhcp_scope",
            DeviceClass::PoeBudget => "poe_budget",
            DeviceClass::StpState => "stp_state",
            DeviceClass::MacTable => "mac_table",
            DeviceClass::ArpNdTable => "arp_nd_table",
            DeviceClass::SyslogEvents => "syslog_events",
            DeviceClass::DeviceSystem => "device_system",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "switch_port" | "switch-port" => Some(DeviceClass::SwitchPort),
            "ap_radio" | "ap-radio" => Some(DeviceClass::ApRadio),
            "client_table" | "client-table" | "controller_client" | "controller-client" => {
                Some(DeviceClass::ClientTable)
            }
            "dhcp_scope" | "dhcp-scope" => Some(DeviceClass::DhcpScope),
            "poe_budget" | "poe-budget" => Some(DeviceClass::PoeBudget),
            "stp_state" | "stp-state" => Some(DeviceClass::StpState),
            "mac_table" | "mac-table" => Some(DeviceClass::MacTable),
            "arp_nd_table" | "arp-nd-table" | "arp_table" => Some(DeviceClass::ArpNdTable),
            "syslog_events" | "syslog-events" | "syslog_event" | "syslog" => {
                Some(DeviceClass::SyslogEvents)
            }
            "device_system" | "device-system" | "system" => Some(DeviceClass::DeviceSystem),
            _ => None,
        }
    }
}

/// Generic envelope for a telemetry export.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelemetryEnvelope<T> {
    pub schema_version: String,
    pub generated_at: String,
    #[serde(default)]
    pub source_tool: Option<String>,
    #[serde(default)]
    pub device_id: Option<String>,
    pub device_class: String,
    pub records: Vec<T>,
}

/// Validation error with JSON-path location.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationError {
    pub path: String,
    pub message: String,
}

// ---------------------------------------------------------------------------
// 1. switch_port
// ---------------------------------------------------------------------------
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct SwitchPortRecord {
    pub port_id: Option<String>,
    pub admin_status: Option<String>,
    pub oper_status: Option<String>,
    pub speed_mbps: Option<u64>,
    pub duplex: Option<String>,
    pub negotiation_mode: Option<String>,
    pub access_vlan: Option<u16>,
    pub trunk_allowed_vlans: Option<Vec<u16>>,
    pub mtu: Option<u32>,
    pub in_octets: Option<u64>,
    pub out_octets: Option<u64>,
    pub in_errors: Option<u64>,
    pub out_errors: Option<u64>,
    pub in_discards: Option<u64>,
    pub out_discards: Option<u64>,
    pub fcs_errors: Option<u64>,
    pub late_collisions: Option<u64>,
    pub alignment_errors: Option<u64>,
    pub last_link_flap_seconds_ago: Option<u64>,
}

// ---------------------------------------------------------------------------
// 2. ap_radio
// ---------------------------------------------------------------------------
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct ApRadioRecord {
    pub ap_id: Option<String>,
    pub radio_id: Option<String>,
    pub band: Option<String>,
    pub channel: Option<u32>,
    pub channel_width_mhz: Option<u32>,
    pub tx_power_dbm: Option<i32>,
    pub channel_utilization_percent: Option<f64>,
    pub rx_noise_floor_dbm: Option<i32>,
    pub associated_client_count: Option<u32>,
    pub cpu_utilization_percent: Option<f64>,
    pub memory_free_bytes: Option<u64>,
    pub firmware_version: Option<String>,
}

// ---------------------------------------------------------------------------
// 3. client_table
// ---------------------------------------------------------------------------
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct ClientTableRecord {
    pub client_mac: Option<String>,
    pub ap_id: Option<String>,
    pub ssid: Option<String>,
    pub vlan: Option<u16>,
    pub ip_address: Option<String>,
    pub rssi_dbm: Option<i32>,
    pub snr_db: Option<i32>,
    pub connected_seconds: Option<u64>,
    pub rx_packets: Option<u64>,
    pub tx_packets: Option<u64>,
    pub auth_state: Option<String>,
    pub is_ghost_candidate: Option<bool>,
}

// ---------------------------------------------------------------------------
// 4. dhcp_scope
// ---------------------------------------------------------------------------
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct DhcpScopeRecord {
    pub scope_name: Option<String>,
    pub subnet: Option<String>,
    pub total_ips: Option<u32>,
    pub active_leases: Option<u32>,
    pub reserved_ips: Option<u32>,
    pub free_ips: Option<u32>,
    pub exhaustion_percentage: Option<f64>,
    pub lease_time_seconds: Option<u64>,
}

// ---------------------------------------------------------------------------
// 5. poe_budget
// ---------------------------------------------------------------------------
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct PoeBudgetRecord {
    pub chassis_id: Option<String>,
    pub power_supply_watts: Option<f64>,
    pub allocated_power_watts: Option<f64>,
    pub consumed_power_watts: Option<f64>,
    pub remaining_power_watts: Option<f64>,
    pub power_denied_events_count: Option<u32>,
    pub ports_over_threshold: Option<Vec<String>>,
}

// ---------------------------------------------------------------------------
// 6. stp_state
// ---------------------------------------------------------------------------
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct StpStateRecord {
    pub vlan_id: Option<u16>,
    pub instance_type: Option<String>,
    pub root_bridge_mac: Option<String>,
    pub root_priority: Option<u32>,
    pub local_bridge_mac: Option<String>,
    pub root_path_cost: Option<u32>,
    pub root_port: Option<String>,
    pub topology_change_count: Option<u64>,
    pub time_since_last_tcn_seconds: Option<u64>,
}

// ---------------------------------------------------------------------------
// 7. mac_table
// ---------------------------------------------------------------------------
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct MacTableRecord {
    pub mac_address: Option<String>,
    pub vlan_id: Option<u16>,
    pub current_port: Option<String>,
    pub previous_port: Option<String>,
    pub flap_count_last_300s: Option<u32>,
    pub aging_time_seconds: Option<u32>,
    pub total_table_entries: Option<u32>,
    pub table_capacity: Option<u32>,
}

// ---------------------------------------------------------------------------
// 8. arp_nd_table
// ---------------------------------------------------------------------------
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct ArpNdTableRecord {
    pub ip_address: Option<String>,
    pub protocol: Option<String>,
    pub mac_address: Option<String>,
    pub interface: Option<String>,
    pub state: Option<String>,
    pub is_duplicate_ip: Option<bool>,
    pub observed_macs_for_ip: Option<Vec<String>>,
}

// ---------------------------------------------------------------------------
// 9. syslog_events
// ---------------------------------------------------------------------------
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct SyslogEventRecord {
    pub timestamp: Option<String>,
    pub facility: Option<String>,
    pub severity: Option<u8>,
    pub mnemonic: Option<String>,
    pub raw_message: Option<String>,
    pub parsed_cause: Option<String>,
    pub affected_interface: Option<String>,
}

// ---------------------------------------------------------------------------
// 10. device_system
// ---------------------------------------------------------------------------
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct DeviceSystemRecord {
    pub hostname: Option<String>,
    pub uptime_seconds: Option<u64>,
    pub cpu_utilization_percent: Option<f64>,
    pub memory_free_bytes: Option<u64>,
    pub clock_offset_seconds: Option<f64>,
    pub ntp_synchronized: Option<bool>,
}

// ---------------------------------------------------------------------------
// Parsed Telemetry Data enum
// ---------------------------------------------------------------------------
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "device_class", content = "records")]
pub enum ParsedRecords {
    #[serde(rename = "switch_port")]
    SwitchPort(Vec<SwitchPortRecord>),
    #[serde(rename = "ap_radio")]
    ApRadio(Vec<ApRadioRecord>),
    #[serde(rename = "client_table")]
    ClientTable(Vec<ClientTableRecord>),
    #[serde(rename = "dhcp_scope")]
    DhcpScope(Vec<DhcpScopeRecord>),
    #[serde(rename = "poe_budget")]
    PoeBudget(Vec<PoeBudgetRecord>),
    #[serde(rename = "stp_state")]
    StpState(Vec<StpStateRecord>),
    #[serde(rename = "mac_table")]
    MacTable(Vec<MacTableRecord>),
    #[serde(rename = "arp_nd_table")]
    ArpNdTable(Vec<ArpNdTableRecord>),
    #[serde(rename = "syslog_events")]
    SyslogEvents(Vec<SyslogEventRecord>),
    #[serde(rename = "device_system")]
    DeviceSystem(Vec<DeviceSystemRecord>),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParsedTelemetry {
    pub schema_version: String,
    pub generated_at: String,
    pub source_tool: Option<String>,
    pub device_id: Option<String>,
    pub device_class: DeviceClass,
    pub records: ParsedRecords,
}

// ---------------------------------------------------------------------------
// Validation Engine
// ---------------------------------------------------------------------------

/// Validates raw JSON string according to `fragglepacket-telemetry-v1` and returns
/// structured validation errors with JSON-path locations, or the parsed document.
pub fn validate_and_parse(json_str: &str) -> Result<ParsedTelemetry, Vec<ValidationError>> {
    let mut errors = Vec::new();

    let root: serde_json::Value = match serde_json::from_str(json_str) {
        Ok(v) => v,
        Err(e) => {
            return Err(vec![ValidationError {
                path: "$".to_string(),
                message: format!("Malformed JSON: {e}"),
            }]);
        }
    };

    let obj = match root.as_object() {
        Some(o) => o,
        None => {
            return Err(vec![ValidationError {
                path: "$".to_string(),
                message: "Root element must be a JSON object".to_string(),
            }]);
        }
    };

    // 1. schema_version check
    let schema_version = match obj.get("schema_version") {
        Some(serde_json::Value::String(s)) => {
            if s != SCHEMA_VERSION {
                errors.push(ValidationError {
                    path: "$.schema_version".to_string(),
                    message: format!(
                        "Invalid schema_version '{s}', expected '{SCHEMA_VERSION}'"
                    ),
                });
            }
            s.clone()
        }
        Some(_) => {
            errors.push(ValidationError {
                path: "$.schema_version".to_string(),
                message: "Field schema_version must be a string".to_string(),
            });
            String::new()
        }
        None => {
            errors.push(ValidationError {
                path: "$.schema_version".to_string(),
                message: "Missing required field schema_version".to_string(),
            });
            String::new()
        }
    };

    // 2. device_class check
    let device_class_val = match obj.get("device_class") {
        Some(serde_json::Value::String(s)) => match DeviceClass::parse(s) {
            Some(dc) => Some(dc),
            None => {
                errors.push(ValidationError {
                    path: "$.device_class".to_string(),
                    message: format!("Unrecognised device_class '{s}'"),
                });
                None
            }
        },
        Some(_) => {
            errors.push(ValidationError {
                path: "$.device_class".to_string(),
                message: "Field device_class must be a string".to_string(),
            });
            None
        }
        None => {
            errors.push(ValidationError {
                path: "$.device_class".to_string(),
                message: "Missing required field device_class".to_string(),
            });
            None
        }
    };

    // 3. generated_at check
    let generated_at = match obj.get("generated_at") {
        Some(serde_json::Value::String(s)) => {
            if DateTime::parse_from_rfc3339(s).is_err() && s.parse::<f64>().is_err() {
                errors.push(ValidationError {
                    path: "$.generated_at".to_string(),
                    message: format!("Field generated_at '{s}' must be valid RFC3339 or unix timestamp"),
                });
            }
            s.clone()
        }
        Some(_) => {
            errors.push(ValidationError {
                path: "$.generated_at".to_string(),
                message: "Field generated_at must be a string".to_string(),
            });
            String::new()
        }
        None => {
            errors.push(ValidationError {
                path: "$.generated_at".to_string(),
                message: "Missing required field generated_at".to_string(),
            });
            String::new()
        }
    };

    let source_tool = obj.get("source_tool").and_then(|v| v.as_str()).map(|s| s.to_string());
    let device_id = obj.get("device_id").and_then(|v| v.as_str()).map(|s| s.to_string());

    // 4. records array check
    let records_val = match obj.get("records") {
        Some(serde_json::Value::Array(a)) => a,
        Some(_) => {
            errors.push(ValidationError {
                path: "$.records".to_string(),
                message: "Field records must be an array".to_string(),
            });
            return Err(errors);
        }
        None => {
            errors.push(ValidationError {
                path: "$.records".to_string(),
                message: "Missing required field records".to_string(),
            });
            return Err(errors);
        }
    };

    if !errors.is_empty() || device_class_val.is_none() {
        return Err(errors);
    }
    let dc = device_class_val.unwrap();

    // 5. Per-class records validation and deserialization
    let parsed_records = match dc {
        DeviceClass::SwitchPort => {
            let mut list = Vec::new();
            for (idx, r) in records_val.iter().enumerate() {
                match serde_json::from_value::<SwitchPortRecord>(r.clone()) {
                    Ok(rec) => {
                        validate_switch_port(&rec, idx, &mut errors);
                        list.push(rec);
                    }
                    Err(e) => {
                        errors.push(ValidationError {
                            path: format!("$.records[{idx}]"),
                            message: format!("Invalid switch_port record: {e}"),
                        });
                    }
                }
            }
            ParsedRecords::SwitchPort(list)
        }
        DeviceClass::ApRadio => {
            let mut list = Vec::new();
            for (idx, r) in records_val.iter().enumerate() {
                match serde_json::from_value::<ApRadioRecord>(r.clone()) {
                    Ok(rec) => {
                        validate_ap_radio(&rec, idx, &mut errors);
                        list.push(rec);
                    }
                    Err(e) => {
                        errors.push(ValidationError {
                            path: format!("$.records[{idx}]"),
                            message: format!("Invalid ap_radio record: {e}"),
                        });
                    }
                }
            }
            ParsedRecords::ApRadio(list)
        }
        DeviceClass::ClientTable => {
            let mut list = Vec::new();
            for (idx, r) in records_val.iter().enumerate() {
                match serde_json::from_value::<ClientTableRecord>(r.clone()) {
                    Ok(rec) => list.push(rec),
                    Err(e) => {
                        errors.push(ValidationError {
                            path: format!("$.records[{idx}]"),
                            message: format!("Invalid client_table record: {e}"),
                        });
                    }
                }
            }
            ParsedRecords::ClientTable(list)
        }
        DeviceClass::DhcpScope => {
            let mut list = Vec::new();
            for (idx, r) in records_val.iter().enumerate() {
                match serde_json::from_value::<DhcpScopeRecord>(r.clone()) {
                    Ok(rec) => {
                        validate_dhcp_scope(&rec, idx, &mut errors);
                        list.push(rec);
                    }
                    Err(e) => {
                        errors.push(ValidationError {
                            path: format!("$.records[{idx}]"),
                            message: format!("Invalid dhcp_scope record: {e}"),
                        });
                    }
                }
            }
            ParsedRecords::DhcpScope(list)
        }
        DeviceClass::PoeBudget => {
            let mut list = Vec::new();
            for (idx, r) in records_val.iter().enumerate() {
                match serde_json::from_value::<PoeBudgetRecord>(r.clone()) {
                    Ok(rec) => list.push(rec),
                    Err(e) => {
                        errors.push(ValidationError {
                            path: format!("$.records[{idx}]"),
                            message: format!("Invalid poe_budget record: {e}"),
                        });
                    }
                }
            }
            ParsedRecords::PoeBudget(list)
        }
        DeviceClass::StpState => {
            let mut list = Vec::new();
            for (idx, r) in records_val.iter().enumerate() {
                match serde_json::from_value::<StpStateRecord>(r.clone()) {
                    Ok(rec) => list.push(rec),
                    Err(e) => {
                        errors.push(ValidationError {
                            path: format!("$.records[{idx}]"),
                            message: format!("Invalid stp_state record: {e}"),
                        });
                    }
                }
            }
            ParsedRecords::StpState(list)
        }
        DeviceClass::MacTable => {
            let mut list = Vec::new();
            for (idx, r) in records_val.iter().enumerate() {
                match serde_json::from_value::<MacTableRecord>(r.clone()) {
                    Ok(rec) => list.push(rec),
                    Err(e) => {
                        errors.push(ValidationError {
                            path: format!("$.records[{idx}]"),
                            message: format!("Invalid mac_table record: {e}"),
                        });
                    }
                }
            }
            ParsedRecords::MacTable(list)
        }
        DeviceClass::ArpNdTable => {
            let mut list = Vec::new();
            for (idx, r) in records_val.iter().enumerate() {
                match serde_json::from_value::<ArpNdTableRecord>(r.clone()) {
                    Ok(rec) => list.push(rec),
                    Err(e) => {
                        errors.push(ValidationError {
                            path: format!("$.records[{idx}]"),
                            message: format!("Invalid arp_nd_table record: {e}"),
                        });
                    }
                }
            }
            ParsedRecords::ArpNdTable(list)
        }
        DeviceClass::SyslogEvents => {
            let mut list = Vec::new();
            for (idx, r) in records_val.iter().enumerate() {
                match serde_json::from_value::<SyslogEventRecord>(r.clone()) {
                    Ok(rec) => list.push(rec),
                    Err(e) => {
                        errors.push(ValidationError {
                            path: format!("$.records[{idx}]"),
                            message: format!("Invalid syslog_events record: {e}"),
                        });
                    }
                }
            }
            ParsedRecords::SyslogEvents(list)
        }
        DeviceClass::DeviceSystem => {
            let mut list = Vec::new();
            for (idx, r) in records_val.iter().enumerate() {
                match serde_json::from_value::<DeviceSystemRecord>(r.clone()) {
                    Ok(rec) => {
                        validate_device_system(&rec, idx, &mut errors);
                        list.push(rec);
                    }
                    Err(e) => {
                        errors.push(ValidationError {
                            path: format!("$.records[{idx}]"),
                            message: format!("Invalid device_system record: {e}"),
                        });
                    }
                }
            }
            ParsedRecords::DeviceSystem(list)
        }
    };

    if !errors.is_empty() {
        Err(errors)
    } else {
        Ok(ParsedTelemetry {
            schema_version,
            generated_at,
            source_tool,
            device_id,
            device_class: dc,
            records: parsed_records,
        })
    }
}

fn validate_switch_port(r: &SwitchPortRecord, idx: usize, errors: &mut Vec<ValidationError>) {
    if let Some(mtu) = r.mtu {
        if mtu < 64 || mtu > 65535 {
            errors.push(ValidationError {
                path: format!("$.records[{idx}].mtu"),
                message: format!("MTU {mtu} outside reasonable bounds [64, 65535]"),
            });
        }
    }
}

fn validate_ap_radio(r: &ApRadioRecord, idx: usize, errors: &mut Vec<ValidationError>) {
    if let Some(util) = r.channel_utilization_percent {
        if util < 0.0 || util > 100.0 {
            errors.push(ValidationError {
                path: format!("$.records[{idx}].channel_utilization_percent"),
                message: format!("Channel utilization {util}% outside bounds [0, 100]"),
            });
        }
    }
}

fn validate_dhcp_scope(r: &DhcpScopeRecord, idx: usize, errors: &mut Vec<ValidationError>) {
    if let Some(pct) = r.exhaustion_percentage {
        if pct < 0.0 || pct > 100.0 {
            errors.push(ValidationError {
                path: format!("$.records[{idx}].exhaustion_percentage"),
                message: format!("Exhaustion percentage {pct}% outside bounds [0, 100]"),
            });
        }
    }
}

fn validate_device_system(r: &DeviceSystemRecord, idx: usize, errors: &mut Vec<ValidationError>) {
    if let Some(cpu) = r.cpu_utilization_percent {
        if cpu < 0.0 || cpu > 100.0 {
            errors.push(ValidationError {
                path: format!("$.records[{idx}].cpu_utilization_percent"),
                message: format!("CPU utilization {cpu}% outside bounds [0, 100]"),
            });
        }
    }
}

// ---------------------------------------------------------------------------
// Freshness Evaluator
// ---------------------------------------------------------------------------

/// Evaluate whether telemetry is fresh using `src/network_tests/freshness.rs`.
pub fn evaluate_telemetry_freshness(
    generated_at_str: &str,
    now_utc: DateTime<Utc>,
    max_age_secs: f64,
) -> Freshness {
    let gen_ts: f64 = if let Ok(dt) = DateTime::parse_from_rfc3339(generated_at_str) {
        dt.timestamp() as f64
    } else if let Ok(s) = generated_at_str.parse::<f64>() {
        s
    } else {
        return Freshness::Stale {
            stale_inputs: vec!["generated_at".to_string()],
            worst_age_secs: f64::INFINITY,
            horizon_secs: max_age_secs,
        };
    };

    let now_ts = now_utc.timestamp() as f64;
    let timing = InputTiming::new("generated_at", gen_ts, max_age_secs);
    check_freshness(&[timing], now_ts)
}

// ---------------------------------------------------------------------------
// Syslog Deterministic Mnemonic Matcher
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyslogPatternMatch {
    pub category: String,
    pub mnemonic: String,
    pub description: String,
    pub raw_line: String,
    pub affected_interface: Option<String>,
}

struct PatternDef {
    category: &'static str,
    mnemonic: &'static str,
    keywords: &'static [&'static str],
    description: &'static str,
}

const SYSLOG_PATTERNS: &[PatternDef] = &[
    PatternDef {
        category: "err-disable",
        mnemonic: "ERR_DISABLE",
        keywords: &[
            "ERR_DISABLE",
            "err-disable",
            "bpduguard error detected",
            "inline-power error detected",
            "dhcp-rate-limit error detected",
            "storm-control error detected",
            "arp-inspection error detected",
            "link-flap error detected",
        ],
        description: "Interface disabled by error condition (BPDU guard, storm control, or flap)",
    },
    PatternDef {
        category: "storm-control",
        mnemonic: "STORM_CONTROL",
        keywords: &[
            "STORM_CONTROL",
            "STORM_CONTROL_ABOVE_THRESHOLD",
            "storm was detected",
            "packet filter action has been applied",
        ],
        description: "Traffic storm threshold exceeded on interface; packets filtered",
    },
    PatternDef {
        category: "dhcp-snooping",
        mnemonic: "DHCP_SNOOPING",
        keywords: &[
            "DHCP_SNOOPING",
            "DHCP_SNOOPING_NON_TRUST_PORT",
            "DHCP_SNOOPING_RATE_LIMIT_EXCEEDED",
            "DHCP_SNOOPING_MATCH_MAC_FAIL",
            "drop message on untrusted port",
        ],
        description: "DHCP snooping violation detected; possible rogue DHCP server",
    },
    PatternDef {
        category: "mac-flap",
        mnemonic: "MACFLAP",
        keywords: &[
            "MACFLAP",
            "MACFLAP_NOTIF",
            "flapping between port",
            "is flapping between",
        ],
        description: "MAC address rapidly migrating between switch ports; Layer 2 loop hazard",
    },
    PatternDef {
        category: "poe-deny",
        mnemonic: "ILPOWER_POWER_DENY",
        keywords: &[
            "ILPOWER_POWER_DENY",
            "inline power denied",
            "CONTROLLER_PORT_ERR",
            "PWR_OVERDRAW",
            "Power overdraw detected",
            "Insufficient inline power",
        ],
        description: "PoE inline power request denied due to insufficient chassis power supply budget",
    },
    PatternDef {
        category: "stp-tcn",
        mnemonic: "TOPOTCN",
        keywords: &[
            "TOPOTCN",
            "Topology Change Notice",
            "ROOTCHANGE",
            "BLOCK_BPDUGUARD",
            "Root Changed for instance",
        ],
        description: "Spanning Tree topology change notification or root change storm",
    },
];

/// Match a syslog record against data-driven vendor-neutral pattern table.
pub fn match_syslog_record(record: &SyslogEventRecord) -> Vec<SyslogPatternMatch> {
    let mut matches = Vec::new();
    let text = match (&record.raw_message, &record.mnemonic) {
        (Some(m), Some(mn)) => format!("{mn} {m}"),
        (Some(m), None) => m.clone(),
        (None, Some(mn)) => mn.clone(),
        (None, None) => return matches,
    };

    for pat in SYSLOG_PATTERNS {
        let matched = pat.keywords.iter().any(|kw| text.contains(kw))
            || record.mnemonic.as_deref().map_or(false, |m| m.contains(pat.mnemonic));
        if matched {
            matches.push(SyslogPatternMatch {
                category: pat.category.to_string(),
                mnemonic: pat.mnemonic.to_string(),
                description: pat.description.to_string(),
                raw_line: text.clone(),
                affected_interface: record.affected_interface.clone(),
            });
        }
    }
    matches
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_switch_port_telemetry() {
        let json = r#"{
            "schema_version": "fragglepacket-telemetry-v1",
            "generated_at": "2026-12-03T12:00:00Z",
            "source_tool": "operator_export",
            "device_id": "sw-access-01.venue.corp",
            "device_class": "switch_port",
            "records": [
                {
                    "port_id": "GigabitEthernet1/0/1",
                    "admin_status": "up",
                    "oper_status": "up",
                    "speed_mbps": 1000,
                    "duplex": "full",
                    "mtu": 1500,
                    "fcs_errors": 0,
                    "late_collisions": 0
                }
            ]
        }"#;

        let res = validate_and_parse(json).expect("valid switch_port telemetry");
        assert_eq!(res.schema_version, SCHEMA_VERSION);
        assert_eq!(res.device_class, DeviceClass::SwitchPort);
        match res.records {
            ParsedRecords::SwitchPort(ports) => {
                assert_eq!(ports.len(), 1);
                assert_eq!(ports[0].port_id.as_deref(), Some("GigabitEthernet1/0/1"));
            }
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn reports_validation_error_for_invalid_schema_and_missing_records() {
        let json = r#"{
            "schema_version": "wrong-version-v0",
            "device_class": "invalid_class"
        }"#;

        let errs = validate_and_parse(json).unwrap_err();
        assert!(errs.iter().any(|e| e.path == "$.schema_version"));
        assert!(errs.iter().any(|e| e.path == "$.device_class"));
        assert!(errs.iter().any(|e| e.path == "$.generated_at"));
        assert!(errs.iter().any(|e| e.path == "$.records"));
    }

    #[test]
    fn reports_field_validation_error_with_json_path() {
        let json = r#"{
            "schema_version": "fragglepacket-telemetry-v1",
            "generated_at": "2026-12-03T12:00:00Z",
            "device_class": "switch_port",
            "records": [
                { "port_id": "Gi1/0/1", "mtu": 10 }
            ]
        }"#;

        let errs = validate_and_parse(json).unwrap_err();
        assert!(errs.iter().any(|e| e.path == "$.records[0].mtu"));
    }

    #[test]
    fn evaluates_stale_telemetry_against_max_age() {
        let past = "2020-01-01T00:00:00Z";
        let now = Utc::now();
        let f = evaluate_telemetry_freshness(past, now, 3600.0);
        assert!(!f.permits_derived_figure());
        match f {
            Freshness::Stale { stale_inputs, .. } => {
                assert!(stale_inputs.contains(&"generated_at".to_string()));
            }
            Freshness::Fresh => panic!("expected stale"),
        }
    }

    #[test]
    fn matches_syslog_mnemonic_patterns() {
        let rec = SyslogEventRecord {
            timestamp: Some("2026-12-03T11:45:12Z".to_string()),
            facility: Some("PM".to_string()),
            severity: Some(4),
            mnemonic: Some("ERR_DISABLE".to_string()),
            raw_message: Some("%PM-4-ERR_DISABLE: bpduguard error detected on Gi1/0/1".to_string()),
            parsed_cause: Some("bpduguard".to_string()),
            affected_interface: Some("GigabitEthernet1/0/1".to_string()),
        };

        let matches = match_syslog_record(&rec);
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].category, "err-disable");
        assert_eq!(matches[0].mnemonic, "ERR_DISABLE");
    }
}
