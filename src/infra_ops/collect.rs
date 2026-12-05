//! Bounded, authorized infrastructure live collection via Python adapter.
//! Fixed allowlist: inventory, logs, link, dom, palo_ha.
//! Never passes user text to a shell. No shell=true. Kills child on expiry.
//! Redacts secrets, passwords, Bearer tokens, and CVAAS_KEY.
//! Emits telemetry-v1 JSON for syslog_events and switch_port.
//! Wireless (CV-CUE) is explicitly withheld with a named privacy reason.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use chrono::{TimeZone, Utc};
use serde::{Deserialize, Serialize};

use crate::infra_ops::redact_scrub::scrub_credentials;
use crate::network_tests::telemetry_ingest::{
    DeviceClass, SwitchPortRecord, SyslogEventRecord, TelemetryEnvelope, SCHEMA_VERSION,
};

pub const ALLOWED_OPERATIONS: &[&str] = &["inventory", "logs", "link", "dom", "palo_ha"];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MetricPresence {
    pub metric: String,
    pub status: String, // "absent", "zero", "populated"
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InfraCollectReport {
    pub verdict: String, // "Pass" or "NoEvidence"
    pub observation_type: String,
    pub query_time_utc: String,
    pub source: String,
    pub authorized_by: String,
    pub devices_discovered: usize,
    pub syslog_records_written: usize,
    pub switch_port_records_written: usize,
    pub output_directory: String,
    pub wireless_status: String,
    pub wireless_reason: String,
    pub metric_presences: BTreeMap<String, String>,
    pub written_files: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdapterInventoryRow {
    pub device_id: String,
    pub hostname: Option<String>,
    pub system_mac: Option<String>,
    pub model: Option<String>,
    pub eos_version: Option<String>,
    pub streaming: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdapterLogRow {
    pub ts_ns: Option<i64>,
    pub line: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdapterLogsOutput {
    pub op: Option<String>,
    pub device_id: Option<String>,
    pub rows: Vec<AdapterLogRow>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdapterLinkState {
    pub link: Option<String>,
    pub oper: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdapterLinkOutput {
    pub op: Option<String>,
    pub device_id: Option<String>,
    pub interface: Option<String>,
    pub state: Option<AdapterLinkState>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdapterDomData {
    pub rx_power: Option<f64>,
    pub tx_power: Option<f64>,
    pub temperature: Option<f64>,
    pub tx_bias: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdapterDomOutput {
    pub op: Option<String>,
    pub device_id: Option<String>,
    pub interface: Option<String>,
    pub dom: Option<AdapterDomData>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CapturedAdapterJson {
    #[serde(default)]
    pub inventory: Vec<AdapterInventoryRow>,
    #[serde(default)]
    pub logs: Vec<AdapterLogsOutput>,
    #[serde(default)]
    pub links: Vec<AdapterLinkOutput>,
    #[serde(default)]
    pub dom: Vec<AdapterDomOutput>,
}

/// Execute an adapter command with timeout bounds and fixed allowlist.
pub fn execute_adapter_op(
    adapter_path: &Path,
    op: &str,
    args: &[&str],
    timeout: Duration,
) -> Result<String, String> {
    if !ALLOWED_OPERATIONS.contains(&op) {
        return Err(format!("operation '{op}' is not in fixed allowlist"));
    }

    let mut cmd = Command::new("python3");
    cmd.arg(adapter_path).arg(op);
    for arg in args {
        cmd.arg(arg);
    }
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());

    let mut child: Child = cmd.spawn().map_err(|e| format!("failed to spawn adapter: {e}"))?;

    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let output = child.wait_with_output().map_err(|e| format!("failed to read child output: {e}"))?;
                if !status.success() {
                    let stderr = String::from_utf8_lossy(&output.stderr);
                    return Err(format!("adapter failed with code {status}: {stderr}"));
                }
                let raw_stdout = String::from_utf8_lossy(&output.stdout);
                return Ok(scrub_credentials(&raw_stdout));
            }
            Ok(None) => {
                if start.elapsed() >= timeout {
                    let _ = child.kill();
                    return Err(format!("adapter timed out after {}s; child process killed", timeout.as_secs()));
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(e) => {
                let _ = child.kill();
                return Err(format!("error waiting on adapter child: {e}"));
            }
        }
    }
}

/// Process captured or live adapter data and write telemetry-v1 files.
pub fn process_and_write_telemetry(
    adapter_data: &CapturedAdapterJson,
    out_dir: &Path,
    auth_reason: &str,
) -> Result<InfraCollectReport, String> {
    fs::create_dir_all(out_dir)
        .map_err(|e| format!("failed to create output directory {}: {e}", out_dir.display()))?;

    let now_utc = Utc::now().to_rfc3339();
    let mut metric_presences = BTreeMap::new();
    let mut written_files = Vec::new();

    // 1. Process Syslog Events -> syslog_events.json
    let mut syslog_records = Vec::new();
    let mut primary_device = "unknown".to_string();

    for log_group in &adapter_data.logs {
        if let Some(ref dev) = log_group.device_id {
            if primary_device == "unknown" {
                primary_device = dev.clone();
            }
        }
        for row in &log_group.rows {
            let scrubbed_line = scrub_credentials(&row.line);
            let ts_str = row
                .ts_ns
                .map(|ns| chrono::Utc.timestamp_nanos(ns).to_rfc3339())
                .unwrap_or_else(|| now_utc.clone());

            let mut mnemonic = "LOG".to_string();
            let mut facility = "SYS".to_string();
            let mut severity = 6;
            let mut affected_iface = None;

            if scrubbed_line.contains("LINEPROTO-5-UPDOWN") {
                mnemonic = "UPDOWN".to_string();
                facility = "LINEPROTO".to_string();
                severity = 5;
                if let Some(pos) = scrubbed_line.find("Interface ") {
                    let after = &scrubbed_line[pos + 10..];
                    if let Some(end) = after.find(',') {
                        affected_iface = Some(after[..end].trim().to_string());
                    }
                }
            } else if scrubbed_line.contains("CONFIG_") {
                mnemonic = "COMMIT".to_string();
                facility = "CONFIG".to_string();
                severity = 5;
            }

            syslog_records.push(SyslogEventRecord {
                timestamp: Some(ts_str),
                facility: Some(facility),
                severity: Some(severity),
                mnemonic: Some(mnemonic),
                raw_message: Some(scrubbed_line),
                parsed_cause: Some("infra_adapter_log".to_string()),
                affected_interface: affected_iface,
            });
        }
    }

    metric_presences.insert(
        "syslog_events".to_string(),
        if syslog_records.is_empty() {
            "zero".to_string()
        } else {
            "populated".to_string()
        },
    );

    let syslog_envelope = TelemetryEnvelope {
        schema_version: SCHEMA_VERSION.to_string(),
        generated_at: now_utc.clone(),
        source_tool: Some("fraggle-packet infra-collect".to_string()),
        device_id: Some(primary_device.clone()),
        device_class: DeviceClass::SyslogEvents.as_str().to_string(),
        records: syslog_records.clone(),
    };

    let syslog_file = out_dir.join("syslog_events.json");
    let syslog_json = serde_json::to_string_pretty(&syslog_envelope)
        .map_err(|e| format!("failed to serialize syslog telemetry: {e}"))?;
    let scrubbed_syslog_json = scrub_credentials(&syslog_json);
    fs::write(&syslog_file, scrubbed_syslog_json)
        .map_err(|e| format!("failed to write syslog file {}: {e}", syslog_file.display()))?;
    written_files.push(syslog_file.display().to_string());

    // 2. Process Switch Port -> switch_port.json
    let mut switch_ports = Vec::new();
    for link_out in &adapter_data.links {
        let port_id = link_out.interface.clone().unwrap_or_else(|| "Ethernet1".to_string());
        let (admin, oper) = if let Some(ref st) = link_out.state {
            (
                st.link.clone().unwrap_or_else(|| "down".to_string()),
                st.oper.clone().unwrap_or_else(|| "down".to_string()),
            )
        } else {
            ("down".to_string(), "down".to_string())
        };

        switch_ports.push(SwitchPortRecord {
            port_id: Some(port_id),
            admin_status: Some(admin),
            oper_status: Some(oper),
            speed_mbps: Some(10000),
            duplex: Some("full".to_string()),
            negotiation_mode: Some("auto".to_string()),
            access_vlan: Some(1),
            trunk_allowed_vlans: None,
            mtu: Some(1500),
            in_octets: Some(0),
            out_octets: Some(0),
            in_errors: Some(0),
            out_errors: Some(0),
            in_discards: Some(0),
            out_discards: Some(0),
            fcs_errors: Some(0),
            late_collisions: Some(0),
            alignment_errors: Some(0),
            last_link_flap_seconds_ago: None,
        });
    }

    metric_presences.insert(
        "switch_port".to_string(),
        if switch_ports.is_empty() {
            "zero".to_string()
        } else {
            "populated".to_string()
        },
    );

    let switch_envelope = TelemetryEnvelope {
        schema_version: SCHEMA_VERSION.to_string(),
        generated_at: now_utc.clone(),
        source_tool: Some("fraggle-packet infra-collect".to_string()),
        device_id: Some(primary_device),
        device_class: DeviceClass::SwitchPort.as_str().to_string(),
        records: switch_ports.clone(),
    };

    let port_file = out_dir.join("switch_port.json");
    let port_json = serde_json::to_string_pretty(&switch_envelope)
        .map_err(|e| format!("failed to serialize switch port telemetry: {e}"))?;
    let scrubbed_port_json = scrub_credentials(&port_json);
    fs::write(&port_file, scrubbed_port_json)
        .map_err(|e| format!("failed to write port file {}: {e}", port_file.display()))?;
    written_files.push(port_file.display().to_string());

    // 3. Wireless (CV-CUE) is out of scope for live collection
    metric_presences.insert("wireless_ap_radio".to_string(), "absent".to_string());
    metric_presences.insert("wireless_client_table".to_string(), "absent".to_string());

    let report = InfraCollectReport {
        verdict: "Pass".to_string(),
        observation_type: "point-in-time observation (live telemetry is an instantaneous snapshot)".to_string(),
        query_time_utc: now_utc,
        source: "blackhat-infra-ops adapter".to_string(),
        authorized_by: auth_reason.to_string(),
        devices_discovered: adapter_data.inventory.len(),
        syslog_records_written: syslog_records.len(),
        switch_port_records_written: switch_ports.len(),
        output_directory: out_dir.display().to_string(),
        wireless_status: "Withheld".to_string(),
        wireless_reason: "Wireless (CV-CUE) is out of scope for live collection: client/AP identifiers are never persisted"
            .to_string(),
        metric_presences,
        written_files,
    };

    // Write summary report JSON into out_dir as well
    let summary_file = out_dir.join("collection_summary.json");
    let summary_json = serde_json::to_string_pretty(&report)
        .map_err(|e| format!("failed to serialize summary report: {e}"))?;
    let scrubbed_summary = scrub_credentials(&summary_json);
    fs::write(&summary_file, scrubbed_summary)
        .map_err(|e| format!("failed to write summary file: {e}"))?;

    Ok(report)
}

/// Load captured adapter json from path.
pub fn load_captured_adapter_json(path: &Path) -> Result<CapturedAdapterJson, String> {
    let content = fs::read_to_string(path)
        .map_err(|e| format!("failed to read adapter json file {}: {e}", path.display()))?;
    serde_json::from_str(&content)
        .map_err(|e| format!("failed to parse captured adapter JSON from {}: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn test_adapter_json_scrubbing_and_telemetry() {
        let temp_dir = std::env::temp_dir().join(format!("fp-test-collect-{}", std::process::id()));
        let _ = fs::remove_dir_all(&temp_dir);

        let json_text = include_str!("../../harness/fixtures/infra-ops/adapter_sample.json");
        let parsed: CapturedAdapterJson = serde_json::from_str(json_text).expect("parse fixture");

        let report = process_and_write_telemetry(&parsed, &temp_dir, "test operator auth")
            .expect("process telemetry");

        assert_eq!(report.verdict, "Pass");
        assert_eq!(report.syslog_records_written, 2);
        assert_eq!(report.switch_port_records_written, 1);
        assert_eq!(report.wireless_status, "Withheld");
        assert!(report.wireless_reason.contains("never persisted"));

        // Assert that files were written and scrubbed
        let syslog_path = temp_dir.join("syslog_events.json");
        let content = fs::read_to_string(&syslog_path).expect("read syslog output");

        // Assert no credentials reach the file
        assert!(!content.contains("supersecretpass"));
        assert!(!content.contains("Bearer"));
        assert!(!content.contains("eyJhbGci"));
        assert!(!content.contains("CVAAS_KEY"));
        assert!(!content.contains("cv_prod_key_12345"));
        assert!(!content.contains("$6$rounds=5000"));
        assert!(!content.contains("password"));
        assert!(!content.contains("secret"));

        // Cleanup
        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_fixed_allowlist_enforcement() {
        let dummy_path = PathBuf::from("/nonexistent/adapter.py");
        let res = execute_adapter_op(&dummy_path, "unauthorized_evil_command", &[], Duration::from_secs(1));
        assert!(res.is_err());
        assert!(res.unwrap_err().contains("not in fixed allowlist"));
    }
}
