//! Passive L2 Listener: decodes LLDP and CDP frames, evaluates STP BPDUs and TCN rates.
//!
//! Periodic events & minimum observation windows:
//! - STP Hello timer is nominally 2.0s. Observation window must be >= 4.0s (2x hello).
//! - LLDP advertisement interval is nominally 30.0s. Observation window must be >= 30.0s for comprehensive discovery,
//!   or at least 4.0s for STP-only evaluation.
//! - STP TCN rate: more than 1 TCN per 10 seconds is flagged as a TCN flush storm.

use std::collections::BTreeMap;
use std::time::Duration;
use serde::{Deserialize, Serialize};

use crate::network_tests::l2_frames::{ParsedL2Frame, L2Payload};

pub const MIN_STP_OBSERVATION_WINDOW_SECS: f64 = 4.0;
pub const DEFAULT_MIN_OBSERVATION_WINDOW_SECS: f64 = 30.0;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum L2ListenerStatus {
    Pass,
    AnomalyDetected,
    Withheld,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct L2Finding {
    pub rule: String,
    pub description: String,
    pub details: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct L2ListenerParams {
    pub min_observation_secs: f64,
}

impl Default for L2ListenerParams {
    fn default() -> Self {
        Self {
            min_observation_secs: DEFAULT_MIN_OBSERVATION_WINDOW_SECS,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct L2ListenerVerdict {
    pub status: L2ListenerStatus,
    pub capture_duration_secs: f64,
    pub min_observation_secs: f64,
    pub lldp_count: usize,
    pub cdp_count: usize,
    pub stp_bpdu_count: usize,
    pub stp_tcn_count: usize,
    pub tcn_rate_per_sec: f64,
    pub discovered_switches: Vec<DiscoveredSwitch>,
    pub findings: Vec<L2Finding>,
    pub withheld_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredSwitch {
    pub protocol: String,
    pub device_id_or_chassis: Option<String>,
    pub port_id: Option<String>,
    pub system_name: Option<String>,
    pub software_or_platform: Option<String>,
    pub native_vlan: Option<u16>,
    pub mgmt_addresses: Vec<String>,
}

pub fn analyse(frames: &[ParsedL2Frame], params: &L2ListenerParams, live_duration_secs: Option<f64>) -> L2ListenerVerdict {
    let mut lldp_count = 0;
    let mut cdp_count = 0;
    let mut stp_bpdu_count = 0;
    let mut stp_tcn_count = 0;
    let mut max_ts = Duration::ZERO;
    let mut discovered_switches = Vec::new();
    let mut findings = Vec::new();

    for frame in frames {
        if frame.timestamp_offset > max_ts {
            max_ts = frame.timestamp_offset;
        }

        match &frame.payload {
            L2Payload::Lldp(lldp) => {
                lldp_count += 1;
                discovered_switches.push(DiscoveredSwitch {
                    protocol: "LLDP".to_string(),
                    device_id_or_chassis: lldp.chassis_id.clone(),
                    port_id: lldp.port_id.clone(),
                    system_name: lldp.system_name.clone(),
                    software_or_platform: lldp.system_description.clone(),
                    native_vlan: None,
                    mgmt_addresses: lldp.mgmt_addresses.clone(),
                });
            }
            L2Payload::Cdp(cdp) => {
                cdp_count += 1;
                discovered_switches.push(DiscoveredSwitch {
                    protocol: "CDP".to_string(),
                    device_id_or_chassis: cdp.device_id.clone(),
                    port_id: cdp.port_id.clone(),
                    system_name: cdp.device_id.clone(),
                    software_or_platform: cdp.software_version.clone().or_else(|| cdp.platform.clone()),
                    native_vlan: cdp.native_vlan,
                    mgmt_addresses: cdp.addresses.clone(),
                });
            }
            L2Payload::Stp(stp) => {
                stp_bpdu_count += 1;
                if stp.is_tcn {
                    stp_tcn_count += 1;
                }
            }
            _ => {}
        }
    }

    let max_ts_secs = max_ts.as_secs_f64();
    let duration_secs = live_duration_secs.unwrap_or(max_ts_secs);
    let effective_secs = if duration_secs > 0.0 { duration_secs } else { 1.0 };
    let tcn_rate = (stp_tcn_count as f64) / effective_secs;

    let stp_window_met = duration_secs >= MIN_STP_OBSERVATION_WINDOW_SECS;
    let lldp_window_met = duration_secs >= params.min_observation_secs;

    if stp_window_met && stp_tcn_count > 0 && tcn_rate >= 0.1 {
        // TCN rate > 0.1 per second (i.e. more than 1 per 10s)
        let mut details = BTreeMap::new();
        details.insert("stp_tcn_count".to_string(), stp_tcn_count.to_string());
        details.insert("tcn_rate_per_sec".to_string(), format!("{:.3}", tcn_rate));
        findings.push(L2Finding {
            rule: "stp_tcn_storm".to_string(),
            description: format!("Elevated STP Topology Change Notification rate: {} TCNs in {:.1}s ({:.2}/sec); triggers repeated L2 forwarding table flushes", stp_tcn_count, duration_secs, tcn_rate),
            details,
        });
    }

    let mut status = L2ListenerStatus::Pass;
    let mut withheld_reason = None;

    if !findings.is_empty() {
        status = L2ListenerStatus::AnomalyDetected;
    } else if !frames.is_empty() && stp_bpdu_count == 0 && lldp_count == 0 && cdp_count == 0 {
        status = L2ListenerStatus::Withheld;
        withheld_reason = Some(format!(
            "Observation window ({:.2}s) held no STP, LLDP or CDP frames ({} other frames); a quiet window cannot show the spanning tree is stable. Wi-Fi clients and ports that drop link-local multicast never see these frames, so listen on a wired port",
            duration_secs,
            frames.len()
        ));
    } else if frames.is_empty() || !stp_window_met || !lldp_window_met {
        status = L2ListenerStatus::Withheld;
        if frames.is_empty() {
            withheld_reason = Some("No L2 frames captured; cannot evaluate STP or LLDP/CDP".to_string());
        } else if !stp_window_met {
            withheld_reason = Some(format!(
                "Observation window ({:.2}s) shorter than required STP observation window ({:.2}s); STP evaluation withheld",
                duration_secs, MIN_STP_OBSERVATION_WINDOW_SECS
            ));
        } else {
            withheld_reason = Some(format!(
                "Observation window ({:.2}s) shorter than required LLDP/CDP observation window ({:.2}s); LLDP/CDP absence conclusion withheld",
                duration_secs, params.min_observation_secs
            ));
        }
    }

    L2ListenerVerdict {
        status,
        capture_duration_secs: duration_secs,
        min_observation_secs: params.min_observation_secs,
        lldp_count,
        cdp_count,
        stp_bpdu_count,
        stp_tcn_count,
        tcn_rate_per_sec: tcn_rate,
        discovered_switches,
        findings,
        withheld_reason,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network_tests::l2_frames::StpBpdu;

    #[test]
    fn test_stp_tcn_storm_on_5s_returns_anomaly_detected() {
        let mut frames = Vec::new();
        // 6 TCN frames over 5s
        for i in 0..6 {
            let offset = Duration::from_millis(i * 1000);
            frames.push(ParsedL2Frame {
                src_mac: [0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
                dst_mac: [0x01, 0x80, 0xc2, 0x00, 0x00, 0x00],
                vlan_id: None,
                ether_type: 0x0026,
                timestamp_offset: offset,
                payload: L2Payload::Stp(StpBpdu {
                    protocol_id: 0,
                    version: 0,
                    bpdu_type: 0x80, // TCN
                    flags: 0,
                    root_id: None,
                    root_path_cost: None,
                    bridge_id: None,
                    port_id: None,
                    message_age: None,
                    max_age: None,
                    hello_time: None,
                    forward_delay: None,
                    is_tcn: true,
                }),
            });
        }
        let params = L2ListenerParams::default();
        let verdict = analyse(&frames, &params, None);
        assert_eq!(verdict.status, L2ListenerStatus::AnomalyDetected);
        assert_eq!(verdict.findings.len(), 1);
        assert_eq!(verdict.findings[0].rule, "stp_tcn_storm");
        assert!(verdict.withheld_reason.is_none());
    }

    #[test]
    fn test_no_lldp_no_tcn_10s_returns_withheld() {
        let frames = vec![
            ParsedL2Frame {
                src_mac: [0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
                dst_mac: [0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
                vlan_id: None,
                ether_type: 0x0806,
                timestamp_offset: Duration::ZERO,
                payload: L2Payload::Raw(vec![]),
            },
            ParsedL2Frame {
                src_mac: [0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
                dst_mac: [0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
                vlan_id: None,
                ether_type: 0x0806,
                timestamp_offset: Duration::from_secs(10),
                payload: L2Payload::Raw(vec![]),
            },
        ];
        let params = L2ListenerParams::default();
        let verdict = analyse(&frames, &params, None);
        assert_eq!(verdict.status, L2ListenerStatus::Withheld);
        assert!(verdict.findings.is_empty());
        assert!(verdict.withheld_reason.unwrap().contains("LLDP or CDP"));
    }

    #[test]
    fn test_clean_35s_returns_pass() {
        let frames = vec![
            ParsedL2Frame {
                src_mac: [0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
                dst_mac: [0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
                vlan_id: None,
                ether_type: 0x0806,
                timestamp_offset: Duration::ZERO,
                payload: L2Payload::Stp(StpBpdu {
                    protocol_id: 0,
                    version: 0,
                    bpdu_type: 0x00,
                    flags: 0,
                    root_id: None,
                    root_path_cost: None,
                    bridge_id: None,
                    port_id: None,
                    message_age: None,
                    max_age: None,
                    hello_time: None,
                    forward_delay: None,
                    is_tcn: false,
                }),
            },
            ParsedL2Frame {
                src_mac: [0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
                dst_mac: [0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
                vlan_id: None,
                ether_type: 0x0806,
                timestamp_offset: Duration::from_secs(35),
                payload: L2Payload::Raw(vec![]),
            },
        ];
        let params = L2ListenerParams::default();
        let verdict = analyse(&frames, &params, None);
        assert_eq!(verdict.status, L2ListenerStatus::Pass);
        assert!(verdict.findings.is_empty());
        assert!(verdict.withheld_reason.is_none());
    }

    #[test]
    fn arp_only_capture_without_stp_lldp_or_cdp_is_withheld_not_pass() {
        let frame = |t: u64| ParsedL2Frame {
            src_mac: [0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
            dst_mac: [0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
            vlan_id: None,
            ether_type: 0x0806,
            timestamp_offset: Duration::from_secs(t),
            payload: L2Payload::Raw(vec![]),
        };
        let verdict = analyse(&[frame(0), frame(60)], &L2ListenerParams::default(), None);
        assert_eq!(verdict.status, L2ListenerStatus::Withheld);
        assert!(verdict.withheld_reason.unwrap().contains("held no STP, LLDP or CDP"));
    }
}
