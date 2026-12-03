//! Passive IGMP Health Auditor: listens for periodic IGMP General Queries.
//!
//! Evaluates:
//! - IGMP Querier presence/absence on the subnet.
//! - Query interval (default 125s, or QQIC decoded in v3).
//! - Withheld rule: if observation window is shorter than 2x query interval (250s default),
//!   a "no querier seen" verdict MUST be Withheld, never a clean pass or false alarm.
//! - Grimlin: missing querier causes IGMP snooping switches to prune multicast groups after ~260s.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;
use std::time::Duration;
use serde::{Deserialize, Serialize};

use crate::network_tests::l2_frames::{ParsedL2Frame, L2Payload, L4Ipv4Payload};

pub const DEFAULT_QUERY_INTERVAL_SECS: f64 = 125.0;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum IgmpHealthStatus {
    Pass,
    QuerierAbsent,
    Withheld,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IgmpFinding {
    pub rule: String,
    pub description: String,
    pub querier_ip: Option<String>,
    pub details: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IgmpHealthParams {
    pub expected_query_interval_secs: f64,
}

impl Default for IgmpHealthParams {
    fn default() -> Self {
        Self {
            expected_query_interval_secs: DEFAULT_QUERY_INTERVAL_SECS,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ObservedQuerier {
    pub ip: String,
    pub igmp_version: String,
    pub queries_count: usize,
    pub observed_interval_secs: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IgmpHealthVerdict {
    pub status: IgmpHealthStatus,
    pub capture_duration_secs: f64,
    pub min_required_window_secs: f64,
    pub querier_present: bool,
    pub queriers: Vec<ObservedQuerier>,
    pub igmp_query_count: usize,
    pub igmp_report_count: usize,
    pub findings: Vec<IgmpFinding>,
    pub withheld_reason: Option<String>,
}

pub fn analyse(frames: &[ParsedL2Frame], params: &IgmpHealthParams, live_duration_secs: Option<f64>) -> IgmpHealthVerdict {
    let mut query_count = 0;
    let mut report_count = 0;
    let mut max_ts = Duration::ZERO;
    let mut querier_map: BTreeMap<Ipv4Addr, (String, usize, Option<f64>)> = BTreeMap::new();

    for frame in frames {
        if frame.timestamp_offset > max_ts {
            max_ts = frame.timestamp_offset;
        }

        if let L2Payload::Ipv4(ip4) = &frame.payload {
            if let L4Ipv4Payload::Igmp(igmp) = &ip4.l4_payload {
                if igmp.is_query {
                    query_count += 1;
                    let ver = if igmp.is_v3_query { "IGMPv3" } else { "IGMPv2/v1" };
                    let interval = igmp.query_interval_secs.map(|s| s as f64);
                    let entry = querier_map.entry(ip4.src_ip).or_insert((ver.to_string(), 0, interval));
                    entry.1 += 1;
                    if interval.is_some() {
                        entry.2 = interval;
                    }
                } else if igmp.is_report {
                    report_count += 1;
                }
            }
        }
    }

    let max_ts_secs = max_ts.as_secs_f64();
    let duration_secs = live_duration_secs.unwrap_or(max_ts_secs);
    let query_interval = querier_map.values()
        .filter_map(|(_, _, intv)| *intv)
        .next()
        .unwrap_or(params.expected_query_interval_secs);

    let min_required_window = query_interval * 2.0;

    let mut queriers = Vec::new();
    for (ip, (ver, count, intv)) in &querier_map {
        queriers.push(ObservedQuerier {
            ip: ip.to_string(),
            igmp_version: ver.clone(),
            queries_count: *count,
            observed_interval_secs: *intv,
        });
    }

    let querier_present = !querier_map.is_empty();
    let mut findings = Vec::new();
    let mut status = IgmpHealthStatus::Pass;
    let mut withheld_reason = None;

    if !querier_present {
        if duration_secs < min_required_window {
            status = IgmpHealthStatus::Withheld;
            withheld_reason = Some(format!(
                "Observation window ({:.1}s) is shorter than 2x query interval ({:.1}s); querier absence verdict withheld to prevent false alarm",
                duration_secs, min_required_window
            ));
        } else {
            status = IgmpHealthStatus::QuerierAbsent;
            findings.push(IgmpFinding {
                rule: "missing_igmp_querier".to_string(),
                description: format!(
                    "No IGMP Querier observed over {:.1}s (threshold: {:.1}s). Managed switches will prune multicast audio/video feeds after ~260s timeout.",
                    duration_secs, min_required_window
                ),
                querier_ip: None,
                details: {
                    let mut d = BTreeMap::new();
                    d.insert("duration_secs".to_string(), format!("{:.1}", duration_secs));
                    d.insert("threshold_secs".to_string(), format!("{:.1}", min_required_window));
                    d
                },
            });
        }
    } else {
        // Querier is present
        if querier_map.len() > 1 {
            let q_ips: Vec<String> = querier_map.keys().map(|ip| ip.to_string()).collect();
            findings.push(IgmpFinding {
                rule: "multiple_igmp_queriers".to_string(),
                description: format!("Multiple active IGMP Queriers detected on same subnet: {}", q_ips.join(", ")),
                querier_ip: None,
                details: {
                    let mut d = BTreeMap::new();
                    d.insert("queriers".to_string(), q_ips.join(", "));
                    d
                },
            });
        }
    }

    IgmpHealthVerdict {
        status,
        capture_duration_secs: duration_secs,
        min_required_window_secs: min_required_window,
        querier_present,
        queriers,
        igmp_query_count: query_count,
        igmp_report_count: report_count,
        findings,
        withheld_reason,
    }
}
