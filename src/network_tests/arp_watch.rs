//! Passive ARP Watcher: detects duplicate IP collisions, duplicate MACs, and Proxy-ARP masking.
//!
//! Rule design:
//! - Duplicate IP: single IP claimed by multiple distinct MAC addresses across ARP replies or announcements.
//! - Duplicate MAC: single MAC claiming multiple distinct IPs (unless it is a known router/proxy).
//! - Proxy ARP masking: a router/gateway MAC answers ARP requests for multiple distinct IP addresses
//!   belonging to the subnet, which can mask IP collisions.
//! - Observation window: at least 5 seconds for live capture or pcap duration. Short windows yield Withheld.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;
use std::time::Duration;
use serde::{Deserialize, Serialize};

use crate::network_tests::l2_frames::{ParsedL2Frame, L2Payload};

pub const MIN_OBSERVATION_WINDOW_SECS: f64 = 5.0;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ArpVerdictStatus {
    Pass,
    AnomalyDetected,
    Withheld,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArpFinding {
    pub rule: String,
    pub description: String,
    pub ip: Option<String>,
    pub macs: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArpWatchParams {
    pub min_observation_secs: f64,
}

impl Default for ArpWatchParams {
    fn default() -> Self {
        Self {
            min_observation_secs: MIN_OBSERVATION_WINDOW_SECS,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArpWatchVerdict {
    pub status: ArpVerdictStatus,
    pub capture_duration_secs: f64,
    pub min_observation_secs: f64,
    pub arp_packet_count: usize,
    pub unique_ips_seen: usize,
    pub unique_macs_seen: usize,
    pub ip_to_macs: BTreeMap<String, Vec<String>>,
    pub findings: Vec<ArpFinding>,
    pub withheld_reason: Option<String>,
}

pub fn mac_to_string(mac: &[u8; 6]) -> String {
    format!("{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}", mac[0], mac[1], mac[2], mac[3], mac[4], mac[5])
}

pub fn analyse(frames: &[ParsedL2Frame], params: &ArpWatchParams, live_duration_secs: Option<f64>) -> ArpWatchVerdict {
    let mut arp_count = 0;
    let mut max_ts = Duration::ZERO;
    let mut ip_to_macs_map: BTreeMap<Ipv4Addr, BTreeSet<[u8; 6]>> = BTreeMap::new();
    let mut mac_to_ips_map: BTreeMap<[u8; 6], BTreeSet<Ipv4Addr>> = BTreeMap::new();

    for frame in frames {
        if frame.timestamp_offset > max_ts {
            max_ts = frame.timestamp_offset;
        }

        if let L2Payload::Arp(arp) = &frame.payload {
            arp_count += 1;
            // Record sender IP and sender MAC (valid non-zero IP)
            if !arp.sender_ip.is_unspecified() {
                ip_to_macs_map.entry(arp.sender_ip).or_default().insert(arp.sender_mac);
                mac_to_ips_map.entry(arp.sender_mac).or_default().insert(arp.sender_ip);
            }
        }
    }

    let max_ts_secs = max_ts.as_secs_f64();
    let duration_secs = live_duration_secs.unwrap_or(max_ts_secs);


    // Check observation window gate
    let mut withheld_reason = None;
    let mut status = ArpVerdictStatus::Pass;
    let mut findings = Vec::new();

    // Map output representation
    let mut ip_to_macs_out: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (ip, macs) in &ip_to_macs_map {
        let mac_strings: Vec<String> = macs.iter().map(mac_to_string).collect();
        ip_to_macs_out.insert(ip.to_string(), mac_strings);
    }

    // Rules
    for (ip, macs) in &ip_to_macs_map {
        if macs.len() > 1 {
            let mac_list: Vec<String> = macs.iter().map(mac_to_string).collect();
            findings.push(ArpFinding {
                rule: "duplicate_ip_conflict".to_string(),
                description: format!("Multiple distinct MAC addresses claimed IP {}: {}", ip, mac_list.join(", ")),
                ip: Some(ip.to_string()),
                macs: mac_list,
            });
        }
    }

    // Duplicate MAC check: single MAC claiming more than 1 distinct IP
    for (mac, ips) in &mac_to_ips_map {
        if ips.len() > 1 {
            let ip_list: Vec<String> = ips.iter().map(|ip| ip.to_string()).collect();
            let mac_str = mac_to_string(mac);
            findings.push(ArpFinding {
                rule: "duplicate_mac".to_string(),
                description: format!("MAC {} claimed multiple distinct IPs ({}).", mac_str, ip_list.join(", ")),
                ip: None,
                macs: vec![mac_str],
            });
        }
    }

    // Proxy-ARP masking check: single MAC claiming more than 3 distinct IPs
    for (mac, ips) in &mac_to_ips_map {
        if ips.len() >= 3 {
            let ip_list: Vec<String> = ips.iter().map(|ip| ip.to_string()).collect();
            let mac_str = mac_to_string(mac);
            findings.push(ArpFinding {
                rule: "proxy_arp_masking".to_string(),
                description: format!("MAC {} responded for {} distinct IPs ({}), indicating Proxy-ARP masking or rogue gateway", mac_str, ips.len(), ip_list.join(", ")),
                ip: None,
                macs: vec![mac_str],
            });
        }
    }

    if frames.is_empty() || duration_secs < params.min_observation_secs {
        status = ArpVerdictStatus::Withheld;
        withheld_reason = Some(format!(
            "Observation window ({:.2}s) shorter than required minimum window ({:.2}s); periodic ARP events and collision detection withheld",
            duration_secs, params.min_observation_secs
        ));
    } else if !findings.is_empty() {
        status = ArpVerdictStatus::AnomalyDetected;
    }

    ArpWatchVerdict {
        status,
        capture_duration_secs: duration_secs,
        min_observation_secs: params.min_observation_secs,
        arp_packet_count: arp_count,
        unique_ips_seen: ip_to_macs_map.len(),
        unique_macs_seen: mac_to_ips_map.len(),
        ip_to_macs: ip_to_macs_out,
        findings,
        withheld_reason,
    }
}
