//! Passive IPv6 First-Hop Security (FHS) Listener.
//!
//! Evaluates ICMPv6 Router Advertisements:
//! - Rogue RA: unexpected router advertising default route or SLAAC prefixes.
//! - RDNSS vs DHCP DNS mismatch: RDNSS DNS resolvers conflicting with authorized IPv4/IPv6 DNS servers.
//! - Periodic observation window: RA default interval is typically 60s - 200s (min 3.0s).

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::Duration;
use serde::{Deserialize, Serialize};

use crate::network_tests::l2_frames::{ParsedL2Frame, L2Payload, L4Ipv6Payload};

pub const MIN_RA_OBSERVATION_WINDOW_SECS: f64 = 60.0;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Ipv6FhsStatus {
    Pass,
    AnomalyDetected,
    Withheld,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Ipv6FhsFinding {
    pub rule: String,
    pub description: String,
    pub router: String,
    pub details: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Ipv6FhsParams {
    pub min_observation_secs: f64,
    pub expected_router: Option<Ipv6Addr>,
    pub authorized_dns: Vec<String>, // Can be IPv4 or IPv6
}

impl Default for Ipv6FhsParams {
    fn default() -> Self {
        Self {
            min_observation_secs: MIN_RA_OBSERVATION_WINDOW_SECS,
            expected_router: None,
            authorized_dns: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdvertisedRouter {
    pub address: String,
    pub router_lifetime_secs: u16,
    pub rdnss_servers: Vec<String>,
    pub prefixes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Ipv6FhsVerdict {
    pub status: Ipv6FhsStatus,
    pub capture_duration_secs: f64,
    pub min_observation_secs: f64,
    pub ra_count: usize,
    pub advertised_routers: Vec<AdvertisedRouter>,
    pub findings: Vec<Ipv6FhsFinding>,
    pub withheld_reason: Option<String>,
}

pub fn analyse(frames: &[ParsedL2Frame], params: &Ipv6FhsParams, live_duration_secs: Option<f64>) -> Ipv6FhsVerdict {
    let mut ra_count = 0;
    let mut max_ts = Duration::ZERO;
    let mut advertised_routers = Vec::new();
    let mut findings = Vec::new();

    for frame in frames {
        if frame.timestamp_offset > max_ts {
            max_ts = frame.timestamp_offset;
        }

        if let L2Payload::Ipv6(ip6) = &frame.payload {
            if let L4Ipv6Payload::Icmpv6Ra(ra) = &ip6.l4_payload {
                ra_count += 1;
                let router_str = ip6.src_ip.to_string();
                let rdnss_str_list: Vec<String> = ra.rdnss_servers.iter().map(|s| s.to_string()).collect();
                let prefix_str_list: Vec<String> = ra.prefixes.iter().map(|p| format!("{}/{}", p.prefix, p.prefix_len)).collect();

                advertised_routers.push(AdvertisedRouter {
                    address: router_str.clone(),
                    router_lifetime_secs: ra.router_lifetime_secs,
                    rdnss_servers: rdnss_str_list.clone(),
                    prefixes: prefix_str_list.clone(),
                });

                // Rule 1: Rogue Router Advertisement check
                if let Some(expected) = params.expected_router {
                    if ip6.src_ip != expected && ra.router_lifetime_secs > 0 {
                        let mut details = BTreeMap::new();
                        details.insert("router_lifetime".to_string(), ra.router_lifetime_secs.to_string());
                        details.insert("expected_router".to_string(), expected.to_string());
                        findings.push(Ipv6FhsFinding {
                            rule: "rogue_ra_detected".to_string(),
                            description: format!("Unexpected router {} advertised default router lifetime {}s (expected {})", router_str, ra.router_lifetime_secs, expected),
                            router: router_str.clone(),
                            details,
                        });
                    }
                }

                // Rule 2: RDNSS DNS vs Authorized / DHCP DNS mismatch
                if !params.authorized_dns.is_empty() {
                    for rdnss in &ra.rdnss_servers {
                        let rdnss_str = rdnss.to_string();
                        if !params.authorized_dns.contains(&rdnss_str) {
                            let mut details = BTreeMap::new();
                            details.insert("rdnss_dns".to_string(), rdnss_str.clone());
                            details.insert("authorized_dns".to_string(), params.authorized_dns.join(", "));
                            findings.push(Ipv6FhsFinding {
                                rule: "rdnss_dns_mismatch".to_string(),
                                description: format!("Router Advertisement from {} advertises RDNSS DNS server {} not in authorized list ({})", router_str, rdnss_str, params.authorized_dns.join(", ")),
                                router: router_str.clone(),
                                details,
                            });
                        }
                    }
                }
            }
        }
    }

    let max_ts_secs = max_ts.as_secs_f64();
    let duration_secs = live_duration_secs.unwrap_or(max_ts_secs);
    let mut status = Ipv6FhsStatus::Pass;
    let mut withheld_reason = None;

    if frames.is_empty() || duration_secs < params.min_observation_secs {
        status = Ipv6FhsStatus::Withheld;
        withheld_reason = Some(format!(
            "Observation window ({:.2}s) shorter than required minimum window ({:.2}s); periodic RA observation and SLAAC consistency withheld",
            duration_secs, params.min_observation_secs
        ));
    } else if !findings.is_empty() {
        status = Ipv6FhsStatus::AnomalyDetected;
    }

    Ipv6FhsVerdict {
        status,
        capture_duration_secs: duration_secs,
        min_observation_secs: params.min_observation_secs,
        ra_count,
        advertised_routers,
        findings,
        withheld_reason,
    }
}
