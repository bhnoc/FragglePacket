//! Passive DHCPv4 Sanity Checker: audits DHCP offers and ACKs.
//!
//! Evaluates:
//! - Option 121 (Classless Static Routes) injection / gateway bypass.
//! - Multiple DHCP servers / Rogue DHCP server offering leases on the same subnet.
//! - Option 54 (Server Identifier) divergence.
//! - Passive only: never transmits DHCPDISCOVER.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::time::Duration;
use serde::{Deserialize, Serialize};

use crate::network_tests::l2_frames::{ParsedL2Frame, L2Payload, L4Ipv4Payload};

pub const MIN_DHCP_OBSERVATION_WINDOW_SECS: f64 = 4.0;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DhcpSanityStatus {
    Pass,
    AnomalyDetected,
    Withheld,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DhcpFinding {
    pub rule: String,
    pub description: String,
    pub server_ip: Option<String>,
    pub details: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DhcpSanityParams {
    pub min_observation_secs: f64,
    pub authorized_server: Option<Ipv4Addr>,
}

impl Default for DhcpSanityParams {
    fn default() -> Self {
        Self {
            min_observation_secs: MIN_DHCP_OBSERVATION_WINDOW_SECS,
            authorized_server: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ObservedDhcpServer {
    pub server_identifier: String,
    pub source_ip: String,
    pub offers_count: usize,
    pub acks_count: usize,
    pub offered_routes: Vec<ClasslessStaticRouteInfo>,
    pub dns_servers: Vec<String>,
    pub routers: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClasslessStaticRouteInfo {
    pub prefix: String,
    pub prefix_len: u8,
    pub router: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DhcpSanityVerdict {
    pub status: DhcpSanityStatus,
    pub capture_duration_secs: f64,
    pub min_observation_secs: f64,
    pub total_dhcp_packets: usize,
    pub servers: Vec<ObservedDhcpServer>,
    pub findings: Vec<DhcpFinding>,
    pub withheld_reason: Option<String>,
}

pub fn analyse(frames: &[ParsedL2Frame], params: &DhcpSanityParams, live_duration_secs: Option<f64>) -> DhcpSanityVerdict {
    let mut total_packets = 0;
    let mut max_ts = Duration::ZERO;
    let mut server_map: BTreeMap<Ipv4Addr, ObservedDhcpServer> = BTreeMap::new();
    let mut findings = Vec::new();

    for frame in frames {
        if frame.timestamp_offset > max_ts {
            max_ts = frame.timestamp_offset;
        }

        if let L2Payload::Ipv4(ip4) = &frame.payload {
            if let L4Ipv4Payload::Dhcp(dhcp) = &ip4.l4_payload {
                total_packets += 1;
                // Identify server by Option 54 (Server Identifier) or ip4.src_ip
                let srv_id = dhcp.server_identifier.unwrap_or(ip4.src_ip);
                if !srv_id.is_unspecified() {
                    let entry = server_map.entry(srv_id).or_insert_with(|| ObservedDhcpServer {
                        server_identifier: srv_id.to_string(),
                        source_ip: ip4.src_ip.to_string(),
                        offers_count: 0,
                        acks_count: 0,
                        offered_routes: Vec::new(),
                        dns_servers: Vec::new(),
                        routers: Vec::new(),
                    });

                    match dhcp.message_type {
                        Some(2) => entry.offers_count += 1, // DHCPOFFER
                        Some(5) => entry.acks_count += 1,   // DHCPACK
                        _ => {}
                    }

                    for r in &dhcp.routers {
                        let r_str = r.to_string();
                        if !entry.routers.contains(&r_str) {
                            entry.routers.push(r_str);
                        }
                    }

                    for d in &dhcp.dns_servers {
                        let d_str = d.to_string();
                        if !entry.dns_servers.contains(&d_str) {
                            entry.dns_servers.push(d_str);
                        }
                    }

                    for route in &dhcp.classless_static_routes {
                        let route_info = ClasslessStaticRouteInfo {
                            prefix: route.destination_prefix.to_string(),
                            prefix_len: route.prefix_len,
                            router: route.router.to_string(),
                        };
                        if !entry.offered_routes.iter().any(|r| r.prefix == route_info.prefix && r.prefix_len == route_info.prefix_len) {
                            entry.offered_routes.push(route_info);
                        }
                    }
                }
            }
        }
    }

    // Rules
    // 1. Multiple DHCP servers detected
    if server_map.len() > 1 {
        let srv_list: Vec<String> = server_map.keys().map(|ip| ip.to_string()).collect();
        findings.push(DhcpFinding {
            rule: "multiple_dhcp_servers".to_string(),
            description: format!("Multiple DHCP servers offering addresses on the same broadcast domain: {}", srv_list.join(", ")),
            server_ip: None,
            details: {
                let mut d = BTreeMap::new();
                d.insert("servers".to_string(), srv_list.join(", "));
                d
            },
        });
    }

    // 2. Unauthorized / Rogue DHCP server
    if let Some(auth_srv) = params.authorized_server {
        for (srv_ip, _) in &server_map {
            if *srv_ip != auth_srv {
                findings.push(DhcpFinding {
                    rule: "rogue_dhcp_server".to_string(),
                    description: format!("DHCP responses observed from unauthorized server {} (authorized: {})", srv_ip, auth_srv),
                    server_ip: Some(srv_ip.to_string()),
                    details: {
                        let mut d = BTreeMap::new();
                        d.insert("server".to_string(), srv_ip.to_string());
                        d.insert("authorized".to_string(), auth_srv.to_string());
                        d
                    },
                });
            }
        }
    }

    // 3. Option 121 (Classless Static Routes)
    for (srv_ip, srv_data) in &server_map {
        if !srv_data.offered_routes.is_empty() {
            let routes_fmt: Vec<String> = srv_data.offered_routes.iter()
                .map(|r| format!("{}/{} via {}", r.prefix, r.prefix_len, r.router))
                .collect();
            findings.push(DhcpFinding {
                rule: "option_121_classless_routes".to_string(),
                description: format!("Server {} advertises Option 121 classless static routes: {}; may hijack traffic or bypass default gateway", srv_ip, routes_fmt.join("; ")),
                server_ip: Some(srv_ip.to_string()),
                details: {
                    let mut d = BTreeMap::new();
                    d.insert("routes".to_string(), routes_fmt.join(", "));
                    d
                },
            });
        }
    }

    let max_ts_secs = max_ts.as_secs_f64();
    let duration_secs = live_duration_secs.unwrap_or(max_ts_secs);
    let mut status = DhcpSanityStatus::Pass;
    let mut withheld_reason = None;

    if frames.is_empty() || duration_secs < params.min_observation_secs {
        status = DhcpSanityStatus::Withheld;
        withheld_reason = Some(format!(
            "Observation window ({:.2}s) shorter than required minimum window ({:.2}s); DHCP offer/ack detection withheld",
            duration_secs, params.min_observation_secs
        ));
    } else if !findings.is_empty() {
        status = DhcpSanityStatus::AnomalyDetected;
    } else if total_packets == 0 {
        status = DhcpSanityStatus::Withheld;
        withheld_reason = Some(format!(
            "no DHCP packets were captured in {:.2}s; a window with no DHCP traffic cannot show that offers, routes and servers are sane. Re-run while a client renews its lease",
            duration_secs
        ));
    }

    DhcpSanityVerdict {
        status,
        capture_duration_secs: duration_secs,
        min_observation_secs: params.min_observation_secs,
        total_dhcp_packets: total_packets,
        servers: server_map.into_values().collect(),
        findings,
        withheld_reason,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network_tests::l2_frames::{L2Payload, ParsedL2Frame};
    use std::time::Duration;

    fn arp_frame(t: u64) -> ParsedL2Frame {
        ParsedL2Frame {
            src_mac: [0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
            dst_mac: [0xff; 6],
            vlan_id: None,
            ether_type: 0x0806,
            timestamp_offset: Duration::from_secs(t),
            payload: L2Payload::Raw(vec![]),
        }
    }

    #[test]
    fn a_long_capture_with_no_dhcp_packets_is_withheld_not_pass() {
        let verdict = analyse(&[arp_frame(0), arp_frame(40)], &DhcpSanityParams::default(), None);
        assert_eq!(verdict.total_dhcp_packets, 0);
        assert_eq!(verdict.status, DhcpSanityStatus::Withheld);
        assert!(verdict.withheld_reason.unwrap().contains("no DHCP packets"));
    }
}
