//! GAP-054 / Track 8: Carrier-Grade NAT (CGNAT) and RFC 6598 detection.
//!
//! Research context (r8 / Grimlin 7):
//! Venues often uplink through Carrier-Grade NAT (RFC 6598 `100.64.0.0/10`).
//! ISPs allocate limited port blocks (e.g. 256 ports per subscriber). Large crowds
//! exhaust these port blocks rapidly, causing outbound connections to drop.
//!
//! Acceptance criteria:
//! - Classifies WAN/gateway address against 100.64.0.0/10 and RFC1918 chains
//! - Runs a STUN mapping-behaviour check against an operator-supplied STUN server
//! - Reports "CGNAT likely" / "not detected" / "NoEvidence"
//! - Reuses existing stun code
//! - Supports loopback mock for offline tests

use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use crate::network_tests::stun::{
    binding_request_once, BindingOutcome, MAGIC_COOKIE,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AddressClassification {
    Rfc6598SharedCgnat,
    Rfc1918Private,
    PublicRoutable,
    Loopback,
    LinkLocal,
    Other,
}

pub fn classify_ipv4(addr: Ipv4Addr) -> AddressClassification {
    let octets = addr.octets();

    // RFC 6598: 100.64.0.0/10 (100.64.0.0 - 100.127.255.255)
    // 100 = 0x64, 64 = 0x40, 127 = 0x7F
    if octets[0] == 100 && (octets[1] >= 64 && octets[1] <= 127) {
        return AddressClassification::Rfc6598SharedCgnat;
    }

    // RFC 1918
    // 10.0.0.0/8
    if octets[0] == 10 {
        return AddressClassification::Rfc1918Private;
    }
    // 172.16.0.0/12 (172.16.0.0 - 172.31.255.255)
    if octets[0] == 172 && (octets[1] >= 16 && octets[1] <= 31) {
        return AddressClassification::Rfc1918Private;
    }
    // 192.168.0.0/16
    if octets[0] == 192 && octets[1] == 168 {
        return AddressClassification::Rfc1918Private;
    }

    // Loopback 127.0.0.0/8
    if octets[0] == 127 {
        return AddressClassification::Loopback;
    }

    // Link-local 169.254.0.0/16
    if octets[0] == 169 && octets[1] == 254 {
        return AddressClassification::LinkLocal;
    }

    // Multicast (224.0.0.0/4) or Broadcast
    if octets[0] >= 224 {
        return AddressClassification::Other;
    }

    // 0.0.0.0/8
    if octets[0] == 0 {
        return AddressClassification::Other;
    }

    // RFC 5737 doc prefixes: 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24
    // Treated as public for simulation/test purposes
    AddressClassification::PublicRoutable
}

pub fn classify_ip(addr: IpAddr) -> AddressClassification {
    match addr {
        IpAddr::V4(v4) => classify_ipv4(v4),
        IpAddr::V6(v6) => {
            if v6.is_loopback() {
                AddressClassification::Loopback
            } else {
                AddressClassification::Other
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AddressAudit {
    pub ip: String,
    pub classification: AddressClassification,
    pub is_cgnat_prefix: bool,
    pub is_rfc1918: bool,
}

impl AddressAudit {
    pub fn new(ip: IpAddr) -> Self {
        let classification = classify_ip(ip);
        Self {
            ip: ip.to_string(),
            classification,
            is_cgnat_prefix: classification == AddressClassification::Rfc6598SharedCgnat,
            is_rfc1918: classification == AddressClassification::Rfc1918Private,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StunMappingAudit {
    pub server: String,
    pub query_success: bool,
    pub mapped_address: Option<String>,
    pub local_address: Option<String>,
    pub port_preserving: Option<bool>,
    pub rtt_ms: Option<f64>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CgnatReport {
    pub status: String,
    /// Must be one of: "CGNAT likely", "not detected", "NoEvidence"
    pub verdict: String,
    pub gateway_audit: Option<AddressAudit>,
    pub wan_audit: Option<AddressAudit>,
    pub stun_audit: Option<StunMappingAudit>,
    pub reasons: Vec<String>,
}

pub fn detect_cgnat(
    gateway: Option<IpAddr>,
    wan_ip: Option<IpAddr>,
    stun_server: Option<SocketAddr>,
    timeout: Duration,
) -> CgnatReport {
    let mut reasons = Vec::new();
    let gateway_audit = gateway.map(AddressAudit::new);
    let wan_audit = wan_ip.map(AddressAudit::new);

    let mut cgnat_indicators = 0;
    let mut clean_indicators = 0;

    if let Some(ref gw) = gateway_audit {
        if gw.is_cgnat_prefix {
            cgnat_indicators += 2;
            reasons.push(format!("Gateway IP {} is in RFC 6598 shared CGNAT space (100.64.0.0/10)", gw.ip));
        } else if gw.is_rfc1918 {
            reasons.push(format!("Gateway IP {} is RFC 1918 private address", gw.ip));
        }
    }

    if let Some(ref wan) = wan_audit {
        if wan.is_cgnat_prefix {
            cgnat_indicators += 2;
            reasons.push(format!("WAN IP {} is in RFC 6598 shared CGNAT space (100.64.0.0/10)", wan.ip));
        } else if wan.classification == AddressClassification::PublicRoutable {
            clean_indicators += 1;
            reasons.push(format!("WAN IP {} is a directly routed public address", wan.ip));
        }
    }

    // Double NAT check between gateway and WAN
    if let (Some(ref gw), Some(ref wan)) = (&gateway_audit, &wan_audit) {
        if gw.is_rfc1918 && wan.is_rfc1918 {
            cgnat_indicators += 1;
            reasons.push("Double RFC 1918 NAT detected across gateway and WAN".to_string());
        }
    }

    let mut stun_audit = None;

    if let Some(server_addr) = stun_server {
        let socket = match UdpSocket::bind("0.0.0.0:0") {
            Ok(s) => s,
            Err(e) => {
                return CgnatReport {
                    status: "completed".to_string(),
                    verdict: "NoEvidence".to_string(),
                    gateway_audit,
                    wan_audit,
                    stun_audit: None,
                    reasons: vec![format!("failed to bind UDP socket for STUN: {e}")],
                };
            }
        };

        let local_address = socket.local_addr().ok().map(|a| a.to_string());

        // Probe 1
        let attempt1 = binding_request_once(&socket, server_addr, timeout);
        match attempt1.outcome {
            BindingOutcome::Mapped(m1) => {
                // Probe 2 from same socket to check mapping behavior
                let attempt2 = binding_request_once(&socket, server_addr, timeout);
                let (port_preserving, _m2_opt) = match attempt2.outcome {
                    BindingOutcome::Mapped(m2) => (Some(m1.port() == m2.port()), Some(m2)),
                    _ => (None, None),
                };

                let mapped_ip = m1.ip();
                let mapped_class = classify_ip(mapped_ip);

                if mapped_class == AddressClassification::Rfc6598SharedCgnat {
                    cgnat_indicators += 2;
                    reasons.push(format!("STUN mapped IP {} is in RFC 6598 CGNAT space", mapped_ip));
                }

                // If WAN is private or CGNAT, but STUN mapped IP is public -> carrier NAT or double NAT
                if let Some(ref wan) = wan_audit {
                    if (wan.is_rfc1918 || wan.is_cgnat_prefix) && mapped_class == AddressClassification::PublicRoutable {
                        cgnat_indicators += 1;
                        reasons.push(format!(
                            "Carrier NAT active: internal WAN {} mapped to public egress {}",
                            wan.ip, mapped_ip
                        ));
                    } else if wan.ip == mapped_ip.to_string() {
                        clean_indicators += 2;
                        reasons.push("Direct public WAN matches STUN public egress IP (no carrier NAT)".to_string());
                    }
                }

                stun_audit = Some(StunMappingAudit {
                    server: server_addr.to_string(),
                    query_success: true,
                    mapped_address: Some(m1.to_string()),
                    local_address,
                    port_preserving,
                    rtt_ms: attempt1.rtt_ms,
                    error: None,
                });
            }
            BindingOutcome::Unreachable => {
                reasons.push(format!("STUN server {} unreachable within timeout", server_addr));
                stun_audit = Some(StunMappingAudit {
                    server: server_addr.to_string(),
                    query_success: false,
                    mapped_address: None,
                    local_address,
                    port_preserving: None,
                    rtt_ms: None,
                    error: Some("unreachable".to_string()),
                });
            }
            BindingOutcome::Invalid(e) => {
                reasons.push(format!("STUN response invalid: {e}"));
                stun_audit = Some(StunMappingAudit {
                    server: server_addr.to_string(),
                    query_success: false,
                    mapped_address: None,
                    local_address,
                    port_preserving: None,
                    rtt_ms: None,
                    error: Some(format!("invalid STUN response: {e}")),
                });
            }
        }
    }

    let verdict = if cgnat_indicators > 0 {
        "CGNAT likely".to_string()
    } else if clean_indicators > 0 {
        "not detected".to_string()
    } else if gateway_audit.is_none() && wan_audit.is_none() && stun_audit.is_none() {
        reasons.push("no gateway, WAN IP, or STUN server provided for audit".to_string());
        "NoEvidence".to_string()
    } else if let Some(ref sa) = stun_audit {
        // A gateway address alone never shows how many NATs sit upstream, so a failed STUN
        // query leaves the question open whatever the gateway looks like.
        if sa.query_success {
            "not detected".to_string()
        } else {
            reasons.push("STUN query failed; the gateway address alone cannot show NAT depth".to_string());
            "NoEvidence".to_string()
        }
    } else {
        // Only a gateway and/or a WAN address was given and neither pointed at CGNAT. A private
        // gateway proves nothing about what lies beyond it, so this is missing evidence.
        reasons.push(
            "only an address was inspected: a private gateway cannot show NAT depth; pass --stun-server or --wan-ip to measure the public mapping"
                .to_string(),
        );
        "NoEvidence".to_string()
    };

    CgnatReport {
        status: "completed".to_string(),
        verdict,
        gateway_audit,
        wan_audit,
        stun_audit,
        reasons,
    }
}

/// Loopback Mock STUN Responder for offline unit and harness testing.
pub struct MockStunServer {
    pub addr: SocketAddr,
    shutdown: Arc<AtomicBool>,
}

impl MockStunServer {
    pub fn start(mapped_addr: SocketAddr) -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").expect("bind mock stun");
        let addr = socket.local_addr().expect("local addr");
        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_clone = shutdown.clone();

        socket.set_read_timeout(Some(Duration::from_millis(100))).ok();

        thread::spawn(move || {
            let mut buf = [0u8; 512];
            while !shutdown_clone.load(Ordering::SeqCst) {
                if let Ok((n, peer)) = socket.recv_from(&mut buf) {
                    if n >= 20 {
                        let mut txn = [0u8; 12];
                        txn.copy_from_slice(&buf[8..20]);

                        // Build STUN Binding Success (0x0101) with XOR-MAPPED-ADDRESS
                        let mut resp = Vec::new();
                        resp.extend_from_slice(&0x0101u16.to_be_bytes()); // Success
                        resp.extend_from_slice(&12u16.to_be_bytes()); // Length of attrs
                        resp.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
                        resp.extend_from_slice(&txn);

                        // Attr XOR-MAPPED-ADDRESS (0x0020)
                        resp.extend_from_slice(&0x0020u16.to_be_bytes());
                        resp.extend_from_slice(&8u16.to_be_bytes()); // attr length
                        resp.push(0x00); // reserved
                        resp.push(0x01); // IPv4
                        let xport = mapped_addr.port() ^ ((MAGIC_COOKIE >> 16) as u16);
                        resp.extend_from_slice(&xport.to_be_bytes());

                        let ip_bytes = match mapped_addr.ip() {
                            IpAddr::V4(v4) => v4.octets(),
                            _ => [127, 0, 0, 1],
                        };
                        let ip_val = u32::from_be_bytes(ip_bytes);
                        let xaddr = ip_val ^ MAGIC_COOKIE;
                        resp.extend_from_slice(&xaddr.to_be_bytes());

                        let _ = socket.send_to(&resp, peer);
                    }
                }
            }
        });

        MockStunServer { addr, shutdown }
    }
}

impl Drop for MockStunServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6598_address_classification() {
        let cgnat_ip = "100.64.0.1".parse::<IpAddr>().unwrap();
        assert_eq!(classify_ip(cgnat_ip), AddressClassification::Rfc6598SharedCgnat);

        let cgnat_ip2 = "100.127.255.254".parse::<IpAddr>().unwrap();
        assert_eq!(classify_ip(cgnat_ip2), AddressClassification::Rfc6598SharedCgnat);

        let outside_low = "100.63.255.255".parse::<IpAddr>().unwrap();
        assert_eq!(classify_ip(outside_low), AddressClassification::PublicRoutable);

        let outside_high = "100.128.0.1".parse::<IpAddr>().unwrap();
        assert_eq!(classify_ip(outside_high), AddressClassification::PublicRoutable);
    }

    #[test]
    fn rfc1918_address_classification() {
        assert_eq!(classify_ip("10.10.10.1".parse().unwrap()), AddressClassification::Rfc1918Private);
        assert_eq!(classify_ip("172.16.5.1".parse().unwrap()), AddressClassification::Rfc1918Private);
        assert_eq!(classify_ip("192.168.1.1".parse().unwrap()), AddressClassification::Rfc1918Private);
    }

    #[test]
    fn gateway_cgnat_verdict() {
        let gw = "100.64.1.1".parse::<IpAddr>().unwrap();
        let report = detect_cgnat(Some(gw), None, None, Duration::from_millis(500));
        assert_eq!(report.verdict, "CGNAT likely");
    }

    #[test]
    fn clean_public_wan_verdict() {
        let wan = "198.51.100.1".parse::<IpAddr>().unwrap();
        let report = detect_cgnat(None, Some(wan), None, Duration::from_millis(500));
        assert_eq!(report.verdict, "not detected");
    }

    #[test]
    fn private_gateway_alone_is_no_evidence_not_a_pass() {
        let gw = "10.220.251.1".parse::<IpAddr>().unwrap();
        let report = detect_cgnat(Some(gw), None, None, Duration::from_millis(500));
        assert_eq!(report.verdict, "NoEvidence");
        assert!(report.reasons.iter().any(|r| r.contains("cannot show NAT depth")), "{:?}", report.reasons);
    }

    #[test]
    fn failed_stun_with_private_gateway_is_no_evidence() {
        let gw = "192.168.1.1".parse::<IpAddr>().unwrap();
        let dead = "127.0.0.1:9".parse::<SocketAddr>().unwrap();
        let report = detect_cgnat(Some(gw), None, Some(dead), Duration::from_millis(200));
        assert_eq!(report.verdict, "NoEvidence", "{:?}", report.reasons);
    }

    #[test]
    fn no_evidence_when_no_inputs() {
        let report = detect_cgnat(None, None, None, Duration::from_millis(500));
        assert_eq!(report.verdict, "NoEvidence");
    }

    #[test]
    fn mock_stun_cgnat_detection() {
        let cgnat_mapped = "100.70.1.1:12345".parse::<SocketAddr>().unwrap();
        let mock = MockStunServer::start(cgnat_mapped);

        let report = detect_cgnat(None, None, Some(mock.addr), Duration::from_secs(1));
        assert_eq!(report.verdict, "CGNAT likely");
        assert!(report.stun_audit.as_ref().unwrap().query_success);
    }
}
