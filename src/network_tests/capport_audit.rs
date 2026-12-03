//! RFC 8910 and RFC 8908 Captive Portal Architecture Audit (`capport-audit`).
//!
//! Research context (r8 / Candidate 21 & 22):
//! Modern operating systems check captive portal status over TLS and use RFC 8910
//! network signalling (DHCPv4 Option 114, DHCPv6 Option 103, IPv6 RA Option 37)
//! combined with RFC 8908 Captive Portal JSON API (`application/captive+json`).
//! Interception-based HTTP hijacking triggers certificate warnings and silent failures.
//!
//! Acceptance criteria:
//! - Parses DHCP option 114, DHCPv6 option 103, and IPv6 RA option 37 from fixtures/pcap
//! - Fetches or ingests RFC 8908 API JSON and validates required/optional fields
//! - Reports missing signalling as a finding when DHCP/RA traffic lacks capport options
//! - Offline fixtures and malformed frame safety

use pcap_file::pcap::PcapReader;
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SignallingSource {
    Dhcpv4Option114,
    Dhcpv6Option103,
    Ipv6RaOption37,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredUri {
    pub source: SignallingSource,
    pub uri: String,
    pub packet_index: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiValidationResult {
    pub is_valid: bool,
    pub captive: Option<bool>,
    pub user_portal_url: Option<String>,
    pub venue_info_url: Option<String>,
    pub can_extend_session: Option<bool>,
    pub seconds_remaining: Option<u64>,
    pub bytes_remaining: Option<u64>,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapportReport {
    pub status: String,
    pub verdict: String, // "Pass", "MissingSignalling", "ApiInvalid", "NoEvidence"
    pub packets_inspected: usize,
    pub dhcpv4_packets: usize,
    pub dhcpv6_packets: usize,
    pub ipv6_ra_packets: usize,
    pub discovered_uris: Vec<DiscoveredUri>,
    pub api_result: Option<ApiValidationResult>,
    pub findings: Vec<String>,
}

/// Parses DHCPv4 packet payload for Option 114 (Captive-Portal).
pub fn parse_dhcpv4_option114(payload: &[u8]) -> Option<String> {
    // Fixed DHCP header is 236 bytes, magic cookie is 4 bytes: 0x63, 0x82, 0x53, 0x63
    if payload.len() < 240 {
        return None;
    }
    if &payload[236..240] != &[0x63, 0x82, 0x53, 0x63] {
        return None;
    }

    let mut i = 240;
    while i < payload.len() {
        let code = payload[i];
        if code == 0 {
            // Pad
            i += 1;
            continue;
        }
        if code == 255 {
            // End
            break;
        }
        if i + 1 >= payload.len() {
            break;
        }
        let len = payload[i + 1] as usize;
        let start = i + 2;
        let end = start + len;
        if end > payload.len() {
            break;
        }
        if code == 114 {
            let val = &payload[start..end];
            if let Ok(uri) = std::str::from_utf8(val) {
                return Some(uri.trim_matches('\0').trim().to_string());
            }
        }
        i = end;
    }
    None
}

/// Parses DHCPv6 packet payload for Option 103 (OPTION_CAPTIVE_PORTAL).
pub fn parse_dhcpv6_option103(payload: &[u8]) -> Option<String> {
    // DHCPv6 header is 4 bytes (msg_type: 1 byte, txn_id: 3 bytes)
    if payload.len() < 4 {
        return None;
    }
    let mut i = 4;
    while i + 4 <= payload.len() {
        let code = u16::from_be_bytes([payload[i], payload[i + 1]]);
        let len = u16::from_be_bytes([payload[i + 2], payload[i + 3]]) as usize;
        let start = i + 4;
        let end = start + len;
        if end > payload.len() {
            break;
        }
        if code == 103 {
            let val = &payload[start..end];
            if let Ok(uri) = std::str::from_utf8(val) {
                return Some(uri.trim_matches('\0').trim().to_string());
            }
        }
        i = end;
    }
    None
}

/// Parses IPv6 Router Advertisement (ICMPv6 type 134) payload for Option 37.
pub fn parse_ipv6_ra_option37(payload: &[u8]) -> Option<String> {
    // Fixed RA header is 16 bytes
    if payload.len() < 16 {
        return None;
    }
    if payload[0] != 134 {
        // Not a Router Advertisement
        return None;
    }
    let mut i = 16;
    while i + 2 <= payload.len() {
        let opt_type = payload[i];
        let opt_len_units = payload[i + 1] as usize;
        if opt_len_units == 0 {
            break;
        }
        let total_bytes = opt_len_units * 8;
        if i + total_bytes > payload.len() {
            break;
        }
        if opt_type == 37 {
            // Option 37: data begins at offset 2 of this option
            let data = &payload[i + 2..i + total_bytes];
            if let Ok(s) = std::str::from_utf8(data) {
                return Some(s.trim_matches('\0').trim().to_string());
            }
        }
        i += total_bytes;
    }
    None
}

/// Validates RFC 8908 Captive Portal JSON API response.
pub fn validate_rfc8908_json(json_str: &str) -> ApiValidationResult {
    let mut errors = Vec::new();

    let val: serde_json::Value = match serde_json::from_str(json_str) {
        Ok(v) => v,
        Err(e) => {
            return ApiValidationResult {
                is_valid: false,
                captive: None,
                user_portal_url: None,
                venue_info_url: None,
                can_extend_session: None,
                seconds_remaining: None,
                bytes_remaining: None,
                errors: vec![format!("JSON parse error: {e}")],
            };
        }
    };

    let obj = match val.as_object() {
        Some(o) => o,
        None => {
            return ApiValidationResult {
                is_valid: false,
                captive: None,
                user_portal_url: None,
                venue_info_url: None,
                can_extend_session: None,
                seconds_remaining: None,
                bytes_remaining: None,
                errors: vec!["RFC 8908 top-level entity must be a JSON object".to_string()],
            };
        }
    };

    // RFC 8908 Section 4.1: 'captive' is REQUIRED and MUST be boolean
    let captive = match obj.get("captive") {
        Some(c) => match c.as_bool() {
            Some(b) => Some(b),
            None => {
                errors.push("field 'captive' must be a boolean".to_string());
                None
            }
        },
        None => {
            errors.push("missing required field 'captive'".to_string());
            None
        }
    };

    let mut user_portal_url = None;
    if let Some(v) = obj.get("user-portal-url") {
        match v.as_str() {
            Some(s) => {
                if s.starts_with("https://") || s.starts_with("http://") || s.starts_with("urn:") {
                    user_portal_url = Some(s.to_string());
                } else {
                    errors.push(format!("'user-portal-url' does not have valid scheme: {s}"));
                }
            }
            None => errors.push("'user-portal-url' must be a string".to_string()),
        }
    }

    let mut venue_info_url = None;
    if let Some(v) = obj.get("venue-info-url") {
        match v.as_str() {
            Some(s) => {
                if s.starts_with("https://") || s.starts_with("http://") || s.starts_with("urn:") {
                    venue_info_url = Some(s.to_string());
                } else {
                    errors.push(format!("'venue-info-url' does not have valid scheme: {s}"));
                }
            }
            None => errors.push("'venue-info-url' must be a string".to_string()),
        }
    }

    let mut can_extend_session = None;
    if let Some(v) = obj.get("can-extend-session") {
        match v.as_bool() {
            Some(b) => can_extend_session = Some(b),
            None => errors.push("'can-extend-session' must be a boolean".to_string()),
        }
    }

    let mut seconds_remaining = None;
    if let Some(v) = obj.get("seconds-remaining") {
        match v.as_u64() {
            Some(n) => seconds_remaining = Some(n),
            None => errors.push("'seconds-remaining' must be a non-negative integer".to_string()),
        }
    }

    let mut bytes_remaining = None;
    if let Some(v) = obj.get("bytes-remaining") {
        match v.as_u64() {
            Some(n) => bytes_remaining = Some(n),
            None => errors.push("'bytes-remaining' must be a non-negative integer".to_string()),
        }
    }

    let is_valid = errors.is_empty();

    ApiValidationResult {
        is_valid,
        captive,
        user_portal_url,
        venue_info_url,
        can_extend_session,
        seconds_remaining,
        bytes_remaining,
        errors,
    }
}

pub fn audit_capport_pcap<P: AsRef<Path>>(
    pcap_path: P,
    api_json: Option<&str>,
) -> Result<CapportReport, String> {
    let file = File::open(&pcap_path).map_err(|e| format!("cannot open pcap: {e}"))?;
    let mut reader = PcapReader::new(file).map_err(|e| format!("invalid pcap format: {e}"))?;

    let mut packet_index = 0;
    let mut dhcpv4_packets = 0;
    let mut dhcpv6_packets = 0;
    let mut ipv6_ra_packets = 0;
    let mut discovered_uris = Vec::new();

    while let Some(pkt) = reader.next_packet() {
        let pkt = match pkt {
            Ok(p) => p,
            Err(_) => break, // Truncated or malformed packet handled safely
        };
        packet_index += 1;
        let data = pkt.data.as_ref();

        // Need at least Ethernet header (14 bytes)
        if data.len() < 14 {
            continue;
        }

        let ether_type = u16::from_be_bytes([data[12], data[13]]);

        if ether_type == 0x0800 && data.len() >= 34 {
            // IPv4: header is at least 20 bytes
            let ihl = (data[14] & 0x0f) as usize * 4;
            let proto = data[23];
            if proto == 17 && data.len() >= 14 + ihl + 8 {
                // UDP
                let udp_offset = 14 + ihl;
                let src_port = u16::from_be_bytes([data[udp_offset], data[udp_offset + 1]]);
                let dst_port = u16::from_be_bytes([data[udp_offset + 2], data[udp_offset + 3]]);
                if src_port == 67 || dst_port == 67 || src_port == 68 || dst_port == 68 {
                    dhcpv4_packets += 1;
                    let payload = &data[udp_offset + 8..];
                    if let Some(uri) = parse_dhcpv4_option114(payload) {
                        discovered_uris.push(DiscoveredUri {
                            source: SignallingSource::Dhcpv4Option114,
                            uri,
                            packet_index,
                        });
                    }
                }
            }
        } else if ether_type == 0x86dd && data.len() >= 54 {
            // IPv6
            let next_hdr = data[20];
            let payload_offset = 14 + 40;

            if next_hdr == 17 && data.len() >= payload_offset + 8 {
                // UDP
                let src_port = u16::from_be_bytes([data[payload_offset], data[payload_offset + 1]]);
                let dst_port = u16::from_be_bytes([data[payload_offset + 2], data[payload_offset + 3]]);
                if src_port == 546 || dst_port == 546 || src_port == 547 || dst_port == 547 {
                    dhcpv6_packets += 1;
                    let payload = &data[payload_offset + 8..];
                    if let Some(uri) = parse_dhcpv6_option103(payload) {
                        discovered_uris.push(DiscoveredUri {
                            source: SignallingSource::Dhcpv6Option103,
                            uri,
                            packet_index,
                        });
                    }
                }
            } else if next_hdr == 58 && data.len() >= payload_offset + 4 {
                // ICMPv6
                let icmp_type = data[payload_offset];
                if icmp_type == 134 {
                    ipv6_ra_packets += 1;
                    let payload = &data[payload_offset..];
                    if let Some(uri) = parse_ipv6_ra_option37(payload) {
                        discovered_uris.push(DiscoveredUri {
                            source: SignallingSource::Ipv6RaOption37,
                            uri,
                            packet_index,
                        });
                    }
                }
            }
        }
    }

    let api_result = api_json.map(validate_rfc8908_json);

    let mut findings = Vec::new();
    let total_signalling_frames = dhcpv4_packets + dhcpv6_packets + ipv6_ra_packets;

    if total_signalling_frames > 0 && discovered_uris.is_empty() {
        findings.push(format!(
            "MissingCaptivePortalSignalling: observed {} onboarding frames (DHCPv4={}, DHCPv6={}, RA={}) without Option 114/103/37",
            total_signalling_frames, dhcpv4_packets, dhcpv6_packets, ipv6_ra_packets
        ));
    } else {
        for u in &discovered_uris {
            findings.push(format!("Discovered captive portal URI via {:?}: {}", u.source, u.uri));
        }
    }

    if let Some(ref api) = api_result {
        if !api.is_valid {
            for err in &api.errors {
                findings.push(format!("RFC 8908 API violation: {err}"));
            }
        } else {
            findings.push(format!(
                "RFC 8908 API valid (captive={:?}, extend={:?}, seconds_left={:?})",
                api.captive, api.can_extend_session, api.seconds_remaining
            ));
        }
    }

    let verdict = if let Some(ref api) = api_result {
        if !api.is_valid {
            "ApiInvalid".to_string()
        } else if total_signalling_frames > 0 && discovered_uris.is_empty() {
            "MissingSignalling".to_string()
        } else {
            "Pass".to_string()
        }
    } else if total_signalling_frames > 0 && discovered_uris.is_empty() {
        "MissingSignalling".to_string()
    } else if !discovered_uris.is_empty() {
        "Pass".to_string()
    } else {
        "NoEvidence".to_string()
    };

    Ok(CapportReport {
        status: "completed".to_string(),
        verdict,
        packets_inspected: packet_index,
        dhcpv4_packets,
        dhcpv6_packets,
        ipv6_ra_packets,
        discovered_uris,
        api_result,
        findings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_valid_rfc8908_api() {
        let json = r#"{
            "captive": true,
            "user-portal-url": "https://portal.venue.com/login",
            "venue-info-url": "https://portal.venue.com/info",
            "can-extend-session": true,
            "seconds-remaining": 3600
        }"#;
        let res = validate_rfc8908_json(json);
        assert!(res.is_valid);
        assert_eq!(res.captive, Some(true));
        assert_eq!(res.user_portal_url.as_deref(), Some("https://portal.venue.com/login"));
        assert_eq!(res.seconds_remaining, Some(3600));
        assert!(res.errors.is_empty());
    }

    #[test]
    fn validate_invalid_rfc8908_api_missing_captive() {
        let json = r#"{
            "user-portal-url": "https://portal.venue.com/login"
        }"#;
        let res = validate_rfc8908_json(json);
        assert!(!res.is_valid);
        assert!(res.errors.iter().any(|e| e.contains("missing required field 'captive'")));
    }

    #[test]
    fn validate_invalid_rfc8908_api_captive_not_bool() {
        let json = r#"{
            "captive": "yes"
        }"#;
        let res = validate_rfc8908_json(json);
        assert!(!res.is_valid);
        assert!(res.errors.iter().any(|e| e.contains("must be a boolean")));
    }

    #[test]
    fn parse_dhcpv4_option114_slice() {
        let mut dhcp = vec![0u8; 240];
        // Cookie
        dhcp[236..240].copy_from_slice(&[0x63, 0x82, 0x53, 0x63]);
        // Option 114
        let uri = b"https://capport.venue.com/api";
        dhcp.push(114);
        dhcp.push(uri.len() as u8);
        dhcp.extend_from_slice(uri);
        dhcp.push(255); // End

        let parsed = parse_dhcpv4_option114(&dhcp);
        assert_eq!(parsed.as_deref(), Some("https://capport.venue.com/api"));
    }

    #[test]
    fn parse_dhcpv6_option103_slice() {
        let mut dhcp6 = vec![0x01, 0x00, 0x00, 0x01]; // msg type 1, txn id
        let uri = b"https://v6portal.venue.com/api";
        dhcp6.extend_from_slice(&103u16.to_be_bytes());
        dhcp6.extend_from_slice(&(uri.len() as u16).to_be_bytes());
        dhcp6.extend_from_slice(uri);

        let parsed = parse_dhcpv6_option103(&dhcp6);
        assert_eq!(parsed.as_deref(), Some("https://v6portal.venue.com/api"));
    }

    #[test]
    fn parse_ipv6_ra_option37_slice() {
        let mut ra = vec![0u8; 16];
        ra[0] = 134; // RA
        let uri = b"urn:ietf:params:capport:unrestricted";
        let opt_len = 1 + 1 + uri.len();
        let units = (opt_len + 7) / 8;
        ra.push(37);
        ra.push(units as u8);
        ra.extend_from_slice(uri);
        while ra.len() % 8 != 0 {
            ra.push(0);
        }

        let parsed = parse_ipv6_ra_option37(&ra);
        assert_eq!(parsed.as_deref(), Some("urn:ietf:params:capport:unrestricted"));
    }

    fn write_test_pcap(path: &str, frames: &[Vec<u8>]) {
        use pcap_file::pcap::{PcapHeader, PcapPacket, PcapWriter};
        use pcap_file::DataLink;
        use std::time::Duration;

        let path = Path::new(path);
        if let Some(p) = path.parent() {
            let _ = std::fs::create_dir_all(p);
        }
        let file = File::create(path).unwrap();
        let header = PcapHeader {
            datalink: DataLink::ETHERNET,
            snaplen: 65535,
            ..Default::default()
        };
        let mut writer = PcapWriter::with_header(file, header).unwrap();
        for (i, data) in frames.iter().enumerate() {
            let packet = PcapPacket::new(Duration::from_millis(i as u64 * 100), data.len() as u32, data);
            writer.write_packet(&packet).unwrap();
        }
    }

    fn wrap_ipv4_udp(src_ip: [u8; 4], dst_ip: [u8; 4], src_port: u16, dst_port: u16, payload: &[u8]) -> Vec<u8> {
        let mut frame = Vec::new();
        // Ethernet: locally administered MACs
        frame.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x01, 0x02]);
        frame.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x01, 0x01]);
        frame.extend_from_slice(&0x0800u16.to_be_bytes()); // IPv4

        let total_ip_len = 20 + 8 + payload.len() as u16;
        frame.push(0x45);
        frame.push(0x00);
        frame.extend_from_slice(&total_ip_len.to_be_bytes());
        frame.extend_from_slice(&0x1234u16.to_be_bytes());
        frame.extend_from_slice(&0x4000u16.to_be_bytes());
        frame.push(64);
        frame.push(17); // UDP
        frame.extend_from_slice(&[0, 0]); // Checksum 0
        frame.extend_from_slice(&src_ip);
        frame.extend_from_slice(&dst_ip);

        // UDP
        let udp_len = 8 + payload.len() as u16;
        frame.extend_from_slice(&src_port.to_be_bytes());
        frame.extend_from_slice(&dst_port.to_be_bytes());
        frame.extend_from_slice(&udp_len.to_be_bytes());
        frame.extend_from_slice(&[0, 0]);
        frame.extend_from_slice(payload);
        frame
    }

    fn wrap_ipv6_udp(src_port: u16, dst_port: u16, payload: &[u8]) -> Vec<u8> {
        let mut frame = Vec::new();
        frame.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x01, 0x02]);
        frame.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x01, 0x01]);
        frame.extend_from_slice(&0x86ddu16.to_be_bytes()); // IPv6

        let total_len = 8 + payload.len() as u16;
        frame.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]); // Version 6
        frame.extend_from_slice(&total_len.to_be_bytes());
        frame.push(17); // Next hdr UDP
        frame.push(64); // Hop limit
        frame.extend_from_slice(&[0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        frame.extend_from_slice(&[0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);

        // UDP
        frame.extend_from_slice(&src_port.to_be_bytes());
        frame.extend_from_slice(&dst_port.to_be_bytes());
        frame.extend_from_slice(&total_len.to_be_bytes());
        frame.extend_from_slice(&[0, 0]);
        frame.extend_from_slice(payload);
        frame
    }

    fn wrap_ipv6_icmp(payload: &[u8]) -> Vec<u8> {
        let mut frame = Vec::new();
        frame.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x01, 0x02]);
        frame.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x01, 0x01]);
        frame.extend_from_slice(&0x86ddu16.to_be_bytes()); // IPv6

        let total_len = payload.len() as u16;
        frame.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
        frame.extend_from_slice(&total_len.to_be_bytes());
        frame.push(58); // ICMPv6
        frame.push(255);
        frame.extend_from_slice(&[0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        frame.extend_from_slice(&[0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);

        frame.extend_from_slice(payload);
        frame
    }

    #[test]
    fn generate_and_test_capport_fixtures() {
        let _ = std::fs::create_dir_all("harness/fixtures/edge-venue");

        // 1. capport_clean.pcap
        let mut dhcp4 = vec![0u8; 240];
        dhcp4[236..240].copy_from_slice(&[0x63, 0x82, 0x53, 0x63]);
        let uri4 = b"https://capport.venue.example/api";
        dhcp4.push(114);
        dhcp4.push(uri4.len() as u8);
        dhcp4.extend_from_slice(uri4);
        dhcp4.push(255);
        let f1 = wrap_ipv4_udp([192, 168, 1, 1], [192, 168, 1, 100], 67, 68, &dhcp4);

        let mut dhcp6 = vec![0x01, 0x00, 0x00, 0x01];
        let uri6 = b"https://capport-v6.venue.example/api";
        dhcp6.extend_from_slice(&103u16.to_be_bytes());
        dhcp6.extend_from_slice(&(uri6.len() as u16).to_be_bytes());
        dhcp6.extend_from_slice(uri6);
        let f2 = wrap_ipv6_udp(547, 546, &dhcp6);

        let mut ra = vec![0u8; 16];
        ra[0] = 134; // RA
        let urira = b"urn:ietf:params:capport:unrestricted";
        let opt_len = 2 + urira.len();
        let units = (opt_len + 7) / 8;
        ra.push(37);
        ra.push(units as u8);
        ra.extend_from_slice(urira);
        while ra.len() % 8 != 0 {
            ra.push(0);
        }
        let f3 = wrap_ipv6_icmp(&ra);

        write_test_pcap("harness/fixtures/edge-venue/capport_clean.pcap", &[f1, f2, f3]);
        let rep_clean = audit_capport_pcap("harness/fixtures/edge-venue/capport_clean.pcap", None).expect("audit clean");
        assert_eq!(rep_clean.verdict, "Pass");
        assert_eq!(rep_clean.discovered_uris.len(), 3);

        // 2. capport_missing_signalling.pcap
        let mut dhcp_nosig = vec![0u8; 240];
        dhcp_nosig[236..240].copy_from_slice(&[0x63, 0x82, 0x53, 0x63]);
        dhcp_nosig.push(53); // Option 53: DHCP Message Type (Ack)
        dhcp_nosig.push(1);
        dhcp_nosig.push(5);
        dhcp_nosig.push(255);
        let f_nosig = wrap_ipv4_udp([192, 168, 1, 1], [192, 168, 1, 100], 67, 68, &dhcp_nosig);

        write_test_pcap("harness/fixtures/edge-venue/capport_missing_signalling.pcap", &[f_nosig]);
        let rep_nosig = audit_capport_pcap("harness/fixtures/edge-venue/capport_missing_signalling.pcap", None).expect("audit nosig");
        assert_eq!(rep_nosig.verdict, "MissingSignalling");
        assert!(rep_nosig.findings[0].contains("MissingCaptivePortalSignalling"));

        // 3. capport_truncated.pcap
        let truncated = vec![0x02, 0x00, 0x00, 0x00, 0x01, 0x02, 0x02, 0x00, 0x00, 0x00, 0x01, 0x01, 0x08, 0x00, 0x45, 0x00, 0x00, 0x20];
        write_test_pcap("harness/fixtures/edge-venue/capport_truncated.pcap", &[truncated]);
        let rep_trunc = audit_capport_pcap("harness/fixtures/edge-venue/capport_truncated.pcap", None).expect("audit trunc");
        assert_eq!(rep_trunc.verdict, "NoEvidence");

        // 4. JSON fixtures
        let valid_json = r#"{
  "captive": true,
  "user-portal-url": "https://portal.venue.example/login",
  "venue-info-url": "https://portal.venue.example/info",
  "can-extend-session": true,
  "seconds-remaining": 3600
}"#;
        std::fs::write("harness/fixtures/edge-venue/capport_api_valid.json", valid_json).unwrap();

        let invalid_json = r#"{
  "user-portal-url": "https://portal.venue.example/login"
}"#;
        std::fs::write("harness/fixtures/edge-venue/capport_api_invalid.json", invalid_json).unwrap();
    }

}
