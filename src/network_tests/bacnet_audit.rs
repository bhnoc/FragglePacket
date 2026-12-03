//! BACnet/IP Who-Is and I-Am Discovery Audit (`bacnet-audit`).
//!
//! Research context (r8 / Candidate 13 / Subsystem 4):
//! Facility HVAC, power meters, and lighting systems communicate over BACnet/IP
//! on UDP port 47808 (0xBAC0). BACnet relies on global IP broadcast for device
//! discovery (Who-Is / I-Am). Building Management Systems (BMS) must be isolated
//! from attendee Wi-Fi and POS networks.
//!
//! Acceptance criteria:
//! - BACnet/IP Who-Is on UDP 47808 broadcast ONLY with --authorize-broadcast
//! - Refuses by default with valid JSON (verdict NoEvidence)
//! - --pcap parse mode for offline I-Am replies without authorization
//! - Decodes device instance, vendor ID, max APDU length, and segmentation support
//! - Handles malformed or truncated frames without panic

use pcap_file::pcap::PcapReader;
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::net::{SocketAddr, UdpSocket};
use std::path::Path;
use std::time::Duration;

pub use crate::network_tests::nat_capacity::require_authorization_for;

pub const BACNET_PORT: u16 = 47808;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BacnetDevice {
    pub device_instance: u32,
    pub vendor_id: u16,
    pub max_apdu_length: u16,
    pub segmentation_supported: u8,
    pub source_ip: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BacnetReport {
    pub status: String,
    pub verdict: String, // "Pass", "DevicesDiscovered", "NoDevicesFound", "NoEvidence"
    pub broadcast_authorized: bool,
    pub devices: Vec<BacnetDevice>,
    pub packets_inspected: usize,
    pub findings: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

pub fn refusal_report(reason: &str) -> BacnetReport {
    BacnetReport {
        status: "refusal".to_string(),
        verdict: "NoEvidence".to_string(),
        broadcast_authorized: false,
        devices: Vec::new(),
        packets_inspected: 0,
        findings: Vec::new(),
        reason: Some(reason.to_string()),
    }
}

/// Builds a BACnet/IP Who-Is broadcast packet.
pub fn build_who_is_broadcast() -> Vec<u8> {
    let mut pkt = Vec::with_capacity(12);
    // BVLC Header
    pkt.push(0x81); // BACnet/IP
    pkt.push(0x0A); // Original-Broadcast-NPDU
    pkt.extend_from_slice(&12u16.to_be_bytes()); // Length = 12

    // NPDU
    pkt.push(0x01); // Version 1
    pkt.push(0x20); // Control: DNET present, normal priority
    pkt.extend_from_slice(&0xFFFFu16.to_be_bytes()); // DNET 0xFFFF (broadcast)
    pkt.push(0x00); // DLEN 0 (broadcast)
    pkt.push(0xFF); // Hop count 255

    // APDU
    pkt.push(0x10); // Unconfirmed-Request-PDU
    pkt.push(0x08); // Service Choice: Who-Is

    pkt
}

/// Parses an I-Am message payload from BVLC/NPDU/APDU data.
pub fn parse_bacnet_i_am(data: &[u8]) -> Option<BacnetDevice> {
    // Minimum BVLC header (4) + NPDU (2) + APDU (min ~12)
    if data.len() < 18 {
        return None;
    }
    if data[0] != 0x81 {
        return None; // Not BACnet/IP
    }
    let bvlc_len = u16::from_be_bytes([data[2], data[3]]) as usize;
    if data.len() < bvlc_len || bvlc_len < 6 {
        return None;
    }

    let mut offset = 4;
    if offset >= data.len() {
        return None;
    }

    // NPDU Version
    if data[offset] != 0x01 {
        return None;
    }
    let npdu_control = data[offset + 1];
    offset += 2;

    // Check DNET
    if (npdu_control & 0x20) != 0 {
        if offset + 2 > data.len() {
            return None;
        }
        offset += 2; // DNET
        if offset >= data.len() {
            return None;
        }
        let dlen = data[offset] as usize;
        offset += 1 + dlen;
    }

    // Check SNET
    if (npdu_control & 0x08) != 0 {
        if offset + 2 > data.len() {
            return None;
        }
        offset += 2; // SNET
        if offset >= data.len() {
            return None;
        }
        let slen = data[offset] as usize;
        offset += 1 + slen;
    }

    // Hop count if DNET was present
    if (npdu_control & 0x20) != 0 {
        offset += 1;
    }

    // APDU starts here
    if offset + 2 > data.len() {
        return None;
    }

    let pdu_type = data[offset] >> 4;
    let service_choice = data[offset + 1];
    offset += 2;

    if pdu_type != 0x1 || service_choice != 0x00 {
        // Not Unconfirmed-Request I-Am
        return None;
    }

    // Decode Application Tags
    // Tag 1: Device Identifier (Tag 12 = 0xC4, 4 bytes)
    if offset + 5 > data.len() || data[offset] != 0xC4 {
        return None;
    }
    let id_bytes = &data[offset + 1..offset + 5];
    let obj_type = ((id_bytes[0] as u16) << 2) | ((id_bytes[1] as u16) >> 6);
    if obj_type != 8 {
        // Object Type 8 = Device
        return None;
    }
    let instance = (((id_bytes[1] & 0x3F) as u32) << 16)
        | ((id_bytes[2] as u32) << 8)
        | (id_bytes[3] as u32);
    offset += 5;

    // Tag 2: Max APDU Length (Tag 2 = Unsigned Int, 0x21 or 0x22)
    if offset >= data.len() {
        return None;
    }
    let max_apdu_tag = data[offset];
    let max_apdu_len = match max_apdu_tag {
        0x21 if offset + 2 <= data.len() => {
            let val = data[offset + 1] as u16;
            offset += 2;
            val
        }
        0x22 if offset + 3 <= data.len() => {
            let val = u16::from_be_bytes([data[offset + 1], data[offset + 2]]);
            offset += 3;
            val
        }
        _ => return None,
    };

    // Tag 3: Segmentation Supported (Tag 9 = Enumerated, 0x91, 1 byte)
    if offset + 2 > data.len() || data[offset] != 0x91 {
        return None;
    }
    let seg_supported = data[offset + 1];
    offset += 2;

    // Tag 4: Vendor ID (Tag 2 = Unsigned Int, 0x21 or 0x22)
    if offset >= data.len() {
        return None;
    }
    let vendor_tag = data[offset];
    let vendor_id = match vendor_tag {
        0x21 if offset + 2 <= data.len() => data[offset + 1] as u16,
        0x22 if offset + 3 <= data.len() => {
            u16::from_be_bytes([data[offset + 1], data[offset + 2]])
        }
        _ => return None,
    };

    Some(BacnetDevice {
        device_instance: instance,
        vendor_id,
        max_apdu_length: max_apdu_len,
        segmentation_supported: seg_supported,
        source_ip: None,
    })
}

pub fn parse_bacnet_pcap<P: AsRef<Path>>(pcap_path: P) -> Result<BacnetReport, String> {
    let file = File::open(&pcap_path).map_err(|e| format!("cannot open pcap: {e}"))?;
    let mut reader = PcapReader::new(file).map_err(|e| format!("invalid pcap format: {e}"))?;

    let mut packet_index = 0;
    let mut devices = Vec::new();

    while let Some(pkt) = reader.next_packet() {
        let pkt = match pkt {
            Ok(p) => p,
            Err(_) => break, // Graceful on truncation
        };
        packet_index += 1;
        let data = pkt.data.as_ref();

        if data.len() < 14 {
            continue;
        }
        let ether_type = u16::from_be_bytes([data[12], data[13]]);

        if ether_type == 0x0800 && data.len() >= 34 {
            let ihl = (data[14] & 0x0f) as usize * 4;
            let proto = data[23];
            if proto == 17 && data.len() >= 14 + ihl + 8 {
                let udp_offset = 14 + ihl;
                let src_port = u16::from_be_bytes([data[udp_offset], data[udp_offset + 1]]);
                let dst_port = u16::from_be_bytes([data[udp_offset + 2], data[udp_offset + 3]]);

                if src_port == BACNET_PORT || dst_port == BACNET_PORT {
                    let src_ip = format!("{}.{}.{}.{}", data[26], data[27], data[28], data[29]);
                    let payload = &data[udp_offset + 8..];
                    if let Some(mut dev) = parse_bacnet_i_am(payload) {
                        dev.source_ip = Some(src_ip);
                        if !devices.iter().any(|d: &BacnetDevice| d.device_instance == dev.device_instance) {
                            devices.push(dev);
                        }
                    }
                }
            }
        }
    }

    let mut findings = Vec::new();
    let verdict = if !devices.is_empty() {
        for d in &devices {
            findings.push(format!(
                "Discovered BACnet device: instance={}, vendor_id={}, max_apdu={}, ip={:?}",
                d.device_instance, d.vendor_id, d.max_apdu_length, d.source_ip
            ));
        }
        "DevicesDiscovered".to_string()
    } else {
        findings.push("No BACnet I-Am responses discovered in capture".to_string());
        "NoDevicesFound".to_string()
    };

    Ok(BacnetReport {
        status: "completed".to_string(),
        verdict,
        broadcast_authorized: false,
        devices,
        packets_inspected: packet_index,
        findings,
        reason: None,
    })
}

pub fn run_live_who_is(
    broadcast_addr: &str,
    timeout: Duration,
    auth_statement: Option<&str>,
) -> BacnetReport {
    let auth = match require_authorization_for(
        auth_statement,
        "transmit BACnet/IP broadcast on UDP 47808",
    ) {
        Ok(s) => s,
        Err(err) => return refusal_report(&err),
    };

    let socket = match UdpSocket::bind("0.0.0.0:0") {
        Ok(s) => s,
        Err(e) => {
            return BacnetReport {
                status: "completed".to_string(),
                verdict: "NoEvidence".to_string(),
                broadcast_authorized: true,
                devices: Vec::new(),
                packets_inspected: 0,
                findings: vec![format!("failed to bind UDP socket: {e}")],
                reason: Some(format!("socket bind failure: {e}")),
            };
        }
    };

    socket.set_broadcast(true).ok();
    socket.set_read_timeout(Some(timeout)).ok();

    let target: SocketAddr = match format!("{}:{}", broadcast_addr, BACNET_PORT).parse() {
        Ok(a) => a,
        Err(e) => {
            return BacnetReport {
                status: "completed".to_string(),
                verdict: "NoEvidence".to_string(),
                broadcast_authorized: true,
                devices: Vec::new(),
                packets_inspected: 0,
                findings: vec![format!("invalid broadcast address {broadcast_addr}: {e}")],
                reason: Some(format!("invalid broadcast address: {e}")),
            };
        }
    };

    let who_is_pkt = build_who_is_broadcast();
    if let Err(e) = socket.send_to(&who_is_pkt, target) {
        return BacnetReport {
            status: "completed".to_string(),
            verdict: "NoEvidence".to_string(),
            broadcast_authorized: true,
            devices: Vec::new(),
            packets_inspected: 0,
            findings: vec![format!("failed to transmit Who-Is broadcast: {e}")],
            reason: Some(format!("send error: {e}")),
        };
    }

    let mut devices = Vec::new();
    let mut buf = [0u8; 1024];
    let start = std::time::Instant::now();

    while start.elapsed() < timeout {
        match socket.recv_from(&mut buf) {
            Ok((n, peer)) => {
                if let Some(mut dev) = parse_bacnet_i_am(&buf[..n]) {
                    dev.source_ip = Some(peer.ip().to_string());
                    if !devices.iter().any(|d: &BacnetDevice| d.device_instance == dev.device_instance) {
                        devices.push(dev);
                    }
                }
            }
            Err(_) => break, // Read timeout
        }
    }

    let verdict = if !devices.is_empty() {
        "DevicesDiscovered".to_string()
    } else {
        "NoDevicesFound".to_string()
    };

    BacnetReport {
        status: "completed".to_string(),
        verdict,
        broadcast_authorized: true,
        devices,
        packets_inspected: 1,
        findings: vec![format!("Authorized broadcast by: {auth}")],
        reason: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refusal_when_unauthorized() {
        let rep = run_live_who_is("255.255.255.255", Duration::from_millis(100), None);
        assert_eq!(rep.status, "refusal");
        assert_eq!(rep.verdict, "NoEvidence");
        assert!(rep.reason.unwrap().contains("requires --authorized"));
    }

    #[test]
    fn parse_valid_i_am_packet() {
        // Construct valid I-Am packet
        let mut pkt = Vec::new();
        // BVLC (4 bytes)
        pkt.push(0x81);
        pkt.push(0x0B); // Unicast
        let total_len = 4 + 2 + 2 + 5 + 3 + 2 + 3;
        pkt.extend_from_slice(&(total_len as u16).to_be_bytes());

        // NPDU (2 bytes)
        pkt.push(0x01); // Version
        pkt.push(0x00); // Control: no DNET/SNET

        // APDU
        pkt.push(0x10); // Unconfirmed Request
        pkt.push(0x00); // I-Am

        // Tag 12: Device Obj ID (Device 1234)
        pkt.push(0xC4);
        let inst = 1234u32;
        let b0 = (8u16 >> 2) as u8; // Object type Device = 8 -> top 8 bits
        let b1 = (((8u16 & 0x03) << 6) | ((inst >> 16) & 0x3F) as u16) as u8;
        let b2 = ((inst >> 8) & 0xFF) as u8;
        let b3 = (inst & 0xFF) as u8;
        pkt.extend_from_slice(&[b0, b1, b2, b3]);

        // Tag 2: Max APDU (1024)
        pkt.push(0x22);
        pkt.extend_from_slice(&1024u16.to_be_bytes());

        // Tag 9: Segmentation (0 = both)
        pkt.push(0x91);
        pkt.push(0x00);

        // Tag 2: Vendor ID (555)
        pkt.push(0x22);
        pkt.extend_from_slice(&555u16.to_be_bytes());

        let dev = parse_bacnet_i_am(&pkt).expect("parse I-Am");
        assert_eq!(dev.device_instance, 1234);
        assert_eq!(dev.max_apdu_length, 1024);
        assert_eq!(dev.segmentation_supported, 0);
        assert_eq!(dev.vendor_id, 555);
    }

    #[test]
    fn truncated_i_am_returns_none() {
        let truncated = vec![0x81, 0x0B, 0x00, 0x20, 0x01, 0x00, 0x10];
        assert_eq!(parse_bacnet_i_am(&truncated), None);
    }

    fn write_test_pcap(path: &str, frames: &[Vec<u8>]) {
        use pcap_file::pcap::{PcapHeader, PcapPacket, PcapWriter};
        use pcap_file::DataLink;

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
        frame.extend_from_slice(&[0, 0]);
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

    #[test]
    fn generate_and_test_bacnet_fixtures() {
        let _ = std::fs::create_dir_all("harness/fixtures/edge-venue");

        // 1. Valid I-Am packet in clean pcap
        let mut pkt = Vec::new();
        pkt.push(0x81);
        pkt.push(0x0B);
        let total_len = 4 + 2 + 2 + 5 + 3 + 2 + 3;
        pkt.extend_from_slice(&(total_len as u16).to_be_bytes());
        pkt.push(0x01);
        pkt.push(0x00);
        pkt.push(0x10);
        pkt.push(0x00);

        pkt.push(0xC4);
        let inst = 2001u32;
        let b0 = (8u16 >> 2) as u8;
        let b1 = (((8u16 & 0x03) << 6) | ((inst >> 16) & 0x3F) as u16) as u8;
        let b2 = ((inst >> 8) & 0xFF) as u8;
        let b3 = (inst & 0xFF) as u8;
        pkt.extend_from_slice(&[b0, b1, b2, b3]);

        pkt.push(0x22);
        pkt.extend_from_slice(&1476u16.to_be_bytes());

        pkt.push(0x91);
        pkt.push(0x00);

        pkt.push(0x22);
        pkt.extend_from_slice(&42u16.to_be_bytes());

        let f_clean = wrap_ipv4_udp([192, 168, 10, 50], [192, 168, 10, 255], BACNET_PORT, BACNET_PORT, &pkt);
        write_test_pcap("harness/fixtures/edge-venue/bacnet_clean.pcap", &[f_clean]);

        let rep_clean = parse_bacnet_pcap("harness/fixtures/edge-venue/bacnet_clean.pcap").expect("parse bacnet clean");
        assert_eq!(rep_clean.verdict, "DevicesDiscovered");
        assert_eq!(rep_clean.devices.len(), 1);
        assert_eq!(rep_clean.devices[0].device_instance, 2001);
        assert_eq!(rep_clean.devices[0].vendor_id, 42);

        // 2. Truncated pcap
        let f_trunc = vec![0x02, 0x00, 0x00, 0x00, 0x01, 0x02, 0x02, 0x00, 0x00, 0x00, 0x01, 0x01, 0x08, 0x00, 0x45, 0x00];
        write_test_pcap("harness/fixtures/edge-venue/bacnet_truncated.pcap", &[f_trunc]);
        let rep_trunc = parse_bacnet_pcap("harness/fixtures/edge-venue/bacnet_truncated.pcap").expect("parse bacnet trunc");
        assert_eq!(rep_trunc.verdict, "NoDevicesFound");
    }
}
