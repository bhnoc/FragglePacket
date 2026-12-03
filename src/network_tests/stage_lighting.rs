//! ANSI E1.31 sACN and Art-Net 4 stage lighting analysis (`stage-lighting`).
//!
//! Passive lighting control stream decoder:
//! - Decodes sACN E1.31 (UDP port 5568) Root/Framing/DMP layers.
//! - Decodes Art-Net (UDP port 6454) OpDmx and control packets.
//! - Tracks universes, sources, priorities, packet rates, and sequence gaps.
//! - Detects multi-source contention (conflicting sources fighting for fixture control).
//! - Withholds rate and loss conclusions when the capture window is too short (<1.0s or <5 packets).

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{BufReader, Read};
use std::path::Path;
use std::time::Duration;

pub const SACN_PORT: u16 = 5568;
pub const ARTNET_PORT: u16 = 6454;
pub const SACN_PID: &[u8; 12] = b"ASC-E1.17\0\0\0";
pub const ARTNET_ID: &[u8; 8] = b"Art-Net\0";
pub const ARTNET_OP_DMX: u16 = 0x5000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LightingProtocolKind {
    Sacn,
    ArtNet,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecodedLightingPacket {
    pub protocol: LightingProtocolKind,
    pub universe: u16,
    pub source_id: String,
    pub source_name: Option<String>,
    pub priority: Option<u8>,
    pub sequence: Option<u8>,
    pub timestamp_secs: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LightingSource {
    pub source_id: String,
    pub source_name: Option<String>,
    pub priority: Option<u8>,
    pub protocol: String,
    pub packet_count: u64,
    pub packet_rate_pps: Option<f64>,
    pub sequence_gaps: u64,
    pub last_sequence: Option<u8>,
    pub first_seen_secs: f64,
    pub last_seen_secs: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UniverseContention {
    pub has_contention: bool,
    pub distinct_sources_count: usize,
    pub contention_type: String,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UniverseReport {
    pub universe: u16,
    pub protocol: String,
    pub packet_count: u64,
    pub packet_rate_pps: Option<f64>,
    pub sources: Vec<LightingSource>,
    pub contention: UniverseContention,
    pub total_sequence_gaps: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LightingVerdict {
    pub verdict_type: String,
    pub severity: String,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LightingReport {
    pub packets_total: u64,
    pub lighting_packets: u64,
    pub sacn_packets: u64,
    pub artnet_packets: u64,
    pub duration_secs: f64,
    pub universes_observed: Vec<u16>,
    pub universes: Vec<UniverseReport>,
    pub verdicts: Vec<LightingVerdict>,
    pub status: String,
    pub notes: Vec<String>,
}

fn format_uuid(b: &[u8]) -> String {
    if b.len() < 16 {
        return "invalid-cid".to_string();
    }
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    )
}

/// Decode an ANSI E1.31 sACN UDP payload.
pub fn decode_sacn_payload(data: &[u8], timestamp_secs: f64) -> Option<DecodedLightingPacket> {
    // Need at least root layer (38) + framing header through universe (115) = 115 bytes
    if data.len() < 115 {
        return None;
    }

    // Preamble size must be 16 (0x0010), postamble 0 (0x0000)
    let preamble_size = u16::from_be_bytes([data[0], data[1]]);
    if preamble_size != 0x0010 {
        return None;
    }
    // ACN PID
    if &data[4..16] != SACN_PID {
        return None;
    }

    // Vector at offset 18: 0x00000004 is data packet
    let root_vector = u32::from_be_bytes([data[18], data[19], data[20], data[21]]);
    if root_vector != 0x00000004 && root_vector != 0x00000008 {
        return None;
    }

    let cid = format_uuid(&data[22..38]);

    // Framing layer begins at 38
    let framing_vector = u32::from_be_bytes([data[40], data[41], data[42], data[43]]);
    if framing_vector != 0x00000002 {
        return None;
    }

    // Source name: 64 bytes null-padded (bytes 44..108)
    let raw_name = &data[44..108];
    let end = raw_name.iter().position(|&c| c == 0).unwrap_or(raw_name.len());
    let source_name = String::from_utf8_lossy(&raw_name[..end]).trim().to_string();

    let priority = data[108];
    let sequence = data[111];
    let universe = u16::from_be_bytes([data[113], data[114]]);

    Some(DecodedLightingPacket {
        protocol: LightingProtocolKind::Sacn,
        universe,
        source_id: cid,
        source_name: if source_name.is_empty() { None } else { Some(source_name) },
        priority: Some(priority),
        sequence: Some(sequence),
        timestamp_secs,
    })
}

/// Decode an Art-Net 4 UDP payload.
pub fn decode_artnet_payload(
    data: &[u8],
    src_ip_port: Option<&str>,
    timestamp_secs: f64,
) -> Option<DecodedLightingPacket> {
    // Need at least 18 bytes for OpDmx header
    if data.len() < 18 {
        return None;
    }

    if &data[0..8] != ARTNET_ID {
        return None;
    }

    // OpCode is little-endian at bytes 8..10
    let opcode = u16::from_le_bytes([data[8], data[9]]);
    if opcode != ARTNET_OP_DMX {
        // Only OpDmx carries universe data
        return None;
    }

    let sequence = data[12];
    // Art-Net 15-bit Port-Address: byte 14 is SubUni, byte 15 is Net
    let universe = (data[14] as u16) | ((data[15] as u16) << 8);

    let source_id = src_ip_port.unwrap_or("artnet-node").to_string();

    Some(DecodedLightingPacket {
        protocol: LightingProtocolKind::ArtNet,
        universe,
        source_id: source_id.clone(),
        source_name: Some(source_id),
        priority: None, // Art-Net OpDmx has no priority field
        sequence: if sequence == 0 { None } else { Some(sequence) },
        timestamp_secs,
    })
}

/// Unpack frame slice to extract lighting payload (sACN or Art-Net).
pub fn extract_lighting_payload<'a>(
    frame: &'a [u8],
) -> Option<(&'a [u8], u16, Option<String>)> {
    // 1. Direct sACN / Art-Net packet slice
    if frame.len() >= 115 && &frame[4..16] == SACN_PID {
        return Some((frame, SACN_PORT, None));
    }
    if frame.len() >= 18 && &frame[0..8] == ARTNET_ID {
        return Some((frame, ARTNET_PORT, None));
    }

    // 2. Ethernet frame
    if frame.len() >= 14 {
        let mut ethertype = u16::from_be_bytes([frame[12], frame[13]]);
        let mut payload_offset = 14;

        if (ethertype == 0x8100 || ethertype == 0x88A8) && frame.len() >= 18 {
            ethertype = u16::from_be_bytes([frame[16], frame[17]]);
            payload_offset = 18;
        }

        if ethertype == 0x0800 && frame.len() >= payload_offset + 20 {
            return extract_lighting_from_ipv4(&frame[payload_offset..]);
        }
    }

    // 3. Linux SLL (16 bytes)
    if frame.len() >= 36 {
        let protocol = u16::from_be_bytes([frame[14], frame[15]]);
        if protocol == 0x0800 {
            return extract_lighting_from_ipv4(&frame[16..]);
        }
    }

    // 4. Raw IPv4
    if (frame[0] >> 4) == 4 {
        return extract_lighting_from_ipv4(frame);
    }

    None
}

fn extract_lighting_from_ipv4<'a>(ip: &'a [u8]) -> Option<(&'a [u8], u16, Option<String>)> {
    if ip.len() < 20 || (ip[0] >> 4) != 4 {
        return None;
    }
    let ihl = ((ip[0] & 0x0F) as usize) * 4;
    if ip.len() < ihl + 8 {
        return None;
    }
    if ip[9] != 17 {
        return None;
    }

    let src_ip = format!("{}.{}.{}.{}", ip[12], ip[13], ip[14], ip[15]);
    let udp = &ip[ihl..];
    let src_port = u16::from_be_bytes([udp[0], udp[1]]);
    let dst_port = u16::from_be_bytes([udp[2], udp[3]]);
    let udp_len = u16::from_be_bytes([udp[4], udp[5]]) as usize;

    let port = if dst_port == SACN_PORT || src_port == SACN_PORT {
        SACN_PORT
    } else if dst_port == ARTNET_PORT || src_port == ARTNET_PORT {
        ARTNET_PORT
    } else {
        return None;
    };

    let src_str = format!("{src_ip}:{src_port}");
    let end = std::cmp::min(udp_len, udp.len());
    if end >= 8 {
        Some((&udp[8..end], port, Some(src_str)))
    } else {
        None
    }
}

/// Analyze captured frames containing lighting traffic.
pub fn analyze_lighting_frames(frames: &[(Duration, Vec<u8>)]) -> LightingReport {
    let packets_total = frames.len() as u64;
    let mut decoded_packets = Vec::new();

    for (ts, data) in frames {
        let ts_secs = ts.as_secs_f64();
        if let Some((payload, port, src_ip)) = extract_lighting_payload(data) {
            if port == SACN_PORT {
                if let Some(p) = decode_sacn_payload(payload, ts_secs) {
                    decoded_packets.push(p);
                }
            } else if port == ARTNET_PORT {
                if let Some(p) = decode_artnet_payload(payload, src_ip.as_deref(), ts_secs) {
                    decoded_packets.push(p);
                }
            }
        }
    }

    build_lighting_report(packets_total, decoded_packets)
}

fn build_lighting_report(packets_total: u64, packets: Vec<DecodedLightingPacket>) -> LightingReport {
    let lighting_packets = packets.len() as u64;
    let mut sacn_packets = 0u64;
    let mut artnet_packets = 0u64;

    let mut min_ts = f64::INFINITY;
    let mut max_ts = f64::NEG_INFINITY;

    // universe -> list of packets
    let mut uni_map: BTreeMap<u16, Vec<DecodedLightingPacket>> = BTreeMap::new();

    for p in packets {
        let ts = p.timestamp_secs;
        if ts < min_ts {
            min_ts = ts;
        }
        if ts > max_ts {
            max_ts = ts;
        }

        match p.protocol {
            LightingProtocolKind::Sacn => sacn_packets += 1,
            LightingProtocolKind::ArtNet => artnet_packets += 1,
        }

        uni_map.entry(p.universe).or_default().push(p);
    }

    let duration_secs = if max_ts >= min_ts && min_ts != f64::INFINITY {
        max_ts - min_ts
    } else {
        0.0
    };

    let window_too_short = duration_secs < 1.0 || lighting_packets < 5;

    let mut universes = Vec::new();
    let mut universes_observed = Vec::new();
    let mut verdicts = Vec::new();
    let mut notes = Vec::new();

    if lighting_packets == 0 {
        verdicts.push(LightingVerdict {
            verdict_type: "NoEvidence".to_string(),
            severity: "Withheld".to_string(),
            description: "No sACN (UDP 5568) or Art-Net (UDP 6454) packets observed in capture window"
                .to_string(),
        });
        return LightingReport {
            packets_total,
            lighting_packets,
            sacn_packets,
            artnet_packets,
            duration_secs,
            universes_observed,
            universes,
            verdicts,
            status: "withheld".to_string(),
            notes,
        };
    }

    if window_too_short {
        verdicts.push(LightingVerdict {
            verdict_type: "CaptureWindowTooShort".to_string(),
            severity: "Withheld".to_string(),
            description: format!(
                "Capture window too short ({:.2}s duration, {} packets; minimum required 1.0s and >=5 packets); packet rate and sequence gap statistics withheld",
                duration_secs, lighting_packets
            ),
        });
        notes.push("Rate and gap metrics withheld per project honesty rules due to short observation window".to_string());
    }

    for (uni, pkts) in uni_map {
        universes_observed.push(uni);
        let uni_pkt_count = pkts.len() as u64;

        let has_sacn = pkts.iter().any(|p| p.protocol == LightingProtocolKind::Sacn);
        let has_artnet = pkts.iter().any(|p| p.protocol == LightingProtocolKind::ArtNet);
        let uni_protocol = if has_sacn && has_artnet {
            "Mixed (sACN + Art-Net)".to_string()
        } else if has_sacn {
            "sACN".to_string()
        } else {
            "Art-Net".to_string()
        };

        if has_sacn && has_artnet {
            verdicts.push(LightingVerdict {
                verdict_type: "MixedProtocolUniverse".to_string(),
                severity: "Warning".to_string(),
                description: format!(
                    "Universe {uni} receives both sACN and Art-Net traffic; gateway translation or cross-patching conflict risk"
                ),
            });
        }

        let uni_rate = if !window_too_short && duration_secs > 0.0 {
            Some(uni_pkt_count as f64 / duration_secs)
        } else {
            None
        };

        // Group by source_id
        let mut source_map: BTreeMap<String, Vec<&DecodedLightingPacket>> = BTreeMap::new();
        for p in &pkts {
            source_map.entry(p.source_id.clone()).or_default().push(p);
        }

        let mut sources = Vec::new();
        let mut total_gaps = 0u64;

        for (src_id, src_pkts) in source_map {
            let src_count = src_pkts.len() as u64;
            let src_name = src_pkts.last().unwrap().source_name.clone();
            let src_priority = src_pkts.last().unwrap().priority;
            let proto_str = match src_pkts.last().unwrap().protocol {
                LightingProtocolKind::Sacn => "sACN",
                LightingProtocolKind::ArtNet => "Art-Net",
            };

            let src_first = src_pkts.first().unwrap().timestamp_secs;
            let src_last = src_pkts.last().unwrap().timestamp_secs;
            let src_rate = if !window_too_short && duration_secs > 0.0 {
                Some(src_count as f64 / duration_secs)
            } else {
                None
            };

            // Sequence gap calculation
            let mut gaps = 0u64;
            let mut last_seq: Option<u8> = None;

            for p in &src_pkts {
                if let Some(cur_seq) = p.sequence {
                    if let Some(prev) = last_seq {
                        let expected = (prev as u16 + 1) % 256;
                        if cur_seq as u16 != expected {
                            let diff = if cur_seq as u16 >= expected {
                                (cur_seq as u16) - expected
                            } else {
                                (cur_seq as u16 + 256) - expected
                            };
                            gaps += diff as u64;
                        }
                    }
                    last_seq = Some(cur_seq);
                }
            }

            total_gaps += gaps;

            sources.push(LightingSource {
                source_id: src_id,
                source_name: src_name,
                priority: src_priority,
                protocol: proto_str.to_string(),
                packet_count: src_count,
                packet_rate_pps: src_rate,
                sequence_gaps: gaps,
                last_sequence: last_seq,
                first_seen_secs: src_first,
                last_seen_secs: src_last,
            });
        }

        // Contention analysis
        let distinct_count = sources.len();
        let contention = if distinct_count <= 1 {
            UniverseContention {
                has_contention: false,
                distinct_sources_count: distinct_count,
                contention_type: "None".to_string(),
                description: format!("Universe {uni} has a single active source"),
            }
        } else {
            // Check priorities
            let priorities: BTreeSet<Option<u8>> = sources.iter().map(|s| s.priority).collect();
            if priorities.len() == 1 && priorities.contains(&None) {
                // Art-Net multi-source: conflict!
                verdicts.push(LightingVerdict {
                    verdict_type: "MultiSourceContentionConflict".to_string(),
                    severity: "Error".to_string(),
                    description: format!(
                        "Universe {uni} has {distinct_count} Art-Net sources simultaneously sending without priority arbitration; causes DMX flickering and fighting",
                    ),
                });
                UniverseContention {
                    has_contention: true,
                    distinct_sources_count: distinct_count,
                    contention_type: "ActiveContentionConflict".to_string(),
                    description: format!(
                        "Universe {uni} has {distinct_count} conflicting sources without priority"
                    ),
                }
            } else if priorities.len() == 1 {
                // sACN equal priority: conflict!
                verdicts.push(LightingVerdict {
                    verdict_type: "MultiSourceContentionConflict".to_string(),
                    severity: "Error".to_string(),
                    description: format!(
                        "Universe {uni} has {distinct_count} sACN sources transmitting at identical priority ({:?}); causes fixture flicker and channel fighting",
                        priorities.iter().next().unwrap()
                    ),
                });
                UniverseContention {
                    has_contention: true,
                    distinct_sources_count: distinct_count,
                    contention_type: "ActiveContentionConflict".to_string(),
                    description: format!(
                        "Universe {uni} has {distinct_count} conflicting sACN sources with identical priority"
                    ),
                }
            } else {
                // sACN differing priorities: arbitrated
                verdicts.push(LightingVerdict {
                    verdict_type: "MultiSourcePriorityArbitrated".to_string(),
                    severity: "Warning".to_string(),
                    description: format!(
                        "Universe {uni} has {distinct_count} sources with differing priorities; highest priority takes control but backup/idle transmitter remains active",
                    ),
                });
                UniverseContention {
                    has_contention: true,
                    distinct_sources_count: distinct_count,
                    contention_type: "PriorityArbitrated".to_string(),
                    description: format!(
                        "Universe {uni} has {distinct_count} sources arbitrated by priority"
                    ),
                }
            }
        };

        if !window_too_short && total_gaps > 0 {
            verdicts.push(LightingVerdict {
                verdict_type: "SequenceGapsDetected".to_string(),
                severity: "Warning".to_string(),
                description: format!(
                    "Universe {uni} experienced {total_gaps} sequence gap(s); indicates network packet loss or buffer overrun in lighting path",
                ),
            });
        }

        universes.push(UniverseReport {
            universe: uni,
            protocol: uni_protocol,
            packet_count: uni_pkt_count,
            packet_rate_pps: uni_rate,
            sources,
            contention,
            total_sequence_gaps: total_gaps,
        });
    }

    if verdicts.is_empty() {
        verdicts.push(LightingVerdict {
            verdict_type: "StageLightingHealthy".to_string(),
            severity: "Healthy".to_string(),
            description: "Stage lighting streams healthy: single source per universe, stable packet rates, and zero sequence gaps"
                .to_string(),
        });
    }

    LightingReport {
        packets_total,
        lighting_packets,
        sacn_packets,
        artnet_packets,
        duration_secs,
        universes_observed,
        universes,
        verdicts,
        status: "completed".to_string(),
        notes,
    }
}

/// Parse lighting packets from a pcap/pcapng file.
pub fn parse_lighting_pcap<P: AsRef<Path>>(path: P) -> Result<LightingReport, String> {
    use pcap_file::pcap::PcapReader;
    use pcap_file::pcapng::PcapNgReader;

    let path = path.as_ref();
    let file = File::open(path).map_err(|e| format!("cannot open pcap: {e}"))?;
    let mut reader = BufReader::new(file);

    let mut magic = [0u8; 4];
    reader.read_exact(&mut magic).map_err(|e| format!("cannot read pcap header: {e}"))?;
    let file = File::open(path).map_err(|e| format!("cannot open pcap: {e}"))?;
    let reader = BufReader::new(file);

    let mut frames = Vec::new();

    if magic == [0x0a, 0x0d, 0x0d, 0x0a] {
        let mut pcapng = PcapNgReader::new(reader).map_err(|e| format!("pcapng error: {e}"))?;
        while let Some(block) = pcapng.next_block() {
            let block = block.map_err(|e| format!("pcapng block error: {e}"))?;
            if let Some(epb) = block.as_enhanced_packet() {
                frames.push((epb.timestamp, epb.data.to_vec()));
            } else if let Some(spb) = block.as_simple_packet() {
                frames.push((Duration::ZERO, spb.data.to_vec()));
            }
        }
    } else {
        let mut pcap = PcapReader::new(reader).map_err(|e| format!("pcap error: {e}"))?;
        while let Some(pkt) = pcap.next_packet() {
            let pkt = pkt.map_err(|e| format!("pcap packet error: {e}"))?;
            frames.push((pkt.timestamp, pkt.data.to_vec()));
        }
    }

    Ok(analyze_lighting_frames(&frames))
}

#[cfg(test)]
mod tests {
    use super::*;

    pub fn make_test_sacn_packet(
        universe: u16,
        source_name: &str,
        priority: u8,
        seq: u8,
        cid: [u8; 16],
    ) -> Vec<u8> {
        let mut buf = vec![0u8; 126];
        buf[0..2].copy_from_slice(&0x0010u16.to_be_bytes()); // preamble size 16
        buf[2..4].copy_from_slice(&0x0000u16.to_be_bytes()); // postamble 0
        buf[4..16].copy_from_slice(SACN_PID);
        buf[16..18].copy_from_slice(&(0x7000u16 | 126).to_be_bytes());
        buf[18..22].copy_from_slice(&0x00000004u32.to_be_bytes()); // root vector
        buf[22..38].copy_from_slice(&cid);

        // Framing layer at 38
        buf[38..40].copy_from_slice(&(0x7000u16 | (126 - 38)).to_be_bytes());
        buf[40..44].copy_from_slice(&0x00000002u32.to_be_bytes()); // framing vector

        let name_bytes = source_name.as_bytes();
        let n = std::cmp::min(name_bytes.len(), 63);
        buf[44..44 + n].copy_from_slice(&name_bytes[..n]);

        buf[108] = priority;
        buf[111] = seq;
        buf[113..115].copy_from_slice(&universe.to_be_bytes());

        // DMP layer at 115
        buf[115..117].copy_from_slice(&(0x7000u16 | (126 - 115)).to_be_bytes());
        buf[117] = 0x02; // vector
        buf[118] = 0xa1; // address & data type
        buf[123..125].copy_from_slice(&1u16.to_be_bytes()); // count
        buf[125] = 0x00; // start code
        buf
    }

    pub fn make_test_artnet_packet(universe: u16, seq: u8) -> Vec<u8> {
        let mut buf = vec![0u8; 20];
        buf[0..8].copy_from_slice(ARTNET_ID);
        buf[8..10].copy_from_slice(&ARTNET_OP_DMX.to_le_bytes()); // 0x5000 in little endian
        buf[10..12].copy_from_slice(&14u16.to_be_bytes()); // protver 14
        buf[12] = seq;
        buf[13] = 0; // physical
        buf[14] = (universe & 0xFF) as u8; // SubUni
        buf[15] = ((universe >> 8) & 0xFF) as u8; // Net
        buf[16..18].copy_from_slice(&2u16.to_be_bytes()); // length 2
        buf[18] = 0;
        buf[19] = 255;
        buf
    }

    fn write_test_pcap(path: &str, frames: &[(Duration, Vec<u8>)]) {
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
        for (ts, data) in frames {
            let packet = PcapPacket::new(*ts, data.len() as u32, data);
            writer.write_packet(&packet).unwrap();
        }
    }

    fn wrap_udp(src_ip: [u8; 4], dst_ip: [u8; 4], src_port: u16, dst_port: u16, payload: &[u8]) -> Vec<u8> {
        let mut frame = Vec::new();
        frame.extend_from_slice(&[0x01, 0x00, 0x5e, 0x7f, 0x00, 0x01]);
        frame.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
        frame.extend_from_slice(&0x0800u16.to_be_bytes());

        let total_ip_len = 20 + 8 + payload.len() as u16;
        frame.push(0x45);
        frame.push(0x00);
        frame.extend_from_slice(&total_ip_len.to_be_bytes());
        frame.extend_from_slice(&0x1234u16.to_be_bytes());
        frame.extend_from_slice(&0x4000u16.to_be_bytes());
        frame.push(64);
        frame.push(17);
        frame.extend_from_slice(&0x0000u16.to_be_bytes());
        frame.extend_from_slice(&src_ip);
        frame.extend_from_slice(&dst_ip);

        let udp_len = 8 + payload.len() as u16;
        frame.extend_from_slice(&src_port.to_be_bytes());
        frame.extend_from_slice(&dst_port.to_be_bytes());
        frame.extend_from_slice(&udp_len.to_be_bytes());
        frame.extend_from_slice(&0x0000u16.to_be_bytes());

        frame.extend_from_slice(payload);
        frame
    }

    #[test]
    fn test_generate_and_parse_lighting_fixtures() {
        let cid_a = [10u8; 16];
        let cid_b = [11u8; 16];

        // 1. Clean fixture: universe 1 sACN, universe 2 Art-Net
        let mut clean_frames = Vec::new();
        for i in 0..6 {
            let ts = Duration::from_millis(i * 300);
            let sacn = make_test_sacn_packet(1, "MainConsole", 100, i as u8 + 1, cid_a);
            clean_frames.push((ts, wrap_udp([192, 168, 1, 20], [239, 255, 0, 1], SACN_PORT, SACN_PORT, &sacn)));
            let art = make_test_artnet_packet(2, i as u8 + 1);
            clean_frames.push((ts + Duration::from_millis(50), wrap_udp([192, 168, 1, 30], [192, 168, 1, 255], ARTNET_PORT, ARTNET_PORT, &art)));
        }
        write_test_pcap("harness/fixtures/time-av/lighting_clean.pcap", &clean_frames);
        let rep_clean = parse_lighting_pcap("harness/fixtures/time-av/lighting_clean.pcap").expect("parse lighting clean");
        assert_eq!(rep_clean.universes_observed, vec![1, 2]);
        assert_eq!(rep_clean.universes[0].contention.has_contention, false);

        // 2. Contention fixture: universe 1 has both cid_a and cid_b sending
        let mut contention_frames = Vec::new();
        for i in 0..5 {
            let ts = Duration::from_millis(i * 300);
            let s1 = make_test_sacn_packet(1, "MainDesk", 100, i as u8 + 1, cid_a);
            let s2 = make_test_sacn_packet(1, "BackupDesk", 100, i as u8 + 1, cid_b);
            contention_frames.push((ts, wrap_udp([192, 168, 1, 20], [239, 255, 0, 1], SACN_PORT, SACN_PORT, &s1)));
            contention_frames.push((ts + Duration::from_millis(50), wrap_udp([192, 168, 1, 21], [239, 255, 0, 1], SACN_PORT, SACN_PORT, &s2)));
        }
        write_test_pcap("harness/fixtures/time-av/lighting_contention.pcap", &contention_frames);
        let rep_contention = parse_lighting_pcap("harness/fixtures/time-av/lighting_contention.pcap").expect("parse contention");
        assert!(rep_contention.verdicts.iter().any(|v| v.verdict_type == "MultiSourceContentionConflict"));

        // 3. Sequence gaps fixture
        let mut gap_frames = Vec::new();
        let seqs = [1, 2, 5, 6, 7, 10]; // gaps: missing 3,4 and 8,9 (total 4 gaps)
        for (i, &s) in seqs.iter().enumerate() {
            let ts = Duration::from_millis(i as u64 * 300);
            let pkt = make_test_sacn_packet(3, "ConsoleGaps", 100, s, cid_a);
            gap_frames.push((ts, wrap_udp([192, 168, 1, 20], [239, 255, 0, 3], SACN_PORT, SACN_PORT, &pkt)));
        }
        write_test_pcap("harness/fixtures/time-av/lighting_seq_gaps.pcap", &gap_frames);
        let rep_gaps = parse_lighting_pcap("harness/fixtures/time-av/lighting_seq_gaps.pcap").expect("parse gaps");
        assert_eq!(rep_gaps.universes[0].total_sequence_gaps, 4);
        assert!(rep_gaps.verdicts.iter().any(|v| v.verdict_type == "SequenceGapsDetected"));

        // 4. Truncated fixture
        let trunc_frames = vec![
            (Duration::from_millis(0), wrap_udp([192, 168, 1, 20], [239, 255, 0, 1], SACN_PORT, SACN_PORT, &[0x00, 0x10, 0x00, 0x00])),
            (Duration::from_millis(100), wrap_udp([192, 168, 1, 30], [192, 168, 1, 255], ARTNET_PORT, ARTNET_PORT, b"Art")),
        ];
        write_test_pcap("harness/fixtures/time-av/lighting_truncated.pcap", &trunc_frames);
        let rep_trunc = parse_lighting_pcap("harness/fixtures/time-av/lighting_truncated.pcap").expect("parse trunc");
        assert_eq!(rep_trunc.lighting_packets, 0);
    }

    #[test]
    fn test_sacn_decode_and_contention() {
        let cid_a = [1u8; 16];
        let cid_b = [2u8; 16];

        let p1 = make_test_sacn_packet(1, "Console-Main", 100, 1, cid_a);
        let p2 = make_test_sacn_packet(1, "Console-Backup", 100, 1, cid_b);

        let d1 = decode_sacn_payload(&p1, 0.0).expect("decode sacn 1");
        assert_eq!(d1.universe, 1);
        assert_eq!(d1.priority, Some(100));
        assert_eq!(d1.source_name.as_deref(), Some("Console-Main"));

        let f1 = (Duration::from_millis(0), p1);
        let f2 = (Duration::from_millis(500), p2);
        let f3 = (Duration::from_millis(1000), make_test_sacn_packet(1, "Console-Main", 100, 2, cid_a));
        let f4 = (Duration::from_millis(1500), make_test_sacn_packet(1, "Console-Backup", 100, 2, cid_b));
        let f5 = (Duration::from_millis(2000), make_test_sacn_packet(1, "Console-Main", 100, 3, cid_a));

        let report = analyze_lighting_frames(&[f1, f2, f3, f4, f5]);
        assert_eq!(report.universes_observed, vec![1]);
        assert_eq!(report.universes[0].sources.len(), 2);
        assert!(report.universes[0].contention.has_contention);
        assert_eq!(report.universes[0].contention.contention_type, "ActiveContentionConflict");

        let has_conflict = report.verdicts.iter().any(|v| v.verdict_type == "MultiSourceContentionConflict");
        assert!(has_conflict, "MultiSourceContentionConflict verdict expected");
    }

    #[test]
    fn test_artnet_decode() {
        let art = make_test_artnet_packet(5, 10);
        let d = decode_artnet_payload(&art, Some("192.168.1.100:6454"), 1.0).expect("artnet decode");
        assert_eq!(d.universe, 5);
        assert_eq!(d.sequence, Some(10));
        assert_eq!(d.priority, None);
    }

    #[test]
    fn test_sequence_gaps_detected() {
        let cid = [7u8; 16];
        let f1 = (Duration::from_millis(0), make_test_sacn_packet(2, "Console", 100, 1, cid));
        let f2 = (Duration::from_millis(500), make_test_sacn_packet(2, "Console", 100, 2, cid));
        let f3 = (Duration::from_millis(1000), make_test_sacn_packet(2, "Console", 100, 5, cid)); // gap of 2 (missing 3, 4)
        let f4 = (Duration::from_millis(1500), make_test_sacn_packet(2, "Console", 100, 6, cid));
        let f5 = (Duration::from_millis(2000), make_test_sacn_packet(2, "Console", 100, 7, cid));

        let report = analyze_lighting_frames(&[f1, f2, f3, f4, f5]);
        assert_eq!(report.universes[0].total_sequence_gaps, 2);
        let has_gaps = report.verdicts.iter().any(|v| v.verdict_type == "SequenceGapsDetected");
        assert!(has_gaps, "SequenceGapsDetected verdict expected");
    }

    #[test]
    fn test_lighting_truncated_garbage_never_panics() {
        assert!(decode_sacn_payload(&[], 0.0).is_none());
        assert!(decode_sacn_payload(&[0x00, 0x10, 0x00, 0x00], 0.0).is_none());
        assert!(decode_artnet_payload(&[], None, 0.0).is_none());
        assert!(decode_artnet_payload(b"Art-Net", None, 0.0).is_none());
        assert!(extract_lighting_payload(&[1, 2, 3, 4]).is_none());
    }

    #[test]
    fn test_lighting_short_window_withholds() {
        let cid = [9u8; 16];
        let f1 = (Duration::from_millis(0), make_test_sacn_packet(1, "Console", 100, 1, cid));
        let f2 = (Duration::from_millis(200), make_test_sacn_packet(1, "Console", 100, 2, cid));

        let report = analyze_lighting_frames(&[f1, f2]);
        let withheld = report.verdicts.iter().any(|v| v.verdict_type == "CaptureWindowTooShort");
        assert!(withheld, "Too short window must withhold");
        assert!(report.universes[0].packet_rate_pps.is_none());
    }
}
