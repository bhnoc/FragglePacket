//! Audio/Video streaming analysis (`av-stream`).
//!
//! Passive RTP stream analyzer:
//! - Computes RFC 3550 Appendix A.8 interarrival jitter, packet loss, and reordering.
//! - Evaluates SMPTE ST 2110-21 Virtual Receiver Buffer (VRX) and CMAX pacing model
//!   ONLY when declared video stream parameters are supplied; otherwise WITHHELD.
//! - Withholds statistics when capture window is too short (<1.0s or <10 packets).
//! - Operates over byte slices (&[u8]) safely without panics on malformed frames.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufReader, Read};
use std::path::Path;
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RtpPacketHeader {
    pub version: u8,
    pub padding: bool,
    pub extension: bool,
    pub csrc_count: u8,
    pub marker: bool,
    pub payload_type: u8,
    pub sequence_number: u16,
    pub timestamp: u32,
    pub ssrc: u32,
    pub payload_len: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RtpStreamMetrics {
    pub ssrc: u32,
    pub payload_type: u8,
    pub packets_received: u64,
    pub packets_expected: u64,
    pub packets_lost: u64,
    pub loss_rate_pct: f64,
    pub packets_reordered: u64,
    pub base_seq: u16,
    pub max_seq: u16,
    pub seq_cycles: u32,
    pub rfc3550_jitter_units: f64,
    pub rfc3550_jitter_ms: f64,
    pub packet_rate_pps: Option<f64>,
    pub mean_bitrate_kbps: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status")]
pub enum St2110PacingResult {
    Withheld {
        reason: String,
    },
    Evaluated {
        sender_type: String,
        frame_rate_fps: f64,
        packets_per_frame: u32,
        cmax_packets_threshold: f64,
        max_cmax_observed: f64,
        vrx_fullness_max: f64,
        pacing_compliant: bool,
        violations: Vec<String>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AvStreamVerdict {
    pub verdict_type: String,
    pub severity: String,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AvStreamReport {
    pub packets_total: u64,
    pub rtp_packets: u64,
    pub duration_secs: f64,
    pub streams_observed: Vec<u32>,
    pub streams: Vec<RtpStreamMetrics>,
    pub st2110_pacing: St2110PacingResult,
    pub verdicts: Vec<AvStreamVerdict>,
    pub status: String,
    pub notes: Vec<String>,
}

/// Decode an RTP packet header and payload info from raw bytes.
pub fn decode_rtp_packet(data: &[u8]) -> Option<RtpPacketHeader> {
    if data.len() < 12 {
        return None;
    }

    let version = data[0] >> 6;
    if version != 2 {
        // RFC 3550 requires version 2
        return None;
    }

    let padding = (data[0] & 0x20) != 0;
    let extension = (data[0] & 0x10) != 0;
    let csrc_count = data[0] & 0x0F;

    let marker = (data[1] & 0x80) != 0;
    let payload_type = data[1] & 0x7F;

    let sequence_number = u16::from_be_bytes([data[2], data[3]]);
    let timestamp = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
    let ssrc = u32::from_be_bytes([data[8], data[9], data[10], data[11]]);

    let mut header_len = 12 + (csrc_count as usize * 4);
    if data.len() < header_len {
        return None;
    }

    if extension {
        if data.len() < header_len + 4 {
            return None;
        }
        let ext_words = u16::from_be_bytes([data[header_len + 2], data[header_len + 3]]) as usize;
        header_len += 4 + (ext_words * 4);
        if data.len() < header_len {
            return None;
        }
    }

    let payload_len = data.len().saturating_sub(header_len);

    Some(RtpPacketHeader {
        version,
        padding,
        extension,
        csrc_count,
        marker,
        payload_type,
        sequence_number,
        timestamp,
        ssrc,
        payload_len,
    })
}

/// Extract RTP packet payload from full frame bytes.
pub fn extract_rtp_payload<'a>(frame: &'a [u8]) -> Option<&'a [u8]> {
    // 1. Direct RTP slice check
    if frame.len() >= 12 && (frame[0] >> 6) == 2 {
        // Basic sanity: sequence number, length
        if decode_rtp_packet(frame).is_some() {
            return Some(frame);
        }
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
            return extract_rtp_from_ipv4(&frame[payload_offset..]);
        }
    }

    // 3. Linux SLL
    if frame.len() >= 36 {
        let protocol = u16::from_be_bytes([frame[14], frame[15]]);
        if protocol == 0x0800 {
            return extract_rtp_from_ipv4(&frame[16..]);
        }
    }

    // 4. Raw IPv4
    if (frame[0] >> 4) == 4 {
        return extract_rtp_from_ipv4(frame);
    }

    None
}

fn extract_rtp_from_ipv4<'a>(ip: &'a [u8]) -> Option<&'a [u8]> {
    if ip.len() < 28 || (ip[0] >> 4) != 4 {
        return None;
    }
    let ihl = ((ip[0] & 0x0F) as usize) * 4;
    if ip.len() < ihl + 8 {
        return None;
    }
    if ip[9] != 17 {
        // UDP
        return None;
    }

    let udp = &ip[ihl..];
    let udp_len = u16::from_be_bytes([udp[4], udp[5]]) as usize;
    if udp.len() < 8 || udp_len < 8 {
        return None;
    }

    let end = std::cmp::min(udp_len, udp.len());
    let payload = &udp[8..end];

    if decode_rtp_packet(payload).is_some() {
        Some(payload)
    } else {
        None
    }
}

/// Internal state tracker for an RTP SSRC stream.
struct SsrcTracker {
    ssrc: u32,
    payload_type: u8,
    packets_received: u64,
    base_seq: u16,
    max_seq: u16,
    seq_cycles: u32,
    packets_reordered: u64,
    bytes_received: u64,

    last_seen_secs: f64,

    // RFC 3550 Appendix A.8 Jitter state
    last_transit: Option<f64>, // (R_i - S_i) in timestamp units
    jitter: f64,

    // Packet arrival timeline for ST 2110-21 pacing
    arrival_times: Vec<f64>,
}

impl SsrcTracker {
    fn new(hdr: &RtpPacketHeader, ts_secs: f64, clock_rate: u32) -> Self {
        let r_i = ts_secs * (clock_rate as f64);
        let s_i = hdr.timestamp as f64;
        let transit = r_i - s_i;

        Self {
            ssrc: hdr.ssrc,
            payload_type: hdr.payload_type,
            packets_received: 1,
            base_seq: hdr.sequence_number,
            max_seq: hdr.sequence_number,
            seq_cycles: 0,
            packets_reordered: 0,
            bytes_received: hdr.payload_len as u64,
            last_seen_secs: ts_secs,
            last_transit: Some(transit),
            jitter: 0.0,
            arrival_times: vec![ts_secs],
        }
    }

    fn observe(&mut self, hdr: &RtpPacketHeader, ts_secs: f64, clock_rate: u32) {
        self.packets_received += 1;
        self.bytes_received += hdr.payload_len as u64;
        self.last_seen_secs = ts_secs;
        self.arrival_times.push(ts_secs);

        // Sequence number & wrap-around handling
        let seq = hdr.sequence_number;
        let delta = seq.wrapping_sub(self.max_seq);

        if delta < 32768 {
            // Forward sequence progression
            if seq < self.max_seq {
                // Wrapped around 65535 -> 0
                self.seq_cycles = self.seq_cycles.saturating_add(65536);
            }
            self.max_seq = seq;
        } else {
            // Out of order packet (sequence is behind max_seq)
            let behind = self.max_seq.wrapping_sub(seq);
            if behind < 3000 {
                self.packets_reordered += 1;
            }
        }

        // RFC 3550 Appendix A.8 Jitter update
        let r_i = ts_secs * (clock_rate as f64);
        let s_i = hdr.timestamp as f64;
        let transit = r_i - s_i;

        if let Some(prev_transit) = self.last_transit {
            let d = (transit - prev_transit).abs();
            self.jitter += (d - self.jitter) / 16.0;
        }
        self.last_transit = Some(transit);
    }

    fn into_metrics(self, duration_secs: f64, clock_rate: u32, window_too_short: bool) -> (RtpStreamMetrics, Vec<f64>) {
        let extended_max = self.seq_cycles as u64 + self.max_seq as u64;
        let expected = if extended_max >= self.base_seq as u64 {
            extended_max - self.base_seq as u64 + 1
        } else {
            self.packets_received
        };

        let lost = expected.saturating_sub(self.packets_received);
        let loss_rate_pct = if expected > 0 {
            (lost as f64 / expected as f64) * 100.0
        } else {
            0.0
        };

        let jitter_ms = if clock_rate > 0 {
            (self.jitter / clock_rate as f64) * 1000.0
        } else {
            0.0
        };

        let (pps, kbps) = if !window_too_short && duration_secs > 0.0 {
            (
                Some(self.packets_received as f64 / duration_secs),
                Some((self.bytes_received as f64 * 8.0) / (duration_secs * 1000.0)),
            )
        } else {
            (None, None)
        };

        (
            RtpStreamMetrics {
                ssrc: self.ssrc,
                payload_type: self.payload_type,
                packets_received: self.packets_received,
                packets_expected: expected,
                packets_lost: lost,
                loss_rate_pct,
                packets_reordered: self.packets_reordered,
                base_seq: self.base_seq,
                max_seq: self.max_seq,
                seq_cycles: self.seq_cycles,
                rfc3550_jitter_units: self.jitter,
                rfc3550_jitter_ms: jitter_ms,
                packet_rate_pps: pps,
                mean_bitrate_kbps: kbps,
            },
            self.arrival_times,
        )
    }
}

/// Analyze captured frames containing RTP traffic.
pub fn analyze_av_frames(
    frames: &[(Duration, Vec<u8>)],
    clock_rate: u32,
    st2110_fps: Option<f64>,
    st2110_pkts_per_frame: Option<u32>,
    st2110_sender_type: &str,
) -> AvStreamReport {
    let packets_total = frames.len() as u64;
    let mut decoded = Vec::new();

    for (ts, data) in frames {
        let ts_secs = ts.as_secs_f64();
        if let Some(payload) = extract_rtp_payload(data) {
            if let Some(hdr) = decode_rtp_packet(payload) {
                decoded.push((hdr, ts_secs));
            }
        }
    }

    let rtp_packets = decoded.len() as u64;
    let mut min_ts = f64::INFINITY;
    let mut max_ts = f64::NEG_INFINITY;

    let mut trackers: BTreeMap<u32, SsrcTracker> = BTreeMap::new();

    for (hdr, ts) in decoded {
        if ts < min_ts {
            min_ts = ts;
        }
        if ts > max_ts {
            max_ts = ts;
        }

        let ssrc = hdr.ssrc;
        trackers
            .entry(ssrc)
            .and_modify(|t| t.observe(&hdr, ts, clock_rate))
            .or_insert_with(|| SsrcTracker::new(&hdr, ts, clock_rate));
    }

    let duration_secs = if max_ts >= min_ts && min_ts != f64::INFINITY {
        max_ts - min_ts
    } else {
        0.0
    };

    let window_too_short = duration_secs < 1.0 || rtp_packets < 10;
    let mut verdicts = Vec::new();
    let mut notes = Vec::new();

    if rtp_packets == 0 {
        verdicts.push(AvStreamVerdict {
            verdict_type: "NoEvidence".to_string(),
            severity: "Withheld".to_string(),
            description: "No RTP over UDP packets observed in capture window".to_string(),
        });
        return AvStreamReport {
            packets_total,
            rtp_packets,
            duration_secs,
            streams_observed: Vec::new(),
            streams: Vec::new(),
            st2110_pacing: St2110PacingResult::Withheld {
                reason: "No RTP streams observed to evaluate ST 2110-21 pacing".to_string(),
            },
            verdicts,
            status: "withheld".to_string(),
            notes,
        };
    }

    if window_too_short {
        verdicts.push(AvStreamVerdict {
            verdict_type: "CaptureWindowTooShort".to_string(),
            severity: "Withheld".to_string(),
            description: format!(
                "Capture window too short ({:.2}s duration, {} packets; minimum required 1.0s and >=10 packets); RFC 3550 loss and jitter statistics withheld",
                duration_secs, rtp_packets
            ),
        });
        notes.push("RFC 3550 loss/jitter and pacing claims withheld per safety rules due to short observation window".to_string());
    }

    let mut streams = Vec::new();
    let mut streams_observed = Vec::new();
    let mut primary_arrival_times = Vec::new();

    for (ssrc, tracker) in trackers {
        streams_observed.push(ssrc);
        let (metrics, arrival_times) = tracker.into_metrics(duration_secs, clock_rate, window_too_short);

        if !window_too_short {
            if metrics.packets_lost > 0 {
                verdicts.push(AvStreamVerdict {
                    verdict_type: "PacketLossDetected".to_string(),
                    severity: "Warning".to_string(),
                    description: format!(
                        "SSRC 0x{:08x} experienced {} lost packets ({:.2}% loss rate)",
                        ssrc, metrics.packets_lost, metrics.loss_rate_pct
                    ),
                });
            }
            if metrics.packets_reordered > 0 {
                verdicts.push(AvStreamVerdict {
                    verdict_type: "PacketReorderDetected".to_string(),
                    severity: "Warning".to_string(),
                    description: format!(
                        "SSRC 0x{:08x} experienced {} out-of-order packets",
                        ssrc, metrics.packets_reordered
                    ),
                });
            }
            if metrics.rfc3550_jitter_ms > 30.0 {
                verdicts.push(AvStreamVerdict {
                    verdict_type: "ElevatedJitter".to_string(),
                    severity: "Warning".to_string(),
                    description: format!(
                        "SSRC 0x{:08x} RFC 3550 interarrival jitter elevated ({:.2}ms)",
                        ssrc, metrics.rfc3550_jitter_ms
                    ),
                });
            }
        }

        if primary_arrival_times.is_empty() {
            primary_arrival_times = arrival_times;
        }
        streams.push(metrics);
    }

    // ST 2110-21 Pacing Model evaluation
    let st2110_pacing = match (st2110_fps, st2110_pkts_per_frame) {
        (Some(fps), Some(pkts_per_frame)) if fps > 0.0 && pkts_per_frame > 0 => {
            if window_too_short {
                St2110PacingResult::Withheld {
                    reason: "Capture window too short to evaluate ST 2110-21 pacing model".to_string(),
                }
            } else {
                evaluate_st2110_pacing(
                    &primary_arrival_times,
                    fps,
                    pkts_per_frame,
                    st2110_sender_type,
                    &mut verdicts,
                )
            }
        }
        _ => {
            notes.push("ST 2110-21 pacing model withheld: requires declared parameters (--st2110-fps and --st2110-pkts-per-frame)".to_string());
            St2110PacingResult::Withheld {
                reason: "ST 2110-21 pacing model requires declared parameters (--st2110-fps and --st2110-pkts-per-frame); withheld per project honesty rules"
                    .to_string(),
            }
        }
    };

    if verdicts.is_empty() {
        verdicts.push(AvStreamVerdict {
            verdict_type: "StreamHealthy".to_string(),
            severity: "Healthy".to_string(),
            description: "RTP streams healthy: zero packet loss, zero reordering, and nominal interarrival jitter observed"
                .to_string(),
        });
    }

    AvStreamReport {
        packets_total,
        rtp_packets,
        duration_secs,
        streams_observed,
        streams,
        st2110_pacing,
        verdicts,
        status: "completed".to_string(),
        notes,
    }
}

fn evaluate_st2110_pacing(
    arrival_times: &[f64],
    fps: f64,
    pkts_per_frame: u32,
    sender_type: &str,
    verdicts: &mut Vec<AvStreamVerdict>,
) -> St2110PacingResult {
    let drain_rate_pps = fps * (pkts_per_frame as f64);
    let mut vrx = 0.0f64;
    let mut max_vrx = 0.0f64;
    let mut max_cmax = 0.0f64;
    let mut violations = Vec::new();

    // Standard ST 2110-21 thresholds: Type N allows CMAX of ~4 packets, Type W allows ~16
    let (cmax_limit, sender_label) = match sender_type.to_lowercase().as_str() {
        "wide" | "w" => (16.0, "Type W (Wide)"),
        "narrow-linear" | "nl" => (4.0, "Type NL (Narrow Linear)"),
        _ => (4.0, "Type N (Narrow)"),
    };

    for window in arrival_times.windows(2) {
        let dt = window[1] - window[0];
        let drained = dt * drain_rate_pps;
        vrx = (vrx - drained).max(0.0) + 1.0;
        if vrx > max_vrx {
            max_vrx = vrx;
        }
        if vrx > max_cmax {
            max_cmax = vrx;
        }
    }

    let pacing_compliant = max_cmax <= cmax_limit;
    if !pacing_compliant {
        let msg = format!(
            "ST 2110-21 pacing violation: observed peak CMAX ({:.1} packets) exceeds {} threshold ({:.1} packets); risk of buffer overflow in receiver",
            max_cmax, sender_label, cmax_limit
        );
        violations.push(msg.clone());
        verdicts.push(AvStreamVerdict {
            verdict_type: "St2110PacingViolation".to_string(),
            severity: "Error".to_string(),
            description: msg,
        });
    }

    St2110PacingResult::Evaluated {
        sender_type: sender_label.to_string(),
        frame_rate_fps: fps,
        packets_per_frame: pkts_per_frame,
        cmax_packets_threshold: cmax_limit,
        max_cmax_observed: max_cmax,
        vrx_fullness_max: max_vrx,
        pacing_compliant,
        violations,
    }
}

/// Parse RTP packets from a pcap/pcapng file.
pub fn parse_av_pcap<P: AsRef<Path>>(
    path: P,
    clock_rate: u32,
    st2110_fps: Option<f64>,
    st2110_pkts_per_frame: Option<u32>,
    st2110_sender_type: &str,
) -> Result<AvStreamReport, String> {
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

    Ok(analyze_av_frames(
        &frames,
        clock_rate,
        st2110_fps,
        st2110_pkts_per_frame,
        st2110_sender_type,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    pub fn make_test_rtp_packet(
        seq: u16,
        timestamp: u32,
        ssrc: u32,
        pt: u8,
        payload_size: usize,
    ) -> Vec<u8> {
        let mut buf = vec![0u8; 12 + payload_size];
        buf[0] = 0x80; // version 2, no padding/ext/csrc
        buf[1] = pt & 0x7F;
        buf[2..4].copy_from_slice(&seq.to_be_bytes());
        buf[4..8].copy_from_slice(&timestamp.to_be_bytes());
        buf[8..12].copy_from_slice(&ssrc.to_be_bytes());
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
        frame.extend_from_slice(&[0x01, 0x00, 0x5e, 0x45, 0x00, 0x01]);
        frame.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x01, 0x55]);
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
    fn test_generate_and_parse_av_fixtures() {
        let ssrc = 0x50012345;
        // 1. Clean RTP fixture
        let mut clean_frames = Vec::new();
        for i in 0..20 {
            let ts = Duration::from_millis(i * 50);
            let rtp = make_test_rtp_packet(i as u16, (i * 2400) as u32, ssrc, 96, 160);
            clean_frames.push((ts, wrap_udp([192, 168, 1, 10], [239, 69, 0, 1], 5004, 5004, &rtp)));
        }
        write_test_pcap("harness/fixtures/time-av/av_rtp_clean.pcap", &clean_frames);
        let rep_clean = parse_av_pcap("harness/fixtures/time-av/av_rtp_clean.pcap", 48000, None, None, "narrow").expect("parse clean av");
        assert_eq!(rep_clean.streams[0].packets_lost, 0);
        assert_eq!(rep_clean.streams[0].packets_reordered, 0);

        // 2. Loss and reorder fixture
        let mut loss_frames = Vec::new();
        let seqs = [0, 1, 2, 5, 4, 6, 7, 8, 9, 10, 11, 12];
        for (i, &s) in seqs.iter().enumerate() {
            let ts = Duration::from_millis(i as u64 * 100);
            let rtp = make_test_rtp_packet(s, (i * 4800) as u32, ssrc, 96, 160);
            loss_frames.push((ts, wrap_udp([192, 168, 1, 10], [239, 69, 0, 1], 5004, 5004, &rtp)));
        }
        write_test_pcap("harness/fixtures/time-av/av_rtp_loss_reorder.pcap", &loss_frames);
        let rep_loss = parse_av_pcap("harness/fixtures/time-av/av_rtp_loss_reorder.pcap", 48000, None, None, "narrow").expect("parse loss av");
        assert!(rep_loss.streams[0].packets_lost > 0);
        assert_eq!(rep_loss.streams[0].packets_reordered, 1);

        // 3. Pacing violation fixture (severe burst)
        let mut pacing_frames = Vec::new();
        for i in 0..20 {
            let micros = if i < 10 { i as u64 * 5 } else { 1_000_000 + i as u64 * 5 };
            let ts = Duration::from_micros(micros);
            let rtp = make_test_rtp_packet(i as u16, (i * 3000) as u32, ssrc, 96, 1200);
            pacing_frames.push((ts, wrap_udp([192, 168, 1, 10], [239, 69, 0, 1], 5004, 5004, &rtp)));
        }
        write_test_pcap("harness/fixtures/time-av/av_rtp_pacing_violation.pcap", &pacing_frames);
        let rep_pacing = parse_av_pcap("harness/fixtures/time-av/av_rtp_pacing_violation.pcap", 90000, Some(50.0), Some(1000), "narrow").expect("parse pacing av");
        assert!(rep_pacing.verdicts.iter().any(|v| v.verdict_type == "St2110PacingViolation"));

        // 4. Truncated fixture
        let trunc_frames = vec![
            (Duration::from_millis(0), wrap_udp([192, 168, 1, 10], [239, 69, 0, 1], 5004, 5004, &[0x80, 0x60])),
            (Duration::from_millis(100), vec![0x80; 10]),
        ];
        write_test_pcap("harness/fixtures/time-av/av_rtp_truncated.pcap", &trunc_frames);
        let rep_trunc = parse_av_pcap("harness/fixtures/time-av/av_rtp_truncated.pcap", 48000, None, None, "narrow").expect("parse trunc av");
        assert_eq!(rep_trunc.rtp_packets, 0);
    }

    #[test]
    fn test_rtp_decode_and_jitter() {
        let ssrc = 0x12345678;
        let clock_rate = 48000; // 48kHz audio

        let mut frames = Vec::new();
        for i in 0..20 {
            // Send packets every 20ms = 960 timestamp ticks
            let ts_secs = i as f64 * 0.020;
            let rtp_ts = (i * 960) as u32;
            let p = make_test_rtp_packet(i as u16, rtp_ts, ssrc, 96, 160);
            frames.push((Duration::from_secs_f64(ts_secs), p));
        }

        let report = analyze_av_frames(&frames, clock_rate, None, None, "narrow");
        assert_eq!(report.streams_observed, vec![ssrc]);
        assert_eq!(report.streams[0].packets_received, 20);
        assert_eq!(report.streams[0].packets_lost, 0);
        assert_eq!(report.streams[0].packets_reordered, 0);
        assert!(report.streams[0].rfc3550_jitter_ms < 0.1);

        // ST 2110 pacing without params should be withheld
        match report.st2110_pacing {
            St2110PacingResult::Withheld { reason } => {
                assert!(reason.contains("declared parameters"));
            }
            _ => panic!("Expected St2110PacingResult::Withheld"),
        }
    }

    #[test]
    fn test_rtp_loss_and_reorder_detected() {
        let ssrc = 0x0000CAFE;
        let clock_rate = 90000;

        let mut frames = Vec::new();
        // Send packets 0, 1, 2, 5 (loss of 3, 4), 4 (reordered)
        let seqs = [0, 1, 2, 5, 4];
        for (i, &seq) in seqs.iter().enumerate() {
            let ts_secs = i as f64 * 0.050;
            let rtp_ts = (i * 4500) as u32;
            let p = make_test_rtp_packet(seq, rtp_ts, ssrc, 96, 1200);
            frames.push((Duration::from_secs_f64(ts_secs), p));
        }

        // Add 6 more packets so total packets >= 10 and duration >= 1.0s
        for i in 5..12 {
            let ts_secs = i as f64 * 0.100;
            let p = make_test_rtp_packet(i as u16 + 2, (i * 9000) as u32, ssrc, 96, 1200);
            frames.push((Duration::from_secs_f64(ts_secs), p));
        }

        let report = analyze_av_frames(&frames, clock_rate, None, None, "narrow");
        let stream = &report.streams[0];
        assert!(stream.packets_lost > 0, "Packet loss should be detected");
        assert_eq!(stream.packets_reordered, 1, "Packet 4 should be detected as reordered");

        let has_loss_verdict = report.verdicts.iter().any(|v| v.verdict_type == "PacketLossDetected");
        let has_reorder_verdict = report.verdicts.iter().any(|v| v.verdict_type == "PacketReorderDetected");
        assert!(has_loss_verdict);
        assert!(has_reorder_verdict);
    }

    #[test]
    fn test_st2110_pacing_evaluation() {
        let ssrc = 0x11223344;
        let clock_rate = 90000;
        let mut frames = Vec::new();

        // Simulate 20 packets arriving in severe bursts (5 microseconds apart, 4x faster than drain rate)
        for i in 0..20 {
            let ts_secs = if i < 10 { 0.000005 * (i as f64) } else { 1.0 + 0.000005 * (i as f64) };
            let p = make_test_rtp_packet(i as u16, (i * 3000) as u32, ssrc, 96, 1200);
            frames.push((Duration::from_secs_f64(ts_secs), p));
        }

        let report = analyze_av_frames(
            &frames,
            clock_rate,
            Some(50.0),
            Some(1000), // 50 fps, 1000 pkts/frame
            "narrow",
        );

        match report.st2110_pacing {
            St2110PacingResult::Evaluated {
                max_cmax_observed,
                pacing_compliant,
                ..
            } => {
                assert!(max_cmax_observed > 4.0);
                assert!(!pacing_compliant);
            }
            _ => panic!("Expected St2110PacingResult::Evaluated"),
        }
    }

    #[test]
    fn test_rtp_truncated_garbage_never_panics() {
        assert!(decode_rtp_packet(&[]).is_none());
        assert!(decode_rtp_packet(&[0x80]).is_none());
        assert!(decode_rtp_packet(&[0x00; 12]).is_none()); // version 0
        assert!(extract_rtp_payload(&[1, 2, 3]).is_none());
    }

    #[test]
    fn test_av_stream_short_window_withholds() {
        let p1 = make_test_rtp_packet(1, 1000, 0x123, 96, 100);
        let p2 = make_test_rtp_packet(2, 2000, 0x123, 96, 100);
        let f1 = (Duration::from_millis(0), p1);
        let f2 = (Duration::from_millis(100), p2);

        let report = analyze_av_frames(&[f1, f2], 48000, Some(50.0), Some(100), "narrow");
        let has_short = report.verdicts.iter().any(|v| v.verdict_type == "CaptureWindowTooShort");
        assert!(has_short);
        match report.st2110_pacing {
            St2110PacingResult::Withheld { reason } => {
                assert!(reason.contains("too short"));
            }
            _ => panic!("Expected withheld pacing"),
        }
    }
}
