//! IEEE 1588 PTPv2 health analysis (`ptp-health`).
//!
//! Passive PTP monitor decoding Announce, Sync, and Follow_Up messages
//! over UDP 319/320 and Layer-2 Ethertype 0x88F7.
//!
//! Enforces venue honesty rules:
//! - Sub-microsecond accuracy claims are WITHHELD without hardware timestamps
//!   (packet capture alone cannot substantiate sub-microsecond synchronization).
//! - Short capture windows (<2.0s or <3 Announce messages) withhold stability verdicts.
//! - Detects domain mismatches (Grimlin 4), conflicting grandmasters, and GM changes.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{BufReader, Read};
use std::path::Path;
use std::time::Duration;

pub const PTP_EVENT_PORT: u16 = 319;
pub const PTP_GENERAL_PORT: u16 = 320;
pub const PTP_ETHERTYPE: u16 = 0x88F7;
pub const PTP_MULTICAST_IPV4: [u8; 4] = [224, 0, 1, 129];
pub const PTP_PEER_MULTICAST_IPV4: [u8; 4] = [224, 0, 0, 107];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PtpMessageType {
    Sync,
    DelayReq,
    PdelayReq,
    PdelayResp,
    FollowUp,
    DelayResp,
    PdelayRespFollowUp,
    Announce,
    Signaling,
    Management,
    Other(u8),
}

impl PtpMessageType {
    pub fn from_u8(val: u8) -> Self {
        match val & 0x0F {
            0x0 => PtpMessageType::Sync,
            0x1 => PtpMessageType::DelayReq,
            0x2 => PtpMessageType::PdelayReq,
            0x3 => PtpMessageType::PdelayResp,
            0x8 => PtpMessageType::FollowUp,
            0x9 => PtpMessageType::DelayResp,
            0xA => PtpMessageType::PdelayRespFollowUp,
            0xB => PtpMessageType::Announce,
            0xC => PtpMessageType::Signaling,
            0xD => PtpMessageType::Management,
            other => PtpMessageType::Other(other),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PtpHeader {
    pub message_type: PtpMessageType,
    pub version_ptp: u8,
    pub message_length: u16,
    pub domain_number: u8,
    pub two_step: bool,
    pub correction_field_raw: i64,
    pub correction_field_ns: f64,
    pub clock_identity: String,
    pub port_number: u16,
    pub sequence_id: u16,
    pub control_field: u8,
    pub log_message_interval: i8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PtpAnnounceBody {
    pub origin_timestamp_secs: u64,
    pub origin_timestamp_nanos: u32,
    pub current_utc_offset: i16,
    pub grandmaster_priority1: u8,
    pub clock_class: u8,
    pub clock_class_description: String,
    pub clock_accuracy: u8,
    pub clock_accuracy_description: String,
    pub offset_scaled_log_variance: u16,
    pub grandmaster_priority2: u8,
    pub grandmaster_identity: String,
    pub steps_removed: u16,
    pub time_source: u8,
    pub time_source_description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PtpMessage {
    pub header: PtpHeader,
    pub announce: Option<PtpAnnounceBody>,
    pub timestamp_secs: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PtpGrandmasterRecord {
    pub clock_identity: String,
    pub priority1: u8,
    pub priority2: u8,
    pub clock_class: u8,
    pub clock_class_description: String,
    pub clock_accuracy: u8,
    pub clock_accuracy_description: String,
    pub offset_scaled_log_variance: u16,
    pub steps_removed: u16,
    pub time_source: u8,
    pub time_source_description: String,
    pub domains: Vec<u8>,
    pub announce_count: u64,
    pub first_seen_secs: f64,
    pub last_seen_secs: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntervalStats {
    pub count: u64,
    pub mean_interval_secs: f64,
    pub min_interval_secs: f64,
    pub max_interval_secs: f64,
    pub jitter_ms: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccuracyClaim {
    pub claim_made: bool,
    pub sub_microsecond_supported: bool,
    pub status: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PtpVerdict {
    pub verdict_type: String,
    pub severity: String,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PtpReport {
    pub packets_total: u64,
    pub ptp_packets: u64,
    pub announce_count: u64,
    pub sync_count: u64,
    pub follow_up_count: u64,
    pub duration_secs: f64,
    pub domains_observed: Vec<u8>,
    pub grandmasters: Vec<PtpGrandmasterRecord>,
    pub mean_correction_ns: Option<f64>,
    pub max_correction_ns: Option<f64>,
    pub sync_intervals: Option<IntervalStats>,
    pub announce_intervals: Option<IntervalStats>,
    pub verdicts: Vec<PtpVerdict>,
    pub accuracy_claim: AccuracyClaim,
    pub status: String,
    pub notes: Vec<String>,
}

fn format_clock_identity(b: &[u8]) -> String {
    if b.len() < 8 {
        return "invalid".to_string();
    }
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]
    )
}

fn clock_class_desc(c: u8) -> String {
    match c {
        6 => "PrimaryReference (GPS/Atomic)".to_string(),
        7 => "PrimaryReferenceHoldover".to_string(),
        13 => "ApplicationSpecificReference".to_string(),
        14 => "ApplicationSpecificHoldover".to_string(),
        52 => "DegradedPrimary".to_string(),
        187 => "DegradedSecondary".to_string(),
        248 => "DefaultClockClass".to_string(),
        255 => "SlaveOnlyClock".to_string(),
        other => format!("ClockClass({other})"),
    }
}

fn clock_accuracy_desc(a: u8) -> String {
    match a {
        0x20 => "< 25 ns".to_string(),
        0x21 => "< 100 ns".to_string(),
        0x22 => "< 250 ns".to_string(),
        0x23 => "< 1 us".to_string(),
        0x24 => "< 2.5 us".to_string(),
        0x25 => "< 10 us".to_string(),
        0x26 => "< 25 us".to_string(),
        0x27 => "< 100 us".to_string(),
        0x28 => "< 250 us".to_string(),
        0x29 => "< 1 ms".to_string(),
        0x2A => "< 2.5 ms".to_string(),
        0x2B => "< 10 ms".to_string(),
        0x2C => "< 25 ms".to_string(),
        0x2D => "< 100 ms".to_string(),
        0x2E => "< 250 ms".to_string(),
        0x2F => "< 1 s".to_string(),
        0x30 => "< 10 s".to_string(),
        0x31 => "> 10 s".to_string(),
        0xFE => "Unknown".to_string(),
        other => format!("Accuracy(0x{other:02x})"),
    }
}

fn time_source_desc(s: u8) -> String {
    match s {
        0x10 => "AtomicClock".to_string(),
        0x20 => "GPS".to_string(),
        0x30 => "TerrestrialRadio".to_string(),
        0x40 => "PTP".to_string(),
        0x50 => "NTP".to_string(),
        0x60 => "HandSet".to_string(),
        0x90 => "Other".to_string(),
        0xA0 => "InternalOscillator".to_string(),
        other => format!("Source(0x{other:02x})"),
    }
}

/// Decode a raw PTP payload slice into `PtpMessage`.
/// Returns None if truncated or invalid PTP version.
pub fn decode_ptp_payload(data: &[u8], timestamp_secs: f64) -> Option<PtpMessage> {
    if data.len() < 34 {
        return None;
    }

    let message_type_raw = data[0] & 0x0F;
    let message_type = PtpMessageType::from_u8(message_type_raw);
    let version_ptp = data[1] & 0x0F;
    if version_ptp != 2 {
        // IEEE 1588 PTPv2 only
        return None;
    }

    let message_length = u16::from_be_bytes([data[2], data[3]]);
    let domain_number = data[4];
    let flags = u16::from_be_bytes([data[6], data[7]]);
    let two_step = (flags & 0x0200) != 0;

    let correction_field_raw = i64::from_be_bytes([
        data[8], data[9], data[10], data[11], data[12], data[13], data[14], data[15],
    ]);
    let correction_field_ns = (correction_field_raw as f64) / 65536.0;

    let clock_identity = format_clock_identity(&data[20..28]);
    let port_number = u16::from_be_bytes([data[28], data[29]]);
    let sequence_id = u16::from_be_bytes([data[30], data[31]]);
    let control_field = data[32];
    let log_message_interval = data[33] as i8;

    let header = PtpHeader {
        message_type,
        version_ptp,
        message_length,
        domain_number,
        two_step,
        correction_field_raw,
        correction_field_ns,
        clock_identity,
        port_number,
        sequence_id,
        control_field,
        log_message_interval,
    };

    let mut announce = None;
    if message_type == PtpMessageType::Announce && data.len() >= 64 {
        let sec_hi = u16::from_be_bytes([data[34], data[35]]) as u64;
        let sec_lo = u32::from_be_bytes([data[36], data[37], data[38], data[39]]) as u64;
        let origin_timestamp_secs = (sec_hi << 32) | sec_lo;
        let origin_timestamp_nanos = u32::from_be_bytes([data[40], data[41], data[42], data[43]]);
        let current_utc_offset = i16::from_be_bytes([data[44], data[45]]);
        let grandmaster_priority1 = data[47];
        let clock_class = data[48];
        let clock_accuracy = data[49];
        let offset_scaled_log_variance = u16::from_be_bytes([data[50], data[51]]);
        let grandmaster_priority2 = data[52];
        let grandmaster_identity = format_clock_identity(&data[53..61]);
        let steps_removed = u16::from_be_bytes([data[61], data[62]]);
        let time_source = data[63];

        announce = Some(PtpAnnounceBody {
            origin_timestamp_secs,
            origin_timestamp_nanos,
            current_utc_offset,
            grandmaster_priority1,
            clock_class,
            clock_class_description: clock_class_desc(clock_class),
            clock_accuracy,
            clock_accuracy_description: clock_accuracy_desc(clock_accuracy),
            offset_scaled_log_variance,
            grandmaster_priority2,
            grandmaster_identity,
            steps_removed,
            time_source,
            time_source_description: time_source_desc(time_source),
        });
    }

    Some(PtpMessage {
        header,
        announce,
        timestamp_secs,
    })
}

/// Private frame unpacker: extracts PTP payload from raw packet/frame bytes.
/// Handles Layer 2 (Ethertype 0x88F7), 802.1Q VLAN, IPv4 UDP (ports 319/320),
/// Linux SLL, or direct PTP payload.
pub fn extract_ptp_payload<'a>(frame: &'a [u8]) -> Option<&'a [u8]> {
    if frame.len() < 34 {
        return None;
    }

    // Direct PTP check: byte 1 lower nibble is 2, byte 0 lower nibble <= 0xD
    if (frame[1] & 0x0F) == 2 && (frame[0] & 0x0F) <= 0x0D {
        let declared_len = u16::from_be_bytes([frame[2], frame[3]]) as usize;
        if declared_len >= 34 && declared_len <= frame.len() + 16 {
            return Some(frame);
        }
    }

    // Ethernet frame (min 14 bytes)
    if frame.len() >= 14 {
        let mut ethertype = u16::from_be_bytes([frame[12], frame[13]]);
        let mut payload_offset = 14;

        // 802.1Q VLAN tag
        if (ethertype == 0x8100 || ethertype == 0x88A8) && frame.len() >= 18 {
            ethertype = u16::from_be_bytes([frame[16], frame[17]]);
            payload_offset = 18;
        }

        // Direct Layer 2 PTP
        if ethertype == PTP_ETHERTYPE {
            return Some(&frame[payload_offset..]);
        }

        // IPv4
        if ethertype == 0x0800 && frame.len() >= payload_offset + 20 {
            let ip_slice = &frame[payload_offset..];
            return extract_ptp_from_ipv4(ip_slice);
        }
    }

    // Linux Cooked SLL (16 bytes header)
    if frame.len() >= 16 {
        let protocol = u16::from_be_bytes([frame[14], frame[15]]);
        if protocol == PTP_ETHERTYPE {
            return Some(&frame[16..]);
        }
        if protocol == 0x0800 && frame.len() >= 36 {
            return extract_ptp_from_ipv4(&frame[16..]);
        }
    }

    // Raw IPv4 packet
    if (frame[0] >> 4) == 4 {
        return extract_ptp_from_ipv4(frame);
    }

    None
}

fn extract_ptp_from_ipv4<'a>(ip: &'a [u8]) -> Option<&'a [u8]> {
    if ip.len() < 20 || (ip[0] >> 4) != 4 {
        return None;
    }
    let ihl = ((ip[0] & 0x0F) as usize) * 4;
    if ip.len() < ihl + 8 {
        return None;
    }
    let protocol = ip[9];
    if protocol != 17 {
        // UDP is 17
        return None;
    }

    let udp_slice = &ip[ihl..];
    let src_port = u16::from_be_bytes([udp_slice[0], udp_slice[1]]);
    let dst_port = u16::from_be_bytes([udp_slice[2], udp_slice[3]]);
    let udp_len = u16::from_be_bytes([udp_slice[4], udp_slice[5]]) as usize;

    if (src_port == PTP_EVENT_PORT || src_port == PTP_GENERAL_PORT || dst_port == PTP_EVENT_PORT || dst_port == PTP_GENERAL_PORT)
        && udp_slice.len() >= 8
    {
        let end = std::cmp::min(udp_len, udp_slice.len());
        if end >= 8 {
            return Some(&udp_slice[8..end]);
        }
    }

    None
}

/// Analyze an ordered series of captured frames into a `PtpReport`.
pub fn analyze_ptp_frames(frames: &[(Duration, Vec<u8>)]) -> PtpReport {
    let mut ptp_messages = Vec::new();
    let packets_total = frames.len() as u64;

    for (ts, data) in frames {
        let ts_secs = ts.as_secs_f64();
        if let Some(payload) = extract_ptp_payload(data) {
            if let Some(msg) = decode_ptp_payload(payload, ts_secs) {
                ptp_messages.push(msg);
            }
        }
    }

    build_report(packets_total, ptp_messages)
}

fn calculate_interval_stats(timestamps: &[f64]) -> Option<IntervalStats> {
    if timestamps.len() < 2 {
        return None;
    }
    let mut intervals = Vec::with_capacity(timestamps.len() - 1);
    for window in timestamps.windows(2) {
        let diff = window[1] - window[0];
        if diff >= 0.0 {
            intervals.push(diff);
        }
    }
    if intervals.is_empty() {
        return None;
    }

    let count = intervals.len() as u64;
    let sum: f64 = intervals.iter().sum();
    let mean = sum / (count as f64);
    let min = intervals.iter().cloned().fold(f64::INFINITY, f64::min);
    let max = intervals.iter().cloned().fold(f64::NEG_INFINITY, f64::max);

    // RFC 3550-style mean absolute deviation or sample stddev for jitter
    let var: f64 = intervals.iter().map(|&x| (x - mean).powi(2)).sum::<f64>() / (count as f64);
    let jitter_ms = var.sqrt() * 1000.0;

    Some(IntervalStats {
        count,
        mean_interval_secs: mean,
        min_interval_secs: min,
        max_interval_secs: max,
        jitter_ms,
    })
}

fn build_report(packets_total: u64, messages: Vec<PtpMessage>) -> PtpReport {
    let ptp_packets = messages.len() as u64;
    let mut announce_count = 0u64;
    let mut sync_count = 0u64;
    let mut follow_up_count = 0u64;

    let mut domains_set = BTreeSet::new();
    let mut gm_map: BTreeMap<String, PtpGrandmasterRecord> = BTreeMap::new();
    let mut domain_gms: BTreeMap<u8, Vec<String>> = BTreeMap::new();
    let mut domain_gm_timeline: BTreeMap<u8, Vec<(f64, String)>> = BTreeMap::new();

    let mut sync_timestamps = Vec::new();
    let mut announce_timestamps = Vec::new();
    let mut corrections = Vec::new();

    let mut min_ts = f64::INFINITY;
    let mut max_ts = f64::NEG_INFINITY;

    for msg in &messages {
        let ts = msg.timestamp_secs;
        if ts < min_ts {
            min_ts = ts;
        }
        if ts > max_ts {
            max_ts = ts;
        }

        domains_set.insert(msg.header.domain_number);
        corrections.push(msg.header.correction_field_ns.abs());

        match msg.header.message_type {
            PtpMessageType::Announce => {
                announce_count += 1;
                announce_timestamps.push(ts);
                if let Some(ann) = &msg.announce {
                    let d = msg.header.domain_number;
                    let gm_id = ann.grandmaster_identity.clone();

                    domain_gms.entry(d).or_default().push(gm_id.clone());
                    domain_gm_timeline.entry(d).or_default().push((ts, gm_id.clone()));

                    let entry = gm_map.entry(gm_id.clone()).or_insert_with(|| PtpGrandmasterRecord {
                        clock_identity: gm_id,
                        priority1: ann.grandmaster_priority1,
                        priority2: ann.grandmaster_priority2,
                        clock_class: ann.clock_class,
                        clock_class_description: ann.clock_class_description.clone(),
                        clock_accuracy: ann.clock_accuracy,
                        clock_accuracy_description: ann.clock_accuracy_description.clone(),
                        offset_scaled_log_variance: ann.offset_scaled_log_variance,
                        steps_removed: ann.steps_removed,
                        time_source: ann.time_source,
                        time_source_description: ann.time_source_description.clone(),
                        domains: Vec::new(),
                        announce_count: 0,
                        first_seen_secs: ts,
                        last_seen_secs: ts,
                    });
                    entry.announce_count += 1;
                    if ts < entry.first_seen_secs {
                        entry.first_seen_secs = ts;
                    }
                    if ts > entry.last_seen_secs {
                        entry.last_seen_secs = ts;
                    }
                    if !entry.domains.contains(&d) {
                        entry.domains.push(d);
                        entry.domains.sort();
                    }
                }
            }
            PtpMessageType::Sync => {
                sync_count += 1;
                sync_timestamps.push(ts);
            }
            PtpMessageType::FollowUp => {
                follow_up_count += 1;
            }
            _ => {}
        }
    }

    let duration_secs = if max_ts >= min_ts && min_ts != f64::INFINITY {
        max_ts - min_ts
    } else {
        0.0
    };

    let domains_observed: Vec<u8> = domains_set.into_iter().collect();
    let grandmasters: Vec<PtpGrandmasterRecord> = gm_map.into_values().collect();

    let mean_correction_ns = if !corrections.is_empty() {
        let sum: f64 = corrections.iter().sum();
        Some(sum / (corrections.len() as f64))
    } else {
        None
    };

    let max_correction_ns = corrections.iter().cloned().fold(None, |acc, x| match acc {
        Some(m) => Some(f64::max(m, x)),
        None => Some(x),
    });

    let sync_intervals = calculate_interval_stats(&sync_timestamps);
    let announce_intervals = calculate_interval_stats(&announce_timestamps);

    let mut verdicts = Vec::new();
    let mut notes = Vec::new();

    // 1. Accuracy Claim: always withheld for packet capture
    let accuracy_claim = AccuracyClaim {
        claim_made: false,
        sub_microsecond_supported: false,
        status: "Withheld".to_string(),
        reason: "Hardware timestamping evidence not available; packet capture alone cannot prove sub-microsecond sync"
            .to_string(),
    };
    notes.push("Hardware timestamping evidence absent; sub-microsecond accuracy claims are withheld per safety discipline".to_string());

    // 2. Check for too-short capture window
    if ptp_packets == 0 {
        verdicts.push(PtpVerdict {
            verdict_type: "NoEvidence".to_string(),
            severity: "Withheld".to_string(),
            description: "No PTPv2 packets observed in capture window".to_string(),
        });
        return PtpReport {
            packets_total,
            ptp_packets,
            announce_count,
            sync_count,
            follow_up_count,
            duration_secs,
            domains_observed,
            grandmasters,
            mean_correction_ns,
            max_correction_ns,
            sync_intervals,
            announce_intervals,
            verdicts,
            accuracy_claim,
            status: "withheld".to_string(),
            notes,
        };
    }

    let window_too_short = duration_secs < 2.0 || announce_count < 3;
    if window_too_short {
        verdicts.push(PtpVerdict {
            verdict_type: "CaptureWindowTooShort".to_string(),
            severity: "Withheld".to_string(),
            description: format!(
                "Capture window too short ({:.2}s duration, {} announce packets; minimum required 2.0s and >=3 announce packets); interval and GM stability claims withheld",
                duration_secs, announce_count
            ),
        });
    }

    // 3. Domain mismatch check
    if domains_observed.len() > 1 {
        verdicts.push(PtpVerdict {
            verdict_type: "DomainMismatch".to_string(),
            severity: "Error".to_string(),
            description: format!(
                "Multiple PTP domains detected ({:?}); media devices on different domains fail to synchronize, causing silent audio drops and clicks (Grimlin 4)",
                domains_observed
            ),
        });
    }

    // 4. Multiple grandmasters in a single domain
    for (dom, gms) in &domain_gms {
        let unique_gms: BTreeSet<_> = gms.iter().cloned().collect();
        if unique_gms.len() > 1 {
            verdicts.push(PtpVerdict {
                verdict_type: "MultipleGrandmasters".to_string(),
                severity: "Error".to_string(),
                description: format!(
                    "Domain {} has multiple competing grandmasters: {:?}",
                    dom, unique_gms
                ),
            });
        }
    }

    // 5. Grandmaster change within capture window
    for (dom, timeline) in &domain_gm_timeline {
        let mut changes = 0;
        let mut last_gm: Option<&str> = None;
        for (_ts, gm) in timeline {
            if let Some(prev) = last_gm {
                if prev != gm {
                    changes += 1;
                }
            }
            last_gm = Some(gm);
        }
        if changes > 0 {
            verdicts.push(PtpVerdict {
                verdict_type: "GrandmasterChange".to_string(),
                severity: "Warning".to_string(),
                description: format!(
                    "Grandmaster changed {} time(s) in domain {} during capture window (potential clock flapping or BMCA oscillation)",
                    changes, dom
                ),
            });
        }
    }

    // 6. Announce interval gaps
    if !window_too_short {
        if let Some(ann_stat) = &announce_intervals {
            let threshold = f64::max(3.0, ann_stat.mean_interval_secs * 3.0);
            if ann_stat.max_interval_secs > threshold {
                verdicts.push(PtpVerdict {
                    verdict_type: "AnnounceIntervalGaps".to_string(),
                    severity: "Warning".to_string(),
                    description: format!(
                        "Announce interval gap detected: max gap {:.3}s exceeds threshold ({:.3}s)",
                        ann_stat.max_interval_secs, threshold
                    ),
                });
            }
        }
    }

    // 7. Sync interval jitter
    if !window_too_short {
        if let Some(sync_stat) = &sync_intervals {
            if sync_stat.jitter_ms > 50.0 {
                verdicts.push(PtpVerdict {
                    verdict_type: "SyncJitterElevated".to_string(),
                    severity: "Warning".to_string(),
                    description: format!(
                        "Sync interval jitter elevated ({:.2}ms), indicating network queuing variation or CPU scheduling delay",
                        sync_stat.jitter_ms
                    ),
                });
            }
        }
    }

    // 8. If clean and not withheld
    if verdicts.is_empty() {
        verdicts.push(PtpVerdict {
            verdict_type: "PtpHealthy".to_string(),
            severity: "Healthy".to_string(),
            description: "PTP clocking healthy: single grandmaster, consistent domain, and stable announce intervals observed"
                .to_string(),
        });
    }

    PtpReport {
        packets_total,
        ptp_packets,
        announce_count,
        sync_count,
        follow_up_count,
        duration_secs,
        domains_observed,
        grandmasters,
        mean_correction_ns,
        max_correction_ns,
        sync_intervals,
        announce_intervals,
        verdicts,
        accuracy_claim,
        status: "completed".to_string(),
        notes,
    }
}

/// Read a pcap or pcapng file and analyze PTP packets.
pub fn parse_ptp_pcap<P: AsRef<Path>>(path: P) -> Result<PtpReport, String> {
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

    Ok(analyze_ptp_frames(&frames))
}

#[cfg(test)]
mod tests {
    use super::*;

    pub fn make_test_announce_packet(
        domain: u8,
        gm_id: [u8; 8],
        seq: u16,
        correction_ns: i64,
    ) -> Vec<u8> {
        let mut buf = vec![0u8; 64];
        buf[0] = 0x0B; // Announce
        buf[1] = 0x02; // PTPv2
        buf[2..4].copy_from_slice(&64u16.to_be_bytes());
        buf[4] = domain;
        buf[6..8].copy_from_slice(&0x0000u16.to_be_bytes()); // flags
        let scaled_corr = correction_ns * 65536;
        buf[8..16].copy_from_slice(&scaled_corr.to_be_bytes());
        buf[20..28].copy_from_slice(&gm_id); // sourcePortIdentity.clockIdentity
        buf[28..30].copy_from_slice(&1u16.to_be_bytes()); // port
        buf[30..32].copy_from_slice(&seq.to_be_bytes());
        buf[32] = 0x05; // control
        buf[33] = 0x00; // logMessageInterval = 1s

        // Announce body
        buf[44..46].copy_from_slice(&37i16.to_be_bytes()); // currentUtcOffset
        buf[47] = 128; // priority1
        buf[48] = 6; // clockClass (GPS)
        buf[49] = 0x20; // clockAccuracy (<25ns)
        buf[50..52].copy_from_slice(&0x1234u16.to_be_bytes()); // variance
        buf[52] = 128; // priority2
        buf[53..61].copy_from_slice(&gm_id);
        buf[61..63].copy_from_slice(&0u16.to_be_bytes()); // stepsRemoved
        buf[63] = 0x20; // GPS
        buf
    }

    pub fn make_test_sync_packet(domain: u8, gm_id: [u8; 8], seq: u16) -> Vec<u8> {
        let mut buf = vec![0u8; 44];
        buf[0] = 0x00; // Sync
        buf[1] = 0x02; // PTPv2
        buf[2..4].copy_from_slice(&44u16.to_be_bytes());
        buf[4] = domain;
        buf[6..8].copy_from_slice(&0x0200u16.to_be_bytes()); // twoStepFlag
        buf[20..28].copy_from_slice(&gm_id);
        buf[28..30].copy_from_slice(&1u16.to_be_bytes());
        buf[30..32].copy_from_slice(&seq.to_be_bytes());
        buf[32] = 0x00;
        buf[33] = 0xFE; // -2 (4/sec)
        buf
    }

    #[test]
    fn test_decode_announce_and_sync() {
        let gm_id = [0x00, 0x11, 0x22, 0xFF, 0xFE, 0x33, 0x44, 0x55];
        let ann = make_test_announce_packet(0, gm_id, 1, 100);
        let msg = decode_ptp_payload(&ann, 1.0).expect("announce must decode");
        assert_eq!(msg.header.message_type, PtpMessageType::Announce);
        assert_eq!(msg.header.domain_number, 0);
        assert_eq!(msg.header.clock_identity, "00:11:22:ff:fe:33:44:55");
        assert_eq!(msg.header.correction_field_raw, 100 * 65536);
        assert!((msg.header.correction_field_ns - 100.0).abs() < 1e-4);

        let ann_body = msg.announce.expect("announce body present");
        assert_eq!(ann_body.clock_class, 6);
        assert_eq!(ann_body.clock_accuracy_description, "< 25 ns");
        assert_eq!(ann_body.time_source_description, "GPS");
        assert_eq!(ann_body.grandmaster_identity, "00:11:22:ff:fe:33:44:55");

        let sync = make_test_sync_packet(0, gm_id, 1);
        let s_msg = decode_ptp_payload(&sync, 1.0).expect("sync must decode");
        assert_eq!(s_msg.header.message_type, PtpMessageType::Sync);
        assert!(s_msg.header.two_step);
    }

    #[test]
    fn test_domain_mismatch_detected() {
        let gm_id = [0x00, 0x11, 0x22, 0xFF, 0xFE, 0x33, 0x44, 0x55];
        let f1 = (Duration::from_millis(0), make_test_announce_packet(0, gm_id, 1, 0));
        let f2 = (Duration::from_millis(1000), make_test_announce_packet(127, gm_id, 2, 0));
        let f3 = (Duration::from_millis(2000), make_test_announce_packet(0, gm_id, 3, 0));

        let report = analyze_ptp_frames(&[f1, f2, f3]);
        assert_eq!(report.domains_observed, vec![0, 127]);
        let has_mismatch = report.verdicts.iter().any(|v| v.verdict_type == "DomainMismatch");
        assert!(has_mismatch, "DomainMismatch verdict must be produced");
    }

    #[test]
    fn test_multiple_grandmasters_detected() {
        let gm_a = [0x00, 0x11, 0x22, 0xFF, 0xFE, 0x33, 0x44, 0x01];
        let gm_b = [0x00, 0x11, 0x22, 0xFF, 0xFE, 0x33, 0x44, 0x02];

        let f1 = (Duration::from_millis(0), make_test_announce_packet(0, gm_a, 1, 0));
        let f2 = (Duration::from_millis(1000), make_test_announce_packet(0, gm_b, 1, 0));
        let f3 = (Duration::from_millis(2000), make_test_announce_packet(0, gm_a, 2, 0));

        let report = analyze_ptp_frames(&[f1, f2, f3]);
        let has_multi_gm = report.verdicts.iter().any(|v| v.verdict_type == "MultipleGrandmasters");
        assert!(has_multi_gm, "MultipleGrandmasters verdict must be produced");
    }

    #[test]
    fn test_truncated_garbage_never_panics() {
        assert!(decode_ptp_payload(&[], 0.0).is_none());
        assert!(decode_ptp_payload(&[0x0B], 0.0).is_none());
        assert!(decode_ptp_payload(&[0x0B, 0x02, 0x00, 0x20], 0.0).is_none());
        assert!(decode_ptp_payload(&[0xFF; 33], 0.0).is_none());

        // 34 bytes but non-PTPv2 version
        let mut corrupt = vec![0u8; 34];
        corrupt[1] = 0x01; // PTPv1
        assert!(decode_ptp_payload(&corrupt, 0.0).is_none());

        // Garbage frame extraction
        assert!(extract_ptp_payload(&[0xde, 0xad, 0xbe, 0xef]).is_none());
    }

    pub fn wrap_udp(src_ip: [u8; 4], dst_ip: [u8; 4], src_port: u16, dst_port: u16, payload: &[u8]) -> Vec<u8> {
        let mut frame = Vec::new();
        frame.extend_from_slice(&[0x01, 0x00, 0x5e, 0x00, 0x01, 0x81]);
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

    #[test]
    fn test_generate_and_parse_ptp_fixtures() {
        let gm_clean = [0x00, 0x11, 0x22, 0xFF, 0xFE, 0x33, 0x44, 0x55];
        let mut clean_frames = Vec::new();
        for i in 0..6 {
            let ts = Duration::from_secs(i);
            let ann = make_test_announce_packet(0, gm_clean, i as u16 + 1, 0);
            clean_frames.push((ts, wrap_udp([192, 168, 1, 50], PTP_MULTICAST_IPV4, PTP_GENERAL_PORT, PTP_GENERAL_PORT, &ann)));
            let sync = make_test_sync_packet(0, gm_clean, i as u16 + 1);
            clean_frames.push((ts + Duration::from_millis(250), wrap_udp([192, 168, 1, 50], PTP_MULTICAST_IPV4, PTP_EVENT_PORT, PTP_EVENT_PORT, &sync)));
        }
        write_test_pcap("harness/fixtures/time-av/ptp_clean.pcap", &clean_frames);
        let rep_clean = parse_ptp_pcap("harness/fixtures/time-av/ptp_clean.pcap").expect("parse ptp clean");
        assert_eq!(rep_clean.domains_observed, vec![0]);
        assert_eq!(rep_clean.grandmasters.len(), 1);
        assert_eq!(rep_clean.accuracy_claim.status, "Withheld");

        // Domain mismatch fixture
        let mut mismatch_frames = Vec::new();
        mismatch_frames.push((Duration::from_millis(0), wrap_udp([192, 168, 1, 50], PTP_MULTICAST_IPV4, PTP_GENERAL_PORT, PTP_GENERAL_PORT, &make_test_announce_packet(0, gm_clean, 1, 0))));
        mismatch_frames.push((Duration::from_millis(1000), wrap_udp([192, 168, 1, 51], PTP_MULTICAST_IPV4, PTP_GENERAL_PORT, PTP_GENERAL_PORT, &make_test_announce_packet(127, gm_clean, 2, 0))));
        mismatch_frames.push((Duration::from_millis(2000), wrap_udp([192, 168, 1, 50], PTP_MULTICAST_IPV4, PTP_GENERAL_PORT, PTP_GENERAL_PORT, &make_test_announce_packet(0, gm_clean, 3, 0))));
        write_test_pcap("harness/fixtures/time-av/ptp_domain_mismatch.pcap", &mismatch_frames);
        let rep_mismatch = parse_ptp_pcap("harness/fixtures/time-av/ptp_domain_mismatch.pcap").expect("parse mismatch");
        assert!(rep_mismatch.verdicts.iter().any(|v| v.verdict_type == "DomainMismatch"));

        // Multi GM fixture
        let gm_other = [0x00, 0x11, 0x22, 0xFF, 0xFE, 0x33, 0x44, 0x99];
        let mut multi_gm_frames = Vec::new();
        multi_gm_frames.push((Duration::from_millis(0), wrap_udp([192, 168, 1, 50], PTP_MULTICAST_IPV4, PTP_GENERAL_PORT, PTP_GENERAL_PORT, &make_test_announce_packet(0, gm_clean, 1, 0))));
        multi_gm_frames.push((Duration::from_millis(1000), wrap_udp([192, 168, 1, 52], PTP_MULTICAST_IPV4, PTP_GENERAL_PORT, PTP_GENERAL_PORT, &make_test_announce_packet(0, gm_other, 1, 0))));
        multi_gm_frames.push((Duration::from_millis(2000), wrap_udp([192, 168, 1, 50], PTP_MULTICAST_IPV4, PTP_GENERAL_PORT, PTP_GENERAL_PORT, &make_test_announce_packet(0, gm_clean, 2, 0))));
        write_test_pcap("harness/fixtures/time-av/ptp_multi_gm.pcap", &multi_gm_frames);
        let rep_multi = parse_ptp_pcap("harness/fixtures/time-av/ptp_multi_gm.pcap").expect("parse multi gm");
        assert!(rep_multi.verdicts.iter().any(|v| v.verdict_type == "MultipleGrandmasters"));

        // GM change fixture
        let mut change_frames = Vec::new();
        change_frames.push((Duration::from_millis(0), wrap_udp([192, 168, 1, 50], PTP_MULTICAST_IPV4, PTP_GENERAL_PORT, PTP_GENERAL_PORT, &make_test_announce_packet(0, gm_clean, 1, 0))));
        change_frames.push((Duration::from_millis(1000), wrap_udp([192, 168, 1, 50], PTP_MULTICAST_IPV4, PTP_GENERAL_PORT, PTP_GENERAL_PORT, &make_test_announce_packet(0, gm_clean, 2, 0))));
        change_frames.push((Duration::from_millis(2000), wrap_udp([192, 168, 1, 52], PTP_MULTICAST_IPV4, PTP_GENERAL_PORT, PTP_GENERAL_PORT, &make_test_announce_packet(0, gm_other, 1, 0))));
        write_test_pcap("harness/fixtures/time-av/ptp_gm_change.pcap", &change_frames);
        let rep_change = parse_ptp_pcap("harness/fixtures/time-av/ptp_gm_change.pcap").expect("parse gm change");
        assert!(rep_change.verdicts.iter().any(|v| v.verdict_type == "GrandmasterChange"));

        // Short window fixture
        let short_frames = vec![
            (Duration::from_millis(0), wrap_udp([192, 168, 1, 50], PTP_MULTICAST_IPV4, PTP_GENERAL_PORT, PTP_GENERAL_PORT, &make_test_announce_packet(0, gm_clean, 1, 0))),
            (Duration::from_millis(300), wrap_udp([192, 168, 1, 50], PTP_MULTICAST_IPV4, PTP_GENERAL_PORT, PTP_GENERAL_PORT, &make_test_announce_packet(0, gm_clean, 2, 0))),
        ];
        write_test_pcap("harness/fixtures/time-av/ptp_short_window.pcap", &short_frames);
        let rep_short = parse_ptp_pcap("harness/fixtures/time-av/ptp_short_window.pcap").expect("parse short");
        assert!(rep_short.verdicts.iter().any(|v| v.verdict_type == "CaptureWindowTooShort"));

        // Truncated fixture
        let trunc_frames = vec![
            (Duration::from_millis(0), wrap_udp([192, 168, 1, 50], PTP_MULTICAST_IPV4, PTP_GENERAL_PORT, PTP_GENERAL_PORT, &[0x0B, 0x02, 0x00])),
            (Duration::from_millis(100), vec![0xFF; 20]),
        ];
        write_test_pcap("harness/fixtures/time-av/ptp_truncated.pcap", &trunc_frames);
        let rep_trunc = parse_ptp_pcap("harness/fixtures/time-av/ptp_truncated.pcap").expect("parse trunc");
        assert_eq!(rep_trunc.ptp_packets, 0);
    }

    #[test]
    fn test_short_capture_window_withholds() {
        let gm_id = [0x00, 0x11, 0x22, 0xFF, 0xFE, 0x33, 0x44, 0x55];
        let f1 = (Duration::from_millis(0), make_test_announce_packet(0, gm_id, 1, 0));
        let f2 = (Duration::from_millis(500), make_test_announce_packet(0, gm_id, 2, 0));

        let report = analyze_ptp_frames(&[f1, f2]);
        let withheld = report.verdicts.iter().any(|v| v.verdict_type == "CaptureWindowTooShort");
        assert!(withheld, "Too short capture window must withhold stability verdicts");
        assert_eq!(report.accuracy_claim.status, "Withheld");
    }
}
