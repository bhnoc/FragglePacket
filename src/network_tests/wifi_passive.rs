//! Passive 802.11 monitor-mode frame analysis from pcap or live capture.
//!
//! Evaluates:
//! 1. Deauth and disassociation frame rates (observation window >= 30 seconds).
//! 2. Evil twin detection against an operator-supplied expected BSSID set.
//! 3. Data frame retry-bit ratio (sample gate >= 20 data frames).
//! 4. Radiotap FCS-failure counters.
//!
//! Offline pcap works on any OS without root. Live monitor mode capture is
//! Linux-only and root-only; on other platforms or without root it cleanly
//! refuses with `NoEvidence`.
//!
//! NEVER transmits. Passive listener only.
//! BSSIDs and SSIDs are redacted by default via salted labels; `--show-ids` to disable.

use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::Path;

use super::wifi_nl80211::label_for_ssid;

/// Rule evaluation status for an individual gate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RuleStatus {
    Pass,
    Finding(String),
    Withheld(String),
}

/// Overall verdict for `wifi-passive`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PassiveVerdict {
    Pass,
    DeauthDisassocFloodDetected,
    EvilTwinDetected,
    HighRetryRatioDetected,
    FcsFailuresDetected,
    Withheld,
    NoEvidence,
}

/// Parsed Radiotap header flags and metadata.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct RadiotapInfo {
    pub header_len: usize,
    pub has_bad_fcs: bool,
    pub has_fcs_flag: bool,
    pub signal_dbm: Option<i8>,
    pub rate_mbps: Option<f64>,
    pub freq_mhz: Option<u16>,
}

/// Decoded 802.11 MAC Frame.
#[derive(Debug, Clone, PartialEq)]
pub struct DecodedFrame {
    pub frame_type: u8, // 0: mgmt, 1: ctrl, 2: data
    pub subtype: u8,
    pub retry: bool,
    pub protected: bool,
    pub addr1: [u8; 6], // DA / RA
    pub addr2: [u8; 6], // SA / TA
    pub addr3: [u8; 6], // BSSID
    pub ssid: Option<String>,
    pub is_deauth_or_disassoc: bool,
    pub reason_code: Option<u16>,
}

/// Single captured packet summary.
#[derive(Debug, Clone, PartialEq)]
pub struct AnalyzedPacket {
    pub timestamp_sec: f64,
    pub radiotap: RadiotapInfo,
    pub frame: Option<DecodedFrame>,
}

/// Result of passive capture analysis.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PassiveAnalysisReport {
    pub verdict: PassiveVerdict,
    pub duration_secs: f64,
    pub total_packets: usize,
    pub valid_80211_frames: usize,
    pub data_frames: usize,
    pub retry_data_frames: usize,
    pub retry_ratio: Option<f64>,
    pub deauth_disassoc_frames: usize,
    pub deauth_disassoc_rate_per_sec: Option<f64>,
    pub fcs_checked_frames: usize,
    pub fcs_failed_frames: usize,
    pub observed_bssids: Vec<String>,
    pub observed_ssids: Vec<String>,
    pub deauth_rule_status: RuleStatus,
    pub evil_twin_rule_status: RuleStatus,
    pub retry_rule_status: RuleStatus,
    pub fcs_rule_status: RuleStatus,
    pub findings: Vec<String>,
    pub withheld_reasons: Vec<String>,
}

/// Parses Radiotap header from byte slice according to IEEE 802.11 radiotap standard.
pub fn parse_radiotap(bytes: &[u8]) -> Result<(RadiotapInfo, &[u8]), &'static str> {
    if bytes.len() < 8 {
        return Err("buffer too short for radiotap header");
    }
    let it_len = u16::from_le_bytes([bytes[2], bytes[3]]) as usize;
    if bytes.len() < it_len || it_len < 8 {
        return Err("radiotap length field invalid or exceeds packet size");
    }

    // Read bitmap of present fields (extended if bit 31 set)
    let mut present_words = Vec::new();
    let mut off = 4;
    while off + 4 <= it_len {
        let mask = u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]]);
        present_words.push(mask);
        off += 4;
        if (mask & 0x8000_0000) == 0 {
            break;
        }
    }

    if present_words.is_empty() {
        return Err("radiotap present bitmap absent");
    }

    let mask0 = present_words[0];
    let mut cursor = off;
    let mut info = RadiotapInfo {
        header_len: it_len,
        has_bad_fcs: false,
        has_fcs_flag: false,
        signal_dbm: None,
        rate_mbps: None,
        freq_mhz: None,
    };

    // Bit 0: TSFT (8 bytes, align 8)
    if (mask0 & 0x0000_0001) != 0 {
        cursor = (cursor + 7) & !7;
        cursor += 8;
    }

    // Bit 1: Flags (1 byte, align 1)
    if (mask0 & 0x0000_0002) != 0 {
        if cursor < it_len {
            let flags = bytes[cursor];
            info.has_fcs_flag = true;
            if (flags & 0x40) != 0 {
                info.has_bad_fcs = true;
            }
            cursor += 1;
        }
    }

    // Bit 2: Rate (1 byte, align 1)
    if (mask0 & 0x0000_0004) != 0 {
        if cursor < it_len {
            info.rate_mbps = Some(bytes[cursor] as f64 * 0.5);
            cursor += 1;
        }
    }

    // Bit 3: Channel (4 bytes: u16 freq, u16 flags, align 2)
    if (mask0 & 0x0000_0008) != 0 {
        cursor = (cursor + 1) & !1;
        if cursor + 4 <= it_len {
            info.freq_mhz = Some(u16::from_le_bytes([bytes[cursor], bytes[cursor + 1]]));
            cursor += 4;
        }
    }

    // Bit 4: FHSS (2 bytes, align 2)
    if (mask0 & 0x0000_0010) != 0 {
        cursor = (cursor + 1) & !1;
        cursor += 2;
    }

    // Bit 5: Antenna signal (1 byte signed dBm, align 1)
    if (mask0 & 0x0000_0020) != 0 {
        if cursor < it_len {
            info.signal_dbm = Some(bytes[cursor] as i8);
            cursor += 1;
        }
    }

    // Bit 6: Antenna noise (1 byte signed dBm, align 1)
    if (mask0 & 0x0000_0040) != 0 {
        cursor += 1;
    }

    // Bit 14: RX flags (2 bytes, align 2) - also check bad FCS flag
    if (mask0 & 0x0000_4000) != 0 {
        cursor = (cursor + 1) & !1;
        if cursor + 2 <= it_len {
            let rx_flags = u16::from_le_bytes([bytes[cursor], bytes[cursor + 1]]);
            info.has_fcs_flag = true;
            if (rx_flags & 0x0002) != 0 {
                info.has_bad_fcs = true;
            }
        }
    }

    let payload = &bytes[it_len..];
    Ok((info, payload))
}

/// Parses an 802.11 MAC frame from raw frame bytes.
pub fn parse_80211_frame(bytes: &[u8]) -> Result<DecodedFrame, &'static str> {
    if bytes.len() < 24 {
        return Err("frame too short for 802.11 MAC header");
    }

    let fc = u16::from_le_bytes([bytes[0], bytes[1]]);
    let frame_type = ((fc >> 2) & 0x03) as u8;
    let subtype = ((fc >> 4) & 0x0F) as u8;
    let retry = (fc & 0x0800) != 0;
    let protected = (fc & 0x4000) != 0;

    let mut addr1 = [0u8; 6];
    let mut addr2 = [0u8; 6];
    let mut addr3 = [0u8; 6];

    addr1.copy_from_slice(&bytes[4..10]);
    addr2.copy_from_slice(&bytes[10..16]);
    addr3.copy_from_slice(&bytes[16..22]);

    let is_deauth_or_disassoc = frame_type == 0 && (subtype == 10 || subtype == 12);
    let mut reason_code = None;
    if is_deauth_or_disassoc && bytes.len() >= 26 {
        reason_code = Some(u16::from_le_bytes([bytes[24], bytes[25]]));
    }

    // Parse SSID from beacon (subtype 8) or probe response (subtype 5)
    let mut ssid = None;
    if frame_type == 0 && (subtype == 8 || subtype == 5) && bytes.len() >= 36 {
        let ie_bytes = &bytes[36..];
        let mut off = 0;
        while off + 2 <= ie_bytes.len() {
            let element_id = ie_bytes[off];
            let element_len = ie_bytes[off + 1] as usize;
            if off + 2 + element_len > ie_bytes.len() {
                break;
            }
            if element_id == 0 {
                // Element ID 0: SSID
                let raw_ssid = &ie_bytes[off + 2..off + 2 + element_len];
                ssid = Some(String::from_utf8_lossy(raw_ssid).to_string());
                break;
            }
            off += 2 + element_len;
        }
    }

    Ok(DecodedFrame {
        frame_type,
        subtype,
        retry,
        protected,
        addr1,
        addr2,
        addr3,
        ssid,
        is_deauth_or_disassoc,
        reason_code,
    })
}

/// Formats a 6-byte MAC into a standard colon-separated hex string.
pub fn format_mac(addr: &[u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        addr[0], addr[1], addr[2], addr[3], addr[4], addr[5]
    )
}

/// Parses a MAC string into a 6-byte array.
pub fn parse_mac_str(s: &str) -> Option<[u8; 6]> {
    let clean = s.trim().to_lowercase();
    let parts: Vec<&str> = clean.split(':').collect();
    if parts.len() != 6 {
        return None;
    }
    let mut out = [0u8; 6];
    for (i, p) in parts.iter().enumerate() {
        out[i] = u8::from_str_radix(p, 16).ok()?;
    }
    Some(out)
}

/// Evaluates passive capture packets against WIDS, retry, and FCS rules.
pub fn evaluate_passive_packets(
    packets: &[AnalyzedPacket],
    expected_bssids: Option<&HashSet<String>>,
    show_ids: bool,
    salt: &str,
) -> PassiveAnalysisReport {
    if packets.is_empty() {
        return PassiveAnalysisReport {
            verdict: PassiveVerdict::NoEvidence,
            duration_secs: 0.0,
            total_packets: 0,
            valid_80211_frames: 0,
            data_frames: 0,
            retry_data_frames: 0,
            retry_ratio: None,
            deauth_disassoc_frames: 0,
            deauth_disassoc_rate_per_sec: None,
            fcs_checked_frames: 0,
            fcs_failed_frames: 0,
            observed_bssids: Vec::new(),
            observed_ssids: Vec::new(),
            deauth_rule_status: RuleStatus::Withheld("no packets in capture".to_string()),
            evil_twin_rule_status: RuleStatus::Withheld("no packets in capture".to_string()),
            retry_rule_status: RuleStatus::Withheld("no packets in capture".to_string()),
            fcs_rule_status: RuleStatus::Withheld("no packets in capture".to_string()),
            findings: vec!["zero packets analyzed".to_string()],
            withheld_reasons: vec!["capture empty".to_string()],
        };
    }

    let min_ts = packets.iter().map(|p| p.timestamp_sec).fold(f64::INFINITY, f64::min);
    let max_ts = packets.iter().map(|p| p.timestamp_sec).fold(f64::NEG_INFINITY, f64::max);
    let duration_secs = if max_ts >= min_ts && min_ts.is_finite() {
        max_ts - min_ts
    } else {
        0.0
    };

    let mut valid_80211_frames = 0;
    let mut data_frames = 0;
    let mut retry_data_frames = 0;
    let mut deauth_disassoc_frames = 0;
    let mut fcs_checked_frames = 0;
    let mut fcs_failed_frames = 0;

    let mut raw_bssids = HashSet::new();
    let mut raw_ssids = HashSet::new();

    // Map each SSID to the set of BSSIDs broadcasting it
    let mut ssid_to_bssids: HashMap<String, HashSet<String>> = HashMap::new();

    for p in packets {
        if p.radiotap.has_fcs_flag {
            fcs_checked_frames += 1;
            if p.radiotap.has_bad_fcs {
                fcs_failed_frames += 1;
            }
        }

        if let Some(ref f) = p.frame {
            valid_80211_frames += 1;

            let bssid_str = format_mac(&f.addr3);
            raw_bssids.insert(bssid_str.clone());

            if let Some(ref s) = f.ssid {
                if !s.is_empty() {
                    raw_ssids.insert(s.clone());
                    ssid_to_bssids.entry(s.clone()).or_default().insert(bssid_str.clone());
                }
            }

            if f.frame_type == 2 {
                data_frames += 1;
                if f.retry {
                    retry_data_frames += 1;
                }
            }

            if f.is_deauth_or_disassoc {
                deauth_disassoc_frames += 1;
            }
        }
    }

    let mut findings = Vec::new();
    let mut withheld_reasons = Vec::new();

    // Rule 1: Deauth / Disassoc rate
    // Window rule: >= 30.0 s of capture. Gated on its own window!
    let deauth_rate = if duration_secs > 0.0 {
        deauth_disassoc_frames as f64 / duration_secs
    } else {
        0.0
    };

    let deauth_rate_opt = if duration_secs > 0.0 {
        Some(deauth_rate)
    } else {
        None
    };

    let deauth_rule_status = if duration_secs < 30.0 {
        let reason = format!(
            "deauth rate evaluation requires at least 30.0s of capture (observed: {:.1}s)",
            duration_secs
        );
        withheld_reasons.push(reason.clone());
        RuleStatus::Withheld(reason)
    } else if deauth_rate > 5.0 || deauth_disassoc_frames >= 100 {
        let finding = format!(
            "deauth/disassoc flood detected: {} frames observed at {:.1} frames/sec over {:.1}s",
            deauth_disassoc_frames, deauth_rate, duration_secs
        );
        findings.push(finding.clone());
        RuleStatus::Finding(finding)
    } else {
        RuleStatus::Pass
    };

    // Rule 2: Evil Twin SSID / BSSID-set check
    let evil_twin_rule_status = match expected_bssids {
        Some(expected) if !expected.is_empty() => {
            let mut detected_rogues = Vec::new();

            // Normalize expected set to lowercase
            let norm_expected: HashSet<String> = expected.iter().map(|b| b.to_lowercase()).collect();

            // Find all legitimate SSIDs associated with expected BSSIDs
            let mut legitimate_ssids = HashSet::new();
            for (ssid, bss_set) in &ssid_to_bssids {
                if bss_set.iter().any(|b| norm_expected.contains(&b.to_lowercase())) {
                    legitimate_ssids.insert(ssid.clone());
                }
            }

            // Check if any expected SSID is broadcast by an unexpected BSSID
            for (ssid, bss_set) in &ssid_to_bssids {
                if legitimate_ssids.contains(ssid) {
                    for bss in bss_set {
                        if !norm_expected.contains(&bss.to_lowercase()) {
                            let display_bss = if show_ids {
                                bss.clone()
                            } else {
                                crate::load_guard::ap_identity::label_for_bssid(bss, salt)
                            };
                            let display_ssid = if show_ids {
                                ssid.clone()
                            } else {
                                label_for_ssid(ssid, salt)
                            };
                            detected_rogues.push((display_ssid, display_bss));
                        }
                    }
                }
            }

            if !detected_rogues.is_empty() {
                let mut msgs = Vec::new();
                for (s, b) in &detected_rogues {
                    let msg = format!("evil twin detected: SSID '{}' broadcast by rogue BSSID {}", s, b);
                    findings.push(msg.clone());
                    msgs.push(msg);
                }
                RuleStatus::Finding(msgs.join("; "))
            } else {
                RuleStatus::Pass
            }
        }
        _ => {
            let reason = "evil twin check withheld: no expected BSSID set supplied via --expected-bssids".to_string();
            withheld_reasons.push(reason.clone());
            RuleStatus::Withheld(reason)
        }
    };

    // Rule 3: Retry-bit ratio
    // Sample gate: >= 20 data frames
    let (retry_ratio, retry_rule_status) = if data_frames >= 20 {
        let ratio = retry_data_frames as f64 / data_frames as f64;
        let status = if ratio > 0.20 {
            let finding = format!(
                "high retry ratio: {:.1}% retry bit set across {} data frames (threshold: 20.0%)",
                ratio * 100.0,
                data_frames
            );
            findings.push(finding.clone());
            RuleStatus::Finding(finding)
        } else {
            RuleStatus::Pass
        };
        (Some(ratio), status)
    } else {
        let reason = format!(
            "retry ratio evaluation requires at least 20 data frames (observed: {})",
            data_frames
        );
        withheld_reasons.push(reason.clone());
        (None, RuleStatus::Withheld(reason))
    };

    // Rule 4: FCS-fail count
    let fcs_rule_status = if fcs_checked_frames > 0 {
        if fcs_failed_frames > 0 {
            let finding = format!(
                "FCS failures detected: {} failed frames out of {} checked ({:.1}%)",
                fcs_failed_frames,
                fcs_checked_frames,
                (fcs_failed_frames as f64 / fcs_checked_frames as f64) * 100.0
            );
            findings.push(finding.clone());
            RuleStatus::Finding(finding)
        } else {
            RuleStatus::Pass
        }
    } else {
        let reason = "FCS failure evaluation withheld: radiotap header missing FCS flags".to_string();
        withheld_reasons.push(reason.clone());
        RuleStatus::Withheld(reason)
    };

    // Determine overall verdict:
    // Positive finding fired => report finding.
    // Nothing fired and some window unmet => Withheld.
    // Pass only when every applicable rule's window was met.
    let verdict = if matches!(deauth_rule_status, RuleStatus::Finding(_)) {
        PassiveVerdict::DeauthDisassocFloodDetected
    } else if matches!(evil_twin_rule_status, RuleStatus::Finding(_)) {
        PassiveVerdict::EvilTwinDetected
    } else if matches!(retry_rule_status, RuleStatus::Finding(_)) {
        PassiveVerdict::HighRetryRatioDetected
    } else if matches!(fcs_rule_status, RuleStatus::Finding(_)) {
        PassiveVerdict::FcsFailuresDetected
    } else if matches!(deauth_rule_status, RuleStatus::Withheld(_))
        || matches!(evil_twin_rule_status, RuleStatus::Withheld(_))
        || matches!(retry_rule_status, RuleStatus::Withheld(_))
        || matches!(fcs_rule_status, RuleStatus::Withheld(_))
    {
        PassiveVerdict::Withheld
    } else {
        PassiveVerdict::Pass
    };

    let observed_bssids = raw_bssids
        .into_iter()
        .map(|b| {
            if show_ids {
                b
            } else {
                crate::load_guard::ap_identity::label_for_bssid(&b, salt)
            }
        })
        .collect();

    let observed_ssids = raw_ssids
        .into_iter()
        .map(|s| {
            if show_ids {
                s
            } else {
                label_for_ssid(&s, salt)
            }
        })
        .collect();

    PassiveAnalysisReport {
        verdict,
        duration_secs,
        total_packets: packets.len(),
        valid_80211_frames,
        data_frames,
        retry_data_frames,
        retry_ratio,
        deauth_disassoc_frames,
        deauth_disassoc_rate_per_sec: deauth_rate_opt,
        fcs_checked_frames,
        fcs_failed_frames,
        observed_bssids,
        observed_ssids,
        deauth_rule_status,
        evil_twin_rule_status,
        retry_rule_status,
        fcs_rule_status,
        findings,
        withheld_reasons,
    }
}

/// Reads and analyzes a PCAP file containing Radiotap or bare 802.11 frames.
pub fn analyze_pcap_file<P: AsRef<Path>>(
    path: P,
    expected_bssids: Option<&HashSet<String>>,
    show_ids: bool,
    salt: &str,
) -> Result<PassiveAnalysisReport, String> {
    use pcap_file::pcap::PcapReader;
    use std::fs::File;

    let file = File::open(path.as_ref()).map_err(|e| format!("failed to open pcap file: {e}"))?;
    let mut reader = PcapReader::new(file).map_err(|e| format!("failed to parse pcap header: {e}"))?;

    let mut packets = Vec::new();

    while let Some(pkt) = reader.next_packet() {
        let pkt = pkt.map_err(|e| format!("failed reading packet: {e}"))?;
        let ts_sec = pkt.timestamp.as_secs_f64();
        let data = pkt.data.as_ref();

        // Attempt radiotap parse first; if not radiotap, attempt bare 802.11
        if let Ok((radiotap, mac_bytes)) = parse_radiotap(data) {
            let frame = parse_80211_frame(mac_bytes).ok();
            packets.push(AnalyzedPacket {
                timestamp_sec: ts_sec,
                radiotap,
                frame,
            });
        } else if let Ok(frame) = parse_80211_frame(data) {
            packets.push(AnalyzedPacket {
                timestamp_sec: ts_sec,
                radiotap: RadiotapInfo::default(),
                frame: Some(frame),
            });
        }
    }

    Ok(evaluate_passive_packets(&packets, expected_bssids, show_ids, salt))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Constructs a synthetic Radiotap + 802.11 frame for unit tests.
    fn make_test_frame(
        has_bad_fcs: bool,
        frame_type: u8,
        subtype: u8,
        retry: bool,
        da: [u8; 6],
        sa: [u8; 6],
        bssid: [u8; 6],
        ssid: Option<&str>,
        deauth_reason: Option<u16>,
    ) -> Vec<u8> {
        let mut buf = Vec::new();

        // Radiotap header: len 12
        // present mask: TSFT(0) + Flags(1) = 0x0000_0003
        // flags: 0x40 if bad FCS else 0x10 (FCS present)
        buf.push(0); // version
        buf.push(0); // pad
        buf.extend_from_slice(&12u16.to_le_bytes()); // length: 12
        buf.extend_from_slice(&0x0000_0002u32.to_le_bytes()); // present: Flags bit only (mask = 2)

        let flags_val = if has_bad_fcs { 0x40 | 0x10 } else { 0x10 };
        buf.push(flags_val); // flags
        buf.push(0); // pad
        buf.push(0); // pad
        buf.push(0); // pad (align to 12)

        // 802.11 MAC header
        let mut fc: u16 = 0;
        fc |= ((frame_type as u16) & 0x03) << 2;
        fc |= ((subtype as u16) & 0x0F) << 4;
        if retry {
            fc |= 0x0800; // retry bit
        }

        buf.extend_from_slice(&fc.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes()); // duration
        buf.extend_from_slice(&da);
        buf.extend_from_slice(&sa);
        buf.extend_from_slice(&bssid);
        buf.extend_from_slice(&0u16.to_le_bytes()); // seq ctrl

        // Management frame extras
        if frame_type == 0 {
            if subtype == 8 || subtype == 5 {
                // Beacon / Probe Resp
                buf.extend_from_slice(&[0u8; 8]); // timestamp
                buf.extend_from_slice(&100u16.to_le_bytes()); // beacon interval
                buf.extend_from_slice(&0x0411u16.to_le_bytes()); // capab
                if let Some(s) = ssid {
                    buf.push(0); // Element ID 0: SSID
                    buf.push(s.len() as u8);
                    buf.extend_from_slice(s.as_bytes());
                }
            } else if (subtype == 10 || subtype == 12) && deauth_reason.is_some() {
                buf.extend_from_slice(&deauth_reason.unwrap().to_le_bytes());
            }
        } else if frame_type == 2 {
            // Data frame dummy payload
            buf.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd]);
        }

        buf
    }

    #[test]
    fn test_radiotap_and_80211_roundtrip() {
        let da = [0x02, 0x00, 0x00, 0x00, 0x01, 0x01];
        let sa = [0x02, 0x00, 0x00, 0x00, 0x01, 0x02];
        let bssid = [0x02, 0x00, 0x00, 0x00, 0x01, 0x03];
        let raw = make_test_frame(true, 0, 8, false, da, sa, bssid, Some("TestSSID"), None);

        let (rt, payload) = parse_radiotap(&raw).expect("parse radiotap");
        assert!(rt.has_bad_fcs);
        assert!(rt.has_fcs_flag);

        let frame = parse_80211_frame(payload).expect("parse 802.11");
        assert_eq!(frame.frame_type, 0);
        assert_eq!(frame.subtype, 8);
        assert!(!frame.retry);
        assert_eq!(frame.addr1, da);
        assert_eq!(frame.addr2, sa);
        assert_eq!(frame.addr3, bssid);
        assert_eq!(frame.ssid.as_deref(), Some("TestSSID"));
    }

    #[test]
    fn test_deauth_flood_detection() {
        let da = [0x02, 0x00, 0x00, 0x00, 0x01, 0x01];
        let sa = [0x02, 0x00, 0x00, 0x00, 0x01, 0x02];
        let bssid = [0x02, 0x00, 0x00, 0x00, 0x01, 0x03];

        let mut packets = Vec::new();
        // 105 deauth frames over 31.5 seconds -> 3.3 frames/sec, but total > 100
        for i in 0..105 {
            let raw = make_test_frame(false, 0, 12, false, da, sa, bssid, None, Some(7));
            let (rt, mac) = parse_radiotap(&raw).unwrap();
            let frame = parse_80211_frame(mac).ok();
            packets.push(AnalyzedPacket {
                timestamp_sec: i as f64 * 0.3,
                radiotap: rt,
                frame,
            });
        }

        let report = evaluate_passive_packets(&packets, None, true, "salt");
        assert_eq!(report.verdict, PassiveVerdict::DeauthDisassocFloodDetected);
        assert!(matches!(report.deauth_rule_status, RuleStatus::Finding(_)));
    }

    #[test]
    fn test_evil_twin_detection() {
        let bssid_legit = [0x02, 0x00, 0x00, 0x00, 0x01, 0x01];
        let bssid_rogue = [0x02, 0x00, 0x00, 0x00, 0x01, 0x99];

        let raw1 = make_test_frame(false, 0, 8, false, [0xff; 6], bssid_legit, bssid_legit, Some("Corporate"), None);
        let raw2 = make_test_frame(false, 0, 8, false, [0xff; 6], bssid_rogue, bssid_rogue, Some("Corporate"), None);

        let (rt1, m1) = parse_radiotap(&raw1).unwrap();
        let (rt2, m2) = parse_radiotap(&raw2).unwrap();

        let packets = vec![
            AnalyzedPacket { timestamp_sec: 1.0, radiotap: rt1, frame: parse_80211_frame(m1).ok() },
            AnalyzedPacket { timestamp_sec: 2.0, radiotap: rt2, frame: parse_80211_frame(m2).ok() },
        ];

        let mut expected = HashSet::new();
        expected.insert("02:00:00:00:01:01".to_string());

        let report = evaluate_passive_packets(&packets, Some(&expected), true, "salt");
        assert_eq!(report.verdict, PassiveVerdict::EvilTwinDetected);
        assert!(matches!(report.evil_twin_rule_status, RuleStatus::Finding(_)));
    }

    #[test]
    fn test_retry_ratio_detection() {
        let da = [0x02, 0x00, 0x00, 0x00, 0x01, 0x01];
        let sa = [0x02, 0x00, 0x00, 0x00, 0x01, 0x02];
        let bssid = [0x02, 0x00, 0x00, 0x00, 0x01, 0x03];

        let mut packets = Vec::new();
        // 30 data frames: 15 with retry bit (50% retry ratio, > 20% threshold)
        for i in 0..30 {
            let retry = i % 2 == 0;
            let raw = make_test_frame(false, 2, 0, retry, da, sa, bssid, None, None);
            let (rt, mac) = parse_radiotap(&raw).unwrap();
            packets.push(AnalyzedPacket {
                timestamp_sec: i as f64 * 0.1,
                radiotap: rt,
                frame: parse_80211_frame(mac).ok(),
            });
        }

        let report = evaluate_passive_packets(&packets, None, true, "salt");
        assert_eq!(report.verdict, PassiveVerdict::HighRetryRatioDetected);
        assert!(matches!(report.retry_rule_status, RuleStatus::Finding(_)));
        assert_eq!(report.retry_ratio, Some(0.5));
    }

    #[test]
    fn test_fcs_failure_detection() {
        let da = [0x02, 0x00, 0x00, 0x00, 0x01, 0x01];
        let sa = [0x02, 0x00, 0x00, 0x00, 0x01, 0x02];
        let bssid = [0x02, 0x00, 0x00, 0x00, 0x01, 0x03];

        let raw = make_test_frame(true, 2, 0, false, da, sa, bssid, None, None);
        let (rt, mac) = parse_radiotap(&raw).unwrap();
        let packets = vec![AnalyzedPacket {
            timestamp_sec: 1.0,
            radiotap: rt,
            frame: parse_80211_frame(mac).ok(),
        }];

        let report = evaluate_passive_packets(&packets, None, true, "salt");
        assert_eq!(report.verdict, PassiveVerdict::FcsFailuresDetected);
        assert_eq!(report.fcs_failed_frames, 1);
    }

    #[test]
    fn test_garbage_packet_does_not_panic() {
        let garbage = [0xde, 0xad, 0xbe, 0xef, 0x00, 0x11, 0x22];
        let _ = parse_radiotap(&garbage);
        let _ = parse_80211_frame(&garbage);
    }

    #[test]
    fn generate_fixture_pcaps() {
        use pcap_file::pcap::{PcapHeader, PcapPacket, PcapWriter};
        use pcap_file::DataLink;
        use std::fs::File;

        let fixture_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("harness/fixtures/wifi-linux");
        std::fs::create_dir_all(&fixture_dir).unwrap();

        let header = PcapHeader {
            datalink: DataLink::IEEE802_11_RADIOTAP,
            snaplen: 65535,
            ..Default::default()
        };

        // 1. passive_clean.pcap: >=35s duration, low retries, no deauth flood, expected BSSID
        {
            let path = fixture_dir.join("passive_clean.pcap");
            let file = File::create(&path).unwrap();
            let mut writer = PcapWriter::with_header(file, header).unwrap();
            let bssid = [0x02, 0x00, 0x00, 0x00, 0x01, 0x01];
            let client = [0x02, 0x00, 0x00, 0x00, 0x01, 0x02];

            // 35 seconds of packets
            for sec in 0..35 {
                // One beacon per second
                let beacon = make_test_frame(false, 0, 8, false, client, bssid, bssid, Some("VenueSecure"), None);
                let ts = std::time::Duration::from_secs(sec);
                writer.write_packet(&PcapPacket::new(ts, beacon.len() as u32, &beacon)).unwrap();

                // One data frame per second (with 1 retry at sec == 10)
                let retry = sec == 10;
                let data = make_test_frame(false, 2, 0, retry, client, bssid, bssid, None, None);
                let ts_data = ts + std::time::Duration::from_millis(100);
                writer.write_packet(&PcapPacket::new(ts_data, data.len() as u32, &data)).unwrap();
            }
        }

        // 2. passive_deauth_flood.pcap: 105 deauth frames over ~31 seconds
        {
            let path = fixture_dir.join("passive_deauth_flood.pcap");
            let file = File::create(&path).unwrap();
            let mut writer = PcapWriter::with_header(file, header).unwrap();
            let bssid = [0x02, 0x00, 0x00, 0x00, 0x01, 0x01];
            let victim = [0x02, 0x00, 0x00, 0x00, 0x01, 0x02];

            for i in 0..105 {
                let deauth = make_test_frame(false, 0, 12, false, victim, bssid, bssid, None, Some(7));
                let ts = std::time::Duration::from_millis(i * 300);
                writer.write_packet(&PcapPacket::new(ts, deauth.len() as u32, &deauth)).unwrap();
            }
        }

        // 3. passive_evil_twin.pcap: legitimate beacon and rogue beacon with same SSID
        {
            let path = fixture_dir.join("passive_evil_twin.pcap");
            let file = File::create(&path).unwrap();
            let mut writer = PcapWriter::with_header(file, header).unwrap();
            let bssid_legit = [0x02, 0x00, 0x00, 0x00, 0x01, 0x01];
            let bssid_rogue = [0x02, 0x00, 0x00, 0x00, 0x01, 0x99];
            let client = [0x02, 0x00, 0x00, 0x00, 0x01, 0x02];

            let b1 = make_test_frame(false, 0, 8, false, client, bssid_legit, bssid_legit, Some("VenueSecure"), None);
            let b2 = make_test_frame(false, 0, 8, false, client, bssid_rogue, bssid_rogue, Some("VenueSecure"), None);

            writer.write_packet(&PcapPacket::new(std::time::Duration::from_secs(1), b1.len() as u32, &b1)).unwrap();
            writer.write_packet(&PcapPacket::new(std::time::Duration::from_secs(2), b2.len() as u32, &b2)).unwrap();
        }

        // 4. passive_high_retry.pcap: 30 data frames, 18 retries (60%)
        {
            let path = fixture_dir.join("passive_high_retry.pcap");
            let file = File::create(&path).unwrap();
            let mut writer = PcapWriter::with_header(file, header).unwrap();
            let bssid = [0x02, 0x00, 0x00, 0x00, 0x01, 0x01];
            let client = [0x02, 0x00, 0x00, 0x00, 0x01, 0x02];

            for i in 0..30 {
                let retry = i < 18;
                let data = make_test_frame(false, 2, 0, retry, client, bssid, bssid, None, None);
                let ts = std::time::Duration::from_millis(i * 100);
                writer.write_packet(&PcapPacket::new(ts, data.len() as u32, &data)).unwrap();
            }
        }

        // 5. passive_bad_fcs.pcap: frame with bad FCS flag
        {
            let path = fixture_dir.join("passive_bad_fcs.pcap");
            let file = File::create(&path).unwrap();
            let mut writer = PcapWriter::with_header(file, header).unwrap();
            let bssid = [0x02, 0x00, 0x00, 0x00, 0x01, 0x01];
            let client = [0x02, 0x00, 0x00, 0x00, 0x01, 0x02];

            let bad_fcs_frame = make_test_frame(true, 2, 0, false, client, bssid, bssid, None, None);
            writer.write_packet(&PcapPacket::new(std::time::Duration::from_secs(1), bad_fcs_frame.len() as u32, &bad_fcs_frame)).unwrap();
        }

        // 6. malformed.pcap: garbage bytes
        {
            let path = fixture_dir.join("malformed.pcap");
            std::fs::write(&path, b"\xd4\xc3\xb2\xa1\x02\x00\x04\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff\x00\x00\x7f\x00\x00\x00\x01\x02\x03\x04\x05").unwrap();
        }
    }
}
