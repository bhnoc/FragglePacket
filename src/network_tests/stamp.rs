//! RFC 8762 STAMP (Simple Two-way Active Measurement Protocol) unauthenticated mode.
//!
//! Implements:
//! 1. 44-byte unauthenticated STAMP Session-Sender test packet (RFC 8762 Section 4.1).
//! 2. 44-byte unauthenticated STAMP Session-Reflector test packet (RFC 8762 Section 4.2.1).
//! 3. NTP 64-bit timestamp formatting and parsing.
//! 4. RFC 5357 / RFC 8762 error estimate formatting (Sync flag, Scale, Multiplier).
//! 5. Bounded session-sender and session-reflector loops over UDP.
//! 6. Strict one-way delay gating: forward/return delay is reported ONLY when an
//!    attested synchronized clock verdict (from `clock_guard`) is supplied; otherwise
//!    one-way delay is withheld (`None` + named reason) and RTT alone is reported.
//! 7. RTT percentiles gated by minimum sample size via `crate::stats::gate`.

use serde::{Deserialize, Serialize};
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::network_tests::clock_guard::ClockVerdict;
use crate::stats::gate::{gated_percentile, GatedMetric};

/// Offset between Unix Epoch (1970-01-01) and NTP Epoch (1900-01-01) in seconds.
pub const NTP_UNIX_OFFSET_SECS: u64 = 2_208_988_800;

/// Default STAMP UDP port per RFC 8762.
pub const DEFAULT_STAMP_PORT: u16 = 862;
/// Unauthenticated STAMP packet size is exactly 44 octets.
pub const STAMP_PACKET_LEN: usize = 44;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum StampError {
    #[error("packet too short: expected 44 bytes, got {0}")]
    PacketTooShort(usize),
    #[error("invalid sender packet: MBZ field not zero")]
    MbzNotZero,
    #[error("I/O error: {0}")]
    Io(String),
}

/// 44-octet STAMP Session-Sender packet (RFC 8762 Section 4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct StampSenderPacket {
    pub seq_num: u32,
    pub timestamp_ntp: u64,
    pub error_estimate: u16,
    // 30 octets MBZ
}

impl StampSenderPacket {
    pub fn new(seq_num: u32, timestamp_ntp: u64, error_estimate: u16) -> Self {
        Self {
            seq_num,
            timestamp_ntp,
            error_estimate,
        }
    }

    pub fn encode(&self) -> [u8; STAMP_PACKET_LEN] {
        let mut buf = [0u8; STAMP_PACKET_LEN];
        buf[0..4].copy_from_slice(&self.seq_num.to_be_bytes());
        buf[4..12].copy_from_slice(&self.timestamp_ntp.to_be_bytes());
        buf[12..14].copy_from_slice(&self.error_estimate.to_be_bytes());
        // Bytes 14..44 remain 0x00 (MBZ)
        buf
    }

    pub fn decode(buf: &[u8]) -> Result<Self, StampError> {
        if buf.len() < STAMP_PACKET_LEN {
            return Err(StampError::PacketTooShort(buf.len()));
        }
        let seq_num = u32::from_be_bytes(buf[0..4].try_into().unwrap());
        let timestamp_ntp = u64::from_be_bytes(buf[4..12].try_into().unwrap());
        let error_estimate = u16::from_be_bytes(buf[12..14].try_into().unwrap());

        // Validate MBZ (bytes 14..44)
        if buf[14..44].iter().any(|&b| b != 0) {
            return Err(StampError::MbzNotZero);
        }

        Ok(Self {
            seq_num,
            timestamp_ntp,
            error_estimate,
        })
    }
}

/// 44-octet STAMP Session-Reflector packet in unauthenticated mode (RFC 8762 Section 4.2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct StampReflectorPacket {
    pub seq_num: u32,
    pub timestamp_ntp: u64,
    pub error_estimate: u16,
    pub receive_timestamp_ntp: u64,
    pub sender_seq_num: u32,
    pub sender_timestamp_ntp: u64,
    pub sender_error_estimate: u16,
    pub sender_ttl: u8,
}

impl StampReflectorPacket {
    pub fn encode(&self) -> [u8; STAMP_PACKET_LEN] {
        let mut buf = [0u8; STAMP_PACKET_LEN];
        buf[0..4].copy_from_slice(&self.seq_num.to_be_bytes());
        buf[4..12].copy_from_slice(&self.timestamp_ntp.to_be_bytes());
        buf[12..14].copy_from_slice(&self.error_estimate.to_be_bytes());
        buf[14..16].copy_from_slice(&[0u8, 0u8]); // MBZ
        buf[16..24].copy_from_slice(&self.receive_timestamp_ntp.to_be_bytes());
        buf[24..28].copy_from_slice(&self.sender_seq_num.to_be_bytes());
        buf[28..36].copy_from_slice(&self.sender_timestamp_ntp.to_be_bytes());
        buf[36..38].copy_from_slice(&self.sender_error_estimate.to_be_bytes());
        buf[38..40].copy_from_slice(&[0u8, 0u8]); // MBZ
        buf[40] = self.sender_ttl;
        buf[41..44].copy_from_slice(&[0u8, 0u8, 0u8]); // MBZ
        buf
    }

    pub fn decode(buf: &[u8]) -> Result<Self, StampError> {
        if buf.len() < STAMP_PACKET_LEN {
            return Err(StampError::PacketTooShort(buf.len()));
        }
        let seq_num = u32::from_be_bytes(buf[0..4].try_into().unwrap());
        let timestamp_ntp = u64::from_be_bytes(buf[4..12].try_into().unwrap());
        let error_estimate = u16::from_be_bytes(buf[12..14].try_into().unwrap());
        let receive_timestamp_ntp = u64::from_be_bytes(buf[16..24].try_into().unwrap());
        let sender_seq_num = u32::from_be_bytes(buf[24..28].try_into().unwrap());
        let sender_timestamp_ntp = u64::from_be_bytes(buf[28..36].try_into().unwrap());
        let sender_error_estimate = u16::from_be_bytes(buf[36..38].try_into().unwrap());
        let sender_ttl = buf[40];

        Ok(Self {
            seq_num,
            timestamp_ntp,
            error_estimate,
            receive_timestamp_ntp,
            sender_seq_num,
            sender_timestamp_ntp,
            sender_error_estimate,
            sender_ttl,
        })
    }
}

/// Convert `SystemTime` to 64-bit NTP timestamp.
pub fn system_time_to_ntp(t: SystemTime) -> u64 {
    let dur = t.duration_since(UNIX_EPOCH).unwrap_or(Duration::ZERO);
    let ntp_secs = (dur.as_secs() + NTP_UNIX_OFFSET_SECS) as u32;
    let ntp_frac = (((dur.subsec_nanos() as u64) << 32) / 1_000_000_000) as u32;
    ((ntp_secs as u64) << 32) | (ntp_frac as u64)
}

/// Convert 64-bit NTP timestamp back to `SystemTime`.
pub fn ntp_to_system_time(ntp: u64) -> SystemTime {
    let ntp_secs = (ntp >> 32) as u64;
    let ntp_frac = (ntp & 0xFFFF_FFFF) as u64;
    let unix_secs = ntp_secs.saturating_sub(NTP_UNIX_OFFSET_SECS);
    let nanos = ((ntp_frac as u128 * 1_000_000_000) >> 32) as u32;
    UNIX_EPOCH + Duration::new(unix_secs, nanos)
}

/// Compute signed difference (t2 - t1) in milliseconds between two NTP timestamps.
pub fn ntp_delta_ms(t_earlier: u64, t_later: u64) -> f64 {
    let t1_time = ntp_to_system_time(t_earlier);
    let t2_time = ntp_to_system_time(t_later);
    if t2_time >= t1_time {
        let diff = t2_time.duration_since(t1_time).unwrap_or(Duration::ZERO);
        diff.as_secs_f64() * 1000.0
    } else {
        let diff = t1_time.duration_since(t2_time).unwrap_or(Duration::ZERO);
        -(diff.as_secs_f64() * 1000.0)
    }
}

/// Construct RFC 5357 error estimate field.
pub fn encode_error_estimate(sync: bool, multiplier: u8, scale: u8) -> u16 {
    let s_bit = if sync { 0x8000 } else { 0x0000 };
    let scale_bits = ((scale as u16) & 0x3F) << 8;
    let mult_bits = (multiplier as u16) & 0xFF;
    s_bit | scale_bits | mult_bits
}

/// Parse RFC 5357 error estimate field.
pub fn decode_error_estimate(ee: u16) -> (bool, u8, u8) {
    let sync = (ee & 0x8000) != 0;
    let scale = ((ee >> 8) & 0x3F) as u8;
    let mult = (ee & 0xFF) as u8;
    (sync, scale, mult)
}

/// STAMP reflector session configuration.
#[derive(Debug, Clone)]
pub struct StampReflectorConfig {
    pub bind_addr: String,
    pub max_packets: Option<usize>,
    pub duration_secs: Option<u64>,
}

/// Summary report from a reflector session.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct StampReflectorReport {
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refusal_reason: Option<String>,
    pub bind_addr: String,
    pub packets_reflected: usize,
    pub duration_elapsed_secs: f64,
}

/// Run an unauthenticated STAMP reflector loop over UDP.
pub fn run_stamp_reflector(config: &StampReflectorConfig) -> StampReflectorReport {
    // Rule: Every probe path is bounded and refuses without explicit bounds
    if config.max_packets.is_none() && config.duration_secs.is_none() {
        return StampReflectorReport {
            status: "refused".to_string(),
            refusal_reason: Some("bounding required: must specify explicit --max-packets or --duration-secs".to_string()),
            bind_addr: config.bind_addr.clone(),
            packets_reflected: 0,
            duration_elapsed_secs: 0.0,
        };
    }

    let socket = match UdpSocket::bind(&config.bind_addr) {
        Ok(s) => s,
        Err(e) => {
            return StampReflectorReport {
                status: "refused".to_string(),
                refusal_reason: Some(format!("failed to bind STAMP reflector to '{}': {}", config.bind_addr, e)),
                bind_addr: config.bind_addr.clone(),
                packets_reflected: 0,
                duration_elapsed_secs: 0.0,
            };
        }
    };

    let timeout = Duration::from_millis(200);
    socket.set_read_timeout(Some(timeout)).ok();

    let start = Instant::now();
    let max_packets = config.max_packets.unwrap_or(usize::MAX);
    let max_dur = config.duration_secs.map(Duration::from_secs).unwrap_or(Duration::from_secs(3600));

    let mut packets_reflected = 0;
    let mut reflector_seq: u32 = 0;
    let mut buf = [0u8; 1500];

    while packets_reflected < max_packets && start.elapsed() < max_dur {
        match socket.recv_from(&mut buf) {
            Ok((n, src)) => {
                if n < STAMP_PACKET_LEN {
                    continue;
                }
                let rx_time = SystemTime::now();
                let rx_ntp = system_time_to_ntp(rx_time);

                if let Ok(sender_pkt) = StampSenderPacket::decode(&buf[..n]) {
                    let tx_time = SystemTime::now();
                    let tx_ntp = system_time_to_ntp(tx_time);

                    let reflector_pkt = StampReflectorPacket {
                        seq_num: reflector_seq,
                        timestamp_ntp: tx_ntp,
                        error_estimate: encode_error_estimate(true, 1, 0),
                        receive_timestamp_ntp: rx_ntp,
                        sender_seq_num: sender_pkt.seq_num,
                        sender_timestamp_ntp: sender_pkt.timestamp_ntp,
                        sender_error_estimate: sender_pkt.error_estimate,
                        sender_ttl: 64,
                    };

                    let resp_bytes = reflector_pkt.encode();
                    if socket.send_to(&resp_bytes, src).is_ok() {
                        packets_reflected += 1;
                        reflector_seq = reflector_seq.wrapping_add(1);
                    }
                }
            }
            Err(e) => {
                if e.kind() != std::io::ErrorKind::WouldBlock && e.kind() != std::io::ErrorKind::TimedOut {
                    // Non-timeout socket error
                    break;
                }
            }
        }
    }

    StampReflectorReport {
        status: "ok".to_string(),
        refusal_reason: None,
        bind_addr: config.bind_addr.clone(),
        packets_reflected,
        duration_elapsed_secs: start.elapsed().as_secs_f64(),
    }
}

/// STAMP sender configuration.
#[derive(Debug, Clone)]
pub struct StampSenderConfig {
    pub target: SocketAddr,
    pub max_probes: Option<usize>,
    pub duration_secs: Option<u64>,
    pub interval: Duration,
    pub timeout: Duration,
    pub clock_guard: Option<ClockVerdict>,
}

/// One-way delay measurement record.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct OneWayDelays {
    pub forward_delay_ms: f64,
    pub return_delay_ms: f64,
}

/// Single probe result from sender.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct StampProbeResult {
    pub seq_num: u32,
    pub rtt_ms: Option<f64>,
    pub one_way: Option<OneWayDelays>,
    pub loss: bool,
}

/// Complete sender diagnostic report.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct StampSenderReport {
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refusal_reason: Option<String>,
    pub target: String,
    pub probes_sent: usize,
    pub probes_received: usize,
    pub loss_rate: f64,
    pub rtt_p50_ms: GatedMetric<f64>,
    pub rtt_p90_ms: GatedMetric<f64>,
    pub rtt_p99_ms: GatedMetric<f64>,
    pub clock_sync_attested: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub one_way_withheld_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub forward_delay_p50_ms: Option<GatedMetric<f64>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub return_delay_p50_ms: Option<GatedMetric<f64>>,
    pub samples: Vec<StampProbeResult>,
}

/// Run an unauthenticated STAMP sender session.
pub fn run_stamp_sender(config: &StampSenderConfig) -> StampSenderReport {
    // Rule: Every probe path is bounded and refuses without explicit bounds
    if config.max_probes.is_none() && config.duration_secs.is_none() {
        return StampSenderReport {
            status: "refused".to_string(),
            refusal_reason: Some("bounding required: must specify explicit --max-probes or --duration-secs".to_string()),
            target: config.target.to_string(),
            probes_sent: 0,
            probes_received: 0,
            loss_rate: 0.0,
            rtt_p50_ms: GatedMetric::withheld("refused: bounding required"),
            rtt_p90_ms: GatedMetric::withheld("refused: bounding required"),
            rtt_p99_ms: GatedMetric::withheld("refused: bounding required"),
            clock_sync_attested: false,
            one_way_withheld_reason: Some("bounding required".to_string()),
            forward_delay_p50_ms: None,
            return_delay_p50_ms: None,
            samples: Vec::new(),
        };
    }

    let bind_str = if config.target.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
    let socket = match UdpSocket::bind(bind_str) {
        Ok(s) => s,
        Err(e) => {
            return StampSenderReport {
                status: "refused".to_string(),
                refusal_reason: Some(format!("failed to bind client UDP socket: {}", e)),
                target: config.target.to_string(),
                probes_sent: 0,
                probes_received: 0,
                loss_rate: 0.0,
                rtt_p50_ms: GatedMetric::withheld("socket bind failure"),
                rtt_p90_ms: GatedMetric::withheld("socket bind failure"),
                rtt_p99_ms: GatedMetric::withheld("socket bind failure"),
                clock_sync_attested: false,
                one_way_withheld_reason: Some(format!("socket bind failure: {}", e)),
                forward_delay_p50_ms: None,
                return_delay_p50_ms: None,
                samples: Vec::new(),
            };
        }
    };
    socket.set_read_timeout(Some(config.timeout)).ok();

    let clock_permitted = config.clock_guard.as_ref().map(|g| g.permits_one_way_claim()).unwrap_or(false);
    let clock_withheld_reason = if let Some(guard) = &config.clock_guard {
        if !guard.permits_one_way_claim() {
            Some(format!("clock sync not attested: {}", guard.explanation))
        } else {
            None
        }
    } else {
        Some("clock sync not attested: supply a passing --clock-guard-json file".to_string())
    };

    let start = Instant::now();
    let max_probes = config.max_probes.unwrap_or(usize::MAX);
    let max_dur = config.duration_secs.map(Duration::from_secs).unwrap_or(Duration::from_secs(3600));

    let mut probes_sent = 0;
    let mut probes_received = 0;
    let mut samples = Vec::new();
    let mut rtt_samples = Vec::new();
    let mut forward_delay_samples = Vec::new();
    let mut return_delay_samples = Vec::new();

    let mut recv_buf = [0u8; 1500];

    for seq in 0..(max_probes as u32) {
        if start.elapsed() >= max_dur {
            break;
        }

        let send_time = Instant::now();
        let send_sys_time = SystemTime::now();
        let t1_ntp = system_time_to_ntp(send_sys_time);

        let sender_pkt = StampSenderPacket {
            seq_num: seq,
            timestamp_ntp: t1_ntp,
            error_estimate: encode_error_estimate(clock_permitted, 1, 0),
        };

        if socket.send_to(&sender_pkt.encode(), config.target).is_err() {
            samples.push(StampProbeResult {
                seq_num: seq,
                rtt_ms: None,
                one_way: None,
                loss: true,
            });
            probes_sent += 1;
            continue;
        }
        probes_sent += 1;

        // Await reply
        let mut got_reply = false;
        while send_time.elapsed() < config.timeout {
            match socket.recv_from(&mut recv_buf) {
                Ok((n, _)) if n >= STAMP_PACKET_LEN => {
                    let t4_instant = Instant::now();
                    let t4_ntp = system_time_to_ntp(SystemTime::now());

                    if let Ok(reflector_pkt) = StampReflectorPacket::decode(&recv_buf[..n]) {
                        if reflector_pkt.sender_seq_num == seq {
                            got_reply = true;
                            let rtt_ms = t4_instant.duration_since(send_time).as_secs_f64() * 1000.0;
                            rtt_samples.push(rtt_ms);
                            probes_received += 1;

                            let one_way = if clock_permitted {
                                let fwd = ntp_delta_ms(reflector_pkt.sender_timestamp_ntp, reflector_pkt.receive_timestamp_ntp);
                                let ret = ntp_delta_ms(reflector_pkt.timestamp_ntp, t4_ntp);
                                forward_delay_samples.push(fwd);
                                return_delay_samples.push(ret);
                                Some(OneWayDelays {
                                    forward_delay_ms: fwd,
                                    return_delay_ms: ret,
                                })
                            } else {
                                None
                            };

                            samples.push(StampProbeResult {
                                seq_num: seq,
                                rtt_ms: Some(rtt_ms),
                                one_way,
                                loss: false,
                            });
                            break;
                        }
                    }
                }
                _ => break,
            }
        }

        if !got_reply {
            samples.push(StampProbeResult {
                seq_num: seq,
                rtt_ms: None,
                one_way: None,
                loss: true,
            });
        }

        if config.interval > Duration::ZERO {
            std::thread::sleep(config.interval);
        }
    }

    let loss_rate = if probes_sent > 0 {
        ((probes_sent - probes_received) as f64) / (probes_sent as f64)
    } else {
        0.0
    };

    let rtt_p50 = gated_percentile(&rtt_samples, 50.0);
    let rtt_p90 = gated_percentile(&rtt_samples, 90.0);
    let rtt_p99 = gated_percentile(&rtt_samples, 99.0);

    let (fwd_p50, ret_p50) = if clock_permitted {
        (
            Some(gated_percentile(&forward_delay_samples, 50.0)),
            Some(gated_percentile(&return_delay_samples, 50.0)),
        )
    } else {
        (None, None)
    };

    StampSenderReport {
        status: "ok".to_string(),
        refusal_reason: None,
        target: config.target.to_string(),
        probes_sent,
        probes_received,
        loss_rate,
        rtt_p50_ms: rtt_p50,
        rtt_p90_ms: rtt_p90,
        rtt_p99_ms: rtt_p99,
        clock_sync_attested: clock_permitted,
        one_way_withheld_reason: clock_withheld_reason,
        forward_delay_p50_ms: fwd_p50,
        return_delay_p50_ms: ret_p50,
        samples,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_stamp_sender_packet_encode_decode() {
        let pkt = StampSenderPacket {
            seq_num: 42,
            timestamp_ntp: 0x1234_5678_9ABC_DEF0,
            error_estimate: 0x8001,
        };
        let encoded = pkt.encode();
        assert_eq!(encoded.len(), 44);
        assert_eq!(&encoded[0..4], &42u32.to_be_bytes());
        assert_eq!(&encoded[4..12], &0x1234_5678_9ABC_DEF0u64.to_be_bytes());
        assert_eq!(&encoded[12..14], &0x8001u16.to_be_bytes());
        // MBZ check
        for &b in &encoded[14..44] {
            assert_eq!(b, 0);
        }

        let decoded = StampSenderPacket::decode(&encoded).unwrap();
        assert_eq!(decoded, pkt);
    }

    #[test]
    fn test_stamp_reflector_packet_encode_decode() {
        let pkt = StampReflectorPacket {
            seq_num: 101,
            timestamp_ntp: 0x2222_2222_2222_2222,
            error_estimate: 0x8002,
            receive_timestamp_ntp: 0x1111_1111_1111_1111,
            sender_seq_num: 100,
            sender_timestamp_ntp: 0x0000_1111_2222_3333,
            sender_error_estimate: 0x8001,
            sender_ttl: 64,
        };
        let encoded = pkt.encode();
        assert_eq!(encoded.len(), 44);
        let decoded = StampReflectorPacket::decode(&encoded).unwrap();
        assert_eq!(decoded, pkt);
    }

    #[test]
    fn test_stamp_ntp_timestamp_roundtrip() {
        let now = SystemTime::now();
        let ntp = system_time_to_ntp(now);
        let roundtrip = ntp_to_system_time(ntp);
        let diff = now.duration_since(roundtrip).or_else(|_| roundtrip.duration_since(now)).unwrap();
        // Precision within microsecond
        assert!(diff.as_micros() < 2);
    }

    #[test]
    fn test_stamp_error_estimate_encoding() {
        let ee = encode_error_estimate(true, 15, 3);
        let (sync, scale, mult) = decode_error_estimate(ee);
        assert!(sync);
        assert_eq!(scale, 3);
        assert_eq!(mult, 15);
    }

    #[test]
    fn test_reflector_and_sender_loopback() {
        // Run reflector in thread on loopback
        let port = 18620;
        let reflector_config = StampReflectorConfig {
            bind_addr: format!("127.0.0.1:{}", port),
            max_packets: Some(5),
            duration_secs: Some(5),
        };

        let handle = std::thread::spawn(move || {
            run_stamp_reflector(&reflector_config)
        });

        // Small sleep for reflector bind
        std::thread::sleep(Duration::from_millis(50));

        let sender_config = StampSenderConfig {
            target: format!("127.0.0.1:{}", port).parse().unwrap(),
            max_probes: Some(5),
            duration_secs: Some(5),
            interval: Duration::from_millis(10),
            timeout: Duration::from_millis(500),
            clock_guard: None,
        };

        let report = run_stamp_sender(&sender_config);
        let ref_report = handle.join().unwrap();

        assert_eq!(report.status, "ok");
        assert_eq!(report.probes_received, 5);
        assert_eq!(ref_report.packets_reflected, 5);
        // Without clock guard, one-way is withheld!
        assert!(!report.clock_sync_attested);
        assert!(report.one_way_withheld_reason.is_some());
        assert!(report.forward_delay_p50_ms.is_none());
    }
}
