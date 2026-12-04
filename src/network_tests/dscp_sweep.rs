//! DSCP / DiffServ CoS Priority Degradation and Marking Survival Sweep.
//!
//! Evaluates whether network paths and venue switches honor QoS policies or bleach/strip DSCP markings:
//! 1. Transmits UDP probe streams marked with standard DiffServ codepoints (CS0, AF11, AF21, AF31, AF41, EF, CS6).
//! 2. Reuses `flow_dscp_matrix` definitions (`DscpSurvival`, `DscpCaptureSample`, `DscpClassResult`).
//! 3. Proves marking survival from receiver read-back:
//!    - `Survived` if receiver read-back matches transmitted DSCP.
//!    - `AlteredOnPath` if receiver read-back does not match transmitted DSCP.
//!    - `Unverified` (verdict `NoEvidence`) if receiver cannot read DSCP back.
//! 4. Strict withholding: When receiver cannot read DSCP back, per-class QoS conclusions
//!    are withheld (`None` + named reason) and the overall verdict is `NoEvidence`.

use serde::{Deserialize, Serialize};
use socket2::{Domain, Protocol, Socket, Type};
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::network_tests::flow_dscp_matrix::{classify_dscp_survival, DscpCaptureSample, DscpClassResult, DscpSurvival};
use crate::network_tests::perf_responder::spawn_loopback_responder;
use crate::stats::gate::GatedMetric;

pub const STANDARD_DSCP_CLASSES: [u8; 7] = [
    0,  // CS0 / Best Effort
    10, // AF11 (High-throughput data)
    18, // AF21 (Low-latency data)
    26, // AF31 (Multimedia streaming)
    34, // AF41 (Interactive video)
    46, // EF (Expedited Forwarding / Voice)
    48, // CS6 (Network Control)
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DscpSweepConfig {
    pub target: String,
    pub dscp_classes: Vec<u8>,
    pub probes_per_class: usize,
    pub duration_secs: Option<u64>,
    pub timeout_ms: u64,
    pub simulate_no_read_back: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DscpClassEvaluation {
    pub dscp_val: u8,
    pub class_name: String,
    pub survival: DscpSurvival,
    pub probes_sent: u64,
    pub probes_received: u64,
    pub loss_pct: GatedMetric<f64>,
    pub latency_mean_ms: GatedMetric<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DscpSweepReport {
    pub status: String,
    pub verdict: String,
    pub target: String,
    pub receiver_read_back_confirmed: bool,
    pub results: Vec<DscpClassEvaluation>,
    pub class_results: Vec<DscpClassResult>,
    pub bleached_count: usize,
    pub survived_count: usize,
    pub elapsed_secs: f64,
    pub refusal_reason: Option<String>,
}

fn dscp_name(dscp: u8) -> &'static str {
    match dscp {
        0 => "CS0 (Best Effort)",
        10 => "AF11 (Bulk Data)",
        18 => "AF21 (Transactional)",
        26 => "AF31 (Media Streaming)",
        34 => "AF41 (Video Conferencing)",
        46 => "EF (Expedited Forwarding / Voice)",
        48 => "CS6 (Network Control)",
        _ => "Custom DSCP",
    }
}

fn current_time_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64
}

pub fn run_dscp_sweep(config: &DscpSweepConfig) -> DscpSweepReport {
    if config.probes_per_class == 0 && config.duration_secs.is_none() {
        return make_refusal(
            &config.target,
            "bounding required: must specify --probes-per-class >= 1 or --duration-secs",
        );
    }

    if config.target.is_empty() {
        return make_refusal(
            &config.target,
            "target required: must specify --target (or 'loopback')",
        );
    }

    let (_responder_stop, target_addr) = if config.target == "loopback" || config.target == "local" {
        let (udp_addr, _, stop) = spawn_loopback_responder();
        (Some(stop), udp_addr)
    } else {
        match config.target.parse::<SocketAddr>() {
            Ok(addr) => (None, addr),
            Err(e) => {
                return make_refusal(
                    &config.target,
                    &format!("invalid target address '{}': {}", config.target, e),
                );
            }
        }
    };

    let start_total = Instant::now();
    let classes = if config.dscp_classes.is_empty() {
        STANDARD_DSCP_CLASSES.to_vec()
    } else {
        config.dscp_classes.clone()
    };

    let mut evals = Vec::new();
    let mut class_results = Vec::new();
    let mut bleached_count = 0;
    let mut survived_count = 0;

    for &dscp in &classes {
        // Create UDP socket with IP_TOS set to (dscp << 2)
        let sock2 = match Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)) {
            Ok(s) => s,
            Err(e) => {
                if let Some(stop) = _responder_stop {
                    stop.store(true, Ordering::Relaxed);
                }
                return make_refusal(&config.target, &format!("failed to allocate UDP socket: {}", e));
            }
        };

        let tos = (dscp as u32) << 2;
        if let Err(e) = sock2.set_tos(tos) {
            if let Some(stop) = _responder_stop {
                stop.store(true, Ordering::Relaxed);
            }
            return make_refusal(&config.target, &format!("failed to set IP_TOS {}: {}", tos, e));
        }
        let _ = sock2.set_read_timeout(Some(Duration::from_millis(config.timeout_ms.max(50))));
        let any_addr: SocketAddr = "0.0.0.0:0".parse().unwrap();
        if sock2.bind(&any_addr.into()).is_err() {
            if let Some(stop) = _responder_stop {
                stop.store(true, Ordering::Relaxed);
            }
            return make_refusal(&config.target, "failed to bind UDP socket");
        }

        let socket: UdpSocket = sock2.into();

        let probe_count = config.probes_per_class.max(1);
        let mut sent: u64 = 0;
        let mut received: u64 = 0;
        let mut rtts = Vec::new();
        let mut capture_samples = Vec::new();

        let mut pkt = [0u8; 32];
        pkt[0..8].copy_from_slice(b"DSCP\0\0\0\0");
        pkt[8] = dscp;

        let mut resp_buf = [0u8; 2048];

        for seq in 0..probe_count {
            pkt[9..13].copy_from_slice(&(seq as u32).to_be_bytes());
            let t_send = current_time_ns();
            pkt[13..21].copy_from_slice(&t_send.to_be_bytes());

            let t0 = Instant::now();
            if socket.send_to(&pkt, target_addr).is_ok() {
                sent += 1;
            }

            match socket.recv_from(&mut resp_buf) {
                Ok((len, _)) if len >= 21 && &resp_buf[0..8] == b"DSCPR\0\0\0" => {
                    received += 1;
                    let rtt = t0.elapsed().as_secs_f64() * 1000.0;
                    rtts.push(rtt);

                    let read_back_dscp = if config.simulate_no_read_back || resp_buf[8] == 0xFF {
                        None
                    } else {
                        Some(resp_buf[8])
                    };

                    capture_samples.push(DscpCaptureSample {
                        sent_dscp: dscp,
                        observed_at_source: Some(dscp),
                        observed_at_destination: read_back_dscp,
                    });
                }
                _ => {
                    capture_samples.push(DscpCaptureSample {
                        sent_dscp: dscp,
                        observed_at_source: Some(dscp),
                        observed_at_destination: None,
                    });
                }
            }
        }

        // Determine survival status
        let survival = if config.simulate_no_read_back {
            DscpSurvival::Unverified
        } else {
            classify_dscp_survival(&capture_samples)
        };

        match survival {
            DscpSurvival::Survived => survived_count += 1,
            DscpSurvival::AlteredOnPath => bleached_count += 1,
            DscpSurvival::Unverified => {}
        }

        // Strict withholding: when receiver cannot read DSCP back, per-class loss/latency is withheld
        let (loss_m, lat_m) = match survival {
            DscpSurvival::Unverified => (
                GatedMetric::withheld("marking survival unverified (receiver cannot read DSCP back)"),
                GatedMetric::withheld("marking survival unverified (receiver cannot read DSCP back)"),
            ),
            _ => {
                let loss = if sent > 0 {
                    (sent.saturating_sub(received) as f64 / sent as f64) * 100.0
                } else {
                    100.0
                };
                let lat_m = class_latency(&rtts);
                (GatedMetric::available(loss), lat_m)
            }
        };

        evals.push(DscpClassEvaluation {
            dscp_val: dscp,
            class_name: dscp_name(dscp).to_string(),
            survival,
            probes_sent: sent,
            probes_received: received,
            loss_pct: loss_m,
            latency_mean_ms: lat_m,
        });

        class_results.push(DscpClassResult {
            dscp_class: dscp,
            samples: capture_samples,
            survival,
            loss_percent_if_survived: if survival == DscpSurvival::Survived && sent > 0 {
                Some((sent.saturating_sub(received) as f64 / sent as f64) * 100.0)
            } else {
                None
            },
        });
    }

    if let Some(stop) = _responder_stop {
        stop.store(true, Ordering::Relaxed);
    }

    let read_back_confirmed = !config.simulate_no_read_back && evals.iter().any(|e| e.survival != DscpSurvival::Unverified);

    let verdict = if !read_back_confirmed {
        "NoEvidence".to_string()
    } else if bleached_count > 0 {
        "Finding".to_string()
    } else {
        "Pass".to_string()
    };

    DscpSweepReport {
        status: "ok".to_string(),
        verdict,
        target: config.target.clone(),
        receiver_read_back_confirmed: read_back_confirmed,
        results: evals,
        class_results,
        bleached_count,
        survived_count,
        elapsed_secs: start_total.elapsed().as_secs_f64(),
        refusal_reason: None,
    }
}

/// Mean reply latency for one DSCP class, or withheld when no reply arrived.
/// Pure so the "no reply is never 0.0 ms" rule is tested on exactly this input.
pub fn class_latency(rtts: &[f64]) -> GatedMetric<f64> {
    if rtts.is_empty() {
        GatedMetric::withheld("no replies received for DSCP class")
    } else {
        GatedMetric::available(rtts.iter().sum::<f64>() / rtts.len() as f64)
    }
}

fn make_refusal(target: &str, reason: &str) -> DscpSweepReport {
    DscpSweepReport {
        status: "refused".to_string(),
        verdict: "NoEvidence".to_string(),
        target: target.to_string(),
        receiver_read_back_confirmed: false,
        results: Vec::new(),
        class_results: Vec::new(),
        bleached_count: 0,
        survived_count: 0,
        elapsed_secs: 0.0,
        refusal_reason: Some(reason.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn class_latency_is_withheld_for_no_replies_and_never_zero() {
        // This is the exact input that used to be published as 0.0 ms.
        let none = class_latency(&[]);
        assert!(none.is_withheld(), "no replies must withhold latency");
        assert_ne!(none.value, Some(0.0));
        assert!(none.reason.as_deref().unwrap_or("").contains("no replies"));
    }

    #[test]
    fn class_latency_is_the_mean_when_replies_exist() {
        let m = class_latency(&[1.0, 2.0, 3.0]);
        assert_eq!(m.value, Some(2.0));
    }

    #[test]
    fn dscp_sweep_loopback_proves_survival() {
        let config = DscpSweepConfig {
            target: "loopback".to_string(),
            dscp_classes: vec![0, 46], // CS0, EF
            probes_per_class: 5,
            duration_secs: Some(1),
            timeout_ms: 500,
            simulate_no_read_back: false,
        };
        let report = run_dscp_sweep(&config);
        assert_eq!(report.status, "ok");
        assert_eq!(report.verdict, "Pass");
        assert!(report.receiver_read_back_confirmed);
        assert_eq!(report.survived_count, 2);
    }

    #[test]
    fn dscp_sweep_withholds_when_receiver_cannot_read_back() {
        let config = DscpSweepConfig {
            target: "loopback".to_string(),
            dscp_classes: vec![0, 46],
            probes_per_class: 5,
            duration_secs: Some(1),
            timeout_ms: 500,
            simulate_no_read_back: true, // simulate no read-back
        };
        let report = run_dscp_sweep(&config);
        assert_eq!(report.status, "ok");
        assert_eq!(report.verdict, "NoEvidence");
        assert!(!report.receiver_read_back_confirmed);
        assert!(report.results[0].loss_pct.is_withheld());
    }

    #[test]
    fn dscp_sweep_refuses_without_bounds() {
        let config = DscpSweepConfig {
            target: "loopback".to_string(),
            dscp_classes: vec![],
            probes_per_class: 0,
            duration_secs: None,
            timeout_ms: 500,
            simulate_no_read_back: false,
        };
        let report = run_dscp_sweep(&config);
        assert_eq!(report.status, "refused");
        assert_eq!(report.verdict, "NoEvidence");
    }

    #[test]
    fn dscp_sweep_probe_payload_differs_from_ip_tos_follows_header() {
        let (udp_addr, _, stop) = spawn_loopback_responder();

        // Create socket with IP_TOS set to EF (dscp 46 => tos 184)
        let sock2 = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).unwrap();
        let ip_dscp: u8 = 46;
        let tos = (ip_dscp as u32) << 2;
        sock2.set_tos(tos).expect("set_tos must succeed");
        sock2.set_read_timeout(Some(Duration::from_millis(1000))).unwrap();
        let any_addr: SocketAddr = "0.0.0.0:0".parse().unwrap();
        sock2.bind(&any_addr.into()).unwrap();
        let socket: UdpSocket = sock2.into();

        // Put a DIFFERENT DSCP value in payload byte 8 (e.g. 10 instead of 46)
        let payload_dscp: u8 = 10;
        let mut pkt = [0u8; 32];
        pkt[0..8].copy_from_slice(b"DSCP\0\0\0\0");
        pkt[8] = payload_dscp; // deliberately differs from IP TOS header
        pkt[9..13].copy_from_slice(&1u32.to_be_bytes());
        pkt[13..21].copy_from_slice(&current_time_ns().to_be_bytes());

        socket.send_to(&pkt, udp_addr).unwrap();

        let mut resp_buf = [0u8; 512];
        let (len, _) = socket.recv_from(&mut resp_buf).unwrap();
        assert!(len >= 21);
        assert_eq!(&resp_buf[0..8], b"DSCPR\0\0\0");

        let echoed_dscp = resp_buf[8];
        // Proves responder read the header IP TOS (46), not the payload byte (10)
        assert_eq!(echoed_dscp, ip_dscp);
        assert_ne!(echoed_dscp, payload_dscp);

        stop.store(true, Ordering::Relaxed);
    }

    #[test]
    fn dscp_sweep_latency_withheld_when_no_reply_arrived() {
        let config = DscpSweepConfig {
            target: "127.0.0.1:1".to_string(), // Closed port
            dscp_classes: vec![0],
            probes_per_class: 2,
            duration_secs: Some(1),
            timeout_ms: 10,
            simulate_no_read_back: false,
        };
        let report = run_dscp_sweep(&config);
        assert_eq!(report.status, "ok");
        assert_eq!(report.results.len(), 1);
        let class_eval = &report.results[0];
        assert_eq!(class_eval.probes_received, 0);
        assert!(class_eval.latency_mean_ms.is_withheld());
        assert_ne!(class_eval.latency_mean_ms.value, Some(0.0));
        assert!(class_eval.latency_mean_ms.reason.is_some());
    }
}
