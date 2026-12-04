//! RFC 2544 Benchmarking Methodology for Network Interconnect Devices.
//!
//! Implements:
//! 1. Throughput: Adaptive binary search for maximum rate with zero frame loss.
//! 2. Latency: Round-trip time percentiles and 95% bootstrap confidence intervals at zero-loss rate.
//! 3. Frame loss rate: Frame loss percentage across offered load rates.
//! 4. Back-to-back frames: Maximum frame burst delivered without frame loss.
//! 5. Standard frame sizes: 64, 128, 256, 512, 1024, 1280, 1518 octets.
//! 6. Userspace rate caveat & gating: Userspace UDP sockets cannot achieve hardware line rate
//!    for small frames (64 bytes); line-rate claims above sender's measured achievable PPS are withheld.
//! 7. Minimum sample size gating via `crate::stats::gate` and `crate::stats::bootstrap_ci`.

use serde::{Deserialize, Serialize};
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::network_tests::perf_responder::spawn_loopback_responder;
use crate::stats::bootstrap::{bootstrap_ci, BootstrapCi, BootstrapConfig, StatisticKind};
use crate::stats::gate::{gated_percentile, GatedMetric};

pub const STANDARD_FRAME_SIZES: [usize; 7] = [64, 128, 256, 512, 1024, 1280, 1518];

pub const USERSPACE_PPS_CAVEAT: &str =
    "Userspace UDP socket transmission cannot achieve hardware line-rate small-frame (64-byte) testing; \
     line-rate claims above sender measured achievable rate are withheld.";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Rfc2544Config {
    pub target: String,
    pub frame_sizes: Vec<usize>,
    pub max_trials: usize,
    pub trial_secs: f64,
    pub max_rate_mbps: f64,
    pub min_rate_mbps: f64,
    pub loss_tolerance_pct: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FrameSizeResult {
    pub frame_size: usize,
    pub zero_loss_throughput_mbps: GatedMetric<f64>,
    pub zero_loss_pps: GatedMetric<f64>,
    pub achievable_sender_pps: f64,
    pub line_rate_claim: GatedMetric<String>,
    pub latency_samples_count: usize,
    pub latency_mean_ms: GatedMetric<f64>,
    pub latency_ci_ms: Option<BootstrapCi>,
    pub latency_p50_ms: GatedMetric<f64>,
    pub latency_p90_ms: GatedMetric<f64>,
    pub frame_loss_at_max_rate_pct: Option<f64>,
    pub back_to_back_frames: GatedMetric<u64>,
    pub trials_executed: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Rfc2544Report {
    pub status: String,
    pub verdict: String,
    pub target: String,
    pub caveat: String,
    pub results: Vec<FrameSizeResult>,
    pub elapsed_secs: f64,
    pub refusal_reason: Option<String>,
}

fn current_time_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64
}

pub fn run_rfc2544_suite(config: &Rfc2544Config) -> Rfc2544Report {
    if config.max_trials == 0 || config.trial_secs <= 0.0 {
        return Rfc2544Report {
            status: "refused".to_string(),
            verdict: "NoEvidence".to_string(),
            target: config.target.clone(),
            caveat: USERSPACE_PPS_CAVEAT.to_string(),
            results: Vec::new(),
            elapsed_secs: 0.0,
            refusal_reason: Some("bounding required: --max-trials >= 1 and --trial-secs > 0 required".to_string()),
        };
    }

    if config.target.is_empty() {
        return Rfc2544Report {
            status: "refused".to_string(),
            verdict: "NoEvidence".to_string(),
            target: config.target.clone(),
            caveat: USERSPACE_PPS_CAVEAT.to_string(),
            results: Vec::new(),
            elapsed_secs: 0.0,
            refusal_reason: Some("target required: must supply --target (or 'loopback')".to_string()),
        };
    }

    // Determine target socket address (spawning ephemeral loopback responder if target == "loopback")
    let (_responder_stop, target_addr) = if config.target == "loopback" || config.target == "local" {
        let (udp_addr, _, stop) = spawn_loopback_responder();
        (Some(stop), udp_addr)
    } else {
        match config.target.parse::<SocketAddr>() {
            Ok(addr) => (None, addr),
            Err(e) => {
                return Rfc2544Report {
                    status: "refused".to_string(),
                    verdict: "NoEvidence".to_string(),
                    target: config.target.clone(),
                    caveat: USERSPACE_PPS_CAVEAT.to_string(),
                    results: Vec::new(),
                    elapsed_secs: 0.0,
                    refusal_reason: Some(format!("invalid target address '{}': {}", config.target, e)),
                };
            }
        }
    };

    let start_total = Instant::now();
    let socket = match UdpSocket::bind("0.0.0.0:0") {
        Ok(s) => s,
        Err(e) => {
            return Rfc2544Report {
                status: "refused".to_string(),
                verdict: "NoEvidence".to_string(),
                target: config.target.clone(),
                caveat: USERSPACE_PPS_CAVEAT.to_string(),
                results: Vec::new(),
                elapsed_secs: 0.0,
                refusal_reason: Some(format!("failed to bind local UDP socket: {}", e)),
            };
        }
    };
    let _ = socket.set_read_timeout(Some(Duration::from_millis(50)));

    let mut frame_results = Vec::new();
    let sizes = if config.frame_sizes.is_empty() {
        STANDARD_FRAME_SIZES.to_vec()
    } else {
        config.frame_sizes.clone()
    };

    for &frame_sz in &sizes {
        // Measure achievable sender PPS baseline with small payload
        let achievable_pps = calibrate_sender_pps(&socket, target_addr, frame_sz);

        // Adaptive binary search for zero-loss throughput
        let mut low_mbps = config.min_rate_mbps.max(0.1);
        let mut high_mbps = config.max_rate_mbps;
        let mut best_zero_loss_mbps = 0.0_f64;
        let mut trials_run = 0;
        let mut last_latencies = Vec::new();
        let mut loss_at_max = None;

        while trials_run < config.max_trials {
            trials_run += 1;
            let current_rate = if trials_run == 1 {
                high_mbps // first trial at max rate to establish ceiling
            } else {
                (low_mbps + high_mbps) / 2.0
            };

            let (sent, received, rtts) = run_trial(
                &socket,
                target_addr,
                frame_sz,
                current_rate,
                config.trial_secs,
            );

            let loss_pct = if sent > 0 {
                (sent.saturating_sub(received) as f64 / sent as f64) * 100.0
            } else {
                100.0
            };

            if trials_run == 1 {
                loss_at_max = Some(loss_pct);
            }

            if loss_pct <= config.loss_tolerance_pct {
                best_zero_loss_mbps = best_zero_loss_mbps.max(current_rate);
                low_mbps = current_rate;
                last_latencies = rtts;
            } else {
                high_mbps = current_rate;
            }

            if (high_mbps - low_mbps) < 0.5 {
                break;
            }
        }

        // Measure back-to-back burst tolerance
        let b2b_frames = measure_back_to_back(&socket, target_addr, frame_sz);

        // Statistics gating and bootstrap CI for latency
        let n_lat = last_latencies.len();
        let (lat_mean, lat_ci, lat_p50, lat_p90) = if n_lat >= 20 {
            let mean_val = last_latencies.iter().sum::<f64>() / n_lat as f64;
            let ci = bootstrap_ci(&last_latencies, StatisticKind::Mean, &BootstrapConfig::default());
            let mut sorted = last_latencies.clone();
            sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
            let p50 = gated_percentile(&sorted, 50.0);
            let p90 = gated_percentile(&sorted, 90.0);
            (GatedMetric::available(mean_val), ci, p50, p90)
        } else if n_lat > 0 {
            (
                GatedMetric::withheld(format!("sample size {} below minimum gate (20)", n_lat)),
                None,
                GatedMetric::withheld(format!("sample size {} below minimum gate (20)", n_lat)),
                GatedMetric::withheld(format!("sample size {} below minimum gate (100)", n_lat)),
            )
        } else {
            (
                GatedMetric::withheld("no latency probes received (100% loss)"),
                None,
                GatedMetric::withheld("no latency probes received (100% loss)"),
                GatedMetric::withheld("no latency probes received (100% loss)"),
            )
        };

        let zero_loss_pps_val = if frame_sz > 0 {
            (best_zero_loss_mbps * 1_000_000.0) / (frame_sz as f64 * 8.0)
        } else {
            0.0
        };

        // Honest caveat gating for line rate claim
        let (throughput_metric, pps_metric, line_rate_claim) = if best_zero_loss_mbps > 0.0 {
            if zero_loss_pps_val > achievable_pps * 1.05 {
                (
                    GatedMetric::withheld(format!(
                        "rate {:.2} pps exceeds achievable sender capacity {:.2} pps; line-rate withheld",
                        zero_loss_pps_val, achievable_pps
                    )),
                    GatedMetric::withheld("exceeds sender achievable rate"),
                    GatedMetric::withheld(USERSPACE_PPS_CAVEAT),
                )
            } else {
                (
                    GatedMetric::available(best_zero_loss_mbps),
                    GatedMetric::available(zero_loss_pps_val),
                    GatedMetric::available(format!(
                        "Achieved {:.2} Mbps ({:.0} pps) within userspace host limits",
                        best_zero_loss_mbps, zero_loss_pps_val
                    )),
                )
            }
        } else {
            (
                GatedMetric::withheld("no zero-loss rate achieved within trial bounds"),
                GatedMetric::withheld("no zero-loss rate achieved"),
                GatedMetric::withheld("zero-loss threshold not found"),
            )
        };

        let b2b_metric = if b2b_frames > 0 {
            GatedMetric::available(b2b_frames)
        } else {
            GatedMetric::withheld("burst dropped at minimal train length")
        };

        frame_results.push(FrameSizeResult {
            frame_size: frame_sz,
            zero_loss_throughput_mbps: throughput_metric,
            zero_loss_pps: pps_metric,
            achievable_sender_pps: achievable_pps,
            line_rate_claim,
            latency_samples_count: n_lat,
            latency_mean_ms: lat_mean,
            latency_ci_ms: lat_ci,
            latency_p50_ms: lat_p50,
            latency_p90_ms: lat_p90,
            frame_loss_at_max_rate_pct: loss_at_max,
            back_to_back_frames: b2b_metric,
            trials_executed: trials_run,
        });
    }

    if let Some(stop) = _responder_stop {
        stop.store(true, Ordering::Relaxed);
    }

    let all_withheld = frame_results.iter().all(|r| r.zero_loss_throughput_mbps.is_withheld());
    let verdict = if all_withheld {
        "NoEvidence".to_string()
    } else {
        "Pass".to_string()
    };

    Rfc2544Report {
        status: "ok".to_string(),
        verdict,
        target: config.target.clone(),
        caveat: USERSPACE_PPS_CAVEAT.to_string(),
        results: frame_results,
        elapsed_secs: start_total.elapsed().as_secs_f64(),
        refusal_reason: None,
    }
}

fn calibrate_sender_pps(socket: &UdpSocket, target: SocketAddr, frame_sz: usize) -> f64 {
    let payload_len = frame_sz.saturating_sub(42).max(18);
    let mut pkt = vec![0u8; payload_len];
    pkt[0..8].copy_from_slice(b"RFC2544\0");

    let count = 200;
    let start = Instant::now();
    for _ in 0..count {
        let _ = socket.send_to(&pkt, target);
    }
    let elapsed = start.elapsed().as_secs_f64();
    if elapsed > 0.0 {
        count as f64 / elapsed
    } else {
        100_000.0
    }
}

fn run_trial(
    socket: &UdpSocket,
    target: SocketAddr,
    frame_sz: usize,
    rate_mbps: f64,
    trial_secs: f64,
) -> (u64, u64, Vec<f64>) {
    let payload_len = frame_sz.saturating_sub(42).max(20);
    let pps = ((rate_mbps * 1_000_000.0) / (frame_sz as f64 * 8.0)).max(10.0);
    let total_probes = (pps * trial_secs).round() as u64;
    let interval = Duration::from_secs_f64(1.0 / pps);

    let mut pkt = vec![0u8; payload_len];
    pkt[0..8].copy_from_slice(b"RFC2544\0");

    let mut sent = 0;
    let mut received = 0;
    let mut rtts = Vec::new();

    let trial_start = Instant::now();
    let mut resp_buf = [0u8; 2048];

    for seq in 0..total_probes {
        pkt[8..12].copy_from_slice(&(seq as u32).to_be_bytes());
        let send_ts = current_time_ns();
        pkt[12..20].copy_from_slice(&send_ts.to_be_bytes());

        let t0 = Instant::now();
        if socket.send_to(&pkt, target).is_ok() {
            sent += 1;
        }

        // Try reading immediate reflection
        match socket.recv_from(&mut resp_buf) {
            Ok((len, _)) if len >= 20 && &resp_buf[..8] == b"RFC2544R" => {
                received += 1;
                let rtt_ms = t0.elapsed().as_secs_f64() * 1000.0;
                rtts.push(rtt_ms);
            }
            _ => {}
        }

        let elapsed = t0.elapsed();
        if interval > elapsed {
            std::thread::sleep(interval - elapsed);
        }

        if trial_start.elapsed().as_secs_f64() > trial_secs * 1.5 {
            break;
        }
    }

    // Drain pending responses
    let drain_deadline = Instant::now() + Duration::from_millis(100);
    while Instant::now() < drain_deadline {
        match socket.recv_from(&mut resp_buf) {
            Ok((len, _)) if len >= 20 && &resp_buf[..8] == b"RFC2544R" => {
                received += 1;
                let send_ts = u64::from_be_bytes(resp_buf[12..20].try_into().unwrap());
                let now_ns = current_time_ns();
                let rtt_ms = (now_ns.saturating_sub(send_ts) as f64) / 1_000_000.0;
                rtts.push(rtt_ms);
            }
            _ => break,
        }
    }

    (sent, received, rtts)
}

fn measure_back_to_back(socket: &UdpSocket, target: SocketAddr, frame_sz: usize) -> u64 {
    let payload_len = frame_sz.saturating_sub(42).max(20);
    let mut pkt = vec![0u8; payload_len];
    pkt[0..8].copy_from_slice(b"RFC2544\0");

    let burst_candidates = [10u64, 25, 50, 100, 200, 500];
    let mut max_zero_loss_burst = 0;

    let mut resp = [0u8; 2048];
    for &burst in &burst_candidates {
        let mut received = 0;
        for seq in 0..burst {
            pkt[8..12].copy_from_slice(&(seq as u32).to_be_bytes());
            let send_ts = current_time_ns();
            pkt[12..20].copy_from_slice(&send_ts.to_be_bytes());
            let _ = socket.send_to(&pkt, target);
        }

        let deadline = Instant::now() + Duration::from_millis(50 + burst as u64);
        while Instant::now() < deadline {
            if let Ok((len, _)) = socket.recv_from(&mut resp) {
                if len >= 20 && &resp[..8] == b"RFC2544R" {
                    received += 1;
                }
            } else {
                std::thread::sleep(Duration::from_millis(1));
            }
        }

        if received == burst {
            max_zero_loss_burst = burst;
        } else {
            break;
        }
    }

    max_zero_loss_burst
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc2544_loopback_runs_and_gates() {
        let config = Rfc2544Config {
            target: "loopback".to_string(),
            frame_sizes: vec![64, 1518],
            max_trials: 3,
            trial_secs: 0.1,
            max_rate_mbps: 10.0,
            min_rate_mbps: 1.0,
            loss_tolerance_pct: 0.0,
        };
        let report = run_rfc2544_suite(&config);
        assert_eq!(report.status, "ok");
        assert_eq!(report.results.len(), 2);
        assert!(report.caveat.contains("Userspace UDP"));
    }

    #[test]
    fn rfc2544_refuses_without_bounds() {
        let config = Rfc2544Config {
            target: "127.0.0.1:19860".to_string(),
            frame_sizes: vec![],
            max_trials: 0,
            trial_secs: 0.0,
            max_rate_mbps: 10.0,
            min_rate_mbps: 1.0,
            loss_tolerance_pct: 0.0,
        };
        let report = run_rfc2544_suite(&config);
        assert_eq!(report.status, "refused");
        assert_eq!(report.verdict, "NoEvidence");
        assert!(report.refusal_reason.is_some());
    }
}
