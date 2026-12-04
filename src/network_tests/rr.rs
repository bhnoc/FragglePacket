//! Request/Response (RR) Transactional Latency Benchmark.
//!
//! Replaces legacy netperf `TCP_RR` and `UDP_RR`:
//! 1. Measures request-response turnaround time and transaction-per-second (TPS) ceilings.
//! 2. Exposes interrupt moderation delay, buffer serialization, and proxy overhead.
//! 3. Evaluates latency mean, median (p50), p90, and p99 with minimum-sample gating
//!    via `crate::stats::gate`.
//! 4. Computes 95% bootstrap confidence intervals via `crate::stats::bootstrap_ci`.
//! 5. Refuses without explicit bounding (`--max-transactions` or `--duration-secs`).

use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::network_tests::perf_responder::spawn_loopback_responder;
use crate::stats::bootstrap::{bootstrap_ci, BootstrapCi, BootstrapConfig, StatisticKind};
use crate::stats::gate::{gated_percentile, GatedMetric};

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum, Serialize, Deserialize)]
pub enum RrProto {
    Tcp,
    Udp,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RrConfig {
    pub target: String,
    pub proto: RrProto,
    pub request_size: usize,
    pub response_size: usize,
    pub max_transactions: Option<usize>,
    pub duration_secs: Option<u64>,
    pub timeout_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RrReport {
    pub status: String,
    pub verdict: String,
    pub target: String,
    pub proto: RrProto,
    pub request_size_bytes: usize,
    pub response_size_bytes: usize,
    pub transactions_completed: usize,
    pub transactions_per_sec: GatedMetric<f64>,
    pub latency_samples_count: usize,
    pub latency_mean_ms: GatedMetric<f64>,
    pub latency_ci_ms: Option<BootstrapCi>,
    pub latency_min_ms: GatedMetric<f64>,
    pub latency_p50_ms: GatedMetric<f64>,
    pub latency_p90_ms: GatedMetric<f64>,
    pub latency_p99_ms: GatedMetric<f64>,
    pub elapsed_secs: f64,
    pub refusal_reason: Option<String>,
}

fn current_time_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64
}

pub fn run_rr_benchmark(config: &RrConfig) -> RrReport {
    if config.max_transactions.is_none() && config.duration_secs.is_none() {
        return make_refusal(
            &config.target,
            config.proto,
            config.request_size,
            config.response_size,
            "bounding required: must specify --max-transactions or --duration-secs",
        );
    }

    if config.target.is_empty() {
        return make_refusal(
            &config.target,
            config.proto,
            config.request_size,
            config.response_size,
            "target required: must specify --target (or 'loopback')",
        );
    }

    let (_responder_stop, target_addr) = if config.target == "loopback" || config.target == "local" {
        let (udp_addr, tcp_addr, stop) = spawn_loopback_responder();
        let addr = match config.proto {
            RrProto::Tcp => tcp_addr,
            RrProto::Udp => udp_addr,
        };
        (Some(stop), addr)
    } else {
        match config.target.parse::<SocketAddr>() {
            Ok(addr) => (None, addr),
            Err(e) => {
                return make_refusal(
                    &config.target,
                    config.proto,
                    config.request_size,
                    config.response_size,
                    &format!("invalid target address '{}': {}", config.target, e),
                );
            }
        }
    };

    let start_total = Instant::now();
    let max_dur = config.duration_secs.map(Duration::from_secs).unwrap_or(Duration::from_secs(3600));
    let max_tx = config.max_transactions.unwrap_or(usize::MAX);
    let mut latencies_ms = Vec::new();

    match config.proto {
        RrProto::Tcp => {
            let mut stream = match TcpStream::connect_timeout(&target_addr, Duration::from_millis(2000)) {
                Ok(s) => s,
                Err(e) => {
                    if let Some(stop) = _responder_stop {
                        stop.store(true, Ordering::Relaxed);
                    }
                    return make_refusal(
                        &config.target,
                        config.proto,
                        config.request_size,
                        config.response_size,
                        &format!("failed to connect TCP stream to {}: {}", target_addr, e),
                    );
                }
            };
            let _ = stream.set_nodelay(true);
            let _ = stream.set_read_timeout(Some(Duration::from_millis(config.timeout_ms.max(100))));
            let _ = stream.set_write_timeout(Some(Duration::from_millis(config.timeout_ms.max(100))));

            // Send handshake magic b"RR_TCP\0\0"
            if stream.write_all(b"RR_TCP\0\0").is_err() {
                if let Some(stop) = _responder_stop {
                    stop.store(true, Ordering::Relaxed);
                }
                return make_refusal(
                    &config.target,
                    config.proto,
                    config.request_size,
                    config.response_size,
                    "failed to initialize RR TCP session",
                );
            }

            let req_size = config.request_size.max(20);
            let resp_size = config.response_size.max(28);
            let mut req_buf = vec![0u8; req_size];
            let mut resp_buf = vec![0u8; resp_size];

            let mut seq = 0u32;
            while start_total.elapsed() < max_dur && latencies_ms.len() < max_tx {
                seq += 1;
                req_buf[0..4].copy_from_slice(&(resp_size as u32).to_be_bytes());
                req_buf[4..8].copy_from_slice(&(req_size as u32).to_be_bytes());
                req_buf[8..12].copy_from_slice(&seq.to_be_bytes());
                let t_send = current_time_ns();
                req_buf[12..20].copy_from_slice(&t_send.to_be_bytes());

                let t0 = Instant::now();
                if stream.write_all(&req_buf).is_err() {
                    break;
                }
                if stream.flush().is_err() {
                    break;
                }

                if stream.read_exact(&mut resp_buf).is_ok() {
                    let rtt = t0.elapsed().as_secs_f64() * 1000.0;
                    latencies_ms.push(rtt);
                } else {
                    break;
                }
            }
        }
        RrProto::Udp => {
            let socket = match UdpSocket::bind("0.0.0.0:0") {
                Ok(s) => s,
                Err(e) => {
                    if let Some(stop) = _responder_stop {
                        stop.store(true, Ordering::Relaxed);
                    }
                    return make_refusal(
                        &config.target,
                        config.proto,
                        config.request_size,
                        config.response_size,
                        &format!("failed to bind local UDP socket: {}", e),
                    );
                }
            };
            let _ = socket.set_read_timeout(Some(Duration::from_millis(config.timeout_ms.max(100))));

            let req_size = config.request_size.max(24);
            let resp_size = config.response_size.max(24);
            let mut req_buf = vec![0u8; req_size];
            req_buf[0..8].copy_from_slice(b"RR_UDP\0\0");
            req_buf[8..12].copy_from_slice(&(resp_size as u32).to_be_bytes());

            let mut resp_buf = vec![0u8; resp_size.max(2048)];
            let mut seq = 0u32;

            while start_total.elapsed() < max_dur && latencies_ms.len() < max_tx {
                seq += 1;
                req_buf[12..16].copy_from_slice(&seq.to_be_bytes());
                let t_send = current_time_ns();
                req_buf[16..24].copy_from_slice(&t_send.to_be_bytes());

                let t0 = Instant::now();
                if socket.send_to(&req_buf, target_addr).is_err() {
                    continue;
                }

                match socket.recv_from(&mut resp_buf) {
                    Ok((len, _)) if len >= 24 && &resp_buf[0..8] == b"RR_UDPR\0" => {
                        let rtt = t0.elapsed().as_secs_f64() * 1000.0;
                        latencies_ms.push(rtt);
                    }
                    _ => {}
                }
            }
        }
    }

    if let Some(stop) = _responder_stop {
        stop.store(true, Ordering::Relaxed);
    }

    let elapsed = start_total.elapsed().as_secs_f64();
    let n = latencies_ms.len();

    let tps_metric = if elapsed > 0.0 && n > 0 {
        GatedMetric::available(n as f64 / elapsed)
    } else {
        GatedMetric::withheld("zero completed transactions")
    };

    let (mean_m, ci_m, min_m, p50_m, p90_m, p99_m) = if n >= 20 {
        let mean = latencies_ms.iter().sum::<f64>() / n as f64;
        let ci = bootstrap_ci(&latencies_ms, StatisticKind::Mean, &BootstrapConfig::default());

        let mut sorted = latencies_ms.clone();
        sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));

        let min = GatedMetric::available(sorted[0]);
        let p50 = gated_percentile(&sorted, 50.0);
        let p90 = gated_percentile(&sorted, 90.0);
        let p99 = gated_percentile(&sorted, 99.0);

        (GatedMetric::available(mean), ci, min, p50, p90, p99)
    } else if n > 0 {
        let r = format!("sample count {} below minimum gate (20)", n);
        (
            GatedMetric::withheld(&r),
            None,
            GatedMetric::available(latencies_ms[0]),
            GatedMetric::withheld(&r),
            GatedMetric::withheld(&r),
            GatedMetric::withheld(&r),
        )
    } else {
        (
            GatedMetric::withheld("zero latency samples"),
            None,
            GatedMetric::withheld("zero latency samples"),
            GatedMetric::withheld("zero latency samples"),
            GatedMetric::withheld("zero latency samples"),
            GatedMetric::withheld("zero latency samples"),
        )
    };

    let verdict = if n > 0 {
        "Pass".to_string()
    } else {
        "NoEvidence".to_string()
    };

    RrReport {
        status: "ok".to_string(),
        verdict,
        target: config.target.clone(),
        proto: config.proto,
        request_size_bytes: config.request_size,
        response_size_bytes: config.response_size,
        transactions_completed: n,
        transactions_per_sec: tps_metric,
        latency_samples_count: n,
        latency_mean_ms: mean_m,
        latency_ci_ms: ci_m,
        latency_min_ms: min_m,
        latency_p50_ms: p50_m,
        latency_p90_ms: p90_m,
        latency_p99_ms: p99_m,
        elapsed_secs: elapsed,
        refusal_reason: None,
    }
}

fn make_refusal(
    target: &str,
    proto: RrProto,
    req_size: usize,
    resp_size: usize,
    reason: &str,
) -> RrReport {
    RrReport {
        status: "refused".to_string(),
        verdict: "NoEvidence".to_string(),
        target: target.to_string(),
        proto,
        request_size_bytes: req_size,
        response_size_bytes: resp_size,
        transactions_completed: 0,
        transactions_per_sec: GatedMetric::withheld(reason),
        latency_samples_count: 0,
        latency_mean_ms: GatedMetric::withheld(reason),
        latency_ci_ms: None,
        latency_min_ms: GatedMetric::withheld(reason),
        latency_p50_ms: GatedMetric::withheld(reason),
        latency_p90_ms: GatedMetric::withheld(reason),
        latency_p99_ms: GatedMetric::withheld(reason),
        elapsed_secs: 0.0,
        refusal_reason: Some(reason.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rr_tcp_loopback_runs_and_measures() {
        let config = RrConfig {
            target: "loopback".to_string(),
            proto: RrProto::Tcp,
            request_size: 64,
            response_size: 64,
            max_transactions: Some(25),
            duration_secs: Some(1),
            timeout_ms: 1000,
        };
        let report = run_rr_benchmark(&config);
        assert_eq!(report.status, "ok");
        assert_eq!(report.verdict, "Pass");
        assert_eq!(report.transactions_completed, 25);
        assert!(report.transactions_per_sec.is_available());
        assert!(report.latency_p50_ms.is_available());
    }

    #[test]
    fn rr_udp_loopback_runs_and_measures() {
        let config = RrConfig {
            target: "loopback".to_string(),
            proto: RrProto::Udp,
            request_size: 64,
            response_size: 64,
            max_transactions: Some(25),
            duration_secs: Some(1),
            timeout_ms: 1000,
        };
        let report = run_rr_benchmark(&config);
        assert_eq!(report.status, "ok");
        assert_eq!(report.verdict, "Pass");
        assert!(report.transactions_completed > 0);
    }

    #[test]
    fn rr_refuses_without_bounds() {
        let config = RrConfig {
            target: "loopback".to_string(),
            proto: RrProto::Tcp,
            request_size: 64,
            response_size: 64,
            max_transactions: None,
            duration_secs: None,
            timeout_ms: 1000,
        };
        let report = run_rr_benchmark(&config);
        assert_eq!(report.status, "refused");
        assert_eq!(report.verdict, "NoEvidence");
    }
}
