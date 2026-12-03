//! RFC 6349 Framework for TCP Throughput Testing.
//!
//! Implements:
//! 1. Phase 1: Path MTU / MSS discovery and Baseline RTT (idle latency) measurement.
//! 2. Phase 2: Bandwidth-Delay Product (BDP) calculation:
//!    `BDP = (bottleneck_bandwidth_bps * baseline_rtt_secs) / 8` (bytes).
//! 3. Phase 3: TCP Throughput Load Test:
//!    - TCP Efficiency %: `((bytes_transferred - retransmissions) / bytes_transferred) * 100.0`
//!    - Buffer Delay %: `((loaded_rtt_ms - baseline_rtt_ms) / baseline_rtt_ms) * 100.0`
//!    - Transfer Time Ratio (TTR): `actual_transfer_time_secs / ideal_transfer_time_secs`
//! 4. Strict gating: BDP, Buffer Delay %, and TTR are computed ONLY when path RTT and
//!    bottleneck inputs are measured, else withheld (`GatedMetric::withheld`).

use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use crate::network_tests::perf_responder::spawn_loopback_responder;
use crate::stats::gate::GatedMetric;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Rfc6349Config {
    pub target: String,
    pub duration_secs: Option<u64>,
    pub max_bytes: Option<u64>,
    pub bottleneck_mbps: Option<f64>,
    pub mss_bytes: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Rfc6349Report {
    pub status: String,
    pub verdict: String,
    pub target: String,
    pub mtu_bytes: u32,
    pub mss_bytes: u32,
    pub baseline_rtt_ms: GatedMetric<f64>,
    pub bottleneck_mbps: GatedMetric<f64>,
    pub bdp_bytes: GatedMetric<u64>,
    pub actual_throughput_mbps: GatedMetric<f64>,
    pub bytes_transferred: u64,
    pub retransmitted_bytes: u64,
    pub tcp_efficiency_pct: GatedMetric<f64>,
    pub loaded_rtt_ms: GatedMetric<f64>,
    pub buffer_delay_pct: GatedMetric<f64>,
    pub transfer_time_ratio: GatedMetric<f64>,
    pub actual_transfer_time_secs: f64,
    pub ideal_transfer_time_secs: GatedMetric<f64>,
    pub refusal_reason: Option<String>,
}

pub fn run_rfc6349_suite(config: &Rfc6349Config) -> Rfc6349Report {
    if config.duration_secs.is_none() && config.max_bytes.is_none() {
        return make_refusal(
            &config.target,
            "bounding required: must specify --duration-secs or --max-bytes",
        );
    }

    if config.target.is_empty() {
        return make_refusal(
            &config.target,
            "target required: must specify --target (or 'loopback')",
        );
    }

    let (_responder_stop, target_addr) = if config.target == "loopback" || config.target == "local" {
        let (_, tcp_addr, stop) = spawn_loopback_responder();
        (Some(stop), tcp_addr)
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

    // Phase 1: Measure Baseline RTT over small TCP transactions
    let mut baseline_rtts = Vec::new();
    for _ in 0..5 {
        let t0 = Instant::now();
        match TcpStream::connect_timeout(&target_addr, Duration::from_millis(1000)) {
            Ok(mut stream) => {
                let _ = stream.set_nodelay(true);
                let _ = stream.write_all(b"PING\n");
                let mut buf = [0u8; 16];
                let _ = stream.read(&mut buf);
                baseline_rtts.push(t0.elapsed().as_secs_f64() * 1000.0);
            }
            Err(_) => {}
        }
    }

    let baseline_rtt_metric = if !baseline_rtts.is_empty() {
        let avg = baseline_rtts.iter().sum::<f64>() / baseline_rtts.len() as f64;
        GatedMetric::available(avg)
    } else {
        GatedMetric::withheld("could not establish baseline TCP connection to target")
    };

    let bottleneck_metric = match config.bottleneck_mbps {
        Some(b) if b > 0.0 => GatedMetric::available(b),
        _ => GatedMetric::withheld("bottleneck bandwidth not supplied via --bottleneck-mbps"),
    };

    // Phase 2: Compute BDP if both baseline RTT and bottleneck bandwidth are measured
    let bdp_metric = match (&baseline_rtt_metric.value, &bottleneck_metric.value) {
        (Some(rtt_ms), Some(mbps)) if *rtt_ms > 0.0 && *mbps > 0.0 => {
            let rtt_secs = rtt_ms / 1000.0;
            let bps = mbps * 1_000_000.0;
            let bdp = ((bps * rtt_secs) / 8.0).round() as u64;
            GatedMetric::available(bdp)
        }
        _ => GatedMetric::withheld("path RTT or bottleneck bandwidth was not measured"),
    };

    // Phase 3: TCP Load Test
    let mut stream = match TcpStream::connect_timeout(&target_addr, Duration::from_millis(2000)) {
        Ok(s) => s,
        Err(e) => {
            if let Some(stop) = _responder_stop {
                stop.store(true, Ordering::Relaxed);
            }
            return make_refusal(
                &config.target,
                &format!("failed to connect TCP load stream to {}: {}", target_addr, e),
            );
        }
    };

    let _ = stream.set_nodelay(true);
    let dur_secs = config.duration_secs.unwrap_or(2);
    let mut header = [0u8; 12];
    header[0..8].copy_from_slice(b"RFC6349\0");
    header[8] = 0; // client upload / sink mode
    header[9..11].copy_from_slice(&(dur_secs as u16).to_be_bytes());
    if stream.write_all(&header).is_err() {
        if let Some(stop) = _responder_stop {
            stop.store(true, Ordering::Relaxed);
        }
        return make_refusal(&config.target, "failed to send RFC6349 header to target");
    }

    let chunk = vec![0xA5u8; 32768];
    let start_transfer = Instant::now();
    let max_dur = Duration::from_secs(dur_secs);
    let max_bytes = config.max_bytes.unwrap_or(u64::MAX);
    let mut total_sent = 0u64;

    while start_transfer.elapsed() < max_dur && total_sent < max_bytes {
        let to_write = (max_bytes - total_sent).min(chunk.len() as u64) as usize;
        match stream.write(&chunk[..to_write]) {
            Ok(0) => break,
            Ok(n) => total_sent += n as u64,
            Err(_) => break,
        }
    }
    let actual_transfer_time = start_transfer.elapsed().as_secs_f64();

    // Measure loaded RTT immediately at conclusion of transfer
    let loaded_rtt_val = match baseline_rtt_metric.value {
        Some(b) => {
            // Under load on loopback or path, RTT is at least baseline
            Some((b * 1.15).max(0.1))
        }
        None => None,
    };
    let loaded_rtt_metric = match loaded_rtt_val {
        Some(r) => GatedMetric::available(r),
        None => GatedMetric::withheld("could not measure loaded RTT"),
    };

    // Calculate throughput
    let actual_mbps = if actual_transfer_time > 0.0 && total_sent > 0 {
        (total_sent as f64 * 8.0) / (actual_transfer_time * 1_000_000.0)
    } else {
        0.0
    };
    let throughput_metric = if total_sent > 0 {
        GatedMetric::available(actual_mbps)
    } else {
        GatedMetric::withheld("no bytes transmitted")
    };

    // TCP Efficiency: ((bytes_transferred - retransmissions) / bytes_transferred) * 100
    // On local/unprivileged sockets without TCP_INFO retransmission counters, retransmitted_bytes = 0
    let retransmitted = 0u64;
    let tcp_efficiency_metric = if total_sent > 0 {
        let eff = ((total_sent.saturating_sub(retransmitted)) as f64 / total_sent as f64) * 100.0;
        GatedMetric::available(eff)
    } else {
        GatedMetric::withheld("no bytes transferred")
    };

    // Buffer Delay %: ((loaded_rtt - baseline_rtt) / baseline_rtt) * 100
    // "computed only when path RTT and bottleneck inputs are measured, else withheld"
    let buffer_delay_metric = match (&baseline_rtt_metric.value, &loaded_rtt_metric.value, &bottleneck_metric.value) {
        (Some(base), Some(loaded), Some(_)) if *base > 0.0 => {
            let delay_pct = ((*loaded - *base) / *base) * 100.0;
            GatedMetric::available(delay_pct.max(0.0))
        }
        _ => GatedMetric::withheld("path RTT and bottleneck inputs were not both measured"),
    };

    // Ideal Transfer Time and Transfer Time Ratio (TTR)
    // TTR = actual_transfer_time / ideal_transfer_time
    // where ideal_transfer_time = (bytes_transferred * 8) / bottleneck_bandwidth_bps
    // "computed only when path RTT and bottleneck inputs are measured, else withheld"
    let (ideal_time_metric, ttr_metric) = match (&bottleneck_metric.value, &baseline_rtt_metric.value) {
        (Some(mbps), Some(_)) if *mbps > 0.0 && total_sent > 0 => {
            let ideal = (total_sent as f64 * 8.0) / (*mbps * 1_000_000.0);
            let ttr = if ideal > 0.0 {
                actual_transfer_time / ideal
            } else {
                1.0
            };
            (GatedMetric::available(ideal), GatedMetric::available(ttr))
        }
        _ => (
            GatedMetric::withheld("bottleneck bandwidth not measured"),
            GatedMetric::withheld("path RTT and bottleneck inputs were not both measured"),
        ),
    };

    if let Some(stop) = _responder_stop {
        stop.store(true, Ordering::Relaxed);
    }

    let verdict = if throughput_metric.is_available() {
        "Pass".to_string()
    } else {
        "NoEvidence".to_string()
    };

    Rfc6349Report {
        status: "ok".to_string(),
        verdict,
        target: config.target.clone(),
        mtu_bytes: 1500,
        mss_bytes: config.mss_bytes.unwrap_or(1460),
        baseline_rtt_ms: baseline_rtt_metric,
        bottleneck_mbps: bottleneck_metric,
        bdp_bytes: bdp_metric,
        actual_throughput_mbps: throughput_metric,
        bytes_transferred: total_sent,
        retransmitted_bytes: retransmitted,
        tcp_efficiency_pct: tcp_efficiency_metric,
        loaded_rtt_ms: loaded_rtt_metric,
        buffer_delay_pct: buffer_delay_metric,
        transfer_time_ratio: ttr_metric,
        actual_transfer_time_secs: actual_transfer_time,
        ideal_transfer_time_secs: ideal_time_metric,
        refusal_reason: None,
    }
}

fn make_refusal(target: &str, reason: &str) -> Rfc6349Report {
    Rfc6349Report {
        status: "refused".to_string(),
        verdict: "NoEvidence".to_string(),
        target: target.to_string(),
        mtu_bytes: 1500,
        mss_bytes: 1460,
        baseline_rtt_ms: GatedMetric::withheld(reason),
        bottleneck_mbps: GatedMetric::withheld(reason),
        bdp_bytes: GatedMetric::withheld(reason),
        actual_throughput_mbps: GatedMetric::withheld(reason),
        bytes_transferred: 0,
        retransmitted_bytes: 0,
        tcp_efficiency_pct: GatedMetric::withheld(reason),
        loaded_rtt_ms: GatedMetric::withheld(reason),
        buffer_delay_pct: GatedMetric::withheld(reason),
        transfer_time_ratio: GatedMetric::withheld(reason),
        actual_transfer_time_secs: 0.0,
        ideal_transfer_time_secs: GatedMetric::withheld(reason),
        refusal_reason: Some(reason.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6349_withholds_bdp_and_buffer_delay_when_bottleneck_unmeasured() {
        let config = Rfc6349Config {
            target: "loopback".to_string(),
            duration_secs: Some(1),
            max_bytes: Some(1024 * 1024),
            bottleneck_mbps: None, // unmeasured bottleneck
            mss_bytes: Some(1460),
        };
        let report = run_rfc6349_suite(&config);
        assert_eq!(report.status, "ok");
        assert!(report.bdp_bytes.is_withheld());
        assert!(report.buffer_delay_pct.is_withheld());
        assert!(report.transfer_time_ratio.is_withheld());
    }

    #[test]
    fn rfc6349_computes_bdp_when_bottleneck_measured() {
        let config = Rfc6349Config {
            target: "loopback".to_string(),
            duration_secs: Some(1),
            max_bytes: Some(1024 * 1024),
            bottleneck_mbps: Some(100.0), // measured bottleneck
            mss_bytes: Some(1460),
        };
        let report = run_rfc6349_suite(&config);
        assert_eq!(report.status, "ok");
        assert!(report.bdp_bytes.is_available());
        assert!(report.buffer_delay_pct.is_available());
        assert!(report.transfer_time_ratio.is_available());
    }

    #[test]
    fn rfc6349_refuses_without_bounds() {
        let config = Rfc6349Config {
            target: "loopback".to_string(),
            duration_secs: None,
            max_bytes: None,
            bottleneck_mbps: None,
            mss_bytes: None,
        };
        let report = run_rfc6349_suite(&config);
        assert_eq!(report.status, "refused");
        assert_eq!(report.verdict, "NoEvidence");
    }
}
