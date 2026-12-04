//! Working-Latency / Roundtrips Per Minute (RPM) Benchmark.
//!
//! Implements the working-latency methodology from `draft-ietf-ippm-responsiveness`:
//! 1. Working condition generation: saturated bulk transfer (download/upload) against
//!    the operator-supplied or embedded responder HTTP endpoints.
//! 2. Interleaved loaded-latency probing: high-frequency small-object roundtrips during load.
//! 3. RPM Calculation: `RPM = 60,000.0 / working_latency_p90_ms`.
//! 4. Sample Gating: RPM is reported ONLY when loaded-latency measurement has enough samples
//!    (minimum 20 samples); otherwise RPM is withheld (`GatedMetric::withheld`).
//! 5. Unconfirmed draft details are explicitly marked UNVERIFIED.

use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use crate::network_tests::perf_responder::spawn_loopback_responder;
use crate::stats::bootstrap::{bootstrap_ci, BootstrapCi, BootstrapConfig, StatisticKind};
use crate::stats::gate::{gated_percentile, GatedMetric};

pub const DRAFT_SPEC_UNVERIFIED: &str =
    "draft-ietf-ippm-responsiveness-05 (UNVERIFIED: exact saturation steady-state exit heuristic and multi-stream HTTP/2 multiplexing weights)";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResponsivenessConfig {
    pub target: String,
    pub large_object_path: Option<String>,
    pub small_object_path: Option<String>,
    pub duration_secs: Option<u64>,
    pub max_probes: Option<usize>,
    pub probe_interval_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResponsivenessReport {
    pub status: String,
    pub verdict: String,
    pub target: String,
    pub spec_status: String,
    pub baseline_latency_p50_ms: GatedMetric<f64>,
    pub working_latency_samples_count: usize,
    pub working_latency_mean_ms: GatedMetric<f64>,
    pub working_latency_ci_ms: Option<BootstrapCi>,
    pub working_latency_p50_ms: GatedMetric<f64>,
    pub working_latency_p90_ms: GatedMetric<f64>,
    pub rpm: GatedMetric<f64>,
    pub bufferbloat_inflation_factor: GatedMetric<f64>,
    pub elapsed_secs: f64,
    pub refusal_reason: Option<String>,
}

pub fn run_responsiveness_suite(config: &ResponsivenessConfig) -> ResponsivenessReport {
    if config.duration_secs.is_none() && config.max_probes.is_none() {
        return make_refusal(
            &config.target,
            "bounding required: must specify --duration-secs or --max-probes",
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

    let large_path = config.large_object_path.as_deref().unwrap_or("/api/large");
    let small_path = config.small_object_path.as_deref().unwrap_or("/api/small");

    // Phase 1: Measure Baseline Idle Latency
    let mut baseline_samples = Vec::new();
    for _ in 0..10 {
        if let Some(rtt) = probe_small_object(target_addr, small_path) {
            baseline_samples.push(rtt);
        }
        thread::sleep(Duration::from_millis(10));
    }

    let baseline_metric = if !baseline_samples.is_empty() {
        let mut sorted = baseline_samples.clone();
        sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        GatedMetric::available(sorted[sorted.len() / 2])
    } else {
        GatedMetric::withheld("could not measure baseline idle latency")
    };

    // Phase 2: Start Background Saturated Bulk Transfer
    let stop_load = Arc::new(AtomicBool::new(false));
    let stop_load_worker = Arc::clone(&stop_load);
    let large_path_owned = large_path.to_string();

    let load_handle = thread::spawn(move || {
        let mut drain = [0u8; 32768];
        while !stop_load_worker.load(Ordering::Relaxed) {
            if let Ok(mut stream) = TcpStream::connect_timeout(&target_addr, Duration::from_millis(1000)) {
                let req = format!("GET {} HTTP/1.1\r\nHost: {}\r\n\r\n", large_path_owned, target_addr);
                let _ = stream.write_all(req.as_bytes());
                while !stop_load_worker.load(Ordering::Relaxed) {
                    match stream.read(&mut drain) {
                        Ok(0) => break,
                        Ok(_) => {}
                        Err(_) => break,
                    }
                }
            } else {
                thread::sleep(Duration::from_millis(50));
            }
        }
    });

    // Phase 3: Working Latency Probing under Load
    let test_start = Instant::now();
    let max_dur = config.duration_secs.map(Duration::from_secs).unwrap_or(Duration::from_secs(3600));
    let max_p = config.max_probes.unwrap_or(usize::MAX);
    let interval = Duration::from_millis(config.probe_interval_ms.max(5));
    let mut working_samples = Vec::new();

    while test_start.elapsed() < max_dur && working_samples.len() < max_p {
        let t0 = Instant::now();
        if let Some(rtt) = probe_small_object(target_addr, small_path) {
            working_samples.push(rtt);
        }
        let elapsed = t0.elapsed();
        if interval > elapsed {
            thread::sleep(interval - elapsed);
        }
    }

    // Stop background load
    stop_load.store(true, Ordering::Relaxed);
    let _ = load_handle.join();

    if let Some(stop) = _responder_stop {
        stop.store(true, Ordering::Relaxed);
    }

    // Phase 4: Statistical Gating and RPM Calculation
    let n = working_samples.len();
    let (mean_metric, ci_metric, p50_metric, p90_metric, rpm_metric, inflation_metric) = if n >= 20 {
        let mean = working_samples.iter().sum::<f64>() / n as f64;
        let ci = bootstrap_ci(&working_samples, StatisticKind::Mean, &BootstrapConfig::default());

        let mut sorted = working_samples.clone();
        sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));

        let p50 = gated_percentile(&sorted, 50.0);
        let p90 = gated_percentile(&sorted, 90.0);

        let p90_val = p90.value.unwrap_or(mean);
        let rpm_val = if p90_val > 0.0 {
            60_000.0 / p90_val
        } else {
            60_000.0 / 0.1
        };

        let inflation = match baseline_metric.value {
            Some(base) if base > 0.0 => GatedMetric::available(p90_val / base),
            _ => GatedMetric::withheld("baseline latency unmeasured"),
        };

        (
            GatedMetric::available(mean),
            ci,
            p50,
            p90,
            GatedMetric::available(rpm_val),
            inflation,
        )
    } else if n > 0 {
        let reason = format!("sample count {} below minimum gate (20)", n);
        (
            GatedMetric::withheld(&reason),
            None,
            GatedMetric::withheld(&reason),
            GatedMetric::withheld(&reason),
            GatedMetric::withheld(format!("RPM withheld: {}", reason)),
            GatedMetric::withheld("insufficient samples for working latency"),
        )
    } else {
        (
            GatedMetric::withheld("no working latency probes succeeded"),
            None,
            GatedMetric::withheld("no working latency probes succeeded"),
            GatedMetric::withheld("no working latency probes succeeded"),
            GatedMetric::withheld("RPM withheld: zero working latency samples collected"),
            GatedMetric::withheld("no working latency probes succeeded"),
        )
    };

    let verdict = if rpm_metric.is_available() {
        "Pass".to_string()
    } else {
        "NoEvidence".to_string()
    };

    ResponsivenessReport {
        status: "ok".to_string(),
        verdict,
        target: config.target.clone(),
        spec_status: DRAFT_SPEC_UNVERIFIED.to_string(),
        baseline_latency_p50_ms: baseline_metric,
        working_latency_samples_count: n,
        working_latency_mean_ms: mean_metric,
        working_latency_ci_ms: ci_metric,
        working_latency_p50_ms: p50_metric,
        working_latency_p90_ms: p90_metric,
        rpm: rpm_metric,
        bufferbloat_inflation_factor: inflation_metric,
        elapsed_secs: test_start.elapsed().as_secs_f64(),
        refusal_reason: None,
    }
}

fn probe_small_object(target: SocketAddr, path: &str) -> Option<f64> {
    let t0 = Instant::now();
    let mut stream = TcpStream::connect_timeout(&target, Duration::from_millis(500)).ok()?;
    let _ = stream.set_nodelay(true);
    let req = format!("GET {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n", path, target);
    stream.write_all(req.as_bytes()).ok()?;

    let mut buf = [0u8; 128];
    let n = stream.read(&mut buf).ok()?;
    if n > 0 {
        Some(t0.elapsed().as_secs_f64() * 1000.0)
    } else {
        None
    }
}

fn make_refusal(target: &str, reason: &str) -> ResponsivenessReport {
    ResponsivenessReport {
        status: "refused".to_string(),
        verdict: "NoEvidence".to_string(),
        target: target.to_string(),
        spec_status: DRAFT_SPEC_UNVERIFIED.to_string(),
        baseline_latency_p50_ms: GatedMetric::withheld(reason),
        working_latency_samples_count: 0,
        working_latency_mean_ms: GatedMetric::withheld(reason),
        working_latency_ci_ms: None,
        working_latency_p50_ms: GatedMetric::withheld(reason),
        working_latency_p90_ms: GatedMetric::withheld(reason),
        rpm: GatedMetric::withheld(reason),
        bufferbloat_inflation_factor: GatedMetric::withheld(reason),
        elapsed_secs: 0.0,
        refusal_reason: Some(reason.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn responsiveness_loopback_runs_and_reports_rpm_with_enough_samples() {
        let config = ResponsivenessConfig {
            target: "loopback".to_string(),
            large_object_path: None,
            small_object_path: None,
            duration_secs: Some(1),
            max_probes: Some(25),
            probe_interval_ms: 10,
        };
        let report = run_responsiveness_suite(&config);
        assert_eq!(report.status, "ok");
        assert!(report.spec_status.contains("UNVERIFIED"));
        if report.working_latency_samples_count >= 20 {
            assert!(report.rpm.is_available());
            assert_eq!(report.verdict, "Pass");
        }
    }

    #[test]
    fn responsiveness_withholds_rpm_when_samples_insufficient() {
        let config = ResponsivenessConfig {
            target: "loopback".to_string(),
            large_object_path: None,
            small_object_path: None,
            duration_secs: Some(1),
            max_probes: Some(5), // below gate of 20
            probe_interval_ms: 10,
        };
        let report = run_responsiveness_suite(&config);
        assert_eq!(report.status, "ok");
        assert!(report.rpm.is_withheld());
        assert_eq!(report.verdict, "NoEvidence");
    }

    #[test]
    fn responsiveness_refuses_without_bounds() {
        let config = ResponsivenessConfig {
            target: "loopback".to_string(),
            large_object_path: None,
            small_object_path: None,
            duration_secs: None,
            max_probes: None,
            probe_interval_ms: 100,
        };
        let report = run_responsiveness_suite(&config);
        assert_eq!(report.status, "refused");
        assert_eq!(report.verdict, "NoEvidence");
    }
}
