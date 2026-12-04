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
//! 4. Strict gating: BDP, TCP efficiency, Buffer Delay %, and TTR are computed ONLY
//!    when path RTT and bottleneck inputs are measured (or explicitly declared), else withheld.
//! 5. Loaded RTT is measured concurrently DURING bulk transfer (no fixed 1.15 multiplier).
//! 6. Retransmissions queried via TCP_INFO on Linux; withheld on macOS.

use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use crate::network_tests::perf_responder::spawn_loopback_responder;
use crate::stats::bootstrap::{bootstrap_ci, BootstrapCi, BootstrapConfig, StatisticKind};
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
    pub mtu_bytes: GatedMetric<u32>,
    pub mss_bytes: GatedMetric<u32>,
    pub baseline_rtt_ms: GatedMetric<f64>,
    pub baseline_samples_count: usize,
    pub baseline_rtt_ci_ms: Option<BootstrapCi>,
    pub bottleneck_mbps: GatedMetric<f64>,
    pub bottleneck_source: String,
    pub bdp_bytes: GatedMetric<u64>,
    pub bdp_samples_count: usize,
    pub bdp_ci_bytes: Option<BootstrapCi>,
    pub actual_throughput_mbps: GatedMetric<f64>,
    pub throughput_samples_count: usize,
    pub throughput_ci_mbps: Option<BootstrapCi>,
    pub bytes_transferred: u64,
    pub retransmitted_bytes: GatedMetric<u64>,
    pub tcp_efficiency_pct: GatedMetric<f64>,
    pub tcp_efficiency_samples_count: usize,
    pub tcp_efficiency_ci: Option<BootstrapCi>,
    pub loaded_rtt_ms: GatedMetric<f64>,
    pub loaded_samples_count: usize,
    pub loaded_rtt_ci_ms: Option<BootstrapCi>,
    pub buffer_delay_pct: GatedMetric<f64>,
    pub buffer_delay_samples_count: usize,
    pub buffer_delay_ci: Option<BootstrapCi>,
    pub transfer_time_ratio: GatedMetric<f64>,
    pub transfer_time_ratio_samples_count: usize,
    pub transfer_time_ratio_ci: Option<BootstrapCi>,
    pub actual_transfer_time_secs: f64,
    pub ideal_transfer_time_secs: GatedMetric<f64>,
    pub refusal_reason: Option<String>,
}

fn read_tcp_maxseg(stream: &TcpStream) -> Option<u32> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        use std::os::unix::io::AsRawFd;
        let fd = stream.as_raw_fd();
        let mut mss: libc::c_int = 0;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_MAXSEG,
                &mut mss as *mut _ as *mut libc::c_void,
                &mut len,
            )
        };
        if rc == 0 && mss > 0 {
            return Some(mss as u32);
        }
    }
    let _ = stream;
    None
}

fn measure_interface_mtu(target_addr: &SocketAddr) -> Option<u32> {
    let target_ip = target_addr.ip().to_string();
    #[cfg(target_os = "macos")]
    {
        if let Ok(output) = std::process::Command::new("route")
            .args(["get", &target_ip])
            .output()
        {
            let text = String::from_utf8_lossy(&output.stdout);
            for line in text.lines() {
                let tokens: Vec<&str> = line.split_whitespace().collect();
                if tokens.len() >= 2 && tokens[0] == "interface:" {
                    let iface = tokens[1];
                    if let Ok(if_out) = std::process::Command::new("ifconfig").arg(iface).output() {
                        let if_text = String::from_utf8_lossy(&if_out.stdout);
                        let if_tokens: Vec<&str> = if_text.split_whitespace().collect();
                        if let Some(w) = if_tokens.windows(2).find(|w| w[0] == "mtu") {
                            if let Ok(m) = w[1].parse::<u32>() {
                                return Some(m);
                            }
                        }
                    }
                }
            }
        }
    }
    #[cfg(target_os = "linux")]
    {
        if let Ok(output) = std::process::Command::new("ip")
            .args(["route", "get", &target_ip])
            .output()
        {
            let text = String::from_utf8_lossy(&output.stdout);
            let tokens: Vec<&str> = text.split_whitespace().collect();
            if let Some(pos) = tokens.iter().position(|&x| x == "dev") {
                if let Some(dev) = tokens.get(pos + 1) {
                    let mtu_path = format!("/sys/class/net/{}/mtu", dev);
                    if let Ok(s) = std::fs::read_to_string(mtu_path) {
                        if let Ok(m) = s.trim().parse::<u32>() {
                            return Some(m);
                        }
                    }
                }
            }
        }
    }
    let _ = target_ip;
    None
}

#[cfg(target_os = "linux")]
fn get_linux_tcp_retrans(stream: &std::net::TcpStream) -> std::io::Result<u64> {
    use std::os::unix::io::AsRawFd;
    let fd = stream.as_raw_fd();
    let mut info: libc::tcp_info = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::tcp_info>() as libc::socklen_t;
    let res = unsafe {
        libc::getsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_INFO,
            &mut info as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };
    if res == 0 {
        Ok(info.tcpi_total_retrans as u64)
    } else {
        Err(std::io::Error::last_os_error())
    }
}

// Helper to compute loaded RTT metric
pub fn compute_loaded_rtt(loaded_rtts: &[f64]) -> (GatedMetric<f64>, usize, Option<BootstrapCi>) {
    if !loaded_rtts.is_empty() {
        let mean = loaded_rtts.iter().sum::<f64>() / loaded_rtts.len() as f64;
        let ci = bootstrap_ci(loaded_rtts, StatisticKind::Mean, &BootstrapConfig::default());
        (GatedMetric::available(mean), loaded_rtts.len(), ci)
    } else {
        (GatedMetric::withheld("could not measure loaded RTT during transfer"), 0, None)
    }
}

// Helper to compute buffer delay metric
pub fn compute_buffer_delay(
    baseline_rtt_metric: &GatedMetric<f64>,
    loaded_rtt_metric: &GatedMetric<f64>,
    bottleneck_metric: &GatedMetric<f64>,
    loaded_rtts: &[f64],
) -> (GatedMetric<f64>, usize, Option<BootstrapCi>) {
    match (&baseline_rtt_metric.value, &loaded_rtt_metric.value, &bottleneck_metric.value) {
        (Some(base), Some(_), Some(_)) if *base > 0.0 && !loaded_rtts.is_empty() => {
            let delay_samples: Vec<f64> = loaded_rtts
                .iter()
                .map(|&l| ((l - *base) / *base) * 100.0)
                .collect();
            let delay_mean = delay_samples.iter().sum::<f64>() / delay_samples.len() as f64;
            let ci = bootstrap_ci(&delay_samples, StatisticKind::Mean, &BootstrapConfig::default());
            (GatedMetric::available(delay_mean), delay_samples.len(), ci)
        }
        _ => {
            let reason = if loaded_rtt_metric.is_withheld() {
                "loaded RTT was not measured during transfer"
            } else {
                "path RTT and bottleneck inputs were not both measured"
            };
            (GatedMetric::withheld(reason), 0, None)
        }
    }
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

    // Phase 1: Measure Baseline RTT over small TCP transactions (idle path)
    let mut baseline_rtts = Vec::new();
    for _ in 0..10 {
        if let Ok(mut stream) = TcpStream::connect_timeout(&target_addr, Duration::from_millis(1000)) {
            let _ = stream.set_nodelay(true);
            let _ = stream.set_read_timeout(Some(Duration::from_millis(1000)));
            // Time only the echo on the open connection: including connect() would count the
            // handshake round trip as well and report about twice the path RTT.
            let t0 = Instant::now();
            let _ = stream.write_all(b"PING\n");
            let mut buf = [0u8; 16];
            if stream.read(&mut buf).is_ok() {
                baseline_rtts.push(t0.elapsed().as_secs_f64() * 1000.0);
            }
        }
    }

    let (baseline_rtt_metric, baseline_count, baseline_ci) = if !baseline_rtts.is_empty() {
        let mean = baseline_rtts.iter().sum::<f64>() / baseline_rtts.len() as f64;
        let ci = bootstrap_ci(&baseline_rtts, StatisticKind::Mean, &BootstrapConfig::default());
        (GatedMetric::available(mean), baseline_rtts.len(), ci)
    } else {
        (GatedMetric::withheld("could not establish baseline TCP connection to target"), 0, None)
    };

    let (bottleneck_metric, bottleneck_source) = match config.bottleneck_mbps {
        Some(b) if b > 0.0 => (GatedMetric::available(b), "declared".to_string()),
        _ => (
            GatedMetric::withheld("bottleneck bandwidth not supplied via --bottleneck-mbps and no operator plateau declared"),
            "none".to_string(),
        ),
    };

    // Phase 2: Compute BDP only when both baseline path RTT and bottleneck are measured/declared
    let (bdp_metric, bdp_count, bdp_ci) = match (&baseline_rtt_metric.value, &bottleneck_metric.value) {
        (Some(rtt_ms), Some(mbps)) if *rtt_ms > 0.0 && *mbps > 0.0 => {
            let rtt_secs = rtt_ms / 1000.0;
            let bps = mbps * 1_000_000.0;
            let bdp = ((bps * rtt_secs) / 8.0).round() as u64;
            let bdp_samples: Vec<f64> = baseline_rtts
                .iter()
                .map(|&r| ((bps * (r / 1000.0)) / 8.0).round())
                .collect();
            let ci = bootstrap_ci(&bdp_samples, StatisticKind::Mean, &BootstrapConfig::default());
            (GatedMetric::available(bdp), bdp_samples.len(), ci)
        }
        _ => (GatedMetric::withheld("path RTT or bottleneck bandwidth was not measured"), 0, None),
    };

    // Phase 3: Concurrent Loaded RTT Sampler and TCP Load Test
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
    let mtu_metric = match measure_interface_mtu(&target_addr) {
        Some(m) => GatedMetric::available(m),
        None => GatedMetric::withheld("interface MTU could not be determined"),
    };
    let mss_metric = match read_tcp_maxseg(&stream) {
        Some(m) => GatedMetric::available(m),
        None => GatedMetric::withheld("TCP_MAXSEG socket option unavailable"),
    };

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

    // Spawn concurrent loaded RTT sampler to take real RTT samples WHILE bulk transfer runs
    let probe_stop = Arc::new(AtomicBool::new(false));
    let probe_stop_clone = Arc::clone(&probe_stop);
    let probe_target = target_addr;
    let probe_handle = thread::spawn(move || {
        let mut samples = Vec::new();
        while !probe_stop_clone.load(Ordering::Relaxed) {
            if let Ok(mut s) = TcpStream::connect_timeout(&probe_target, Duration::from_millis(500)) {
                let _ = s.set_nodelay(true);
                let _ = s.set_read_timeout(Some(Duration::from_millis(500)));
                let _ = s.set_write_timeout(Some(Duration::from_millis(500)));
                let t0 = Instant::now();
                if s.write_all(b"PING\n").is_ok() {
                    let mut buf = [0u8; 16];
                    if s.read(&mut buf).is_ok() {
                        let rtt = t0.elapsed().as_secs_f64() * 1000.0;
                        samples.push(rtt);
                    }
                }
            }
            thread::sleep(Duration::from_millis(30));
        }
        samples
    });

    let chunk = vec![0xA5u8; 32768];
    #[cfg(target_os = "linux")]
    let retrans_before = get_linux_tcp_retrans(&stream).ok();

    let start_transfer = Instant::now();
    let max_dur = Duration::from_secs(dur_secs);
    let max_bytes = config.max_bytes.unwrap_or(u64::MAX);
    let mut total_sent = 0u64;
    let mut interval_throughputs = Vec::new();
    let mut last_interval_time = Instant::now();
    let mut last_interval_bytes = 0u64;

    while start_transfer.elapsed() < max_dur && total_sent < max_bytes {
        let to_write = (max_bytes - total_sent).min(chunk.len() as u64) as usize;
        match stream.write(&chunk[..to_write]) {
            Ok(0) => break,
            Ok(n) => {
                total_sent += n as u64;
                let interval_elapsed = last_interval_time.elapsed().as_secs_f64();
                if interval_elapsed >= 0.05 {
                    let bytes_diff = total_sent - last_interval_bytes;
                    let mbps = (bytes_diff as f64 * 8.0) / (interval_elapsed * 1_000_000.0);
                    interval_throughputs.push(mbps);
                    last_interval_time = Instant::now();
                    last_interval_bytes = total_sent;
                }
            }
            Err(_) => break,
        }
    }
    let actual_transfer_time = start_transfer.elapsed().as_secs_f64();
    #[cfg(target_os = "linux")]
    let retrans_after = get_linux_tcp_retrans(&stream).ok();

    let rem_elapsed = last_interval_time.elapsed().as_secs_f64();
    if rem_elapsed >= 0.001 && total_sent > last_interval_bytes {
        let bytes_diff = total_sent - last_interval_bytes;
        let mbps = (bytes_diff as f64 * 8.0) / (rem_elapsed * 1_000_000.0);
        interval_throughputs.push(mbps);
    }
    if interval_throughputs.is_empty() && total_sent > 0 {
        let total_elapsed = actual_transfer_time.max(0.0001);
        let mbps = (total_sent as f64 * 8.0) / (total_elapsed * 1_000_000.0);
        interval_throughputs.push(mbps);
    }

    // Stop probe sampler and collect measured loaded RTT samples
    probe_stop.store(true, Ordering::Relaxed);
    let loaded_rtts = probe_handle.join().unwrap_or_default();

    let (loaded_rtt_metric, loaded_count, loaded_ci) = compute_loaded_rtt(&loaded_rtts);

    // Calculate throughput
    let (throughput_metric, tp_count, tp_ci) = if !interval_throughputs.is_empty() && total_sent > 0 {
        let actual_mbps = (total_sent as f64 * 8.0) / (actual_transfer_time.max(0.0001) * 1_000_000.0);
        let ci = bootstrap_ci(&interval_throughputs, StatisticKind::Mean, &BootstrapConfig::default());
        (GatedMetric::available(actual_mbps), interval_throughputs.len(), ci)
    } else {
        (GatedMetric::withheld("no bytes transmitted"), 0, None)
    };

    // Retransmissions and TCP Efficiency
    // Withheld unless both path RTT and bottleneck exist, and measured on platform providing TCP_INFO (Linux)
    #[cfg(target_os = "linux")]
    let (retransmitted_metric, tcp_efficiency_metric, tcp_eff_count, tcp_eff_ci) = match (
        &bottleneck_metric.value,
        &baseline_rtt_metric.value,
        mss_metric.value,
    ) {
        (Some(_), Some(_), Some(mss)) => match (retrans_before, retrans_after) {
            (Some(before), Some(after)) => {
                let retrans_segs = after.saturating_sub(before);
                let retrans_bytes = retrans_segs.saturating_mul(mss as u64);
                let eff = if total_sent > 0 {
                    ((total_sent.saturating_sub(retrans_bytes)) as f64 / total_sent as f64) * 100.0
                } else {
                    100.0
                };
                (
                    GatedMetric::available(retrans_bytes),
                    GatedMetric::available(eff),
                    1,
                    None,
                )
            }
            _ => (
                GatedMetric::withheld("TCP_INFO retransmissions query failed"),
                GatedMetric::withheld("TCP_INFO retransmissions query failed"),
                0,
                None,
            ),
        },
        (Some(_), Some(_), None) => (
            GatedMetric::withheld("retransmitted bytes requires measured TCP MSS"),
            GatedMetric::withheld("TCP efficiency requires measured TCP MSS"),
            0,
            None,
        ),
        _ => (
            GatedMetric::withheld("path RTT and bottleneck inputs were not both measured"),
            GatedMetric::withheld("path RTT and bottleneck inputs were not both measured"),
            0,
            None,
        ),
    };

    #[cfg(not(target_os = "linux"))]
    let (retransmitted_metric, tcp_efficiency_metric, tcp_eff_count, tcp_eff_ci) = match (&bottleneck_metric.value, &baseline_rtt_metric.value) {
        (Some(_), Some(_)) => (
            GatedMetric::withheld("TCP_INFO retransmission counter unavailable on this platform (requires Linux)"),
            GatedMetric::withheld("TCP_INFO retransmissions unavailable on macOS (requires Linux)"),
            0,
            None,
        ),
        _ => (
            GatedMetric::withheld("path RTT and bottleneck inputs were not both measured"),
            GatedMetric::withheld("path RTT and bottleneck inputs were not both measured"),
            0,
            None,
        ),
    };

    // Buffer Delay %: ((loaded_rtt - baseline_rtt) / baseline_rtt) * 100
    // Withheld unless both path RTT and bottleneck inputs are measured, and loaded RTT was measured during transfer
    let (buffer_delay_metric, buf_count, buf_ci) = compute_buffer_delay(&baseline_rtt_metric, &loaded_rtt_metric, &bottleneck_metric, &loaded_rtts);

    // Ideal Transfer Time and Transfer Time Ratio (TTR)
    // Withheld unless both path RTT and bottleneck inputs are measured
    let (ideal_time_metric, ttr_metric, ttr_count, ttr_ci) = match (&bottleneck_metric.value, &baseline_rtt_metric.value) {
        (Some(mbps), Some(_)) if *mbps > 0.0 && total_sent > 0 => {
            let ideal = (total_sent as f64 * 8.0) / (*mbps * 1_000_000.0);
            let ttr = if ideal > 0.0 {
                actual_transfer_time / ideal
            } else {
                1.0
            };
            let ttr_samples: Vec<f64> = interval_throughputs
                .iter()
                .map(|&tp| if tp > 0.0 { *mbps / tp } else { 1.0 })
                .collect();
            let ci = bootstrap_ci(&ttr_samples, StatisticKind::Mean, &BootstrapConfig::default());
            (
                GatedMetric::available(ideal),
                GatedMetric::available(ttr),
                ttr_samples.len(),
                ci,
            )
        }
        _ => (
            GatedMetric::withheld("bottleneck bandwidth not measured"),
            GatedMetric::withheld("path RTT and bottleneck inputs were not both measured"),
            0,
            None,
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
        mtu_bytes: mtu_metric,
        mss_bytes: mss_metric,
        baseline_rtt_ms: baseline_rtt_metric,
        baseline_samples_count: baseline_count,
        baseline_rtt_ci_ms: baseline_ci,
        bottleneck_mbps: bottleneck_metric,
        bottleneck_source,
        bdp_bytes: bdp_metric,
        bdp_samples_count: bdp_count,
        bdp_ci_bytes: bdp_ci,
        actual_throughput_mbps: throughput_metric,
        throughput_samples_count: tp_count,
        throughput_ci_mbps: tp_ci,
        bytes_transferred: total_sent,
        retransmitted_bytes: retransmitted_metric,
        tcp_efficiency_pct: tcp_efficiency_metric,
        tcp_efficiency_samples_count: tcp_eff_count,
        tcp_efficiency_ci: tcp_eff_ci,
        loaded_rtt_ms: loaded_rtt_metric,
        loaded_samples_count: loaded_count,
        loaded_rtt_ci_ms: loaded_ci,
        buffer_delay_pct: buffer_delay_metric,
        buffer_delay_samples_count: buf_count,
        buffer_delay_ci: buf_ci,
        transfer_time_ratio: ttr_metric,
        transfer_time_ratio_samples_count: ttr_count,
        transfer_time_ratio_ci: ttr_ci,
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
        mtu_bytes: GatedMetric::withheld(reason),
        mss_bytes: GatedMetric::withheld(reason),
        baseline_rtt_ms: GatedMetric::withheld(reason),
        baseline_samples_count: 0,
        baseline_rtt_ci_ms: None,
        bottleneck_mbps: GatedMetric::withheld(reason),
        bottleneck_source: "none".to_string(),
        bdp_bytes: GatedMetric::withheld(reason),
        bdp_samples_count: 0,
        bdp_ci_bytes: None,
        actual_throughput_mbps: GatedMetric::withheld(reason),
        throughput_samples_count: 0,
        throughput_ci_mbps: None,
        bytes_transferred: 0,
        retransmitted_bytes: GatedMetric::withheld(reason),
        tcp_efficiency_pct: GatedMetric::withheld(reason),
        tcp_efficiency_samples_count: 0,
        tcp_efficiency_ci: None,
        loaded_rtt_ms: GatedMetric::withheld(reason),
        loaded_samples_count: 0,
        loaded_rtt_ci_ms: None,
        buffer_delay_pct: GatedMetric::withheld(reason),
        buffer_delay_samples_count: 0,
        buffer_delay_ci: None,
        transfer_time_ratio: GatedMetric::withheld(reason),
        transfer_time_ratio_samples_count: 0,
        transfer_time_ratio_ci: None,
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
        assert!(report.tcp_efficiency_pct.is_withheld());
        assert_eq!(report.bottleneck_source, "none");
    }

    #[test]
    fn rfc6349_computes_bdp_when_bottleneck_measured() {
        let config = Rfc6349Config {
            target: "loopback".to_string(),
            duration_secs: Some(1),
            max_bytes: Some(1024 * 1024),
            bottleneck_mbps: Some(100.0), // declared bottleneck
            mss_bytes: Some(1460),
        };
        let report = run_rfc6349_suite(&config);
        assert_eq!(report.status, "ok");
        // BDP needs only the baseline RTT and the declared bottleneck, so it is deterministic.
        assert!(report.bdp_bytes.is_available());
        assert_eq!(report.bottleneck_source, "declared");
        assert!(report.baseline_samples_count > 0);
        assert!(report.bdp_samples_count > 0);
        // Loaded RTT is sampled WHILE the transfer runs, so on a slow or busy host a 1 s loopback
        // transfer can finish with zero samples. That is a correct withhold, not a failure. The
        // contract tested here: either the figure is available WITH samples behind it, or it is
        // withheld with a reason; never available with zero samples. The available path with
        // known samples is covered deterministically by the pure-helper tests below.
        for (name, avail, withheld, n) in [
            ("buffer_delay", report.buffer_delay_pct.is_available(), report.buffer_delay_pct.is_withheld(), report.loaded_samples_count),
            ("transfer_time_ratio", report.transfer_time_ratio.is_available(), report.transfer_time_ratio.is_withheld(), report.transfer_time_ratio_samples_count),
        ] {
            assert!(avail ^ withheld, "{name}: must be exactly one of available/withheld");
            if avail {
                assert!(n > 0, "{name}: available with zero samples behind it");
            }
        }
        assert_eq!(report.loaded_samples_count > 0, report.buffer_delay_pct.is_available());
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

    #[test]
    fn rfc6349_zero_in_transfer_samples_withholds_loaded_rtt_and_buffer_delay() {
        let loaded_rtts: Vec<f64> = vec![];
        let (loaded_rtt_metric, loaded_count, loaded_ci) = compute_loaded_rtt(&loaded_rtts);
        
        assert!(loaded_rtt_metric.is_withheld());
        assert_eq!(loaded_count, 0);
        assert!(loaded_ci.is_none());
        assert!(loaded_rtt_metric.reason.as_ref().unwrap().contains("loaded RTT"));

        let baseline_rtt_metric = GatedMetric::available(10.0);
        let bottleneck_metric = GatedMetric::available(100.0);

        let (buffer_delay_metric, buf_count, buf_ci) = compute_buffer_delay(
            &baseline_rtt_metric,
            &loaded_rtt_metric,
            &bottleneck_metric,
            &loaded_rtts,
        );

        assert!(buffer_delay_metric.is_withheld());
        assert_eq!(buf_count, 0);
        assert!(buf_ci.is_none());
        assert!(buffer_delay_metric.reason.as_ref().unwrap().contains("loaded RTT"));
    }

    #[test]
    fn rfc6349_buffer_delay_equals_sample_mean_and_lies_inside_ci() {
        let baseline_rtt_metric = GatedMetric::available(10.0);
        let bottleneck_metric = GatedMetric::available(100.0);
        let loaded_rtts = vec![5.0, 5.0, 5.0, 5.0, 5.0]; // 50% of baseline, so buffer delay is -50%
        
        let (loaded_rtt_metric, _, _) = compute_loaded_rtt(&loaded_rtts);
        
        let (buffer_delay_metric, _, buf_ci) = compute_buffer_delay(
            &baseline_rtt_metric,
            &loaded_rtt_metric,
            &bottleneck_metric,
            &loaded_rtts,
        );

        assert!(buffer_delay_metric.is_available(), "buffer delay must be available");
        let val = buffer_delay_metric.value.unwrap();
        let ci = buf_ci.expect("CI must be present when available");
        assert!(val < 0.0, "buffer delay value must be negative without .max(0.0) clamp");
        assert!((val - ci.point_estimate).abs() < 1e-9, "buffer delay value must equal CI point estimate");
        assert!(val >= ci.ci_lower && val <= ci.ci_upper, "buffer delay value must lie within CI bounds [{}, {}], got {}", ci.ci_lower, ci.ci_upper, val);
    }

    #[test]
    fn rfc6349_mtu_and_mss_are_measured_or_withheld_no_hardcoded_constants() {
        let config = Rfc6349Config {
            target: "loopback".to_string(),
            duration_secs: Some(1),
            max_bytes: Some(1024 * 1024),
            bottleneck_mbps: Some(100.0),
            mss_bytes: None,
        };
        let report = run_rfc6349_suite(&config);
        assert_eq!(report.status, "ok");
        if let Some(mss) = report.mss_bytes.value {
            assert!(mss > 0);
        } else {
            assert!(report.mss_bytes.reason.is_some());
        }
        if let Some(mtu) = report.mtu_bytes.value {
            assert!(mtu > 0);
        } else {
            assert!(report.mtu_bytes.reason.is_some());
        }

        let refusal = make_refusal("loopback", "test refusal");
        assert!(refusal.mtu_bytes.is_withheld());
        assert!(refusal.mss_bytes.is_withheld());
    }
}
