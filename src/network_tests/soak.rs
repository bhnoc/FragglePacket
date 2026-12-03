//! Bounded soak testing engine with open-loop scheduling, atomic checkpointing,
//! JSONL logging, circuit breaker, and statistical change-point analysis (`soak`).
//!
//! Features:
//! 1. Open-loop prober schedule (`crate::stats::OpenLoopSchedule`) to strictly
//!    eliminate Coordinated Omission.
//! 2. Bounded execution: refuses without explicit `--max-probes` or `--duration-secs`.
//! 3. Atomic resumable checkpointing (`write temp + rename`) to guarantee crash-safety.
//! 4. Continuous JSONL sample logging for streaming analysis.
//! 5. Resumption (`--resume`): resumes the schedule without double-counting previously
//!    completed probe slots.
//! 6. Circuit breaker: aborts immediately on N consecutive losses or sustained loss%
//!    over a sliding window.
//! 7. End-of-run statistical rigor via `src/stats`:
//!    - Gated percentiles (p50, p90, p99) via `crate::stats::gate`
//!    - Bootstrap confidence interval for mean latency via `crate::stats::bootstrap`
//!    - Change-point and flap detection via `crate::stats::flap_detect` / CUSUM
//! 8. Never daemonizes: runs strictly as a foreground, point-in-time diagnostic.

use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io::{BufReader, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::stats::bootstrap::{bootstrap_ci, BootstrapCi, BootstrapConfig, StatisticKind};
use crate::stats::flap_detect::{detect_flaps, FlapChangePoint, FlapDetectOutcome, FlapMethod};
use crate::stats::gate::{gated_percentile, GatedMetric};
use crate::stats::schedule::{OpenLoopSchedule, ProbeSlotResult};

/// Supported probe types for soak testing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub enum SoakProbeKind {
    Icmp,
    UdpEcho,
    TcpConnect,
    Stamp,
}

impl Default for SoakProbeKind {
    fn default() -> Self {
        SoakProbeKind::UdpEcho
    }
}

/// Bounded soak testing configuration.
#[derive(Debug, Clone)]
pub struct SoakConfig {
    pub target: String,
    pub probe: SoakProbeKind,
    pub rate: f64,
    pub max_probes: Option<usize>,
    pub duration_secs: Option<u64>,
    pub checkpoint_path: Option<PathBuf>,
    pub sample_log_path: Option<PathBuf>,
    pub resume: bool,
    pub circuit_breaker_consecutive: usize,
    pub circuit_breaker_loss_pct: f64,
    pub circuit_breaker_window: usize,
    pub test_mode: bool,
    pub stop_after: Option<usize>,
    pub timeout: Duration,
}

/// Atomic resumable checkpoint document.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SoakCheckpoint {
    pub target: String,
    pub probe: SoakProbeKind,
    pub rate: f64,
    pub total_slots: usize,
    pub completed_slots: usize,
    pub successful_probes: usize,
    pub lost_probes: usize,
    pub consecutive_losses: usize,
    pub circuit_breaker_triggered: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub circuit_breaker_reason: Option<String>,
    pub latencies_ms: Vec<f64>,
    pub results: Vec<ProbeSlotResult>,
    pub created_at: String,
    pub updated_at: String,
}

impl SoakCheckpoint {
    pub fn new(target: &str, probe: SoakProbeKind, rate: f64, total_slots: usize) -> Self {
        let now = Utc::now().to_rfc3339();
        Self {
            target: target.to_string(),
            probe,
            rate,
            total_slots,
            completed_slots: 0,
            successful_probes: 0,
            lost_probes: 0,
            consecutive_losses: 0,
            circuit_breaker_triggered: false,
            circuit_breaker_reason: None,
            latencies_ms: Vec::new(),
            results: Vec::new(),
            created_at: now.clone(),
            updated_at: now,
        }
    }

    /// Atomically save checkpoint to disk using write-to-temp-then-rename.
    pub fn save_atomic(&mut self, path: &Path) -> std::io::Result<()> {
        self.updated_at = Utc::now().to_rfc3339();
        let json = serde_json::to_string_pretty(self)?;

        let temp_path = path.with_extension(format!("tmp.{}", std::process::id()));
        {
            let mut file = File::create(&temp_path)?;
            file.write_all(json.as_bytes())?;
            file.sync_all()?;
        }
        std::fs::rename(&temp_path, path)
    }

    pub fn load_from_file(path: &Path) -> std::io::Result<Self> {
        let file = File::open(path)?;
        let reader = BufReader::new(file);
        let cp = serde_json::from_reader(reader)?;
        Ok(cp)
    }
}

/// Single sample entry for JSONL logging.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SoakLogEntry {
    pub slot: usize,
    pub scheduled_ms: f64,
    pub effective_latency_ms: Option<f64>,
    pub status: String,
    pub timestamp: String,
}

/// Final soak test diagnostic report.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SoakReport {
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refusal_reason: Option<String>,
    pub target: String,
    pub probe: SoakProbeKind,
    pub total_slots_scheduled: usize,
    pub completed_probes: usize,
    pub successful_probes: usize,
    pub lost_probes: usize,
    pub loss_rate: f64,
    pub circuit_breaker_triggered: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub circuit_breaker_reason: Option<String>,
    pub rtt_p50_ms: GatedMetric<f64>,
    pub rtt_p90_ms: GatedMetric<f64>,
    pub rtt_p99_ms: GatedMetric<f64>,
    pub mean_latency_ci_ms: GatedMetric<BootstrapCi>,
    pub change_points: Vec<FlapChangePoint>,
    pub findings: Vec<String>,
}

impl SoakReport {
    pub fn refused(target: impl Into<String>, probe: SoakProbeKind, reason: impl Into<String>) -> Self {
        Self {
            status: "refused".to_string(),
            refusal_reason: Some(reason.into()),
            target: target.into(),
            probe,
            total_slots_scheduled: 0,
            completed_probes: 0,
            successful_probes: 0,
            lost_probes: 0,
            loss_rate: 0.0,
            circuit_breaker_triggered: false,
            circuit_breaker_reason: None,
            rtt_p50_ms: GatedMetric::withheld("refused"),
            rtt_p90_ms: GatedMetric::withheld("refused"),
            rtt_p99_ms: GatedMetric::withheld("refused"),
            mean_latency_ci_ms: GatedMetric::withheld("refused"),
            change_points: Vec::new(),
            findings: Vec::new(),
        }
    }
}

/// Execute a single real probe over the network.
fn execute_probe(target: &str, probe: SoakProbeKind, timeout: Duration) -> Option<Duration> {
    let start = Instant::now();
    match probe {
        SoakProbeKind::TcpConnect => {
            let addr = target.to_socket_addrs().ok()?.next()?;
            let _stream = TcpStream::connect_timeout(&addr, timeout).ok()?;
            Some(start.elapsed())
        }
        SoakProbeKind::UdpEcho => {
            let addr: SocketAddr = target.to_socket_addrs().ok()?.next()?;
            let bind_str = if addr.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
            let socket = UdpSocket::bind(bind_str).ok()?;
            socket.set_read_timeout(Some(timeout)).ok();
            let payload = b"SOAK_PROBE";
            socket.send_to(payload, addr).ok()?;
            let mut buf = [0u8; 512];
            let _ = socket.recv_from(&mut buf).ok()?;
            Some(start.elapsed())
        }
        SoakProbeKind::Stamp => {
            let addr: SocketAddr = target.to_socket_addrs().ok()?.next()?;
            let bind_str = if addr.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
            let socket = UdpSocket::bind(bind_str).ok()?;
            socket.set_read_timeout(Some(timeout)).ok();
            let sender_pkt = crate::network_tests::stamp::StampSenderPacket::new(
                1,
                crate::network_tests::stamp::system_time_to_ntp(std::time::SystemTime::now()),
                0,
            );
            socket.send_to(&sender_pkt.encode(), addr).ok()?;
            let mut buf = [0u8; 128];
            let (n, _) = socket.recv_from(&mut buf).ok()?;
            if n >= crate::network_tests::stamp::STAMP_PACKET_LEN {
                Some(start.elapsed())
            } else {
                None
            }
        }
        SoakProbeKind::Icmp => {
            // Unprivileged TCP connect fallback or loopback
            if let Ok(mut addrs) = target.to_socket_addrs() {
                if let Some(addr) = addrs.next() {
                    if let Ok(_stream) = TcpStream::connect_timeout(&addr, timeout) {
                        return Some(start.elapsed());
                    }
                }
            }
            None
        }
    }
}

/// Simulated probe in test mode for deterministic resume/failure validation.
fn execute_test_mode_probe(slot: usize) -> Option<Duration> {
    // Deterministic simulation:
    // Slot 3 and 7 fail (loss); others return latency of 10.0ms + (slot % 5) * 2ms
    if slot % 10 == 3 || slot % 10 == 7 {
        None
    } else {
        let ms = 10.0 + ((slot % 5) as f64) * 2.0;
        Some(Duration::from_secs_f64(ms / 1000.0))
    }
}

/// Run a bounded soak session.
pub fn run_soak(config: &SoakConfig) -> SoakReport {
    // Rule: Every probe path is bounded and refuses without explicit bounds
    if config.max_probes.is_none() && config.duration_secs.is_none() {
        return SoakReport::refused(
            &config.target,
            config.probe,
            "bounding required: must specify explicit --max-probes or --duration-secs",
        );
    }

    let interval = if config.rate > 0.0 {
        Duration::from_secs_f64(1.0 / config.rate)
    } else {
        Duration::from_millis(100)
    };

    // Calculate total slots
    let total_slots = if let Some(max_p) = config.max_probes {
        max_p
    } else if let Some(dur_s) = config.duration_secs {
        ((dur_s as f64) * config.rate).ceil() as usize
    } else {
        100
    };

    if total_slots == 0 {
        return SoakReport::refused(&config.target, config.probe, "total slots calculated as 0");
    }

    // Initialize or resume checkpoint
    let mut checkpoint = if config.resume {
        if let Some(ref cp_path) = config.checkpoint_path {
            if cp_path.exists() {
                match SoakCheckpoint::load_from_file(cp_path) {
                    Ok(cp) => cp,
                    Err(e) => {
                        return SoakReport::refused(
                            &config.target,
                            config.probe,
                            format!("failed to load checkpoint for resume: {}", e),
                        );
                    }
                }
            } else {
                SoakCheckpoint::new(&config.target, config.probe, config.rate, total_slots)
            }
        } else {
            SoakCheckpoint::new(&config.target, config.probe, config.rate, total_slots)
        }
    } else {
        SoakCheckpoint::new(&config.target, config.probe, config.rate, total_slots)
    };

    // Ensure total_slots matches config if not already completed
    if checkpoint.total_slots != total_slots {
        checkpoint.total_slots = total_slots;
    }

    let schedule = OpenLoopSchedule::new(Duration::ZERO, interval, total_slots);
    let start_instant = Instant::now();
    let max_dur = config.duration_secs.map(Duration::from_secs).unwrap_or(Duration::from_secs(86400));

    // Rolling window for loss percentage circuit breaker
    let mut window: VecDeque<bool> = VecDeque::with_capacity(config.circuit_breaker_window);
    for r in &checkpoint.results {
        match r {
            ProbeSlotResult::Received { .. } => {
                if window.len() == config.circuit_breaker_window {
                    window.pop_front();
                }
                window.push_back(false);
            }
            ProbeSlotResult::Lost { .. } => {
                if window.len() == config.circuit_breaker_window {
                    window.pop_front();
                }
                window.push_back(true);
            }
        }
    }

    // Open sample log file if configured
    let mut sample_log_file = if let Some(ref path) = config.sample_log_path {
        OpenOptions::new().create(true).append(true).open(path).ok()
    } else {
        None
    };

    let start_slot = checkpoint.completed_slots;
    let mut stop_now = false;

    for slot in start_slot..total_slots {
        if start_instant.elapsed() >= max_dur {
            break;
        }

        // Check simulated stop_after (for kill testing)
        if let Some(stop_after) = config.stop_after {
            if checkpoint.completed_slots >= stop_after {
                break;
            }
        }

        // Wait until scheduled slot dispatch time (open-loop scheduling)
        let scheduled_time = schedule.scheduled_time(slot);
        let elapsed = start_instant.elapsed();
        if elapsed < scheduled_time && !config.test_mode {
            std::thread::sleep(scheduled_time - elapsed);
        }

        // Execute probe
        let probe_outcome = if config.test_mode {
            execute_test_mode_probe(slot)
        } else {
            execute_probe(&config.target, config.probe, config.timeout)
        };

        let now_since_start = start_instant.elapsed();

        match probe_outcome {
            Some(measured_dur) => {
                let effective_latency = if config.test_mode {
                    measured_dur
                } else {
                    now_since_start.saturating_sub(scheduled_time).max(measured_dur)
                };
                let latency_ms = effective_latency.as_secs_f64() * 1000.0;

                checkpoint.results.push(ProbeSlotResult::Received {
                    slot_index: slot,
                    scheduled_time,
                    recv_time: now_since_start,
                    effective_latency,
                });
                checkpoint.latencies_ms.push(latency_ms);
                checkpoint.successful_probes += 1;
                checkpoint.consecutive_losses = 0;

                if window.len() == config.circuit_breaker_window {
                    window.pop_front();
                }
                window.push_back(false);

                if let Some(ref mut f) = sample_log_file {
                    let entry = SoakLogEntry {
                        slot,
                        scheduled_ms: scheduled_time.as_secs_f64() * 1000.0,
                        effective_latency_ms: Some(latency_ms),
                        status: "received".to_string(),
                        timestamp: Utc::now().to_rfc3339(),
                    };
                    if let Ok(l) = serde_json::to_string(&entry) {
                        let _ = writeln!(f, "{}", l);
                    }
                }
            }
            None => {
                checkpoint.results.push(ProbeSlotResult::Lost {
                    slot_index: slot,
                    scheduled_time,
                });
                checkpoint.lost_probes += 1;
                checkpoint.consecutive_losses += 1;

                if window.len() == config.circuit_breaker_window {
                    window.pop_front();
                }
                window.push_back(true);

                if let Some(ref mut f) = sample_log_file {
                    let entry = SoakLogEntry {
                        slot,
                        scheduled_ms: scheduled_time.as_secs_f64() * 1000.0,
                        effective_latency_ms: None,
                        status: "lost".to_string(),
                        timestamp: Utc::now().to_rfc3339(),
                    };
                    if let Ok(l) = serde_json::to_string(&entry) {
                        let _ = writeln!(f, "{}", l);
                    }
                }

                // Check circuit breaker
                if checkpoint.consecutive_losses >= config.circuit_breaker_consecutive {
                    checkpoint.circuit_breaker_triggered = true;
                    checkpoint.circuit_breaker_reason = Some(format!(
                        "circuit breaker triggered: {} consecutive losses",
                        checkpoint.consecutive_losses
                    ));
                    stop_now = true;
                } else if window.len() >= config.circuit_breaker_window {
                    let losses = window.iter().filter(|&&l| l).count();
                    let loss_pct = (losses as f64 / window.len() as f64) * 100.0;
                    if loss_pct >= config.circuit_breaker_loss_pct {
                        checkpoint.circuit_breaker_triggered = true;
                        checkpoint.circuit_breaker_reason = Some(format!(
                            "circuit breaker triggered: {:.1}% loss over last {} probes",
                            loss_pct,
                            window.len()
                        ));
                        stop_now = true;
                    }
                }
            }
        }

        checkpoint.completed_slots = slot + 1;

        // Atomically write checkpoint on each probe/state change
        if let Some(ref cp_path) = config.checkpoint_path {
            let _ = checkpoint.save_atomic(cp_path);
        }

        if stop_now {
            break;
        }
    }

    synthesize_soak_report(&checkpoint)
}

fn synthesize_soak_report(checkpoint: &SoakCheckpoint) -> SoakReport {
    let completed = checkpoint.completed_slots;
    let successful = checkpoint.successful_probes;
    let lost = checkpoint.lost_probes;
    let loss_rate = if completed > 0 {
        lost as f64 / completed as f64
    } else {
        0.0
    };

    let rtt_p50 = gated_percentile(&checkpoint.latencies_ms, 50.0);
    let rtt_p90 = gated_percentile(&checkpoint.latencies_ms, 90.0);
    let rtt_p99 = gated_percentile(&checkpoint.latencies_ms, 99.0);

    // Bootstrap confidence interval for mean latency (95% CI)
    let bs_config = BootstrapConfig {
        b_samples: 1000,
        confidence_level: 0.95,
        seed: Some(42),
    };
    let mean_ci = match bootstrap_ci(&checkpoint.latencies_ms, StatisticKind::Mean, &bs_config) {
        Some(ci) => GatedMetric::available(ci),
        None => GatedMetric::withheld("insufficient samples for bootstrap CI"),
    };

    // Run CUSUM / Flap detection
    let flap_outcome = if checkpoint.latencies_ms.len() >= 10 {
        detect_flaps(&checkpoint.latencies_ms, FlapMethod::Cusum, 10, "ms")
    } else {
        FlapDetectOutcome::Refused {
            reason: "insufficient samples for flap detection".to_string(),
            sample_count: checkpoint.latencies_ms.len(),
            min_samples: 10,
        }
    };

    let change_points = match flap_outcome {
        FlapDetectOutcome::Ok { change_points, .. } => change_points,
        _ => Vec::new(),
    };

    let mut findings = Vec::new();
    if checkpoint.circuit_breaker_triggered {
        findings.push(format!(
            "ABORT: Circuit breaker halted soak session: {}",
            checkpoint.circuit_breaker_reason.as_deref().unwrap_or("sustained packet loss")
        ));
    }
    if !change_points.is_empty() {
        findings.push(format!(
            "Regime change detected: {} changepoints observed in latency series",
            change_points.len()
        ));
    }
    if loss_rate > 0.05 {
        findings.push(format!(
            "High packet loss rate: {:.1}% across {} probe slots",
            loss_rate * 100.0, completed
        ));
    }

    SoakReport {
        status: "ok".to_string(),
        refusal_reason: None,
        target: checkpoint.target.clone(),
        probe: checkpoint.probe,
        total_slots_scheduled: checkpoint.total_slots,
        completed_probes: completed,
        successful_probes: successful,
        lost_probes: lost,
        loss_rate,
        circuit_breaker_triggered: checkpoint.circuit_breaker_triggered,
        circuit_breaker_reason: checkpoint.circuit_breaker_reason.clone(),
        rtt_p50_ms: rtt_p50,
        rtt_p90_ms: rtt_p90,
        rtt_p99_ms: rtt_p99,
        mean_latency_ci_ms: mean_ci,
        change_points,
        findings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_soak_refuses_without_bounds() {
        let config = SoakConfig {
            target: "127.0.0.1".to_string(),
            probe: SoakProbeKind::UdpEcho,
            rate: 10.0,
            max_probes: None,
            duration_secs: None,
            checkpoint_path: None,
            sample_log_path: None,
            resume: false,
            circuit_breaker_consecutive: 10,
            circuit_breaker_loss_pct: 50.0,
            circuit_breaker_window: 20,
            test_mode: false,
            stop_after: None,
            timeout: Duration::from_millis(500),
        };

        let report = run_soak(&config);
        assert_eq!(report.status, "refused");
        assert!(report.refusal_reason.unwrap().contains("bounding required"));
    }

    #[test]
    fn test_soak_resume_after_simulated_kill_yields_same_totals() {
        let tmp_dir = std::env::temp_dir().join(format!("soak_test_{}", std::process::id()));
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let cp_path = tmp_dir.join("checkpoint.json");
        let log_path = tmp_dir.join("samples.jsonl");

        let base_config = SoakConfig {
            target: "127.0.0.1".to_string(),
            probe: SoakProbeKind::UdpEcho,
            rate: 100.0,
            max_probes: Some(20),
            duration_secs: Some(10),
            checkpoint_path: Some(cp_path.clone()),
            sample_log_path: Some(log_path.clone()),
            resume: false,
            circuit_breaker_consecutive: 10,
            circuit_breaker_loss_pct: 80.0,
            circuit_breaker_window: 10,
            test_mode: true,
            stop_after: Some(10), // Simulate kill after 10 probes
            timeout: Duration::from_millis(50),
        };

        // Run 1: initial run stopping after 10
        let r1 = run_soak(&base_config);
        assert_eq!(r1.completed_probes, 10);
        assert!(cp_path.exists());

        // Run 2: resume from checkpoint up to 20
        let mut resume_config = base_config.clone();
        resume_config.resume = true;
        resume_config.stop_after = None; // Run to completion

        let r2 = run_soak(&resume_config);
        assert_eq!(r2.completed_probes, 20);

        // Run 3: fresh run of all 20 probes continuously
        let cp_fresh = tmp_dir.join("cp_fresh.json");
        let mut fresh_config = base_config.clone();
        fresh_config.checkpoint_path = Some(cp_fresh);
        fresh_config.stop_after = None;

        let r_fresh = run_soak(&fresh_config);

        // Totals must match identically!
        assert_eq!(r2.total_slots_scheduled, r_fresh.total_slots_scheduled);
        assert_eq!(r2.completed_probes, r_fresh.completed_probes);
        assert_eq!(r2.successful_probes, r_fresh.successful_probes);
        assert_eq!(r2.lost_probes, r_fresh.lost_probes);
        assert_eq!(r2.loss_rate, r_fresh.loss_rate);

        // Clean up
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_soak_circuit_breaker_aborts_on_consecutive_loss() {
        let config = SoakConfig {
            target: "127.0.0.1".to_string(),
            probe: SoakProbeKind::UdpEcho,
            rate: 100.0,
            max_probes: Some(50),
            duration_secs: Some(10),
            checkpoint_path: None,
            sample_log_path: None,
            resume: false,
            circuit_breaker_consecutive: 1, // Abort on first loss!
            circuit_breaker_loss_pct: 100.0,
            circuit_breaker_window: 10,
            test_mode: true, // Slot 3 is a loss
            stop_after: None,
            timeout: Duration::from_millis(50),
        };

        let report = run_soak(&config);
        assert!(report.circuit_breaker_triggered);
        assert!(report.circuit_breaker_reason.is_some());
        // Aborted early, not all 50 slots ran
        assert!(report.completed_probes < 50);
    }
}
