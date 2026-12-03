//! CLI subcommand `soak`: bounded open-loop soak test with atomic checkpointing,
//! JSONL logging, circuit breaker, and statistical change-point analysis.

use colored::*;
use std::path::PathBuf;
use std::time::Duration;

use fraggle_packet::network_tests::soak::{run_soak, SoakConfig, SoakProbeKind};

#[derive(clap::Args, Debug)]
pub struct SoakArgs {
    /// Target host or host:port to probe.
    #[arg(long, default_value = "127.0.0.1:8080")]
    pub target: String,

    /// Probing protocol kind: icmp, udp-echo, tcp-connect, or stamp.
    #[arg(long, value_enum, default_value_t = SoakProbeKind::UdpEcho)]
    pub probe: SoakProbeKind,

    /// Probing rate in queries/probes per second (open-loop cadence).
    #[arg(long, default_value_t = 10.0)]
    pub rate: f64,

    /// Maximum total probes to schedule (bounding required unless --duration-secs is given).
    #[arg(long)]
    pub max_probes: Option<usize>,

    /// Maximum soak test duration in seconds (bounding required unless --max-probes is given).
    #[arg(long)]
    pub duration_secs: Option<u64>,

    /// Path to atomic JSON checkpoint file for crash-resilient resumption.
    #[arg(long)]
    pub checkpoint: Option<PathBuf>,

    /// Path to continuous JSONL sample log.
    #[arg(long)]
    pub sample_log: Option<PathBuf>,

    /// Resume session from existing checkpoint file if present.
    #[arg(long)]
    pub resume: bool,

    /// Abort circuit breaker after N consecutive losses.
    #[arg(long, default_value_t = 10)]
    pub circuit_breaker_consecutive: usize,

    /// Abort circuit breaker after loss percentage over sliding window.
    #[arg(long, default_value_t = 50.0)]
    pub circuit_breaker_loss_pct: f64,

    /// Sliding window size for loss percentage circuit breaker.
    #[arg(long, default_value_t = 20)]
    pub circuit_breaker_window: usize,

    /// Deterministic offline test mode (for harness testing and simulated kill verification).
    #[arg(long)]
    pub test_mode: bool,

    /// Stop after N probes (used in test harnesses to simulate process termination).
    #[arg(long)]
    pub stop_after: Option<usize>,

    /// Per-probe network timeout in milliseconds.
    #[arg(long, default_value_t = 1000)]
    pub timeout_ms: u64,

    /// Emit JSON output.
    #[arg(long)]
    pub json: bool,
}

pub fn run(args: &SoakArgs) {
    let config = SoakConfig {
        target: args.target.clone(),
        probe: args.probe,
        rate: args.rate,
        max_probes: args.max_probes,
        duration_secs: args.duration_secs,
        checkpoint_path: args.checkpoint.clone(),
        sample_log_path: args.sample_log.clone(),
        resume: args.resume,
        circuit_breaker_consecutive: args.circuit_breaker_consecutive,
        circuit_breaker_loss_pct: args.circuit_breaker_loss_pct,
        circuit_breaker_window: args.circuit_breaker_window,
        test_mode: args.test_mode,
        stop_after: args.stop_after,
        timeout: Duration::from_millis(args.timeout_ms),
    };

    let report = run_soak(&config);

    if args.json {
        println!("{}", serde_json::to_string_pretty(&report).unwrap());
        if report.status == "refused" {
            std::process::exit(1);
        }
        return;
    }

    if report.status == "refused" {
        println!("{}", format!("== Soak test: {} ({:?}) ==", report.target, report.probe).cyan().bold());
        println!("  {} {}", "REFUSED:".red().bold(), report.refusal_reason.as_deref().unwrap_or(""));
        std::process::exit(1);
    }

    println!("{}", format!("== Soak Test: {} ({:?}) ==", report.target, report.probe).cyan().bold());
    println!("  total scheduled: {}", report.total_slots_scheduled);
    println!("  completed probes: {}", report.completed_probes);
    println!("  successful: {}", report.successful_probes);
    println!("  lost: {}", report.lost_probes);
    println!("  loss rate: {:.1}%", report.loss_rate * 100.0);

    if report.circuit_breaker_triggered {
        println!("  circuit breaker: {}", "TRIGGERED".red().bold());
        if let Some(reason) = &report.circuit_breaker_reason {
            println!("    {}", reason.dimmed());
        }
    } else {
        println!("  circuit breaker: {}", "Not triggered (healthy)".green());
    }

    print!("  RTT p50: ");
    match report.rtt_p50_ms.value {
        Some(v) => println!("{:.2} ms", v),
        None => println!("{}", format!("WITHHELD ({})", report.rtt_p50_ms.reason.as_deref().unwrap_or("")).yellow()),
    }

    print!("  RTT p90: ");
    match report.rtt_p90_ms.value {
        Some(v) => println!("{:.2} ms", v),
        None => println!("{}", format!("WITHHELD ({})", report.rtt_p90_ms.reason.as_deref().unwrap_or("")).yellow()),
    }

    print!("  RTT p99: ");
    match report.rtt_p99_ms.value {
        Some(v) => println!("{:.2} ms", v),
        None => println!("{}", format!("WITHHELD ({})", report.rtt_p99_ms.reason.as_deref().unwrap_or("")).yellow()),
    }

    print!("  Mean latency (95% CI): ");
    match &report.mean_latency_ci_ms.value {
        Some(ci) => println!("{:.2} ms [{:.2}, {:.2}]", ci.point_estimate, ci.ci_lower, ci.ci_upper),
        None => println!("{}", format!("WITHHELD ({})", report.mean_latency_ci_ms.reason.as_deref().unwrap_or("")).yellow()),
    }

    if !report.change_points.is_empty() {
        println!("\n{}", "Detected Regime Changes (CUSUM):".yellow().bold());
        for cp in &report.change_points {
            println!("  Changepoint at index {}: mean {:.2} -> {:.2}", cp.index, cp.before_mean, cp.after_mean);
        }
    }

    if !report.findings.is_empty() {
        println!("\n{}", "Findings:".yellow().bold());
        for f in &report.findings {
            println!("  - {}", f);
        }
    }
}
