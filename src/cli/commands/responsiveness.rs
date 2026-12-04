//! CLI subcommand `responsiveness`: Working-latency and Roundtrips Per Minute (RPM) benchmark.

use colored::*;
use fraggle_packet::network_tests::perf_responder::{run_perf_responder, PerfResponderConfig};
use fraggle_packet::network_tests::responsiveness::{run_responsiveness_suite, ResponsivenessConfig};

#[derive(clap::Args, Debug)]
pub struct ResponsivenessArgs {
    /// Target host:port (e.g. 192.0.2.1:19860 or 'loopback' for offline testing).
    #[arg(long, default_value = "loopback")]
    pub target: String,

    /// HTTP path for large-object bulk transfer.
    #[arg(long)]
    pub large_object_path: Option<String>,

    /// HTTP path for small-object latency probes.
    #[arg(long)]
    pub small_object_path: Option<String>,

    /// Duration of working conditions in seconds (bounding required unless --max-probes is given).
    #[arg(long)]
    pub duration_secs: Option<u64>,

    /// Maximum loaded-latency probes to collect (bounding required unless --duration-secs is given).
    #[arg(long)]
    pub max_probes: Option<usize>,

    /// Interval between loaded-latency probes in milliseconds (default 50).
    #[arg(long, default_value_t = 50)]
    pub probe_interval_ms: u64,

    /// Run as responder service instead of test client.
    #[arg(long)]
    pub serve: bool,

    /// Responder listen address when --serve is used.
    #[arg(long, default_value = "0.0.0.0:19860")]
    pub listen: String,

    /// Responder duration in seconds when --serve is used.
    #[arg(long)]
    pub serve_duration_secs: Option<u64>,

    /// Emit JSON output.
    #[arg(long)]
    pub json: bool,
}

pub fn run(args: &ResponsivenessArgs) {
    if args.serve {
        let resp_report = run_perf_responder(&PerfResponderConfig {
            bind_addr: args.listen.clone(),
            duration_secs: args.serve_duration_secs.or(Some(60)),
            max_packets: None,
        });
        if args.json {
            println!("{}", serde_json::to_string_pretty(&resp_report).unwrap());
            if resp_report.status == "refused" {
                std::process::exit(1);
            }
        } else {
            println!("Responsiveness responder finished: {:?}", resp_report);
        }
        return;
    }

    let config = ResponsivenessConfig {
        target: args.target.clone(),
        large_object_path: args.large_object_path.clone(),
        small_object_path: args.small_object_path.clone(),
        duration_secs: args.duration_secs,
        max_probes: args.max_probes,
        probe_interval_ms: args.probe_interval_ms,
    };

    let report = run_responsiveness_suite(&config);

    if args.json {
        println!("{}", serde_json::to_string_pretty(&report).unwrap());
        if report.status == "refused" {
            std::process::exit(1);
        }
        return;
    }

    if report.status == "refused" {
        eprintln!(
            "{} {}",
            "REFUSED:".red().bold(),
            report.refusal_reason.as_deref().unwrap_or("bounding or target required")
        );
        std::process::exit(1);
    }

    println!("{}", format!("== Responsiveness Benchmark: {} ==", report.target).cyan().bold());
    println!("  Spec Status: {}", report.spec_status.yellow());

    let rpm = match &report.rpm.value {
        Some(v) => format!("{:.0} RPM", v),
        None => format!("[Withheld: {}]", report.rpm.reason.as_deref().unwrap_or("")),
    };
    println!("  Responsiveness: {}", rpm.green().bold());

    let p90 = match &report.working_latency_p90_ms.value {
        Some(v) => format!("{:.2} ms", v),
        None => "[Withheld]".to_string(),
    };
    println!("  Working Latency p90: {}", p90);
    println!("  Working Latency Samples: {}", report.working_latency_samples_count);

    let infl = match &report.bufferbloat_inflation_factor.value {
        Some(v) => format!("{:.2}x", v),
        None => "[Withheld]".to_string(),
    };
    println!("  Bufferbloat Inflation: {}", infl);
    println!("  Elapsed: {:.2}s", report.elapsed_secs);
}
