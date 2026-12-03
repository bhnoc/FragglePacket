//! CLI subcommand `perf-responder`: Embedded performance responder for active test suites.

use colored::*;
use fraggle_packet::network_tests::perf_responder::{
    run_perf_responder, PerfResponderConfig, DEFAULT_PERF_RESPONDER_PORT,
};

#[derive(clap::Args, Debug)]
pub struct PerfResponderArgs {
    /// Bind address and port for UDP and TCP responder (default 0.0.0.0:19860).
    #[arg(long, default_value = "0.0.0.0:19860")]
    pub listen: String,

    /// Maximum duration in seconds to run the responder (bounding required unless --max-packets is given).
    #[arg(long)]
    pub duration_secs: Option<u64>,

    /// Maximum UDP packets to reflect before stopping (bounding required unless --duration-secs is given).
    #[arg(long)]
    pub max_packets: Option<usize>,

    /// Emit JSON output.
    #[arg(long)]
    pub json: bool,
}

pub fn run(args: &PerfResponderArgs) {
    let config = PerfResponderConfig {
        bind_addr: if args.listen.contains(':') {
            args.listen.clone()
        } else {
            format!("{}:{}", args.listen, DEFAULT_PERF_RESPONDER_PORT)
        },
        duration_secs: args.duration_secs,
        max_packets: args.max_packets,
    };

    let report = run_perf_responder(&config);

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
            report.refusal_reason.as_deref().unwrap_or("bounding or configuration required")
        );
        std::process::exit(1);
    }

    println!("{}", format!("== Perf Responder: {} ==", report.bind_addr).cyan().bold());
    println!("  UDP packets reflected: {}", report.udp_packets_reflected);
    println!("  TCP connections served: {}", report.tcp_connections_served);
    println!("  Elapsed: {:.2}s", report.elapsed_secs);
}
