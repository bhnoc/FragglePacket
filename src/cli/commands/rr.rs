//! CLI subcommand `rr`: Request/Response (RR) transactional latency benchmark.

use colored::*;
use fraggle_packet::network_tests::perf_responder::{run_perf_responder, PerfResponderConfig};
use fraggle_packet::network_tests::rr::{run_rr_benchmark, RrConfig, RrProto};

#[derive(clap::Args, Debug)]
pub struct RrArgs {
    /// Target host:port (e.g. 192.0.2.1:19860 or 'loopback' for offline testing).
    #[arg(long, default_value = "loopback")]
    pub target: String,

    /// Transport protocol (tcp or udp).
    #[arg(long, value_enum, default_value_t = RrProto::Tcp)]
    pub proto: RrProto,

    /// Request payload size in octets (default 64).
    #[arg(long, default_value_t = 64)]
    pub request_size: usize,

    /// Response payload size in octets (default 64).
    #[arg(long, default_value_t = 64)]
    pub response_size: usize,

    /// Maximum completed transactions to execute (bounding required unless --duration-secs is given).
    #[arg(long)]
    pub max_transactions: Option<usize>,

    /// Maximum test duration in seconds (bounding required unless --max-transactions is given).
    #[arg(long)]
    pub duration_secs: Option<u64>,

    /// Per-transaction timeout in milliseconds.
    #[arg(long, default_value_t = 1000)]
    pub timeout_ms: u64,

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

pub fn run(args: &RrArgs) {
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
            println!("RR responder finished: {:?}", resp_report);
        }
        return;
    }

    let config = RrConfig {
        target: args.target.clone(),
        proto: args.proto,
        request_size: args.request_size,
        response_size: args.response_size,
        max_transactions: args.max_transactions,
        duration_secs: args.duration_secs,
        timeout_ms: args.timeout_ms,
    };

    let report = run_rr_benchmark(&config);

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

    println!(
        "{}",
        format!("== RR Benchmark ({:?}): {} ==", report.proto, report.target)
            .cyan()
            .bold()
    );
    println!("  Request / Response Size: {} / {} bytes", report.request_size_bytes, report.response_size_bytes);
    println!("  Completed Transactions: {}", report.transactions_completed);

    let tps = match &report.transactions_per_sec.value {
        Some(v) => format!("{:.1} TPS", v),
        None => "[Withheld]".to_string(),
    };
    println!("  Throughput: {}", tps.green().bold());

    let p50 = match &report.latency_p50_ms.value {
        Some(v) => format!("{:.2} ms", v),
        None => "[Withheld]".to_string(),
    };
    println!("  Latency p50: {}", p50);

    let p90 = match &report.latency_p90_ms.value {
        Some(v) => format!("{:.2} ms", v),
        None => "[Withheld]".to_string(),
    };
    println!("  Latency p90: {}", p90);

    let p99 = match &report.latency_p99_ms.value {
        Some(v) => format!("{:.2} ms", v),
        None => "[Withheld]".to_string(),
    };
    println!("  Latency p99: {}", p99);
    println!("  Elapsed: {:.2}s", report.elapsed_secs);
}
