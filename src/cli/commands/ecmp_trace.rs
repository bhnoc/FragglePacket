//! CLI subcommand `ecmp-trace`: Paris-style ECMP flow-hash traceroute and divergence/loss analysis.

use colored::*;
use std::fs;
use std::path::PathBuf;
use std::time::Duration;

use fraggle_packet::network_tests::ecmp_trace::{
    run_ecmp_trace, EcmpFlavor, EcmpTraceConfig, MockTopology, DEFAULT_BASE_PORT, DEFAULT_MAX_HOPS,
};

#[derive(clap::Args, Debug)]
pub struct EcmpTraceArgs {
    /// Target host or IP address.
    #[arg(long, default_value = "1.1.1.1")]
    pub target: String,

    /// Maximum total probes across all buckets/hops (bounding required unless --duration-secs is given).
    #[arg(long)]
    pub max_probes: Option<usize>,

    /// Maximum trace duration in seconds (bounding required unless --max-probes is given).
    #[arg(long)]
    pub duration_secs: Option<u64>,

    /// Number of distinct flow hash buckets (source ports) to sweep.
    #[arg(long, default_value_t = 4)]
    pub buckets: usize,

    /// Starting base source port for flow buckets.
    #[arg(long, default_value_t = DEFAULT_BASE_PORT)]
    pub base_port: u16,

    /// Maximum hop TTL.
    #[arg(long, default_value_t = DEFAULT_MAX_HOPS)]
    pub max_hops: u8,

    /// Per-probe timeout in milliseconds.
    #[arg(long, default_value_t = 500)]
    pub timeout_ms: u64,

    /// Probing protocol flavor (udp or icmp-id).
    #[arg(long, value_enum, default_value_t = EcmpFlavor::Udp)]
    pub flavor: EcmpFlavor,

    /// Path to offline JSON mock topology file for testing on any OS without root.
    #[arg(long)]
    pub mock_topology: Option<PathBuf>,

    /// Emit JSON output.
    #[arg(long)]
    pub json: bool,
}

pub fn run(args: &EcmpTraceArgs) {
    let mock = if let Some(path) = &args.mock_topology {
        match fs::read_to_string(path) {
            Ok(content) => match serde_json::from_str::<MockTopology>(&content) {
                Ok(m) => Some(m),
                Err(e) => {
                    let err = format!("Failed to parse mock topology JSON '{}': {}", path.display(), e);
                    if args.json {
                        println!("{}", serde_json::json!({
                            "status": "refused",
                            "reason": err,
                            "target": args.target,
                        }));
                    } else {
                        eprintln!("{} {}", "✗".red(), err);
                    }
                    std::process::exit(1);
                }
            },
            Err(e) => {
                let err = format!("Failed to read mock topology file '{}': {}", path.display(), e);
                if args.json {
                    println!("{}", serde_json::json!({
                        "status": "refused",
                        "reason": err,
                        "target": args.target,
                    }));
                } else {
                    eprintln!("{} {}", "✗".red(), err);
                }
                std::process::exit(1);
            }
        }
    } else {
        None
    };

    let config = EcmpTraceConfig {
        target: args.target.clone(),
        max_probes: args.max_probes,
        duration_secs: args.duration_secs,
        buckets: args.buckets,
        base_port: args.base_port,
        max_hops: args.max_hops,
        timeout: Duration::from_millis(args.timeout_ms),
        flavor: args.flavor,
        mock_topology: mock,
    };

    let report = run_ecmp_trace(&config);

    if args.json {
        println!("{}", serde_json::to_string_pretty(&report).unwrap());
        if report.status == "refused" {
            std::process::exit(1);
        }
        return;
    }

    if report.status == "refused" {
        println!("{}", format!("== ECMP trace: {} ==", report.target).cyan().bold());
        println!("  {} {}", "REFUSED:".red().bold(), report.refusal_reason.as_deref().unwrap_or(""));
        std::process::exit(1);
    }

    println!("{}", format!("== ECMP Paris Trace: {} ==", report.target).cyan().bold());
    println!("  probes sent: {}", report.probes_sent);
    println!("  buckets probed: {}", report.buckets_probed);
    println!("  divergent hops: {:?}", report.divergent_hops);
    println!("  faulty buckets: {:?}", report.faulty_buckets);

    println!("\n{}", "Hop Analysis:".yellow().bold());
    for h in &report.hop_analysis {
        let div_marker = if h.is_divergent { " (DIVERGENT)".magenta().bold() } else { "".normal() };
        println!("  Hop {:2}: ips={:?}{}", h.hop, h.distinct_ips, div_marker);
        if !h.loss_buckets.is_empty() {
            println!("    Loss on buckets: {:?}", h.loss_buckets);
        }
    }

    println!("\n{}", "Bucket Summaries:".yellow().bold());
    for b in &report.bucket_summaries {
        let status = if b.is_faulty { "FAULTY (loss detected)".red() } else { "CLEAN".green() };
        println!("  Bucket {:2} (sport {}): reached={} hops, loss={} -> {}", b.bucket, b.source_port, b.hops_reached, b.loss_count, status);
    }

    if !report.findings.is_empty() {
        println!("\n{}", "Findings:".yellow().bold());
        for f in &report.findings {
            println!("  - {}", f);
        }
    }
}
