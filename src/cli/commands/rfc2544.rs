//! CLI subcommand `rfc2544`: RFC 2544 throughput, latency, loss, and back-to-back benchmark.

use colored::*;
use fraggle_packet::network_tests::perf_responder::{run_perf_responder, PerfResponderConfig};
use fraggle_packet::network_tests::rfc2544::{run_rfc2544_suite, Rfc2544Config, STANDARD_FRAME_SIZES};

#[derive(clap::Args, Debug)]
pub struct Rfc2544Args {
    /// Target host:port (e.g. 192.0.2.1:19860 or 'loopback' for offline testing).
    #[arg(long, default_value = "loopback")]
    pub target: String,

    /// Comma-separated frame sizes in octets (default 64,128,256,512,1024,1280,1518).
    #[arg(long)]
    pub frame_sizes: Option<String>,

    /// Maximum trials per frame size for binary search (bounding required).
    #[arg(long, default_value_t = 6)]
    pub max_trials: usize,

    /// Duration in seconds per trial (bounding required).
    #[arg(long, default_value_t = 1.0)]
    pub trial_secs: f64,

    /// Maximum offered rate ceiling in Mbps.
    #[arg(long, default_value_t = 100.0)]
    pub max_rate_mbps: f64,

    /// Minimum offered rate floor in Mbps.
    #[arg(long, default_value_t = 1.0)]
    pub min_rate_mbps: f64,

    /// Maximum allowable frame loss percentage to qualify as zero loss.
    #[arg(long, default_value_t = 0.0)]
    pub loss_tolerance_pct: f64,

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

pub fn run(args: &Rfc2544Args) {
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
            println!("RFC 2544 responder finished: {:?}", resp_report);
        }
        return;
    }

    let parsed_sizes = match &args.frame_sizes {
        Some(s) => s
            .split(',')
            .filter_map(|p| p.trim().parse::<usize>().ok())
            .collect(),
        None => STANDARD_FRAME_SIZES.to_vec(),
    };

    let config = Rfc2544Config {
        target: args.target.clone(),
        frame_sizes: parsed_sizes,
        max_trials: args.max_trials,
        trial_secs: args.trial_secs,
        max_rate_mbps: args.max_rate_mbps,
        min_rate_mbps: args.min_rate_mbps,
        loss_tolerance_pct: args.loss_tolerance_pct,
    };

    let report = run_rfc2544_suite(&config);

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

    println!("{}", format!("== RFC 2544 Benchmark: {} ==", report.target).cyan().bold());
    println!("  Caveat: {}", report.caveat.yellow());
    println!("  Elapsed: {:.2}s", report.elapsed_secs);
    println!();
    println!(
        "{:<8} {:<18} {:<16} {:<16} {:<16}",
        "Frame", "Throughput (Mbps)", "Latency p50 (ms)", "Loss @ Max (%)", "B2B Frames"
    );
    println!("{}", "-".repeat(78));

    for r in &report.results {
        let tp = match &r.zero_loss_throughput_mbps.value {
            Some(v) => format!("{:.2}", v),
            None => format!("[Withheld: {}]", r.zero_loss_throughput_mbps.reason.as_deref().unwrap_or("")),
        };
        let lat = match &r.latency_p50_ms.value {
            Some(v) => format!("{:.2}", v),
            None => "[Withheld]".to_string(),
        };
        let loss = match r.frame_loss_at_max_rate_pct {
            Some(v) => format!("{:.2}%", v),
            None => "N/A".to_string(),
        };
        let b2b = match &r.back_to_back_frames.value {
            Some(v) => format!("{}", v),
            None => "[Withheld]".to_string(),
        };
        println!("{:<8} {:<18} {:<16} {:<16} {:<16}", r.frame_size, tp, lat, loss, b2b);
    }
}
