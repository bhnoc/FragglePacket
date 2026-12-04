//! CLI subcommand `microburst`: Microburst queue overflow and tail-drop threshold analysis.

use colored::*;
use fraggle_packet::network_tests::microburst::{
    run_microburst_suite, MicroburstConfig, DEFAULT_BURST_SIZES,
};
use fraggle_packet::network_tests::perf_responder::{run_perf_responder, PerfResponderConfig};

#[derive(clap::Args, Debug)]
pub struct MicroburstArgs {
    /// Target host:port (e.g. 192.0.2.1:19860 or 'loopback' for offline testing).
    #[arg(long, default_value = "loopback")]
    pub target: String,

    /// Comma-separated list of train lengths in packets (default 5,10,20,50,100).
    #[arg(long)]
    pub burst_sizes: Option<String>,

    /// Number of packet trains to transmit per train length (bounding required).
    #[arg(long, default_value_t = 5)]
    pub trains_per_size: usize,

    /// Maximum total duration in seconds.
    #[arg(long)]
    pub duration_secs: Option<u64>,

    /// Inter-train spacing gap in milliseconds (default 20).
    #[arg(long, default_value_t = 20)]
    pub inter_train_gap_ms: u64,

    /// Reply receive timeout in milliseconds.
    #[arg(long, default_value_t = 100)]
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

pub fn run(args: &MicroburstArgs) {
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
            println!("Microburst responder finished: {:?}", resp_report);
        }
        return;
    }

    let parsed_sizes = match &args.burst_sizes {
        Some(s) => s
            .split(',')
            .filter_map(|p| p.trim().parse::<usize>().ok())
            .collect(),
        None => DEFAULT_BURST_SIZES.to_vec(),
    };

    let config = MicroburstConfig {
        target: args.target.clone(),
        burst_sizes: parsed_sizes,
        trains_per_size: args.trains_per_size,
        duration_secs: args.duration_secs,
        inter_train_gap_ms: args.inter_train_gap_ms,
        timeout_ms: args.timeout_ms,
    };

    let report = run_microburst_suite(&config);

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

    println!("{}", format!("== Microburst Analysis: {} ==", report.target).cyan().bold());
    println!("  Tail-Drop Evident: {}", report.tail_drop_detected);

    let thresh = match &report.tail_drop_threshold_packets.value {
        Some(v) => format!("{} packets", v),
        None => "[Not observed]".to_string(),
    };
    println!("  Tail-Drop Threshold: {}", thresh.yellow().bold());
    println!();
    println!(
        "{:<12} {:<12} {:<10} {:<10} {:<10} {:<10} {:<14}",
        "Train Size", "Trains Sent", "Loss (%)", "Head Drop", "Mid Drop", "Tail Drop", "Tail Drop?"
    );
    println!("{}", "-".repeat(78));

    for ev in &report.evaluations {
        let flag = if ev.tail_drop_evident {
            "YES".red().bold()
        } else {
            "no".green()
        };
        println!(
            "{:<12} {:<12} {:<10.1} {:<10} {:<10} {:<10} {:<14}",
            ev.train_length_packets,
            ev.total_trains_sent,
            ev.loss_pct,
            ev.head_loss_count,
            ev.mid_loss_count,
            ev.tail_loss_count,
            flag
        );
    }
}
