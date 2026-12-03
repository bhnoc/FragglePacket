//! CLI subcommand `stamp`: RFC 8762 STAMP sender and reflector over UDP.

use colored::*;
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use fraggle_packet::network_tests::clock_guard::ClockVerdict;
use fraggle_packet::network_tests::stamp::{
    run_stamp_reflector, run_stamp_sender, StampReflectorConfig, StampSenderConfig, DEFAULT_STAMP_PORT,
};

#[derive(clap::ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum StampRole {
    Sender,
    Reflector,
}

#[derive(clap::Args, Debug)]
pub struct StampArgs {
    /// Role to execute: sender or reflector.
    #[arg(long, value_enum, default_value = "sender")]
    pub role: StampRole,

    /// Target host:port for sender mode.
    #[arg(long, default_value = "127.0.0.1:862")]
    pub target: String,

    /// Local listen address:port for reflector mode.
    #[arg(long, default_value = "0.0.0.0:8620")]
    pub listen: String,

    /// Maximum probes to transmit in sender mode (bounding required unless --duration-secs is given).
    #[arg(long)]
    pub max_probes: Option<usize>,

    /// Maximum packets to reflect in reflector mode (bounding required unless --duration-secs is given).
    #[arg(long)]
    pub max_packets: Option<usize>,

    /// Maximum session duration in seconds (bounding required unless probe/packet limit is given).
    #[arg(long)]
    pub duration_secs: Option<u64>,

    /// Probe interval in milliseconds for sender.
    #[arg(long, default_value_t = 100)]
    pub interval_ms: u64,

    /// Per-probe receive timeout in milliseconds.
    #[arg(long, default_value_t = 1000)]
    pub timeout_ms: u64,

    /// Path to an attested clock-guard JSON verdict file. One-way delay is withheld unless a valid passing verdict is supplied.
    #[arg(long)]
    pub clock_guard_json: Option<PathBuf>,

    /// Emit JSON output.
    #[arg(long)]
    pub json: bool,
}

pub fn run(args: &StampArgs) {
    match args.role {
        StampRole::Reflector => {
            let max_p = args.max_packets.or(args.max_probes);
            let config = StampReflectorConfig {
                bind_addr: args.listen.clone(),
                max_packets: max_p,
                duration_secs: args.duration_secs,
            };

            let report = run_stamp_reflector(&config);

            if args.json {
                println!("{}", serde_json::to_string_pretty(&report).unwrap());
                if report.status == "refused" {
                    std::process::exit(1);
                }
                return;
            }

            if report.status == "refused" {
                println!("{}", format!("== STAMP Reflector: {} ==", report.bind_addr).cyan().bold());
                println!("  {} {}", "REFUSED:".red().bold(), report.refusal_reason.as_deref().unwrap_or(""));
                std::process::exit(1);
            }

            println!("{}", format!("== STAMP Reflector: {} ==", report.bind_addr).cyan().bold());
            println!("  packets reflected: {}", report.packets_reflected);
            println!("  elapsed seconds: {:.2}", report.duration_elapsed_secs);
        }
        StampRole::Sender => {
            let clock_guard = if let Some(path) = &args.clock_guard_json {
                match fs::read_to_string(path) {
                    Ok(content) => match serde_json::from_str::<ClockVerdict>(&content) {
                        Ok(v) => Some(v),
                        Err(e) => {
                            let err = format!("Failed to parse clock-guard JSON '{}': {}", path.display(), e);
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
                        let err = format!("Failed to read clock-guard file '{}': {}", path.display(), e);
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

            let target_addr: SocketAddr = match args.target.parse() {
                Ok(a) => a,
                Err(_) => {
                    // Try parsing with default port if only IP was provided
                    match format!("{}:{}", args.target, DEFAULT_STAMP_PORT).parse() {
                        Ok(a) => a,
                        Err(e) => {
                            let err = format!("invalid target '{}': {}", args.target, e);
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
                }
            };

            let max_p = args.max_probes.or(args.max_packets);
            let config = StampSenderConfig {
                target: target_addr,
                max_probes: max_p,
                duration_secs: args.duration_secs,
                interval: Duration::from_millis(args.interval_ms),
                timeout: Duration::from_millis(args.timeout_ms),
                clock_guard,
            };

            let report = run_stamp_sender(&config);

            if args.json {
                println!("{}", serde_json::to_string_pretty(&report).unwrap());
                if report.status == "refused" {
                    std::process::exit(1);
                }
                return;
            }

            if report.status == "refused" {
                println!("{}", format!("== STAMP Sender: {} ==", report.target).cyan().bold());
                println!("  {} {}", "REFUSED:".red().bold(), report.refusal_reason.as_deref().unwrap_or(""));
                std::process::exit(1);
            }

            println!("{}", format!("== STAMP Sender: {} ==", report.target).cyan().bold());
            println!("  probes sent: {}", report.probes_sent);
            println!("  probes received: {}", report.probes_received);
            println!("  loss rate: {:.1}%", report.loss_rate * 100.0);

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

            println!("  clock sync attested: {}", report.clock_sync_attested);
            if report.clock_sync_attested {
                if let Some(fwd) = &report.forward_delay_p50_ms {
                    if let Some(v) = fwd.value {
                        println!("  forward delay p50: {:.2} ms", v);
                    }
                }
                if let Some(ret) = &report.return_delay_p50_ms {
                    if let Some(v) = ret.value {
                        println!("  return delay p50: {:.2} ms", v);
                    }
                }
            } else {
                println!("  one-way figures: {}", format!("WITHHELD ({})", report.one_way_withheld_reason.as_deref().unwrap_or("")).yellow());
            }
        }
    }
}
