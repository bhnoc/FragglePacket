//! CLI command: infra-signatures
//! Classify EOS and Palo Alto syslog lines against the log-signatures table.
//! Computes per-signature counts, per-device grouping, and mass events.

use std::path::PathBuf;
use colored::*;
use fraggle_packet::infra_ops::signatures::{analyze_lines, load_lines_from_path_or_fixture};

#[derive(clap::Args, Debug, Clone)]
pub struct InfraSignaturesArgs {
    /// Path to syslog file (one line per entry, optional epoch-ns prefix 'ns\tline')
    #[arg(long)]
    pub log_file: Option<PathBuf>,

    /// Offline fixture (sample EOS/Palo syslog lines)
    #[arg(long, num_args = 0..=1, default_missing_value = "default")]
    pub fixture: Option<String>,

    /// Mass event detection window in seconds (>=3 distinct devices with same signature class)
    #[arg(long, default_value_t = 5)]
    pub window_secs: u64,

    /// Output JSON format
    #[arg(long)]
    pub json: bool,
}

pub fn run(args: &InfraSignaturesArgs) {
    if args.log_file.is_none() && args.fixture.is_none() {
        let msg = "missing required input; provide --log-file <path> or --fixture";
        if args.json {
            let refusal = serde_json::json!({
                "status": "refusal",
                "verdict": "NoEvidence",
                "reason": msg,
            });
            println!("{}", serde_json::to_string_pretty(&refusal).unwrap());
            return;
        }
        eprintln!("{} {}", "✗".red(), msg);
        std::process::exit(1);
    }

    let lines = match load_lines_from_path_or_fixture(args.log_file.as_deref(), args.fixture.as_deref()) {
        Ok(l) => l,
        Err(e) => {
            if args.json {
                let refusal = serde_json::json!({
                    "status": "refusal",
                    "verdict": "NoEvidence",
                    "reason": e,
                });
                println!("{}", serde_json::to_string_pretty(&refusal).unwrap());
                return;
            }
            eprintln!("{} {}", "✗".red(), e);
            std::process::exit(1);
        }
    };

    let report = analyze_lines(&lines, args.window_secs);

    if args.json {
        println!("{}", serde_json::to_string_pretty(&report).unwrap());
        return;
    }

    println!("{}", "== Infra Syslog Signatures Classification ==".cyan().bold());
    println!("  Total lines parsed: {}", report.total_lines);
    println!("  Classified lines: {}", report.classified_lines.to_string().green());
    println!("  Unclassified lines: {}", report.unclassified_lines.to_string().yellow());
    println!("  Verdict: {}", report.verdict.green().bold());

    if !report.mass_events.is_empty() {
        println!();
        println!("{}", format!("-- Mass Events (>=3 devices in <= {}s) --", args.window_secs).magenta().bold());
        for ev in &report.mass_events {
            println!(
                "  Class {}: {} devices [{}] - {}",
                ev.signature_class.cyan(),
                ev.device_count,
                ev.devices.join(", "),
                ev.observation
            );
        }
    }

    println!();
    println!("{}", "-- Per-Class Summary --".bold());
    for (class, count) in &report.per_class_counts {
        println!("  {:<25} : {}", class, count);
    }
}
