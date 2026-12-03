//! CLI subcommand for `baseline-diff`: comparing pre-event baseline vs during-event candidate.

use colored::*;
use std::fs;
use std::path::Path;

use fraggle_packet::network_tests::baseline_diff::compute_baseline_diff_with_samples_key;
use fraggle_packet::network_tests::result_reader::read_results_from_path;

#[derive(clap::Args, Debug)]
pub struct BaselineDiffArgs {
    /// Baseline result JSON file or directory (pre-event or venue A)
    #[arg(short, long = "baseline")]
    pub baseline: Option<String>,

    /// Candidate result JSON file or directory (during-event or venue B)
    #[arg(short, long = "candidate")]
    pub candidate: Option<String>,

    /// Minimum sample count required per metric before evaluating differences (default: 5)
    #[arg(long = "min-samples", default_value_t = 5)]
    pub min_samples: usize,

    /// Confidence level for intervals (default: 0.95)
    #[arg(long = "confidence-level", default_value_t = 0.95)]
    pub confidence_level: f64,

    /// Optional key or path to raw samples array in result JSON (e.g. "samples", "rtt_samples")
    #[arg(long = "samples-key")]
    pub samples_key: Option<String>,

    /// Write standalone HTML diff report to file (zero external assets)
    #[arg(long = "html")]
    pub html: Option<String>,

    /// Write JUnit XML report to file
    #[arg(long = "junit")]
    pub junit: Option<String>,

    /// Emit result as JSON
    #[arg(long)]
    pub json: bool,
}

pub fn run(args: &BaselineDiffArgs) {
    if args.baseline.is_none() || args.candidate.is_none() {
        let msg = "missing required inputs: both --baseline and --candidate paths must be specified";
        if args.json {
            let refusal = serde_json::json!({
                "command": "baseline-diff",
                "verdict": "Refusal",
                "reason": msg,
            });
            println!("{}", serde_json::to_string_pretty(&refusal).unwrap());
            std::process::exit(1);
        }
        eprintln!("{} {}", "✗".red(), msg);
        std::process::exit(1);
    }

    let base_path = Path::new(args.baseline.as_ref().unwrap());
    let cand_path = Path::new(args.candidate.as_ref().unwrap());

    let base_results = match read_results_from_path(base_path) {
        Ok(res) if !res.is_empty() => res,
        Ok(_) => {
            let msg = format!("no valid result JSON files found in baseline path {:?}", base_path);
            emit_refusal(&msg, args.json);
            return;
        }
        Err(e) => {
            let msg = format!("failed to read baseline path {:?}: {}", base_path, e);
            emit_refusal(&msg, args.json);
            return;
        }
    };

    let cand_results = match read_results_from_path(cand_path) {
        Ok(res) if !res.is_empty() => res,
        Ok(_) => {
            let msg = format!("no valid result JSON files found in candidate path {:?}", cand_path);
            emit_refusal(&msg, args.json);
            return;
        }
        Err(e) => {
            let msg = format!("failed to read candidate path {:?}: {}", cand_path, e);
            emit_refusal(&msg, args.json);
            return;
        }
    };

    let report = compute_baseline_diff_with_samples_key(
        &base_results,
        &cand_results,
        args.min_samples,
        args.confidence_level,
        args.samples_key.as_deref(),
    );

    if let Some(ref html_path) = args.html {
        if let Err(e) = fs::write(html_path, report.render_html()) {
            eprintln!("{} Failed to write HTML report to {:?}: {}", "✗".red(), html_path, e);
        }
    }

    if let Some(ref junit_path) = args.junit {
        if let Err(e) = fs::write(junit_path, report.render_junit()) {
            eprintln!("{} Failed to write JUnit XML to {:?}: {}", "✗".red(), junit_path, e);
        }
    }

    if args.json {
        println!("{}", serde_json::to_string_pretty(&report).unwrap());
    } else {
        println!(
            "{} FragglePacket Baseline Diff: {}",
            if report.verdict == "Pass" { "✔".green() } else { "▲".yellow() },
            report.verdict.bold()
        );
        println!("  Baseline items:  {}", report.baseline_files);
        println!("  Candidate items: {}", report.candidate_files);
        println!("  Shifts detected: {}", report.total_differences_detected);
        println!("  Withheld metrics: {}", report.total_withheld);

        if !report.baseline_only_commands.is_empty() {
            println!();
            println!("Commands present in baseline only:");
            for c in &report.baseline_only_commands {
                println!("  - {}", c.yellow());
            }
        }

        if !report.candidate_only_commands.is_empty() {
            println!();
            println!("Commands present in candidate only:");
            for c in &report.candidate_only_commands {
                println!("  - {}", c.yellow());
            }
        }

        for c in &report.compared_commands {
            if !c.metric_diffs.is_empty() {
                println!();
                println!("Command: {}", c.command.bold());
                for m in &c.metric_diffs {
                    println!("  * {}: [{}] {}", m.metric.cyan(), m.status.as_str(), m.reason);
                }
            }
        }
    }
}

fn emit_refusal(msg: &str, is_json: bool) {
    if is_json {
        let refusal = serde_json::json!({
            "command": "baseline-diff",
            "verdict": "Refusal",
            "reason": msg,
        });
        println!("{}", serde_json::to_string_pretty(&refusal).unwrap());
    } else {
        eprintln!("{} {}", "✗".red(), msg);
    }
    std::process::exit(1);
}
