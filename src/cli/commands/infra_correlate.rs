//! CLI command: infra-correlate
//! Correlate switch and firewall evidence against a test window.
//! Enforces wording rule: 'coincides with' only, never 'caused', unless a log line names a mechanism.
//! Evidence older than the window or with unknown UTC offset is withheld.
//! Two sources that disagree on the same event time (>2s) produce a finding, not a winner.

use std::path::PathBuf;
use colored::*;
use fraggle_packet::infra_ops::correlate::{
    load_correlation_fixture, parse_utc_timestamp, run_correlation, FirewallRowFixture,
};

#[derive(clap::Args, Debug, Clone)]
pub struct InfraCorrelateArgs {
    /// Test window start time in UTC RFC3339 (e.g. 2026-12-03T10:00:00Z)
    #[arg(long)]
    pub start: Option<String>,

    /// Test window end time in UTC RFC3339 (e.g. 2026-12-03T10:30:00Z)
    #[arg(long)]
    pub end: Option<String>,

    /// Switch syslog evidence file
    #[arg(long)]
    pub switch_logs: Option<PathBuf>,

    /// Firewall event rows file
    #[arg(long)]
    pub firewall_rows: Option<PathBuf>,

    /// Combined evidence fixture JSON file
    #[arg(long, num_args = 0..=1, default_missing_value = "default")]
    pub fixture: Option<String>,

    /// Output JSON format
    #[arg(long)]
    pub json: bool,
}

pub fn run(args: &InfraCorrelateArgs) {
    let has_fixture = args.fixture.is_some();
    let has_window = args.start.is_some() && args.end.is_some();

    if !has_fixture && !has_window {
        let msg = "missing required test window; provide --start and --end (UTC RFC3339) or --fixture <path>";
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

    // Load from fixture if given or assemble from individual flags
    let (start_utc, end_utc, switch_lines, fw_rows) = if let Some(ref fix) = args.fixture {
        let loaded = match load_correlation_fixture(Some(fix.as_str())) {
            Ok(c) => c,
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

        let st_str = args.start.as_ref().unwrap_or(&loaded.start);
        let end_str = args.end.as_ref().unwrap_or(&loaded.end);

        let st = match parse_utc_timestamp(st_str) {
            Ok(t) => t,
            Err(e) => {
                let msg = format!("invalid start time '{st_str}': {e}");
                if args.json {
                    println!("{}", serde_json::to_string_pretty(&serde_json::json!({
                        "status": "refusal",
                        "verdict": "NoEvidence",
                        "reason": msg,
                    })).unwrap());
                    return;
                }
                eprintln!("{} {}", "✗".red(), msg);
                std::process::exit(1);
            }
        };

        let en = match parse_utc_timestamp(end_str) {
            Ok(t) => t,
            Err(e) => {
                let msg = format!("invalid end time '{end_str}': {e}");
                if args.json {
                    println!("{}", serde_json::to_string_pretty(&serde_json::json!({
                        "status": "refusal",
                        "verdict": "NoEvidence",
                        "reason": msg,
                    })).unwrap());
                    return;
                }
                eprintln!("{} {}", "✗".red(), msg);
                std::process::exit(1);
            }
        };

        (st, en, loaded.switch_logs, loaded.firewall_rows)
    } else {
        let st_str = args.start.as_ref().unwrap();
        let end_str = args.end.as_ref().unwrap();

        let st = match parse_utc_timestamp(st_str) {
            Ok(t) => t,
            Err(e) => {
                let msg = format!("invalid start time '{st_str}': {e}");
                if args.json {
                    println!("{}", serde_json::to_string_pretty(&serde_json::json!({
                        "status": "refusal",
                        "verdict": "NoEvidence",
                        "reason": msg,
                    })).unwrap());
                    return;
                }
                eprintln!("{} {}", "✗".red(), msg);
                std::process::exit(1);
            }
        };

        let en = match parse_utc_timestamp(end_str) {
            Ok(t) => t,
            Err(e) => {
                let msg = format!("invalid end time '{end_str}': {e}");
                if args.json {
                    println!("{}", serde_json::to_string_pretty(&serde_json::json!({
                        "status": "refusal",
                        "verdict": "NoEvidence",
                        "reason": msg,
                    })).unwrap());
                    return;
                }
                eprintln!("{} {}", "✗".red(), msg);
                std::process::exit(1);
            }
        };

        let switch_lines = if let Some(ref p) = args.switch_logs {
            std::fs::read_to_string(p)
                .map(|c| c.lines().map(|s| s.to_string()).collect())
                .unwrap_or_default()
        } else {
            Vec::new()
        };

        let fw_rows: Vec<FirewallRowFixture> = if let Some(ref p) = args.firewall_rows {
            std::fs::read_to_string(p)
                .ok()
                .and_then(|c| serde_json::from_str(&c).ok())
                .unwrap_or_default()
        } else {
            Vec::new()
        };

        (st, en, switch_lines, fw_rows)
    };

    if start_utc >= end_utc {
        let msg = "start time must be strictly before end time";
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

    let report = run_correlation(start_utc, end_utc, &switch_lines, &fw_rows);

    if args.json {
        println!("{}", serde_json::to_string_pretty(&report).unwrap());
        return;
    }

    println!("{}", "== Infra Event Correlation ==".cyan().bold());
    println!("  Test window: {} .. {}", report.window_start_utc, report.window_end_utc);
    println!("  Summary: {}", report.summary);
    println!("  Verdict: {}", report.verdict.bold());

    if !report.events_in_window.is_empty() {
        println!();
        println!("{}", "-- Infra Events in Window (Potential Confounds) --".yellow().bold());
        for ev in &report.events_in_window {
            println!("  [{}] {} ({})", ev.timestamp_utc, ev.wording.cyan(), ev.source);
            println!("    Raw: {}", ev.raw_text.dimmed());
            println!("    Confounds: {}", ev.potential_confounds.join(", ").magenta());
        }
    }

    if !report.disagreement_findings.is_empty() {
        println!();
        println!("{}", "-- Source Disagreements (>2s) --".red().bold());
        for dis in &report.disagreement_findings {
            println!("  {}", dis.finding.yellow());
        }
    }

    if !report.withheld_evidence.is_empty() {
        println!();
        println!("{}", "-- Withheld Evidence --".dimmed());
        for w in &report.withheld_evidence {
            println!("  {} ({})", w.reason.yellow(), w.raw_item.dimmed());
        }
    }
}
