//! CLI command: infra-ztp
//! Port of the poll_compact ZTP state machine as a pure function over facts and logs.
//! A missing fact withholds state with a named reason; NO STREAM never reads as healthy.

use colored::*;
use fraggle_packet::infra_ops::ztp::{evaluate_ztp_fixture, load_ztp_fixture};

#[derive(clap::Args, Debug, Clone)]
pub struct InfraZtpArgs {
    /// Offline JSON fixture containing device facts and parsed log lines
    #[arg(long, num_args = 0..=1, default_missing_value = "default")]
    pub fixture: Option<String>,

    /// Output JSON format
    #[arg(long)]
    pub json: bool,
}

pub fn run(args: &InfraZtpArgs) {
    if args.fixture.is_none() {
        let msg = "missing required input; supply --fixture <path>";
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

    let fixture_data = match load_ztp_fixture(args.fixture.as_deref()) {
        Ok(data) => data,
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

    let report = evaluate_ztp_fixture(&fixture_data);

    if args.json {
        println!("{}", serde_json::to_string_pretty(&report).unwrap());
        return;
    }

    println!("{}", "== ZTP State Machine Evaluation ==".cyan().bold());
    println!("  Summary: {}", report.summary);
    println!("  Verdict: {}", report.verdict.bold());
    println!();
    println!("{:<20} | {:<25} | {:<8} | {}", "Device", "State", "Healthy", "Notes");
    println!("{}", "-".repeat(70));

    for d in &report.devices {
        let st_colored = if d.healthy {
            d.state_label.green()
        } else if d.state_label.starts_with("WITHHELD") {
            d.state_label.yellow()
        } else {
            d.state_label.red()
        };

        let health_colored = if d.healthy {
            "Yes".green()
        } else {
            "No".red()
        };

        let note = d.withheld_reason.as_deref().unwrap_or("-");
        println!("{:<20} | {:<25} | {:<8} | {}", d.device_id, st_colored, health_colored, note);
    }
}
