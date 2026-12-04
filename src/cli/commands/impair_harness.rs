//! CLI subcommand `impair-harness`: Synthetic network impairment fixture self-tests and detector validation.

use colored::*;
use serde::{Deserialize, Serialize};

use fraggle_packet::network_tests::impair_harness::{
    generate_netns_plan, run_all_scenarios, run_scenario, ScenarioName, ScenarioOutcome,
    ScenarioStatus,
};

#[derive(clap::Args, Debug, Clone)]
pub struct ImpairHarnessArgs {
    /// Action to execute: list, run, or plan
    #[arg(index = 1)]
    pub action: Option<String>,

    /// Scenario to run (or "all" for all scenarios)
    #[arg(long, default_value = "all")]
    pub scenario: String,

    /// Backend to use: rust (in-process loopback shim) or netns (Linux netns/veth/tc-netem)
    #[arg(long, default_value = "rust")]
    pub backend: String,

    /// Short/quick mode with reduced sample counts for fast CI verification
    #[arg(long)]
    pub quick: bool,

    /// PRNG seed for deterministic impairment generation
    #[arg(long, default_value_t = 42)]
    pub seed: u64,

    /// Number of seeded repeats for CI coverage validation
    #[arg(long, default_value_t = 20)]
    pub repeats: usize,

    /// Authorize root execution (refuses execution without this flag)
    #[arg(long)]
    pub authorize_root: bool,

    /// List all known scenarios (alternative to 'list' action)
    #[arg(long)]
    pub list: bool,

    /// Output results in JSON format
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScenarioListEntry {
    pub name: String,
    pub description: String,
    pub detector: String,
}

pub fn run(args: &ImpairHarnessArgs) {
    let action = args.action.as_deref().unwrap_or("run");

    if args.list || action == "list" {
        handle_list(args);
        return;
    }

    if action == "plan" {
        handle_plan(args);
        return;
    }

    // Default or explicit "run" action
    handle_run(args);
}

fn handle_list(args: &ImpairHarnessArgs) {
    let entries: Vec<ScenarioListEntry> = ScenarioName::ALL
        .iter()
        .map(|s| {
            let (desc, det) = match s {
                ScenarioName::Loss => (
                    "Bernoulli random packet loss with bootstrap CI coverage",
                    "burst_analysis::analyze",
                ),
                ScenarioName::BurstyLoss => (
                    "Gilbert-Elliott 2-state Markov burst loss",
                    "burst_analysis::analyze (BurstDistribution)",
                ),
                ScenarioName::DelayJitter => (
                    "Base delay with uniform/normal jitter",
                    "burst_analysis::analyze (JitterStats)",
                ),
                ScenarioName::Reorder => (
                    "Packet reordering with arrival-order displacement",
                    "burst_analysis::analyze (ReorderEvent)",
                ),
                ScenarioName::Duplicate => (
                    "Packet duplication detection",
                    "burst_analysis::analyze (duplicate_count)",
                ),
                ScenarioName::RateLimit => (
                    "Token bucket policer and tail-drop exhaustion",
                    "token_bucket / tail-drop analyzer",
                ),
                ScenarioName::MtuBlackhole => (
                    "Silent MTU blackhole drop exceeding payload threshold",
                    "pmtu_evidence (response-validated PMTU)",
                ),
                ScenarioName::FlapDetect => (
                    "Step-change latency series changepoint detection",
                    "stats::flap_detect (CUSUM + PELT)",
                ),
                ScenarioName::InsufficientSamples => (
                    "Sub-threshold sample count refusal gating",
                    "stats::flap_detect (sample gate -> Withheld)",
                ),
            };
            ScenarioListEntry {
                name: s.as_str().to_string(),
                description: desc.to_string(),
                detector: det.to_string(),
            }
        })
        .collect();

    if args.json {
        let json_out = serde_json::to_string_pretty(&entries).unwrap_or_default();
        println!("{}", json_out);
    } else {
        println!("{}", "Known Impairment Scenarios:".bold());
        println!("{:<24} {:<40} {:<30}", "Scenario", "Detector", "Description");
        println!("{}", "-".repeat(95));
        for e in entries {
            println!("{:<24} {:<40} {:<30}", e.name, e.detector, e.description);
        }
    }
}

fn handle_plan(args: &ImpairHarnessArgs) {
    let sc = ScenarioName::from_str_name(&args.scenario).unwrap_or(ScenarioName::Loss);
    let plan = generate_netns_plan(sc);

    if args.json {
        let json_out = serde_json::to_string_pretty(&plan).unwrap_or_default();
        println!("{}", json_out);
    } else {
        println!("{}", "=".repeat(70).blue());
        println!(
            "{} {}",
            "Linux Netns + TC-Netem Impairment Plan for:".bold(),
            plan.scenario.green().bold()
        );
        println!("{}", "=".repeat(70).blue());
        println!("Probe NS:    {}", plan.probe_netns);
        println!("Target NS:   {}", plan.target_netns);
        println!("Veth Pair:   {} <-> {}", plan.probe_veth, plan.target_veth);
        println!("Addressing:  {} <-> {}", plan.probe_ip, plan.target_ip);
        println!("TC Command:  {}", plan.netem_command.yellow());
        println!("Status:      {}", plan.execution_status.cyan());
        println!("\n{}", "Executable Shell Script:".bold());
        println!("{}", plan.shell_script);
    }
}

fn handle_run(args: &ImpairHarnessArgs) {
    if args.backend == "netns" {
        let report = run_all_scenarios(
            &args.backend,
            args.seed,
            args.repeats,
            args.quick,
            args.authorize_root,
        );

        if args.json {
            println!(
                "{}",
                serde_json::to_string_pretty(&report).unwrap_or_default()
            );
        } else {
            println!("{}", "Netns Backend Execution Refusal:".yellow().bold());
            if let Some(ref reason) = report.refusal_reason {
                println!("  Reason: {}", reason);
            }
        }
        return;
    }

    if args.scenario != "all" {
        let sc = match ScenarioName::from_str_name(&args.scenario) {
            Some(s) => s,
            None => {
                if args.json {
                    let err = serde_json::json!({
                        "status": "refused",
                        "verdict": "NoEvidence",
                        "reason": format!("unknown scenario '{}'", args.scenario)
                    });
                    println!("{}", serde_json::to_string_pretty(&err).unwrap_or_default());
                } else {
                    eprintln!("Error: Unknown scenario '{}'", args.scenario);
                }
                std::process::exit(1);
            }
        };

        let outcome = run_scenario(sc, args.seed, args.repeats, args.quick);
        let failed = outcome.status == ScenarioStatus::Fail;

        if args.json {
            println!(
                "{}",
                serde_json::to_string_pretty(&outcome).unwrap_or_default()
            );
        } else {
            print_outcome_row(&outcome);
        }

        if failed {
            std::process::exit(1);
        }
        return;
    }

    // Run all scenarios
    let report = run_all_scenarios(
        &args.backend,
        args.seed,
        args.repeats,
        args.quick,
        args.authorize_root,
    );

    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).unwrap_or_default()
        );
    } else {
        println!("{}", "=".repeat(85).blue());
        println!(
            " FragglePacket Impairment Harness -- Detector Self-Validation ({}) ",
            report.backend
        );
        println!("{}", "=".repeat(85).blue());
        println!(
            "{:<10} {:<22} {:<32} {:<8} {}",
            "Status", "Scenario", "Detector", "Samples", "Details"
        );
        println!("{}", "-".repeat(85));

        for r in &report.results {
            print_outcome_row(r);
        }

        println!("{}", "-".repeat(85));
        println!(
            "Summary: {} scenarios, {} passed, {} withheld, {} failed. Overall: {:?}",
            report.scenarios_run,
            report.passed_count,
            report.withheld_count,
            report.failed_count,
            report.overall_status
        );
    }

    if report.failed_count > 0 {
        std::process::exit(1);
    }
}

fn print_outcome_row(outcome: &ScenarioOutcome) {
    let status_str = match outcome.status {
        ScenarioStatus::Pass => "PASS".green().bold(),
        ScenarioStatus::Fail => "FAIL".red().bold(),
        ScenarioStatus::Withheld => "WITHHELD".yellow().bold(),
    };

    println!(
        "{:<10} {:<22} {:<32} {:<8} {}",
        status_str,
        outcome.scenario,
        if outcome.detector.len() > 30 {
            &outcome.detector[..30]
        } else {
            &outcome.detector
        },
        outcome.sample_count,
        outcome.details
    );
}
