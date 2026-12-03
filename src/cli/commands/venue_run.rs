//! CLI command: venue-run
//! Executes a venue scenario profile with explicit authorization gating,
//! variable substitution, sequential execution, per-command timeouts,
//! manifest generation, and coverage reporting.

use clap::Args;
use colored::*;
use std::collections::HashMap;
use std::path::Path;

use fraggle_packet::network_tests::profile::{execute_profile, AuthClass, Profile};

#[derive(Args, Debug)]
pub struct VenueRunArgs {
    /// Venue profile name (e.g. lite, standard, full, wired-only, wireless-heavy, broadcast, retail) or path
    #[arg(short, long)]
    pub profile: String,

    /// Explicitly authorized action classes: active-probe, broadcast, disruptive, root (comma-separated or repeated)
    #[arg(short, long, value_delimiter = ',')]
    pub authorize: Vec<String>,

    /// Variable bindings in KEY=VALUE format (e.g. --vars TARGET=192.168.1.1,IFACE=en0,PCAP=test.pcap)
    #[arg(short, long, value_delimiter = ',')]
    pub vars: Vec<String>,

    /// Output directory where result JSON files and manifest.json will be saved
    #[arg(short, long, default_value = "results")]
    pub output_dir: String,

    /// Default timeout per step in seconds
    #[arg(short = 'T', long, default_value_t = 30)]
    pub timeout_secs: u64,

    /// Output JSON manifest to stdout
    #[arg(long)]
    pub json: bool,

    /// Dry run: validate commands and arguments without executing
    #[arg(long)]
    pub dry_run: bool,
}

pub fn run(args: &VenueRunArgs) {
    let profile = match Profile::load_or_find(&args.profile) {
        Ok(p) => p,
        Err(e) => {
            if args.json {
                let err = serde_json::json!({
                    "status": "refusal",
                    "verdict": "NoEvidence",
                    "reason": e
                });
                println!("{}", serde_json::to_string_pretty(&err).unwrap());
            } else {
                eprintln!("{} failed to load profile: {}", "✗".red(), e);
            }
            std::process::exit(1);
        }
    };

    let mut authorized_classes = Vec::new();
    for a in &args.authorize {
        if let Some(c) = AuthClass::from_str(a) {
            if !authorized_classes.contains(&c) {
                authorized_classes.push(c);
            }
        } else if a == "all" {
            authorized_classes = vec![
                AuthClass::ActiveProbe,
                AuthClass::Broadcast,
                AuthClass::Disruptive,
                AuthClass::Root,
            ];
            break;
        } else {
            eprintln!("{} unrecognized authorization class: '{}'", "⚠".yellow(), a);
        }
    }

    let mut vars = HashMap::new();
    for v in &args.vars {
        if let Some((key, val)) = v.split_once('=') {
            vars.insert(key.trim().to_string(), val.trim().to_string());
        }
    }

    let out_dir = Path::new(&args.output_dir);

    if args.dry_run {
        let dry_res = fraggle_packet::network_tests::profile::dry_run_profile(&profile, &vars, None);
        if args.json {
            println!("{}", serde_json::to_string_pretty(&dry_res).unwrap());
        } else {
            println!("{}", "=".repeat(70).blue());
            println!("{}", format!(" FragglePacket Profile Dry Run: {} ", profile.name).white().on_blue().bold());
            println!("{}", "=".repeat(70).blue());
            for step in &dry_res.steps {
                if step.valid {
                    println!("{} {:<25} {:<18} OK", "✓".green(), step.name, step.command);
                } else {
                    println!("{} {:<25} {:<18} FAIL: {}", "✗".red(), step.name, step.command, step.error.as_deref().unwrap_or(""));
                }
            }
            println!("{}", "=".repeat(70).blue());
            if !dry_res.valid {
                println!("{} Profile dry run failed with {} invalid step(s)", "✗".red(), dry_res.steps.iter().filter(|s| !s.valid).count());
            } else {
                println!("{} Profile dry run passed: all steps valid", "✓".green());
            }
        }
        if !dry_res.valid {
            std::process::exit(1);
        }
        return;
    }

    let manifest = match execute_profile(
        &profile,
        &authorized_classes,
        &vars,
        out_dir,
        args.timeout_secs,
        None,
    ) {
        Ok(m) => m,
        Err(e) => {
            if args.json {
                let err = serde_json::json!({
                    "status": "error",
                    "reason": e
                });
                println!("{}", serde_json::to_string_pretty(&err).unwrap());
            } else {
                eprintln!("{} profile execution failed: {}", "✗".red(), e);
            }
            std::process::exit(1);
        }
    };

    if args.json {
        println!("{}", serde_json::to_string_pretty(&manifest).unwrap());
        return;
    }

    // Print text summary
    println!("{}", "=".repeat(70).blue());
    println!("{}", format!(" FragglePacket Venue Profile Runner: {} ", manifest.profile_name).white().on_blue().bold());
    println!("{}", "=".repeat(70).blue());
    println!("Description: {}", profile.description);
    println!("Output directory: {}", args.output_dir.cyan());
    println!("Authorized classes: {:?}", manifest.authorized_classes);
    println!();

    println!("Step Execution Summary:");
    println!("{:<25} {:<18} {:<12} {:<10} {:<20}", "Step", "Command", "Status", "Duration", "Details");
    println!("{}", "-".repeat(85));

    for step in &manifest.steps {
        let status_colored = match step.status.as_str() {
            "completed" => "completed".green(),
            "skipped" => "skipped".yellow(),
            "failed" => "failed".red(),
            other => other.normal(),
        };

        let dur = format!("{}ms", step.duration_ms);
        let detail = step.reason.as_deref().unwrap_or(step.output_file.as_deref().unwrap_or("-"));

        println!("{:<25} {:<18} {:<12} {:<10} {:<20}", step.name, step.command, status_colored, dur, detail);
    }

    println!();
    println!("{}", "-".repeat(70));
    println!("Coverage Summary:");
    println!("  Probes attempted:     {}", manifest.coverage.attempted);
    println!("  Probes measured:      {}", manifest.coverage.measured.to_string().green());
    println!("  No answer / failures: {}", manifest.coverage.no_answer.to_string().red());
    println!("  Not attempted:        {}", manifest.coverage.not_attempted.to_string().yellow());
    if let Some(frac) = manifest.coverage.measured_fraction() {
        println!("  Coverage ratio:       {:.1}%", frac * 100.0);
    } else {
        println!("  Coverage ratio:       unknown (0 attempted)");
    }
    println!("{}", "=".repeat(70).blue());
}
