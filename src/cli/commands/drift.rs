//! CLI subcommand `drift`: audit intended-state vs. observed telemetry drift.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use chrono::Utc;
use colored::*;
use serde::{Deserialize, Serialize};

use fraggle_packet::network_tests::freshness::Freshness;
use fraggle_packet::network_tests::telemetry_drift::{
    audit_port_intent_drift, parse_intended_state, Finding, IntendedInterface,
};
use fraggle_packet::network_tests::telemetry_ingest::{
    evaluate_telemetry_freshness, validate_and_parse, ParsedRecords, SwitchPortRecord,
};

#[derive(clap::Args, Debug)]
pub struct DriftArgs {
    /// Path to intended state JSON file or directory.
    #[arg(long = "intent")]
    pub intent: Option<String>,

    /// Path to observed state JSON file or directory.
    #[arg(long = "observed")]
    pub observed: Option<String>,

    /// Path to directory containing intent and observed files.
    #[arg(short = 'd', long = "dir")]
    pub dir: Option<String>,

    /// Maximum age of observed data in seconds before withholding findings.
    #[arg(long = "max-age-secs", default_value_t = 86400.0)]
    pub max_age_secs: f64,

    /// Emit JSON output.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceDriftResult {
    pub device_id: String,
    pub intent_source: String,
    pub observed_source: String,
    pub freshness: Freshness,
    pub audited_interfaces_count: usize,
    pub findings: Vec<Finding>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriftReport {
    pub devices_audited: usize,
    pub total_drift_findings: usize,
    pub total_withheld: usize,
    pub results: Vec<DeviceDriftResult>,
}

pub fn run(args: &DriftArgs) {
    let pairs = match resolve_drift_pairs(args.intent.as_deref(), args.observed.as_deref(), args.dir.as_deref()) {
        Ok(p) => p,
        Err(e) => {
            if args.json {
                let err_json = serde_json::json!({
                    "status": "error",
                    "error": e,
                });
                println!("{}", serde_json::to_string_pretty(&err_json).unwrap());
            } else {
                eprintln!("{}: {}", "Error".red().bold(), e);
            }
            std::process::exit(1);
        }
    };

    let mut report = DriftReport {
        devices_audited: 0,
        total_drift_findings: 0,
        total_withheld: 0,
        results: Vec::new(),
    };

    let now = Utc::now();

    for (intent_path, obs_path) in pairs {
        let intent_str = match fs::read_to_string(&intent_path) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("Failed to read intent file {}: {e}", intent_path.display());
                continue;
            }
        };

        let obs_str = match fs::read_to_string(&obs_path) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("Failed to read observed file {}: {e}", obs_path.display());
                continue;
            }
        };

        let intent = match parse_intended_state(&intent_str) {
            Ok(i) => i,
            Err(e) => {
                eprintln!("Invalid intent file {}: {e}", intent_path.display());
                continue;
            }
        };

        let obs = match validate_and_parse(&obs_str) {
            Ok(o) => o,
            Err(errs) => {
                eprintln!(
                    "Observed file {} has schema validation errors: {:?}",
                    obs_path.display(),
                    errs
                );
                continue;
            }
        };

        let observed_ports: Vec<SwitchPortRecord> = match obs.records {
            ParsedRecords::SwitchPort(ports) => ports,
            _ => {
                eprintln!(
                    "Observed file {} is class {}, expected switch_port for drift audit",
                    obs_path.display(),
                    obs.device_class.as_str()
                );
                continue;
            }
        };

        let freshness = evaluate_telemetry_freshness(&obs.generated_at, now, args.max_age_secs);
        let is_stale = !freshness.permits_derived_figure();

        let device_id = intent
            .device_id
            .clone()
            .or_else(|| obs.device_id.clone())
            .unwrap_or_else(|| "unknown_device".into());

        let mut obs_by_port: BTreeMap<String, &SwitchPortRecord> = BTreeMap::new();
        for p in &observed_ports {
            if let Some(id) = &p.port_id {
                obs_by_port.insert(id.clone(), p);
            }
        }

        let mut findings = Vec::new();
        let mut audited_count = 0;

        for iface in &intent.interfaces {
            let port_id = match &iface.port_id {
                Some(id) => id,
                None => continue,
            };

            audited_count += 1;
            if let Some(obs_port) = obs_by_port.get(port_id) {
                findings.extend(audit_port_intent_drift(iface, obs_port));
            } else {
                findings.push(Finding {
                    rule: "port_presence_drift".into(),
                    severity: fraggle_packet::network_tests::telemetry_drift::FindingSeverity::Warning,
                    entity: port_id.clone(),
                    message: format!("Intended port '{port_id}' not found in observed switch telemetry"),
                    evidence: BTreeMap::new(),
                    withheld_reasons: Vec::new(),
                });
            }
        }

        if is_stale {
            for f in &mut findings {
                f.withheld_reasons.push(format!(
                    "Withheld per freshness rule: observed telemetry is older than max age {:.0}s",
                    args.max_age_secs
                ));
            }
        }

        for f in &findings {
            if f.is_withheld() {
                report.total_withheld += 1;
            } else {
                report.total_drift_findings += 1;
            }
        }

        report.devices_audited += 1;
        report.results.push(DeviceDriftResult {
            device_id,
            intent_source: intent_path.display().to_string(),
            observed_source: obs_path.display().to_string(),
            freshness,
            audited_interfaces_count: audited_count,
            findings,
        });
    }

    if args.json {
        println!("{}", serde_json::to_string_pretty(&report).unwrap());
        return;
    }

    println!("{}", "== Intent vs Observed Drift Audit ==".cyan().bold());
    println!("Devices audited: {}", report.devices_audited);
    println!(
        "Active drift findings: {}, Withheld rules: {}",
        report.total_drift_findings, report.total_withheld
    );
    println!();

    for res in &report.results {
        println!("Device: {}", res.device_id.bold());
        println!("  Intent:   {}", res.intent_source);
        println!("  Observed: {}", res.observed_source);
        match &res.freshness {
            Freshness::Fresh => println!("  Freshness: {}", "Fresh".green()),
            Freshness::Stale {
                stale_inputs,
                worst_age_secs,
                horizon_secs,
            } => {
                println!(
                    "  Freshness: {} ({} {:.0}s old, max {:.0}s)",
                    "STALE".yellow().bold(),
                    stale_inputs.join(", "),
                    worst_age_secs,
                    horizon_secs
                );
            }
        }
        println!("  Interfaces audited: {}", res.audited_interfaces_count);

        if !res.findings.is_empty() {
            println!("  Findings:");
            for f in &res.findings {
                if f.is_withheld() {
                    println!(
                        "    [{}] {} (withheld: {})",
                        "WITHHELD".dimmed(),
                        f.rule.dimmed(),
                        f.withheld_reasons.join("; ").dimmed()
                    );
                } else {
                    let sev_str = match f.severity {
                        fraggle_packet::network_tests::telemetry_drift::FindingSeverity::Critical => {
                            "CRITICAL".red().bold()
                        }
                        fraggle_packet::network_tests::telemetry_drift::FindingSeverity::Warning => {
                            "WARNING".yellow().bold()
                        }
                        fraggle_packet::network_tests::telemetry_drift::FindingSeverity::Info => {
                            "INFO".cyan()
                        }
                    };
                    println!("    [{sev_str}] {} ({}) - {}", f.rule, f.entity, f.message);
                }
            }
        }
        println!();
    }
}

fn resolve_drift_pairs(
    intent: Option<&str>,
    observed: Option<&str>,
    dir: Option<&str>,
) -> Result<Vec<(PathBuf, PathBuf)>, String> {
    if let (Some(i), Some(o)) = (intent, observed) {
        let ipath = PathBuf::from(i);
        let opath = PathBuf::from(o);
        if !ipath.exists() {
            return Err(format!("Intent path not found: {i}"));
        }
        if !opath.exists() {
            return Err(format!("Observed path not found: {o}"));
        }
        if ipath.is_file() && opath.is_file() {
            return Ok(vec![(ipath, opath)]);
        }
        if ipath.is_dir() && opath.is_dir() {
            let mut pairs = Vec::new();
            for entry in fs::read_dir(&ipath).map_err(|e| format!("Read intent dir: {e}"))? {
                let entry = entry.map_err(|e| format!("Entry: {e}"))?;
                let path = entry.path();
                if path.is_file() && path.extension().map_or(false, |ext| ext == "json") {
                    if let Some(file_name) = path.file_name() {
                        let matching_obs = opath.join(file_name);
                        if matching_obs.is_file() {
                            pairs.push((path, matching_obs));
                        }
                    }
                }
            }
            if pairs.is_empty() {
                return Err(format!(
                    "No matching JSON files found between intent dir {} and observed dir {}",
                    ipath.display(),
                    opath.display()
                ));
            }
            return Ok(pairs);
        }
    }

    if let Some(d) = dir {
        let p = Path::new(d);
        if !p.is_dir() {
            return Err(format!("Directory not found: {d}"));
        }
        let intent_p = p.join("intent.json");
        let obs_p = p.join("observed.json");
        if intent_p.is_file() && obs_p.is_file() {
            return Ok(vec![(intent_p, obs_p)]);
        }
        return Err(format!(
            "Directory {d} does not contain both intent.json and observed.json"
        ));
    }

    Err("Provide either --intent <path> and --observed <path>, or --dir <path>".to_string())
}
