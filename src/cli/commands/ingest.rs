//! CLI subcommand `ingest`: validate and audit operator-supplied telemetry.

use std::fs;
use std::path::{Path, PathBuf};
use chrono::Utc;
use colored::*;
use serde::{Deserialize, Serialize};

use fraggle_packet::network_tests::freshness::Freshness;
use fraggle_packet::network_tests::telemetry_drift::{
    audit_device_clock, audit_dhcp_scope, audit_duplex_and_fcs, audit_firmware_skew,
    audit_ghost_client, audit_mac_table, audit_poe_budget, audit_stp_state,
    audit_syslog_event, Finding,
};
use fraggle_packet::network_tests::telemetry_ingest::{
    evaluate_telemetry_freshness, validate_and_parse, DeviceClass, ParsedRecords,
    ValidationError,
};

#[derive(clap::Args, Debug)]
pub struct IngestArgs {
    /// Device class to ingest (switch_port, ap_radio, client_table, dhcp_scope, poe_budget, stp_state, mac_table, arp_nd_table, syslog_events, device_system). If omitted, inferred from file envelope.
    #[arg(short = 'c', long = "class")]
    pub class: Option<String>,

    /// Path to a telemetry JSON file.
    #[arg(short = 'f', long = "file")]
    pub file: Option<String>,

    /// Path to a directory of telemetry JSON files.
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
pub struct FileIngestResult {
    pub file: String,
    pub device_id: Option<String>,
    pub device_class: String,
    pub records_count: usize,
    pub freshness: Freshness,
    pub validation_errors: Vec<ValidationError>,
    pub findings: Vec<Finding>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IngestSummary {
    pub files_scanned: usize,
    pub files_valid: usize,
    pub total_findings: usize,
    pub total_withheld: usize,
    pub file_results: Vec<FileIngestResult>,
}

pub fn run(args: &IngestArgs) {
    let files = match resolve_files(args.file.as_deref(), args.dir.as_deref()) {
        Ok(f) => f,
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

    let mut summary = IngestSummary {
        files_scanned: files.len(),
        files_valid: 0,
        total_findings: 0,
        total_withheld: 0,
        file_results: Vec::new(),
    };

    let now = Utc::now();

    for path in &files {
        let file_str = path.display().to_string();
        let content = match fs::read_to_string(path) {
            Ok(c) => c,
            Err(e) => {
                summary.file_results.push(FileIngestResult {
                    file: file_str,
                    device_id: None,
                    device_class: "unknown".into(),
                    records_count: 0,
                    freshness: Freshness::Stale {
                        stale_inputs: vec!["file_read".into()],
                        worst_age_secs: f64::INFINITY,
                        horizon_secs: args.max_age_secs,
                    },
                    validation_errors: vec![ValidationError {
                        path: "$".into(),
                        message: format!("Failed to read file: {e}"),
                    }],
                    findings: Vec::new(),
                });
                continue;
            }
        };

        match validate_and_parse(&content) {
            Ok(parsed) => {
                summary.files_valid += 1;

                if let Some(target_class) = &args.class {
                    if let Some(expected_dc) = DeviceClass::parse(target_class) {
                        if parsed.device_class != expected_dc {
                            summary.file_results.push(FileIngestResult {
                                file: file_str,
                                device_id: parsed.device_id,
                                device_class: parsed.device_class.as_str().to_string(),
                                records_count: 0,
                                freshness: Freshness::Fresh,
                                validation_errors: vec![ValidationError {
                                    path: "$.device_class".into(),
                                    message: format!(
                                        "File device_class '{}' does not match requested class '{}'",
                                        parsed.device_class.as_str(),
                                        expected_dc.as_str()
                                    ),
                                }],
                                findings: Vec::new(),
                            });
                            continue;
                        }
                    }
                }

                let freshness = evaluate_telemetry_freshness(&parsed.generated_at, now, args.max_age_secs);
                let is_stale = !freshness.permits_derived_figure();

                let mut findings = Vec::new();
                let records_count = match &parsed.records {
                    ParsedRecords::SwitchPort(ports) => {
                        for p in ports {
                            findings.extend(audit_duplex_and_fcs(p));
                        }
                        ports.len()
                    }
                    ParsedRecords::ApRadio(radios) => {
                        findings.extend(audit_firmware_skew(radios));
                        radios.len()
                    }
                    ParsedRecords::ClientTable(clients) => {
                        for c in clients {
                            findings.extend(audit_ghost_client(c));
                        }
                        clients.len()
                    }
                    ParsedRecords::DhcpScope(scopes) => {
                        for s in scopes {
                            findings.extend(audit_dhcp_scope(s));
                        }
                        scopes.len()
                    }
                    ParsedRecords::PoeBudget(budgets) => {
                        for b in budgets {
                            findings.extend(audit_poe_budget(b));
                        }
                        budgets.len()
                    }
                    ParsedRecords::StpState(stps) => {
                        for s in stps {
                            findings.extend(audit_stp_state(s, None));
                        }
                        stps.len()
                    }
                    ParsedRecords::MacTable(macs) => {
                        for m in macs {
                            findings.extend(audit_mac_table(m));
                        }
                        macs.len()
                    }
                    ParsedRecords::ArpNdTable(arps) => arps.len(),
                    ParsedRecords::SyslogEvents(events) => {
                        for ev in events {
                            findings.extend(audit_syslog_event(ev));
                        }
                        events.len()
                    }
                    ParsedRecords::DeviceSystem(systems) => {
                        for sys in systems {
                            findings.extend(audit_device_clock(sys));
                        }
                        systems.len()
                    }
                };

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
                        summary.total_withheld += 1;
                    } else {
                        summary.total_findings += 1;
                    }
                }

                summary.file_results.push(FileIngestResult {
                    file: file_str,
                    device_id: parsed.device_id,
                    device_class: parsed.device_class.as_str().to_string(),
                    records_count,
                    freshness,
                    validation_errors: Vec::new(),
                    findings,
                });
            }
            Err(errs) => {
                summary.file_results.push(FileIngestResult {
                    file: file_str,
                    device_id: None,
                    device_class: "invalid".into(),
                    records_count: 0,
                    freshness: Freshness::Fresh,
                    validation_errors: errs,
                    findings: Vec::new(),
                });
            }
        }
    }

    if args.json {
        println!("{}", serde_json::to_string_pretty(&summary).unwrap());
        return;
    }

    println!("{}", "== Ingest & Telemetry Validation ==".cyan().bold());
    println!(
        "Files scanned: {} ({} valid schema)",
        summary.files_scanned, summary.files_valid
    );
    println!(
        "Active findings: {}, Withheld rules: {}",
        summary.total_findings, summary.total_withheld
    );
    println!();

    for res in &summary.file_results {
        println!("File: {}", res.file.bold());
        if let Some(id) = &res.device_id {
            println!("  Device ID:    {id}");
        }
        println!("  Device Class: {}", res.device_class);
        println!("  Records:      {}", res.records_count);

        match &res.freshness {
            Freshness::Fresh => println!("  Freshness:    {}", "Fresh".green()),
            Freshness::Stale {
                stale_inputs,
                worst_age_secs,
                horizon_secs,
            } => {
                println!(
                    "  Freshness:    {} ({} {:.0}s old, limit {:.0}s)",
                    "STALE".yellow().bold(),
                    stale_inputs.join(", "),
                    worst_age_secs,
                    horizon_secs
                );
            }
        }

        if !res.validation_errors.is_empty() {
            println!("  {}", "Validation Errors:".red().bold());
            for err in &res.validation_errors {
                println!("    {} - {}", err.path.yellow(), err.message.red());
            }
        }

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

fn resolve_files(file: Option<&str>, dir: Option<&str>) -> Result<Vec<PathBuf>, String> {
    if let Some(f) = file {
        let p = PathBuf::from(f);
        if !p.exists() {
            return Err(format!("File not found: {f}"));
        }
        return Ok(vec![p]);
    }

    if let Some(d) = dir {
        let p = Path::new(d);
        if !p.is_dir() {
            return Err(format!("Directory not found: {d}"));
        }
        let mut list = Vec::new();
        for entry in fs::read_dir(p).map_err(|e| format!("Failed to read directory {d}: {e}"))? {
            let entry = entry.map_err(|e| format!("Dir entry error: {e}"))?;
            let path = entry.path();
            if path.is_file() && path.extension().map_or(false, |ext| ext == "json") {
                list.push(path);
            }
        }
        list.sort();
        if list.is_empty() {
            return Err(format!("No JSON files found in directory {d}"));
        }
        return Ok(list);
    }

    Err("Provide either --file <path> or --dir <path>".to_string())
}
