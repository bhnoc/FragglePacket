//! CLI command: diagnose-results
//! Reads a directory of result JSON files, builds the diagnosis evidence,
//! evaluates all diagnosis rules, and prints ranked diagnoses with cited evidence files.

use clap::Args;
use colored::*;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

use fraggle_packet::diagnosis::{DiagnosisEngine, DiagnosisEvidence, RuleStatus, Severity};
use fraggle_packet::diagnosis::junit::generate_junit_xml;
use fraggle_packet::diagnosis::sarif::generate_sarif_json;

#[derive(Args, Debug)]
pub struct DiagnoseResultsArgs {
    /// Directory containing result JSON files to correlate
    #[arg(short, long, default_value = ".")]
    pub dir: String,

    /// Output format (text, json, junit, sarif)
    #[arg(short, long, default_value = "text")]
    pub format: String,

    /// Emit JSON output directly
    #[arg(long)]
    pub json: bool,

    /// Write JUnit XML report to specified file
    #[arg(long)]
    pub junit: Option<String>,

    /// Write SARIF 2.1.0 report to specified file
    #[arg(long)]
    pub sarif: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RankedDiagnosisEntry {
    pub rule: String,
    pub severity: Severity,
    pub issue: String,
    pub description: String,
    pub recommendation: String,
    pub cited_files: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WithheldRuleEntry {
    pub rule: String,
    pub missing_fields: Vec<String>,
    pub details: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiagnoseResultsReport {
    pub status: String,
    pub directory: String,
    pub files_scanned: usize,
    pub ranked_diagnoses: Vec<RankedDiagnosisEntry>,
    pub withheld_rules: Vec<WithheldRuleEntry>,
    pub passing_rules: Vec<String>,
}

pub fn run(args: &DiagnoseResultsArgs) {
    let dir_path = Path::new(&args.dir);
    if !dir_path.exists() {
        if args.json || args.format == "json" {
            let err = serde_json::json!({
                "status": "refusal",
                "verdict": "NoEvidence",
                "reason": format!("directory '{}' does not exist", args.dir)
            });
            println!("{}", serde_json::to_string_pretty(&err).unwrap());
        } else {
            eprintln!("{} directory '{}' does not exist", "✗".red(), args.dir);
        }
        std::process::exit(1);
    }

    let (evidence, files_scanned) = build_evidence_from_dir(dir_path);

    let engine = DiagnosisEngine::new();
    let evaluations = engine.evaluate_all(&evidence);

    // Save JUnit if requested
    if let Some(ref junit_path) = args.junit {
        let xml = generate_junit_xml(&evaluations);
        if let Err(e) = fs::write(junit_path, xml) {
            eprintln!("{} failed to write JUnit report to {}: {}", "✗".red(), junit_path, e);
        }
    }

    // Save SARIF if requested
    if let Some(ref sarif_path) = args.sarif {
        let sarif_val = generate_sarif_json(&evaluations);
        if let Err(e) = fs::write(sarif_path, serde_json::to_string_pretty(&sarif_val).unwrap()) {
            eprintln!("{} failed to write SARIF report to {}: {}", "✗".red(), sarif_path, e);
        }
    }

    let mut ranked_diagnoses = Vec::new();
    let mut withheld_rules = Vec::new();
    let mut passing_rules = Vec::new();

    for eval in &evaluations {
        match eval.status {
            RuleStatus::Triggered => {
                if let Some(ref diag) = eval.diagnosis {
                    ranked_diagnoses.push(RankedDiagnosisEntry {
                        rule: eval.rule_name.clone(),
                        severity: diag.severity.clone(),
                        issue: format!("{:?}", diag.issue),
                        description: diag.description.clone(),
                        recommendation: diag.recommendation.clone(),
                        cited_files: eval.cited_files.clone(),
                    });
                }
            }
            RuleStatus::Withheld => {
                withheld_rules.push(WithheldRuleEntry {
                    rule: eval.rule_name.clone(),
                    missing_fields: eval.missing_fields.clone(),
                    details: eval.details.clone(),
                });
            }
            RuleStatus::Pass => {
                passing_rules.push(eval.rule_name.clone());
            }
        }
    }

    // Sort ranked diagnoses by severity
    ranked_diagnoses.sort_by(|a, b| b.severity.cmp(&a.severity));

    let report = DiagnoseResultsReport {
        status: if ranked_diagnoses.is_empty() { "ok".to_string() } else { "findings_detected".to_string() },
        directory: args.dir.clone(),
        files_scanned,
        ranked_diagnoses,
        withheld_rules,
        passing_rules,
    };

    if args.json || args.format == "json" {
        println!("{}", serde_json::to_string_pretty(&report).unwrap());
    } else if args.format == "junit" {
        println!("{}", generate_junit_xml(&evaluations));
    } else if args.format == "sarif" {
        println!("{}", serde_json::to_string_pretty(&generate_sarif_json(&evaluations)).unwrap());
    } else {
        print_text_report(&report);
    }
}

fn print_text_report(report: &DiagnoseResultsReport) {
    println!("{}", "=".repeat(70).blue());
    println!("{}", " FragglePacket Venue Diagnosis Report ".white().on_blue().bold());
    println!("{}", "=".repeat(70).blue());
    println!("Directory scanned: {}", report.directory.cyan());
    println!("Result files correlated: {}", report.files_scanned);
    println!();

    if report.ranked_diagnoses.is_empty() {
        println!("{} No active network fault signatures triggered.", "✓".green());
    } else {
        println!("{} {} Ranked Diagnoses Detected:", "✗".red(), report.ranked_diagnoses.len());
        println!("{}", "-".repeat(70));
        for (i, d) in report.ranked_diagnoses.iter().enumerate() {
            let sev_tag = match d.severity {
                Severity::Critical => "[CRITICAL]".red().bold(),
                Severity::High => "[HIGH]".yellow().bold(),
                Severity::Medium => "[MEDIUM]".cyan().bold(),
                Severity::Low => "[LOW]".white(),
                Severity::Info => "[INFO]".normal(),
            };
            println!("{}. {} {} ({})", i + 1, sev_tag, d.rule.bold(), d.issue);
            for line in d.description.lines() {
                println!("   {}", line);
            }
            println!("   {} {}", "Recommendation:".bold(), d.recommendation);
            if !d.cited_files.is_empty() {
                println!("   {} {}", "Evidence cited:".italic(), d.cited_files.join(", ").italic());
            }
            println!();
        }
    }

    if !report.withheld_rules.is_empty() {
        println!("{}", "-".repeat(70));
        println!("{} {} Rules Withheld (Insufficient Evidence):", "⚠".yellow(), report.withheld_rules.len());
        for w in &report.withheld_rules {
            println!("   - {}: missing [{}]", w.rule, w.missing_fields.join(", ").yellow());
        }
        println!();
    }

    if !report.passing_rules.is_empty() {
        println!("{}", "-".repeat(70));
        println!("{} {} Rules Evaluated Clean (Passed):", "✓".green(), report.passing_rules.len());
        for p in &report.passing_rules {
            println!("   - {}", p);
        }
    }
    println!("{}", "=".repeat(70).blue());
}

pub fn build_evidence_from_dir(dir: &Path) -> (DiagnosisEvidence, usize) {
    let mut evidence = DiagnosisEvidence::default();
    let mut files_scanned = 0;

    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(_) => return (evidence, 0),
    };

    let mut json_files: Vec<PathBuf> = Vec::new();
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_file() && p.extension().and_then(|s| s.to_str()) == Some("json") {
            let fname = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if fname != "manifest.json" {
                json_files.push(p);
            }
        }
    }

    for path in json_files {
        let content = match fs::read_to_string(&path) {
            Ok(c) => c,
            Err(_) => continue,
        };

        files_scanned += 1;
        let filename = path.file_name().and_then(|s| s.to_str()).unwrap_or("").to_string();
        let path_str = path.to_string_lossy().to_string();

        let val: serde_json::Value = match serde_json::from_str(&content) {
            Ok(v) => v,
            Err(_) => continue,
        };

        // 1. IGMP health
        if (filename.contains("igmp") || val.get("querier_present").is_some() || val.get("igmp_query_count").is_some())
            && evidence.igmp_health.is_none() {
            if let Ok(v) = serde_json::from_value(val.clone()) {
                evidence.igmp_health = Some(v);
                evidence.file_sources.insert("igmp_health".to_string(), path_str.clone());
            }
        }

        // 2. AV stream
        if (filename.contains("av_stream") || val.get("st2110_pacing").is_some() || val.get("rtp_packets").is_some())
            && evidence.av_stream.is_none() {
            if let Ok(v) = serde_json::from_value(val.clone()) {
                evidence.av_stream = Some(v);
                evidence.file_sources.insert("av_stream".to_string(), path_str.clone());
            }
        }

        // 3. ARP watch
        if (filename.contains("arp") || val.get("ip_to_macs").is_some())
            && evidence.arp_watch.is_none() {
            if let Ok(v) = serde_json::from_value(val.clone()) {
                evidence.arp_watch = Some(v);
                evidence.file_sources.insert("arp_watch".to_string(), path_str.clone());
            }
        }

        // 4. IPv6 FHS
        if (filename.contains("ipv6_fhs") || filename.contains("fhs") || val.get("advertised_routers").is_some())
            && evidence.ipv6_fhs.is_none() {
            if let Ok(v) = serde_json::from_value(val.clone()) {
                evidence.ipv6_fhs = Some(v);
                evidence.file_sources.insert("ipv6_fhs".to_string(), path_str.clone());
            }
        }

        // 5. DHCP sanity
        if (filename.contains("dhcp") || val.get("total_dhcp_packets").is_some() || val.get("offered_routes").is_some())
            && evidence.dhcp_sanity.is_none() {
            if let Ok(v) = serde_json::from_value(val.clone()) {
                evidence.dhcp_sanity = Some(v);
                evidence.file_sources.insert("dhcp_sanity".to_string(), path_str.clone());
            }
        }

        // 6. L2 listener
        if (filename.contains("l2_listener") || filename.contains("l2") || val.get("stp_tcn_count").is_some())
            && evidence.l2_listener.is_none() {
            if let Ok(v) = serde_json::from_value(val.clone()) {
                evidence.l2_listener = Some(v);
                evidence.file_sources.insert("l2_listener".to_string(), path_str.clone());
            }
        }

        // 7. PTP health
        if (filename.contains("ptp") || val.get("domains_observed").is_some() || val.get("ptp_packets").is_some())
            && evidence.ptp_health.is_none() {
            if let Ok(v) = serde_json::from_value(val.clone()) {
                evidence.ptp_health = Some(v);
                evidence.file_sources.insert("ptp_health".to_string(), path_str.clone());
            }
        }

        // 8. ECMP trace
        if (filename.contains("ecmp") || val.get("faulty_buckets").is_some() || val.get("divergent_hops").is_some())
            && evidence.ecmp_trace.is_none() {
            if let Ok(v) = serde_json::from_value(val.clone()) {
                evidence.ecmp_trace = Some(v);
                evidence.file_sources.insert("ecmp_trace".to_string(), path_str.clone());
            }
        }

        // 9. TLS audit
        if (filename.contains("tls") || val.get("issuer").is_some())
            && evidence.tls_audit.is_none() {
            if let Ok(v) = serde_json::from_value(val.clone()) {
                evidence.tls_audit = Some(v);
                evidence.file_sources.insert("tls_audit".to_string(), path_str.clone());
            }
        }

        // 10. DNS audit
        if (filename.contains("dns") || val.get("venue_resolver").is_some() || val.get("split_horizon").is_some())
            && evidence.dns_audit.is_none() {
            if let Ok(v) = serde_json::from_value(val.clone()) {
                evidence.dns_audit = Some(v);
                evidence.file_sources.insert("dns_audit".to_string(), path_str.clone());
            }
        }

        // 11. QUIC audit
        if (filename.contains("quic") || val.get("quic_attempts_used").is_some())
            && evidence.quic_audit.is_none() {
            if let Ok(v) = serde_json::from_value(val.clone()) {
                evidence.quic_audit = Some(v);
                evidence.file_sources.insert("quic_audit".to_string(), path_str.clone());
            }
        }

        // 12. Idle TCP
        if (filename.contains("idle") || val.get("longest_idle_survived_secs").is_some())
            && evidence.idle_tcp.is_none() {
            if let Ok(v) = serde_json::from_value(val.clone()) {
                evidence.idle_tcp = Some(v);
                evidence.file_sources.insert("idle_tcp".to_string(), path_str.clone());
            }
        }

        // 13. CGNAT detect
        if (filename.contains("cgnat") || val.get("gateway_audit").is_some())
            && evidence.cgnat.is_none() {
            if let Ok(v) = serde_json::from_value(val.clone()) {
                evidence.cgnat = Some(v);
                evidence.file_sources.insert("cgnat_detect".to_string(), path_str.clone());
            }
        }

        // 14. Counter Linux
        if (filename.contains("counter") || val.get("ethtool_deltas").is_some())
            && evidence.counter_linux.is_none() {
            if let Ok(v) = serde_json::from_value(val.clone()) {
                evidence.counter_linux = Some(v);
                evidence.file_sources.insert("counter_linux".to_string(), path_str.clone());
            }
        }

        // 15. Flap detect
        if filename.contains("flap") || val.get("change_points").is_some() {
            if let Some(arr) = val.get("change_points").and_then(|c| c.as_array()) {
                evidence.flap_detect_flaps = Some(arr.len());
                evidence.file_sources.insert("flap_detect".to_string(), path_str.clone());
            }
        }

        // 16. Soak
        if (filename.contains("soak") || val.get("total_slots_scheduled").is_some())
            && evidence.soak.is_none() {
            if let Ok(v) = serde_json::from_value(val.clone()) {
                evidence.soak = Some(v);
                evidence.file_sources.insert("soak".to_string(), path_str.clone());
            }
        }

        // 17. HTTPS result
        if (filename.contains("https") || val.get("tcp_success").is_some())
            && evidence.https_result.is_none() {
            if let Ok(v) = serde_json::from_value(val.clone()) {
                evidence.https_result = Some(v);
                evidence.file_sources.insert("https_result".to_string(), path_str.clone());
            }
        }
    }

    (evidence, files_scanned)
}
