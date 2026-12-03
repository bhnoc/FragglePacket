//! CLI subcommand for `pci-segmentation`: PCI-DSS boundary and network segmentation verification.

use colored::*;
use std::fs;
use std::net::TcpListener;
use std::time::Duration;

use fraggle_packet::network_tests::pci_segmentation::{
    run_segmentation_audit, PciSegmentationReport, RuleVerdict, SegmentExpected,
    SegmentationManifest, SegmentationRule,
};

#[derive(clap::Args, Debug)]
pub struct PciSegmentationArgs {
    /// Path to JSON manifest containing segmentation reachability rules.
    #[arg(long)]
    pub manifest: Option<String>,

    /// Explicit operator authorization statement to probe across segment boundaries.
    /// Required: probing security boundaries without authorization is refused by default.
    #[arg(long)]
    pub authorize_active: Option<String>,

    /// Connection timeout in milliseconds per rule probe.
    #[arg(long, default_value_t = 1000)]
    pub timeout_ms: u64,

    /// Run with an internal mock loopback topology for offline testing.
    #[arg(long)]
    pub mock_loopback: bool,

    /// Emit output as JSON.
    #[arg(long)]
    pub json: bool,
}

pub fn run(args: &PciSegmentationArgs) {
    let auth = args.authorize_active.as_deref().unwrap_or("").trim();
    if auth.is_empty() {
        let msg = "this mode requires --authorize-active \"<description of approved window>\"; refusing to probe segmentation across boundaries without an explicit authorization statement";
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

    let (_mock_open_listener, manifest) = if args.mock_loopback {
        // Spin up a mock open listener on loopback
        let open_listener = TcpListener::bind("127.0.0.1:0").expect("bind mock open");
        let open_port = open_listener.local_addr().unwrap().port();

        // And pick a closed port
        let closed_listener = TcpListener::bind("127.0.0.1:0").expect("bind mock closed");
        let closed_port = closed_listener.local_addr().unwrap().port();
        drop(closed_listener); // immediate RST

        let m = SegmentationManifest {
            segment_name: "mock-loopback-pos".to_string(),
            rules: vec![
                SegmentationRule {
                    source_segment: "pos-internal".to_string(),
                    destination: "127.0.0.1".to_string(),
                    port: open_port,
                    protocol: "tcp".to_string(),
                    expected: SegmentExpected::Allow,
                },
                SegmentationRule {
                    source_segment: "guest-wifi".to_string(),
                    destination: "127.0.0.1".to_string(),
                    port: closed_port,
                    protocol: "tcp".to_string(),
                    expected: SegmentExpected::Deny,
                },
            ],
        };
        (Some(open_listener), m)
    } else if let Some(ref path) = args.manifest {
        let m = match fs::read_to_string(path) {
            Ok(content) => match serde_json::from_str::<SegmentationManifest>(&content) {
                Ok(m) => m,
                Err(e) => {
                    if args.json {
                        let refusal = serde_json::json!({
                            "status": "refusal",
                            "verdict": "NoEvidence",
                            "reason": format!("failed to parse manifest JSON {path}: {e}")
                        });
                        println!("{}", serde_json::to_string_pretty(&refusal).unwrap());
                        return;
                    }
                    eprintln!("{} failed to parse manifest JSON: {}", "✗".red(), e);
                    std::process::exit(1);
                }
            },
            Err(e) => {
                if args.json {
                    let refusal = serde_json::json!({
                        "status": "refusal",
                        "verdict": "NoEvidence",
                        "reason": format!("cannot read manifest file {path}: {e}")
                    });
                    println!("{}", serde_json::to_string_pretty(&refusal).unwrap());
                    return;
                }
                eprintln!("{} cannot read manifest file: {}", "✗".red(), e);
                std::process::exit(1);
            }
        };
        (None, m)
    } else {
        let msg = "missing required --manifest <file>";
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
    };

    let timeout = Duration::from_millis(args.timeout_ms.max(50));
    let report = run_segmentation_audit(&manifest, timeout, Some(auth));

    if args.json {
        println!("{}", serde_json::to_string_pretty(&report).unwrap());
        return;
    }

    render_cli(&report);
}

fn render_cli(report: &PciSegmentationReport) {
    println!("{}", "== PCI-DSS Segmentation Audit ==".cyan().bold());
    println!("  Segment: {}", report.segment_name);
    println!("  Verdict: {}", match report.verdict.as_str() {
        "Pass" => report.verdict.green().bold(),
        "ViolationDetected" => report.verdict.red().bold(),
        "NoEvidence" => report.verdict.yellow().bold(),
        _ => report.verdict.white().bold(),
    });
    println!(
        "  Rules tested: {} (Verified Allowed: {}, Verified Denied: {}, Violations: {}, Silence/NoEvidence: {})",
        report.rules_tested,
        report.verified_allowed,
        report.verified_denied,
        report.violations,
        report.silent_no_evidence
    );

    for r in &report.results {
        let verdict_str = match r.verdict {
            RuleVerdict::VerifiedAllowed => "VerifiedAllowed".green(),
            RuleVerdict::VerifiedDenied => "VerifiedDenied".green(),
            RuleVerdict::SegmentationViolation => "CRITICAL VIOLATION".red().bold(),
            RuleVerdict::SilenceIsNoEvidence => "Silence (NoEvidence)".yellow(),
            RuleVerdict::UnexpectedlyBlocked => "UnexpectedlyBlocked".red(),
            RuleVerdict::Unresolved => "Unresolved".white(),
        };
        println!(
            "  - [from {} to {}:{}] Expected {:?}, Observed {:?} -> {}",
            r.source_segment, r.destination, r.port, r.expected, r.observed, verdict_str
        );
    }

    if !report.findings.is_empty() {
        println!("  Findings:");
        for f in &report.findings {
            println!("    - {}", f);
        }
    }
}
