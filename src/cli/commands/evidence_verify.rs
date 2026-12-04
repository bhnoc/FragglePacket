//! CLI subcommand for `evidence-verify`: re-hashing bundle contents and detecting tampering.

use colored::*;
use std::path::Path;

use fraggle_packet::network_tests::evidence_verify::verify_evidence_bundle;

#[derive(clap::Args, Debug)]
pub struct EvidenceVerifyArgs {
    /// Path to bundle directory or manifest.json to verify
    #[arg(short, long = "bundle")]
    pub bundle: Option<String>,

    /// Positional path to bundle directory
    #[arg(value_name = "BUNDLE_PATH")]
    pub bundle_path: Option<String>,

    /// Optional path to public key file for signature verification (minisign or ssh-keygen)
    #[arg(long = "pubkey")]
    pub pubkey: Option<String>,

    /// Emit result as JSON
    #[arg(long)]
    pub json: bool,
}

pub fn run(args: &EvidenceVerifyArgs) {
    let target = args.bundle.as_deref().or(args.bundle_path.as_deref());

    if target.is_none() {
        let msg = "missing required input: bundle directory or manifest.json path must be specified via --bundle or positional argument";
        if args.json {
            let refusal = serde_json::json!({
                "command": "evidence-verify",
                "verdict": "Refusal",
                "reason": msg,
            });
            println!("{}", serde_json::to_string_pretty(&refusal).unwrap());
            std::process::exit(1);
        }
        eprintln!("{} {}", "✗".red(), msg);
        std::process::exit(1);
    }

    let bundle_path = Path::new(target.unwrap());
    let pubkey_path = args.pubkey.as_deref().map(Path::new);

    match verify_evidence_bundle(bundle_path, pubkey_path) {
        Ok(report) => {
            if args.json {
                println!("{}", serde_json::to_string_pretty(&report).unwrap());
            } else if report.tamper_detected {
                eprintln!("{} TAMPER DETECTED in bundle: {}", "✗".red().bold(), report.bundle_dir.bold());
                eprintln!("  Signature status: {}", report.signature_status.red().bold());
                eprintln!("  Files expected:   {}", report.files_expected);
                eprintln!("  Files checked:    {}", report.files_checked);
                eprintln!();
                eprintln!("Issues detected:");
                for issue in &report.issues {
                    eprintln!("  - [{}]: {}", issue.kind.red().bold(), issue.details);
                }
            } else {
                println!("{} Evidence bundle verified cleanly: {}", "✔".green().bold(), report.bundle_dir.bold());
                println!("  Files verified:   {} of {}", report.files_checked, report.files_expected);
                println!("  Signature status: {}", report.signature_status.cyan());
                println!();
                println!("  Notice: {}", report.integrity_notice);
            }

            if report.tamper_detected {
                std::process::exit(1);
            }
        }
        Err(err) => {
            if args.json {
                let err_obj = serde_json::json!({
                    "command": "evidence-verify",
                    "verdict": "Error",
                    "reason": err,
                });
                println!("{}", serde_json::to_string_pretty(&err_obj).unwrap());
            } else {
                eprintln!("{} Error verifying evidence bundle: {}", "✗".red(), err);
            }
            std::process::exit(1);
        }
    }
}
