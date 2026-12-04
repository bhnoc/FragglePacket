//! CLI subcommand for `evidence-bundle`: packaging results into a tamper-evident bundle with SHA-256 manifest.

use colored::*;
use std::path::{Path, PathBuf};

use fraggle_packet::network_tests::evidence_bundle::create_evidence_bundle_full;

#[derive(clap::Args, Debug)]
pub struct EvidenceBundleArgs {
    /// Result JSON or PCAP capture file to include (can be specified multiple times)
    #[arg(short, long = "file")]
    pub file: Vec<String>,

    /// Additional result files or capture files to include in bundle
    #[arg(value_name = "PATHS")]
    pub paths: Vec<String>,

    /// Destination bundle directory
    #[arg(short, long = "out-dir", default_value = "evidence-bundle")]
    pub out_dir: String,

    /// Optional path to Ed25519 private key file for minisign or ssh-keygen signing
    #[arg(long = "key")]
    pub key: Option<String>,

    /// Optional path to external detached signature file to include as manifest.json.sig
    #[arg(long = "detached-sig")]
    pub detached_sig: Option<String>,

    /// Optional path to public key file to verify supplied detached signature
    #[arg(long = "pubkey")]
    pub pubkey: Option<String>,

    /// Emit result as JSON
    #[arg(long)]
    pub json: bool,
}

pub fn run(args: &EvidenceBundleArgs) {
    let mut file_inputs = args.file.clone();
    file_inputs.extend(args.paths.clone());

    if file_inputs.is_empty() {
        let msg = "missing required input: provide at least one result JSON or pcap file via --file or positional arguments";
        if args.json {
            let refusal = serde_json::json!({
                "command": "evidence-bundle",
                "verdict": "Refusal",
                "reason": msg,
            });
            println!("{}", serde_json::to_string_pretty(&refusal).unwrap());
            std::process::exit(1);
        }
        eprintln!("{} {}", "✗".red(), msg);
        std::process::exit(1);
    }

    let file_paths: Vec<PathBuf> = file_inputs.iter().map(PathBuf::from).collect();
    let out_dir = Path::new(&args.out_dir);
    let key_path = args.key.as_deref().map(Path::new);
    let detached_sig_path = args.detached_sig.as_deref().map(Path::new);
    let pubkey_path = args.pubkey.as_deref().map(Path::new);

    match create_evidence_bundle_full(
        &file_paths,
        out_dir,
        key_path,
        detached_sig_path,
        pubkey_path,
    ) {
        Ok(report) => {
            if args.json {
                println!("{}", serde_json::to_string_pretty(&report).unwrap());
            } else {
                println!("{} Evidence bundle created at: {}", "✔".green(), report.bundle_dir.bold());
                println!("  Files bundled: {}", report.file_count);
                println!("  Total size:    {} bytes", report.total_bytes);
                println!("  Signature:     {}", report.signature_status.yellow().bold());
                if let Some(ref note) = report.signature_note {
                    println!("  Signature note: {}", note);
                }
                println!("  Manifest SHA-256: {}", report.manifest_sha256);
                println!();
                println!("  Notice: {}", report.integrity_notice);
                println!();
                println!("Files in manifest:");
                for f in &report.files {
                    println!("  - {} ({} bytes, sha256: {})", f.name.cyan(), f.size_bytes, f.sha256);
                }
            }
        }
        Err(err) => {
            if args.json {
                let err_obj = serde_json::json!({
                    "command": "evidence-bundle",
                    "verdict": "Error",
                    "reason": err,
                });
                println!("{}", serde_json::to_string_pretty(&err_obj).unwrap());
            } else {
                eprintln!("{} Error creating evidence bundle: {}", "✗".red(), err);
            }
            std::process::exit(1);
        }
    }
}
