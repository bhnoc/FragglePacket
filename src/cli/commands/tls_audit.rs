//! TLS 1.3 ossification probe and private-issuer check (`tls-audit`).

use colored::*;

use fraggle_packet::network_tests::probe_bounds::Verdict;
use fraggle_packet::network_tests::tls_audit::{self, TlsAuditOpts, TlsScenario};

#[derive(clap::Args, Debug)]
pub struct TlsAuditArgs {
    /// Operator-supplied host. Required unless --mock is set.
    #[arg(long)]
    pub target: Option<String>,

    /// TCP port for the live probe.
    #[arg(long, default_value_t = 443)]
    pub port: u16,

    /// SNI. Defaults to the target host, or localhost in mock mode.
    #[arg(long)]
    pub sni: Option<String>,

    /// Per-attempt read budget in milliseconds. Zero is refused. Values above 30000 are capped.
    #[arg(long, default_value_t = 2000)]
    pub timeout_ms: u64,

    /// Attempts for a silent reply. Zero is refused. Values above 5 are capped.
    #[arg(long, default_value_t = 1)]
    pub max_attempts: u32,

    /// File of public-root SPKI hashes, issuer DNs, or PEM certificates.
    #[arg(long)]
    pub trust_roots: Option<String>,

    /// PEM or DER chain fixture. Used instead of a live chain fetch.
    #[arg(long)]
    pub chain_file: Option<String>,

    /// Loopback fixture. Does not contact --target.
    #[arg(long, default_value_t = false)]
    pub mock: bool,

    /// ossify, silent, both-ok, private-issuer, or public-issuer. Requires --mock.
    #[arg(long)]
    pub mock_scenario: Option<TlsScenario>,

    #[arg(long, default_value_t = false)]
    pub json: bool,
}

pub fn run(args: &TlsAuditArgs) {
    let report = tls_audit::audit(&TlsAuditOpts {
        target: args.target.clone(),
        port: args.port,
        sni: args.sni.clone(),
        timeout_ms: args.timeout_ms,
        max_attempts: args.max_attempts,
        trust_roots: args.trust_roots.clone(),
        chain_file: args.chain_file.clone(),
        mock: args.mock,
        mock_scenario: args.mock_scenario,
    });
    if args.json {
        println!("{}", serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".to_string()));
    } else {
        println!("{}", tls_audit::report_text(&report).cyan());
    }
    if report.verdict == Verdict::Refusal {
        std::process::exit(1);
    }
}
