//! QUIC Initial versus TCP TLS handshake timing (`quic-audit`).

use colored::*;

use fraggle_packet::network_tests::probe_bounds::Verdict;
use fraggle_packet::network_tests::quic_audit::{self, QuicAuditOpts, QuicScenario};

#[derive(clap::Args, Debug)]
pub struct QuicAuditArgs {
    /// Operator-supplied host. Required unless --mock is set.
    #[arg(long)]
    pub target: Option<String>,

    /// TCP port for the TLS handshake timing.
    #[arg(long, default_value_t = 443)]
    pub tcp_port: u16,

    /// UDP port for the QUIC Initial.
    #[arg(long, default_value_t = 443)]
    pub quic_port: u16,

    /// Per-attempt budget in milliseconds. Zero is refused. Values above 30000 are capped.
    #[arg(long, default_value_t = 2000)]
    pub timeout_ms: u64,

    /// QUIC attempts before silence. Zero is refused. Values above 5 are capped.
    #[arg(long, default_value_t = 1)]
    pub max_attempts: u32,

    /// Loopback TCP TLS server and QUIC server. Does not contact --target.
    #[arg(long, default_value_t = false)]
    pub mock: bool,

    /// ok or udp-missing. Requires --mock.
    #[arg(long)]
    pub mock_scenario: Option<QuicScenario>,

    #[arg(long, default_value_t = false)]
    pub json: bool,
}

pub fn run(args: &QuicAuditArgs) {
    let report = quic_audit::audit(&QuicAuditOpts {
        target: args.target.clone(),
        tcp_port: args.tcp_port,
        quic_port: args.quic_port,
        timeout_ms: args.timeout_ms,
        max_attempts: args.max_attempts,
        mock: args.mock,
        mock_scenario: args.mock_scenario,
    });
    if args.json {
        println!("{}", serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".to_string()));
    } else {
        println!("{}", quic_audit::report_text(&report).cyan());
    }
    if report.verdict == Verdict::Refusal {
        std::process::exit(1);
    }
}
