//! Large-answer, TC/TCP fallback, split-horizon, and NXDOMAIN-hijack audit (`dns-audit`).

use colored::*;

use fraggle_packet::network_tests::dns_audit::{self, DnsAuditOpts, DnsScenario};
use fraggle_packet::network_tests::probe_bounds::Verdict;

#[derive(clap::Args, Debug)]
pub struct DnsAuditArgs {
    /// Name used for the split-horizon compare. Required unless --mock is set.
    #[arg(long)]
    pub name: Option<String>,

    /// Name used for the EDNS large-answer probe. Defaults to --name.
    #[arg(long)]
    pub large_name: Option<String>,

    /// Unlikely name for the NXDOMAIN-hijack compare. Defaults to a random .invalid name.
    #[arg(long)]
    pub nxdomain_name: Option<String>,

    /// Venue resolver host:port. Required unless --mock is set.
    #[arg(long)]
    pub venue_resolver: Option<String>,

    /// Public resolver host:port. Required unless --mock is set.
    #[arg(long)]
    pub public_resolver: Option<String>,

    /// Comma-separated EDNS UDP sizes. Each size must be in 512..=4096.
    #[arg(long, default_value = "512,1232")]
    pub edns_sizes: String,

    /// Per-attempt read budget in milliseconds. Zero is refused. Values above 30000 are capped.
    #[arg(long, default_value_t = 2000)]
    pub timeout_ms: u64,

    /// Attempts before UDP silence is a black hole. Zero is refused. Values above 5 are capped.
    #[arg(long, default_value_t = 2)]
    pub max_attempts: u32,

    /// Loopback resolvers. Does not contact the supplied resolver arguments.
    #[arg(long, default_value_t = false)]
    pub mock: bool,

    /// faults, clean, or blackhole. Requires --mock.
    #[arg(long)]
    pub mock_scenario: Option<DnsScenario>,

    #[arg(long, default_value_t = false)]
    pub json: bool,
}

pub fn run(args: &DnsAuditArgs) {
    let report = dns_audit::audit(&DnsAuditOpts {
        name: args.name.clone(),
        large_name: args.large_name.clone(),
        nxdomain_name: args.nxdomain_name.clone(),
        venue_resolver: args.venue_resolver.clone(),
        public_resolver: args.public_resolver.clone(),
        edns_sizes: args.edns_sizes.clone(),
        timeout_ms: args.timeout_ms,
        max_attempts: args.max_attempts,
        mock: args.mock,
        mock_scenario: args.mock_scenario,
    });
    if args.json {
        println!("{}", serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".to_string()));
    } else {
        println!("{}", dns_audit::report_text(&report).cyan());
    }
    if report.verdict == Verdict::Refusal {
        std::process::exit(1);
    }
}
