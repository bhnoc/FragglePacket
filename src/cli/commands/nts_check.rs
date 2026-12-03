//! NTS-KE then NTP extension check (`nts-check`). Does not change the system clock.

use colored::*;

use fraggle_packet::network_tests::nts_check::{self, NtsOpts, NtsScenario};
use fraggle_packet::network_tests::probe_bounds::Verdict;

#[derive(clap::Args, Debug)]
pub struct NtsCheckArgs {
    /// Operator-supplied host. Required unless --mock is set.
    #[arg(long)]
    pub target: Option<String>,

    /// NTS-KE TCP port.
    #[arg(long, default_value_t = 4460)]
    pub ke_port: u16,

    /// Per-attempt budget in milliseconds. Zero is refused. Values above 30000 are capped.
    #[arg(long, default_value_t = 2000)]
    pub timeout_ms: u64,

    /// KE attempts. Zero is refused. Values above 5 are capped.
    #[arg(long, default_value_t = 1)]
    pub max_attempts: u32,

    /// Loopback NTS-KE and NTP. Does not contact --target.
    #[arg(long, default_value_t = false)]
    pub mock: bool,

    /// ok or ke-down. Requires --mock.
    #[arg(long)]
    pub mock_scenario: Option<NtsScenario>,

    #[arg(long, default_value_t = false)]
    pub json: bool,
}

pub fn run(args: &NtsCheckArgs) {
    let report = nts_check::audit(&NtsOpts {
        target: args.target.clone(),
        ke_port: args.ke_port,
        timeout_ms: args.timeout_ms,
        max_attempts: args.max_attempts,
        mock: args.mock,
        mock_scenario: args.mock_scenario,
    });
    if args.json {
        println!("{}", serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".to_string()));
    } else {
        println!("{}", nts_check::report_text(&report).cyan());
    }
    if report.verdict == Verdict::Refusal {
        std::process::exit(1);
    }
}
