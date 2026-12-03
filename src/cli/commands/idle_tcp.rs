//! CLI subcommand for `idle-tcp`: idle TCP connection lifetime measurement.

use colored::*;
use std::time::Duration;

use fraggle_packet::network_tests::idle_tcp::{run_idle_ladder, MockReflector};

#[derive(clap::Args, Debug)]
pub struct IdleTcpArgs {
    /// Target host or IP address of the reflector. Required unless --mock-loopback is set.
    #[arg(long)]
    pub target: Option<String>,

    /// Target port for the reflector connection.
    #[arg(long, default_value_t = 7)]
    pub port: u16,

    /// Non-empty operator authorization statement (e.g. "approved by NOC for halftime check").
    /// Required: holding idle connections without an explicit window statement is refused.
    #[arg(long)]
    pub authorize_idle: Option<String>,

    /// Comma-separated list of idle hold times in seconds (ladder).
    #[arg(long, default_value = "5,15,30,60")]
    pub ladder_secs: String,

    /// Number of concurrent sessions to hold per ladder step.
    #[arg(long, default_value_t = 2)]
    pub sessions: u32,

    /// Per-step connect and read timeout in seconds.
    #[arg(long, default_value_t = 5)]
    pub timeout_secs: u64,

    /// Run against an internal loopback mock reflector for offline validation.
    #[arg(long)]
    pub mock_loopback: bool,

    /// Emit output as JSON.
    #[arg(long)]
    pub json: bool,
}

pub fn run(args: &IdleTcpArgs) {
    let auth = args.authorize_idle.as_deref().unwrap_or("").trim();
    if auth.is_empty() {
        let msg = "this mode requires --authorize-idle \"<description of approved window>\"; refusing to hold TCP sessions idle without an explicit authorization statement";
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

    let _mock_guard = if args.mock_loopback {
        Some(MockReflector::start())
    } else {
        None
    };

    let target_str = if let Some(ref mock) = _mock_guard {
        mock.addr.to_string()
    } else if let Some(t) = &args.target {
        let t = t.trim();
        if t.is_empty() {
            let msg = "missing required --target";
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
        if t.contains(':') {
            t.to_string()
        } else {
            format!("{}:{}", t, args.port)
        }
    } else {
        let msg = "missing required --target";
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

    let ladder: Vec<u64> = args
        .ladder_secs
        .split(',')
        .filter_map(|s| s.trim().parse::<u64>().ok())
        .collect();
    let ladder = if ladder.is_empty() { vec![5, 15, 30, 60] } else { ladder };

    let timeout = Duration::from_secs(args.timeout_secs.max(1));
    let report = run_idle_ladder(&target_str, &ladder, args.sessions, timeout, Some(auth));

    if args.json {
        println!("{}", serde_json::to_string_pretty(&report).unwrap());
        return;
    }

    println!("{}", "== Idle TCP Lifetime Audit ==".cyan().bold());
    println!("  Target: {}", report.target);
    println!("  Authorized: {}", auth);
    println!("  Sessions per step: {}", report.sessions_per_step);
    println!("  Verdict: {}", match report.verdict.as_str() {
        "Pass" => report.verdict.green().bold(),
        "IdleSessionDropped" => report.verdict.yellow().bold(),
        _ => report.verdict.red().bold(),
    });
    if let Some(longest) = report.longest_idle_survived_secs {
        println!("  Longest idle survived: {}s", longest);
    } else {
        println!("  Longest idle survived: none");
    }

    for step in &report.steps {
        let status_str = if step.success {
            "survived".green()
        } else {
            "dropped".red()
        };
        println!(
            "    step {:3}s: {}/{} sessions survived [{}]",
            step.idle_secs, step.sessions_survived, step.sessions_attempted, status_str
        );
        if let Some(err) = &step.error_detail {
            println!("      detail: {}", err);
        }
    }
}
