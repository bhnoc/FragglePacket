//! CLI command implementation for `cable-tdr`.
//!
//! Provides Time Domain Reflectometry (TDR) Ethernet cable diagnostics and pair fault
//! detection via ethtool.
//!
//! DISRUPTIVE: cable testing drops the physical link during measurement. Live execution
//! requires `--authorize-disruptive` and root privilege on Linux. Offline fixture mode
//! is supported on all platforms.

use colored::Colorize;
use fraggle_packet::network_tests::cable_tdr::{
    evaluate_cable_tdr, load_fixture_dir, CablePairStatus, CableTdrReport, CableTestVerdict,
};
use std::path::PathBuf;

#[derive(clap::Args, Debug, Clone)]
#[command(
    name = "cable-tdr",
    about = "Time Domain Reflectometry (TDR) Ethernet cable diagnostics and pair fault detection via ethtool. DISRUPTIVE: drops link during test"
)]
pub struct CableTdrArgs {
    /// Network interface to test (e.g. eth0). Required for live testing.
    #[arg(short, long)]
    pub interface: Option<String>,

    /// Explicit operator authorization statement. cable-tdr drops the link during testing and requires this flag for live execution.
    #[arg(long)]
    pub authorize_disruptive: Option<String>,

    /// Offline fixture containing `ethtool --cable-test` output.
    #[arg(long)]
    pub fixture: Option<PathBuf>,

    /// Directory containing fixture files (`cable_test.txt` and optional `ethtool.txt`).
    #[arg(long)]
    pub from_fixture: Option<PathBuf>,

    /// Offline fixture containing `ethtool <iface>` link configuration output for speed/duplex cross-check.
    #[arg(long)]
    pub ethtool_fixture: Option<PathBuf>,

    /// Timeout in seconds for ethtool command execution.
    #[arg(short = 'T', long, default_value_t = 15)]
    pub timeout_secs: u64,

    /// Audit all cable pairs (for profile compatibility).
    #[arg(long)]
    pub all_pairs: bool,

    /// Output report in JSON format.
    #[arg(long)]
    pub json: bool,
}

fn emit_refusal(reason: &str, json: bool) {
    if json {
        let payload = serde_json::json!({
            "status": "refusal",
            "verdict": "NoEvidence",
            "reason": reason,
        });
        println!("{}", serde_json::to_string_pretty(&payload).unwrap());
    } else {
        eprintln!("{} {}", "✗".red(), reason);
        std::process::exit(1);
    }
}

pub fn run(args: &CableTdrArgs) {
    // 1. Check if running in offline fixture mode
    if let Some(ref fix_dir) = args.from_fixture {
        match load_fixture_dir(fix_dir) {
            Ok((cable_text, ethtool_text)) => {
                let report = evaluate_cable_tdr(
                    &cable_text,
                    ethtool_text.as_deref(),
                    args.interface.as_deref(),
                );
                render_report(&report, args.json);
                return;
            }
            Err(e) => {
                emit_refusal(&format!("failed to load fixture directory: {e}"), args.json);
                return;
            }
        }
    }

    if let Some(ref fix_file) = args.fixture {
        match std::fs::read_to_string(fix_file) {
            Ok(cable_text) => {
                let ethtool_text = args
                    .ethtool_fixture
                    .as_ref()
                    .and_then(|p| std::fs::read_to_string(p).ok());
                let report = evaluate_cable_tdr(
                    &cable_text,
                    ethtool_text.as_deref(),
                    args.interface.as_deref(),
                );
                render_report(&report, args.json);
                return;
            }
            Err(e) => {
                emit_refusal(
                    &format!("failed to read fixture file '{}': {e}", fix_file.display()),
                    args.json,
                );
                return;
            }
        }
    }

    // 2. Live execution path: requires authorization, Linux, root privilege, and interface
    let auth = args.authorize_disruptive.as_deref().unwrap_or("").trim();
    if auth.is_empty() {
        emit_refusal(
            "cable-tdr is disruptive (drops the link during the test) and requires --authorize-disruptive \"<description of approved window>\"; refusing to run without authorization",
            args.json,
        );
        return;
    }

    #[cfg(not(target_os = "linux"))]
    {
        emit_refusal(
            "live cable-test sampling is only supported on Linux with root privilege (host is not Linux); supply --fixture <path> or --from-fixture <dir> to analyze fixture telemetry on this host",
            args.json,
        );
    }

    #[cfg(target_os = "linux")]
    {
        if unsafe { libc::geteuid() != 0 } {
            emit_refusal(
                "live cable-test sampling requires root privilege (CAP_NET_ADMIN) to invoke ethtool --cable-test",
                args.json,
            );
            return;
        }

        let iface = match &args.interface {
            Some(i) if !i.trim().is_empty() => i.trim(),
            _ => {
                emit_refusal("missing required --interface <name> for live cable test", args.json);
                return;
            }
        };

        let timeout = std::time::Duration::from_secs(args.timeout_secs.max(1));
        let cable_out = match run_cmd_bounded("ethtool", &["--cable-test", iface], timeout) {
            Ok(out) => out,
            Err(e) => {
                emit_refusal(&format!("failed to execute ethtool --cable-test: {e}"), args.json);
                return;
            }
        };

        let ethtool_link_out = run_cmd_bounded("ethtool", &[iface], std::time::Duration::from_secs(5)).ok();

        let report = evaluate_cable_tdr(&cable_out, ethtool_link_out.as_deref(), Some(iface));
        render_report(&report, args.json);
    }
}

#[cfg(target_os = "linux")]
fn run_cmd_bounded(cmd: &str, cmd_args: &[&str], timeout: std::time::Duration) -> Result<String, String> {
    use std::io::Read;
    use std::process::{Command, Stdio};
    use std::time::Instant;

    let mut child = Command::new(cmd)
        .args(cmd_args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to spawn {cmd}: {e}"))?;

    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_status)) => {
                let mut out = String::new();
                if let Some(mut stdout) = child.stdout.take() {
                    let _ = stdout.read_to_string(&mut out);
                }
                if let Some(mut stderr) = child.stderr.take() {
                    let mut err_out = String::new();
                    let _ = stderr.read_to_string(&mut err_out);
                    if !err_out.is_empty() {
                        if !out.is_empty() {
                            out.push('\n');
                        }
                        out.push_str(&err_out);
                    }
                }
                return Ok(out);
            }
            Ok(None) => {
                if start.elapsed() > timeout {
                    let _ = child.kill();
                    return Err(format!("{cmd} timed out after {} seconds", timeout.as_secs()));
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            Err(e) => return Err(format!("error waiting on {cmd}: {e}")),
        }
    }
}

fn render_report(report: &CableTdrReport, json: bool) {
    if json {
        println!("{}", serde_json::to_string_pretty(report).unwrap());
        return;
    }

    println!("{}", "== Cable TDR Diagnostic Report ==".cyan().bold());
    if let Some(ref iface) = report.interface {
        println!("  Interface: {}", iface);
    }
    match report.verdict {
        CableTestVerdict::Pass => println!("  Verdict: {}", "PASS".green().bold()),
        CableTestVerdict::Fail => println!("  Verdict: {}", "FAIL".red().bold()),
        CableTestVerdict::NoEvidence => println!("  Verdict: {}", "NO EVIDENCE".yellow().bold()),
    }
    if let Some(ref reason) = report.reason {
        println!("  Reason: {}", reason);
    }
    if !report.pairs.is_empty() {
        println!("\n  Pair Reflectometry Status:");
        for p in &report.pairs {
            let status_colored = match p.status {
                CablePairStatus::Ok => p.status.as_str().green(),
                CablePairStatus::Open | CablePairStatus::Short | CablePairStatus::ImpedanceMismatch => {
                    p.status.as_str().red()
                }
                _ => p.status.as_str().yellow(),
            };
            let dist_str = match (p.fault_distance_m, p.fault_distance_cm) {
                (Some(m), Some(cm)) => format!(" (fault distance: {:.2}m / {}cm)", m, cm),
                (Some(m), None) => format!(" (fault distance: {:.2}m)", m),
                (None, Some(cm)) => format!(" (fault distance: {}cm)", cm),
                (None, None) => String::new(),
            };
            println!("    {}: {}{}", p.pair, status_colored, dist_str);
        }
    }
    if let Some(ref link) = report.link_info {
        println!("\n  Link Negotiation State:");
        if let Some(s) = link.speed_mbps {
            println!("    Negotiated Speed: {} Mbps", s);
        }
        if let Some(m) = link.max_advertised_speed_mbps {
            println!("    Max Advertised Speed: {} Mbps", m);
        }
        if let Some(ref d) = link.duplex {
            println!("    Duplex: {}", d);
        }
    }
    if !report.findings.is_empty() {
        println!("\n  Findings:");
        for f in &report.findings {
            let sev = match f.severity.as_str() {
                "Critical" => f.severity.red().bold(),
                "Warning" => f.severity.yellow().bold(),
                _ => f.severity.normal(),
            };
            println!("    [{}] {}: {}", sev, f.rule, f.description);
        }
    }
}
