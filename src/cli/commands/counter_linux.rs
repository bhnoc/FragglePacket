//! Linux interface counter telemetry (`counter-linux`).

use colored::*;
use std::path::{Path, PathBuf};
use std::time::Duration;

use fraggle_packet::network_tests::counter_linux::{
    analyze_linux_counter_delta, FaultVerdictKind, LinuxCounterReport, LinuxCounterSnapshot,
};

#[derive(clap::Args, Debug, Clone)]
pub struct CounterLinuxArgs {
    /// Interface to snapshot (e.g. eth0). If omitted, first non-loopback adapter is selected.
    #[arg(long, visible_alias = "iface")]
    pub interface: Option<String>,

    /// Sampling interval in seconds for live mode.
    #[arg(long, default_value_t = 1)]
    pub interval_secs: u64,

    /// Directory containing fixture before/ and after/ subdirectories.
    #[arg(long)]
    pub from_fixture: Option<PathBuf>,

    /// Override shared-interface traffic assumption (treat interface as dedicated).
    #[arg(long)]
    pub assume_isolated: bool,

    /// Output report as JSON.
    #[arg(long)]
    pub json: bool,
}

pub fn run(args: &CounterLinuxArgs) {
    if let Some(ref fix_dir) = args.from_fixture {
        run_fixture_mode(args, fix_dir);
    } else {
        run_live_mode(args);
    }
}

fn run_fixture_mode(args: &CounterLinuxArgs, fixture_dir: &Path) {
    let before_dir = fixture_dir.join("before");
    let after_dir = fixture_dir.join("after");

    let (before_res, after_res) = if before_dir.is_dir() && after_dir.is_dir() {
        (
            LinuxCounterSnapshot::from_fixture_dir(&before_dir),
            LinuxCounterSnapshot::from_fixture_dir(&after_dir),
        )
    } else {
        // Fallback: check if the directory itself has before_ and after_ prefixed files
        (
            load_prefixed_snapshot(fixture_dir, "before"),
            load_prefixed_snapshot(fixture_dir, "after"),
        )
    };

    let before = match before_res {
        Ok(b) => b,
        Err(e) => {
            if args.json {
                let err_obj = serde_json::json!({
                    "status": "error",
                    "reason": format!("failed to load before fixture: {e}")
                });
                println!("{}", serde_json::to_string_pretty(&err_obj).unwrap());
            } else {
                eprintln!("{} failed to load before fixture: {}", "✗".red(), e);
            }
            std::process::exit(1);
        }
    };

    let after = match after_res {
        Ok(a) => a,
        Err(e) => {
            if args.json {
                let err_obj = serde_json::json!({
                    "status": "error",
                    "reason": format!("failed to load after fixture: {e}")
                });
                println!("{}", serde_json::to_string_pretty(&err_obj).unwrap());
            } else {
                eprintln!("{} failed to load after fixture: {}", "✗".red(), e);
            }
            std::process::exit(1);
        }
    };

    let report = analyze_linux_counter_delta(
        &before,
        &after,
        args.interface.as_deref(),
        args.interval_secs.max(1) as f64,
        args.assume_isolated,
    );

    render_report(&report, args.json);
}

fn load_prefixed_snapshot(dir: &Path, prefix: &str) -> Result<LinuxCounterSnapshot, String> {
    let dev_text = std::fs::read_to_string(dir.join(format!("{prefix}_dev")))
        .or_else(|_| std::fs::read_to_string(dir.join(format!("{prefix}_proc_net_dev"))))
        .or_else(|_| std::fs::read_to_string(dir.join(format!("{prefix}_proc_net_dev.txt"))))
        .map_err(|e| format!("missing {prefix} /proc/net/dev in {}: {e}", dir.display()))?;

    let snmp_text = std::fs::read_to_string(dir.join(format!("{prefix}_snmp")))
        .or_else(|_| std::fs::read_to_string(dir.join(format!("{prefix}_proc_net_snmp"))))
        .or_else(|_| std::fs::read_to_string(dir.join(format!("{prefix}_proc_net_snmp.txt"))))
        .map_err(|e| format!("missing {prefix} /proc/net/snmp in {}: {e}", dir.display()))?;

    let netstat_text = std::fs::read_to_string(dir.join(format!("{prefix}_netstat")))
        .or_else(|_| std::fs::read_to_string(dir.join(format!("{prefix}_proc_net_netstat"))))
        .or_else(|_| std::fs::read_to_string(dir.join(format!("{prefix}_proc_net_netstat.txt"))))
        .map_err(|e| format!("missing {prefix} /proc/net/netstat in {}: {e}", dir.display()))?;

    let ethtool_text = std::fs::read_to_string(dir.join(format!("{prefix}_ethtool.txt")))
        .or_else(|_| std::fs::read_to_string(dir.join(format!("{prefix}_ethtool"))))
        .ok();

    LinuxCounterSnapshot::from_raw_texts(
        &dev_text,
        &snmp_text,
        &netstat_text,
        ethtool_text.as_deref(),
    )
}

fn run_live_mode(args: &CounterLinuxArgs) {
    #[cfg(target_os = "linux")]
    {
        let before = match sample_live(args.interface.as_deref()) {
            Ok(s) => s,
            Err(e) => {
                if args.json {
                    let err = serde_json::json!({
                        "status": "error",
                        "reason": format!("failed to sample initial Linux counters: {e}")
                    });
                    println!("{}", serde_json::to_string_pretty(&err).unwrap());
                } else {
                    eprintln!("{} initial sample failed: {}", "✗".red(), e);
                }
                std::process::exit(1);
            }
        };

        std::thread::sleep(Duration::from_secs(args.interval_secs.max(1)));

        let after = match sample_live(args.interface.as_deref()) {
            Ok(s) => s,
            Err(e) => {
                if args.json {
                    let err = serde_json::json!({
                        "status": "error",
                        "reason": format!("failed to sample post-interval Linux counters: {e}")
                    });
                    println!("{}", serde_json::to_string_pretty(&err).unwrap());
                } else {
                    eprintln!("{} post-interval sample failed: {}", "✗".red(), e);
                }
                std::process::exit(1);
            }
        };

        let report = analyze_linux_counter_delta(
            &before,
            &after,
            args.interface.as_deref(),
            args.interval_secs.max(1) as f64,
            args.assume_isolated,
        );

        render_report(&report, args.json);
    }

    #[cfg(not(target_os = "linux"))]
    {
        if args.json {
            let refusal = serde_json::json!({
                "verdict": "NoEvidence",
                "status": "refusal",
                "reason": "live Linux counter sampling is only available on Linux (host is not Linux); supply --from-fixture <dir> to analyze fixture telemetry on this host"
            });
            println!("{}", serde_json::to_string_pretty(&refusal).unwrap());
            return;
        }

        eprintln!(
            "{} live Linux counter sampling requires Linux (/proc/net/dev, snmp, netstat, ethtool); supply --from-fixture <dir> to run on this host",
            "✗".red()
        );
        std::process::exit(1);
    }
}

#[cfg(target_os = "linux")]
fn sample_live(interface: Option<&str>) -> Result<LinuxCounterSnapshot, String> {
    let dev_text = std::fs::read_to_string("/proc/net/dev")
        .map_err(|e| format!("failed to read /proc/net/dev: {e}"))?;
    let snmp_text = std::fs::read_to_string("/proc/net/snmp")
        .map_err(|e| format!("failed to read /proc/net/snmp: {e}"))?;
    let netstat_text = std::fs::read_to_string("/proc/net/netstat")
        .map_err(|e| format!("failed to read /proc/net/netstat: {e}"))?;

    let ethtool_text = if let Some(iface) = interface {
        run_ethtool_s(iface).ok()
    } else {
        None
    };

    LinuxCounterSnapshot::from_raw_texts(
        &dev_text,
        &snmp_text,
        &netstat_text,
        ethtool_text.as_deref(),
    )
}

#[cfg(target_os = "linux")]
fn run_ethtool_s(iface: &str) -> Result<String, String> {
    use std::io::Read;
    use std::process::{Command, Stdio};
    use std::time::Instant;

    let mut child = Command::new("ethtool")
        .args(["-S", iface])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("failed to spawn ethtool: {e}"))?;

    let start = Instant::now();
    let timeout = Duration::from_secs(3);

    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                if !status.success() {
                    return Err(format!("ethtool -S {iface} exited with {status}"));
                }
                let mut out = String::new();
                if let Some(mut stdout) = child.stdout.take() {
                    stdout.read_to_string(&mut out).map_err(|e| e.to_string())?;
                }
                return Ok(out);
            }
            Ok(None) => {
                if start.elapsed() > timeout {
                    let _ = child.kill();
                    return Err(format!("ethtool -S {iface} timed out after 3 seconds"));
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(e) => return Err(format!("error waiting on ethtool: {e}")),
        }
    }
}

fn render_report(report: &LinuxCounterReport, json: bool) {
    if json {
        println!("{}", serde_json::to_string_pretty(report).unwrap());
        return;
    }

    println!("{}", "== Linux Interface Counter Analysis ==".cyan().bold());
    if let Some(ref iface) = report.interface {
        println!("  interface:    {}", iface.bold());
    }
    println!("  interval:     {:.2}s", report.elapsed_secs);

    if let Some(ref base) = report.base_delta {
        println!("  qualification: {:?}", base.qualification);
        if let Some(ref norm) = base.normalized {
            println!(
                "  rates:        rx={:.1} KB/s tx={:.1} KB/s (rx_errs/1k={:.2})",
                norm.rx_bytes_per_sec / 1024.0,
                norm.tx_bytes_per_sec / 1024.0,
                norm.rx_errors_per_1k_packets
            );
        }
    }

    println!();
    println!("  verdicts ({}):", report.verdicts.len());
    for v in &report.verdicts {
        let tag = match v.verdict {
            FaultVerdictKind::ZeroDropsAttested => "PASS".green().bold(),
            FaultVerdictKind::ZeroDropVerdictWithheld => "WITHHELD".yellow().bold(),
            _ => "FAULT".red().bold(),
        };
        println!("    [{}] {:?}", tag, v.verdict);
        println!("      description: {}", v.description);
        for ev in &v.evidence {
            println!(
                "      evidence: {} ({}) before={} after={} delta={}{}",
                ev.counter_name,
                ev.source,
                ev.before,
                ev.after,
                ev.delta,
                if ev.wrapped { " [WRAPPED]" } else { "" }
            );
        }
    }
}
