//! CLI command: l2-listener (passive LLDP, CDP, and STP inspection).

use colored::*;
use fraggle_packet::fuzzing::is_root;
use fraggle_packet::redact::RedactionPolicy;
use fraggle_packet::network_tests::l2_frames::{read_pcap_frames, ParsedL2Frame};
use fraggle_packet::network_tests::l2_listener::{analyse, L2ListenerParams, L2ListenerStatus};
use crate::cli::commands::arp_watch::redact_json_value;

#[derive(clap::Args, Debug)]
pub struct L2ListenerArgs {
    /// Read frames from PCAP or pcapng file
    #[arg(long)]
    pub pcap: Option<String>,

    /// Network interface for live capture (requires root)
    #[arg(long)]
    pub iface: Option<String>,

    /// Live capture duration in seconds
    #[arg(long, default_value_t = 10)]
    pub duration_secs: u64,

    /// Minimum observation window in seconds before withholding verdicts
    #[arg(long, default_value_t = fraggle_packet::network_tests::l2_listener::DEFAULT_MIN_OBSERVATION_WINDOW_SECS)]
    pub min_observation_secs: f64,

    /// Show raw MAC addresses without redaction
    #[arg(long)]
    pub show_macs: bool,

    /// Output as JSON
    #[arg(long)]
    pub json: bool,
}

pub fn run(args: &L2ListenerArgs) {
    let policy = if args.show_macs {
        RedactionPolicy::reveal()
    } else {
        RedactionPolicy::default_redacted()
    };

    let params = L2ListenerParams {
        min_observation_secs: args.min_observation_secs,
    };

    let frames = if let Some(pcap_path) = &args.pcap {
        match read_pcap_frames(pcap_path) {
            Ok(raw) => {
                let parsed: Vec<ParsedL2Frame> = raw.into_iter()
                    .filter_map(|r| ParsedL2Frame::parse(&r.bytes, r.timestamp_offset))
                    .collect();
                parsed
            }
            Err(e) => {
                if args.json {
                    let err = serde_json::json!({
                        "status": "error",
                        "reason": format!("failed to read pcap: {e}")
                    });
                    println!("{}", serde_json::to_string_pretty(&err).unwrap());
                } else {
                    eprintln!("{} {}: {}", "✗".red(), pcap_path, e);
                }
                std::process::exit(1);
            }
        }
    } else if let Some(_iface) = &args.iface {
        if !is_root() {
            if args.json {
                let refusal = serde_json::json!({
                    "verdict": "NoEvidence",
                    "status": "refusal",
                    "reason": "live packet capture requires root privileges; run with sudo or pass --pcap <file>"
                });
                println!("{}", serde_json::to_string_pretty(&refusal).unwrap());
                return;
            } else {
                eprintln!("{} live capture requires root privileges; pass --pcap <file> or run with sudo", "✗".red());
                std::process::exit(1);
            }
        }

        #[cfg(target_os = "linux")]
        {
            match run_live_capture(_iface, std::time::Duration::from_secs(args.duration_secs)) {
                Ok(f) => f,
                Err(e) => {
                    if args.json {
                        let refusal = serde_json::json!({
                            "verdict": "NoEvidence",
                            "status": "refusal",
                            "reason": format!("live capture failed on {_iface}: {e}")
                        });
                        println!("{}", serde_json::to_string_pretty(&refusal).unwrap());
                        return;
                    } else {
                        eprintln!("{} live capture failed: {}", "✗".red(), e);
                        std::process::exit(1);
                    }
                }
            }
        }

        #[cfg(not(target_os = "linux"))]
        {
            if args.json {
                let refusal = serde_json::json!({
                    "verdict": "NoEvidence",
                    "status": "refusal",
                    "reason": "live raw-socket capture is only supported on Linux in this environment; pass --pcap <file>"
                });
                println!("{}", serde_json::to_string_pretty(&refusal).unwrap());
                return;
            } else {
                eprintln!("{} live raw-socket capture is only supported on Linux; pass --pcap <file>", "✗".red());
                std::process::exit(1);
            }
        }
    } else {
        if args.json {
            let refusal = serde_json::json!({
                "verdict": "NoEvidence",
                "status": "refusal",
                "reason": "neither --pcap nor --iface was specified"
            });
            println!("{}", serde_json::to_string_pretty(&refusal).unwrap());
            return;
        } else {
            eprintln!("{} must supply --pcap <file> or --iface <name>", "✗".red());
            std::process::exit(1);
        }
    };

    let live_duration = if args.iface.is_some() { Some(args.duration_secs as f64) } else { None };
    let verdict = analyse(&frames, &params, live_duration);

    if args.json {
        let mut json_val = serde_json::to_value(&verdict).unwrap();
        if !args.show_macs {
            redact_json_value(&mut json_val, &policy);
        }
        println!("{}", serde_json::to_string_pretty(&json_val).unwrap());
        return;
    }

    let mut buf = String::new();
    buf.push_str(&format!("== L2 Listener (duration: {:.2}s, LLDP: {}, CDP: {}, STP BPDU: {}) ==\n",
        verdict.capture_duration_secs, verdict.lldp_count, verdict.cdp_count, verdict.stp_bpdu_count));

    let status_str = match verdict.status {
        L2ListenerStatus::Pass => "PASS".green().bold(),
        L2ListenerStatus::AnomalyDetected => "ANOMALY DETECTED".red().bold(),
        L2ListenerStatus::Withheld => "WITHHELD".yellow().bold(),
    };
    buf.push_str(&format!("  Status: {}\n", status_str));
    if let Some(r) = &verdict.withheld_reason {
        buf.push_str(&format!("  Note: {}\n", r.yellow()));
    }
    buf.push_str(&format!("  STP TCN Count: {} ({:.2} TCN/sec)\n", verdict.stp_tcn_count, verdict.tcn_rate_per_sec));

    if !verdict.discovered_switches.is_empty() {
        buf.push_str("  Discovered Switches / Neighbors:\n");
        for sw in &verdict.discovered_switches {
            buf.push_str(&format!("    - [{}] chassis: {:?}, port: {:?}, system: {:?}\n",
                sw.protocol, sw.device_id_or_chassis, sw.port_id, sw.system_name));
        }
    }

    if !verdict.findings.is_empty() {
        buf.push_str("  Findings:\n");
        for f in &verdict.findings {
            buf.push_str(&format!("    - [{}]: {}\n", f.rule.bold(), f.description));
        }
    }

    print!("{}", policy.apply(&buf));
}

#[cfg(target_os = "linux")]
fn run_live_capture(iface: &str, duration: std::time::Duration) -> Result<Vec<ParsedL2Frame>, String> {
    use fraggle_packet::fuzzing::capture::start_capture;
    let handle = start_capture(iface, Box::new(|_| true)).map_err(|e| e.to_string())?;
    let start = std::time::Instant::now();
    let mut frames = Vec::new();
    while start.elapsed() < duration {
        if let Some(f) = handle.recv_timeout(std::time::Duration::from_millis(100)) {
            let offset = start.elapsed();
            if let Some(parsed) = ParsedL2Frame::parse(&f.data, offset) {
                frames.push(parsed);
            }
        }
    }
    handle.stop();
    Ok(frames)
}
