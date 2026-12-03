//! CLI command: ipv6-fhs (passive IPv6 First-Hop Security monitoring).

use colored::*;
use std::net::Ipv6Addr;
use fraggle_packet::fuzzing::is_root;
use fraggle_packet::redact::RedactionPolicy;
use fraggle_packet::network_tests::l2_frames::{read_pcap_frames, ParsedL2Frame};
use fraggle_packet::network_tests::ipv6_fhs::{analyse, Ipv6FhsParams, Ipv6FhsStatus};
use crate::cli::commands::arp_watch::redact_json_value;

#[derive(clap::Args, Debug)]
pub struct Ipv6FhsArgs {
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
    #[arg(long, default_value_t = fraggle_packet::network_tests::ipv6_fhs::MIN_RA_OBSERVATION_WINDOW_SECS)]
    pub min_observation_secs: f64,

    /// Expected authorized IPv6 default router address
    #[arg(long)]
    pub expected_router: Option<String>,

    /// Authorized DNS server address (can be specified multiple times)
    #[arg(long)]
    pub authorized_dns: Vec<String>,

    /// Show raw MAC and IP addresses without redaction
    #[arg(long)]
    pub show_macs: bool,

    /// Output as JSON
    #[arg(long)]
    pub json: bool,
}

pub fn run(args: &Ipv6FhsArgs) {
    let policy = if args.show_macs {
        RedactionPolicy::reveal()
    } else {
        RedactionPolicy::default_redacted()
    };

    let expected_router = args.expected_router.as_deref().and_then(|s| s.parse::<Ipv6Addr>().ok());

    let params = Ipv6FhsParams {
        min_observation_secs: args.min_observation_secs,
        expected_router,
        authorized_dns: args.authorized_dns.clone(),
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
    buf.push_str(&format!("== IPv6 First-Hop Security (duration: {:.2}s, RAs: {}) ==\n",
        verdict.capture_duration_secs, verdict.ra_count));

    let status_str = match verdict.status {
        Ipv6FhsStatus::Pass => "PASS".green().bold(),
        Ipv6FhsStatus::AnomalyDetected => "ANOMALY DETECTED".red().bold(),
        Ipv6FhsStatus::Withheld => "WITHHELD".yellow().bold(),
    };
    buf.push_str(&format!("  Status: {}\n", status_str));
    if let Some(r) = &verdict.withheld_reason {
        buf.push_str(&format!("  Note: {}\n", r.yellow()));
    }

    if !verdict.advertised_routers.is_empty() {
        buf.push_str("  Advertised Routers:\n");
        for r in &verdict.advertised_routers {
            buf.push_str(&format!("    - Router: {}, lifetime: {}s, RDNSS: {:?}, Prefixes: {:?}\n",
                r.address, r.router_lifetime_secs, r.rdnss_servers, r.prefixes));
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
