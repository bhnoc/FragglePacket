//! CLI subcommand for `cgnat-detect`: Carrier-Grade NAT (RFC 6598) and RFC 1918 chain detection.

use colored::*;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::time::Duration;

use fraggle_packet::network_tests::cgnat_detect::{detect_cgnat, MockStunServer};
use fraggle_packet::redact::RedactionPolicy;

#[derive(clap::Args, Debug)]
pub struct CgnatDetectArgs {
    /// Gateway IP address to classify.
    #[arg(long)]
    pub gateway: Option<IpAddr>,

    /// Public/WAN interface IP address to classify.
    #[arg(long)]
    pub wan_ip: Option<IpAddr>,

    /// STUN server host or socket address (e.g. stun.l.google.com:19302).
    #[arg(long)]
    pub stun_server: Option<String>,

    /// Timeout in milliseconds for STUN binding checks.
    #[arg(long, default_value_t = 2000)]
    pub timeout_ms: u64,

    /// Run with an internal mock loopback STUN server for offline validation.
    #[arg(long)]
    pub mock_loopback: bool,

    /// Set the mock scenario: 'clean' or 'cgnat' (default if mock-loopback is passed but scenario omitted).
    #[arg(long)]
    pub mock_scenario: Option<String>,

    /// Retain raw identifiers (disable default redaction of public IPs).
    #[arg(long)]
    pub reveal: bool,

    /// Emit output as JSON.
    #[arg(long)]
    pub json: bool,
}

pub fn run(args: &CgnatDetectArgs) {
    let _mock_guard = if args.mock_loopback {
        let ip = match args.mock_scenario.as_deref() {
            Some("clean") => "198.51.100.10:45678",
            _ => "100.64.10.20:45678",
        };
        let mock_addr = ip.parse::<SocketAddr>().unwrap();
        Some(MockStunServer::start(mock_addr))
    } else {
        None
    };

    let stun_addr = if let Some(ref mock) = _mock_guard {
        Some(mock.addr)
    } else if let Some(ref server_str) = args.stun_server {
        let s = if server_str.contains(':') {
            server_str.to_string()
        } else {
            format!("{}:3478", server_str)
        };
        match s.to_socket_addrs() {
            Ok(mut iter) => iter.next(),
            Err(e) => {
                if args.json {
                    let refusal = serde_json::json!({
                        "status": "refusal",
                        "verdict": "NoEvidence",
                        "reason": format!("failed to resolve STUN server {server_str}: {e}")
                    });
                    println!("{}", serde_json::to_string_pretty(&refusal).unwrap());
                    return;
                }
                eprintln!("{} failed to resolve STUN server: {}", "✗".red(), e);
                std::process::exit(1);
            }
        }
    } else {
        None
    };

    let timeout = Duration::from_millis(args.timeout_ms.max(100));
    let report = detect_cgnat(args.gateway, args.wan_ip, stun_addr, timeout);

    if args.json {
        println!("{}", serde_json::to_string_pretty(&report).unwrap());
        return;
    }

    let policy = RedactionPolicy::from_retain_flag(args.reveal);

    println!("{}", "== CGNAT / RFC 6598 Detection ==".cyan().bold());
    println!("  Verdict: {}", match report.verdict.as_str() {
        "CGNAT likely" => report.verdict.yellow().bold(),
        "not detected" => report.verdict.green().bold(),
        _ => report.verdict.white().bold(),
    });

    if let Some(ref gw) = report.gateway_audit {
        println!("  Gateway ({}): {:?}", policy.apply(&gw.ip), gw.classification);
    }
    if let Some(ref wan) = report.wan_audit {
        println!("  WAN IP ({}): {:?}", policy.apply(&wan.ip), wan.classification);
    }
    if let Some(ref stun) = report.stun_audit {
        println!("  STUN Server: {}", stun.server);
        if stun.query_success {
            if let Some(ref mapped) = stun.mapped_address {
                println!("    Mapped Address: {}", policy.apply(mapped));
            }
            if let Some(preserving) = stun.port_preserving {
                println!("    Port-preserving mapping: {}", preserving);
            }
        } else if let Some(ref err) = stun.error {
            println!("    STUN error: {}", err);
        }
    }

    if !report.reasons.is_empty() {
        println!("  Findings:");
        for r in &report.reasons {
            println!("    - {}", policy.apply(r));
        }
    }
}
