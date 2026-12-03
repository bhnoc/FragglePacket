//! CLI subcommand for `bacnet-audit`: BACnet/IP building automation audit and Who-Is discovery.

use colored::*;
use std::time::Duration;

use fraggle_packet::network_tests::bacnet_audit::{
    parse_bacnet_pcap, run_live_who_is, BacnetReport,
};

#[derive(clap::Args, Debug)]
pub struct BacnetAuditArgs {
    /// Offline PCAP capture to parse for BACnet/IP I-Am responses.
    #[arg(long)]
    pub pcap: Option<String>,

    /// Explicit operator authorization to transmit UDP 47808 broadcast.
    /// Required for active Who-Is discovery. Refuses by default without it.
    #[arg(long)]
    pub authorize_broadcast: Option<String>,

    /// Directed or subnet broadcast address for BACnet/IP discovery.
    #[arg(long, default_value = "255.255.255.255")]
    pub broadcast_addr: String,

    /// Response listening timeout in seconds for live discovery.
    #[arg(long, default_value_t = 3)]
    pub timeout_secs: u64,

    /// Emit output as JSON.
    #[arg(long)]
    pub json: bool,
}

pub fn run(args: &BacnetAuditArgs) {
    if let Some(pcap_path) = &args.pcap {
        match parse_bacnet_pcap(pcap_path) {
            Ok(report) => render_report(&report, args.json),
            Err(e) => {
                if args.json {
                    let refusal = serde_json::json!({
                        "status": "refusal",
                        "verdict": "NoEvidence",
                        "reason": format!("cannot parse pcap {pcap_path}: {e}")
                    });
                    println!("{}", serde_json::to_string_pretty(&refusal).unwrap());
                    return;
                }
                eprintln!("{} cannot parse pcap: {}", "✗".red(), e);
                std::process::exit(1);
            }
        }
        return;
    }

    // Live mode requires explicit authorization
    let auth = args.authorize_broadcast.as_deref().unwrap_or("").trim();
    if auth.is_empty() {
        let msg = "this mode requires --authorize-broadcast \"<description of approved window>\"; refusing to transmit BACnet/IP broadcast on UDP 47808 without authorization";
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

    let timeout = Duration::from_secs(args.timeout_secs.max(1));
    let report = run_live_who_is(&args.broadcast_addr, timeout, Some(auth));
    render_report(&report, args.json);
}

fn render_report(report: &BacnetReport, json: bool) {
    if json {
        println!("{}", serde_json::to_string_pretty(report).unwrap());
        return;
    }

    println!("{}", "== BACnet/IP Discovery Audit ==".cyan().bold());
    println!("  Verdict: {}", match report.verdict.as_str() {
        "DevicesDiscovered" => report.verdict.yellow().bold(),
        "NoDevicesFound" => report.verdict.green().bold(),
        "Pass" => report.verdict.green().bold(),
        _ => report.verdict.white().bold(),
    });
    println!("  Discovered devices: {}", report.devices.len());
    for d in &report.devices {
        println!(
            "  - Device Instance: {}, Vendor: {}, Max APDU: {}, IP: {:?}",
            d.device_instance, d.vendor_id, d.max_apdu_length, d.source_ip
        );
    }
    if !report.findings.is_empty() {
        println!("  Findings:");
        for f in &report.findings {
            println!("    - {}", f);
        }
    }
}
