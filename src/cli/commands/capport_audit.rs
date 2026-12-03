//! CLI subcommand for `capport-audit`: RFC 8910 and RFC 8908 Captive Portal Audit.

use colored::*;
use std::fs;
use std::io::Read;
use std::net::TcpStream;
use std::time::Duration;

use fraggle_packet::network_tests::capport_audit::{
    audit_capport_pcap, validate_rfc8908_json, CapportReport,
};

#[derive(clap::Args, Debug)]
pub struct CapportAuditArgs {
    /// PCAP file containing DHCPv4, DHCPv6, or IPv6 Router Advertisement traffic.
    #[arg(long)]
    pub pcap: Option<String>,

    /// Offline JSON file containing RFC 8908 API response.
    #[arg(long)]
    pub api_fixture: Option<String>,

    /// URL of the RFC 8908 Captive Portal JSON API to fetch and validate.
    #[arg(long)]
    pub api_url: Option<String>,

    /// Timeout in seconds for HTTP/HTTPS API query.
    #[arg(long, default_value_t = 5)]
    pub timeout_secs: u64,

    /// Emit output as JSON.
    #[arg(long)]
    pub json: bool,
}

fn fetch_http_url(url_str: &str, timeout: Duration) -> Result<String, String> {
    if url_str.starts_with("http://") {
        let without_proto = &url_str["http://".len()..];
        let (host_port, path) = match without_proto.find('/') {
            Some(idx) => (&without_proto[..idx], &without_proto[idx..]),
            None => (without_proto, "/"),
        };
        let host = if host_port.contains(':') {
            host_port.to_string()
        } else {
            format!("{}:80", host_port)
        };
        let mut stream = TcpStream::connect_timeout(&host.parse().map_err(|e| format!("{e}"))?, timeout)
            .map_err(|e| format!("connect failed: {e}"))?;
        stream.set_read_timeout(Some(timeout)).ok();
        stream.set_write_timeout(Some(timeout)).ok();

        let req = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nAccept: application/captive+json, application/json\r\nConnection: close\r\n\r\n",
            path, host_port
        );
        use std::io::Write;
        stream.write_all(req.as_bytes()).map_err(|e| format!("send error: {e}"))?;

        let mut body = String::new();
        stream.read_to_string(&mut body).map_err(|e| format!("read error: {e}"))?;
        if let Some(pos) = body.find("\r\n\r\n") {
            Ok(body[pos + 4..].to_string())
        } else {
            Ok(body)
        }
    } else {
        Err(format!("unsupported or complex URL scheme for lightweight client (use --api-fixture for offline HTTPS fixtures): {url_str}"))
    }
}

pub fn run(args: &CapportAuditArgs) {
    if args.pcap.is_none() && args.api_fixture.is_none() && args.api_url.is_none() {
        let msg = "missing required input; provide --pcap <file> and/or --api-fixture <file> / --api-url <url>";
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

    let mut api_json_text: Option<String> = None;
    if let Some(fixture_path) = &args.api_fixture {
        match fs::read_to_string(fixture_path) {
            Ok(text) => api_json_text = Some(text),
            Err(e) => {
                if args.json {
                    let refusal = serde_json::json!({
                        "status": "refusal",
                        "verdict": "NoEvidence",
                        "reason": format!("failed to read api fixture {fixture_path}: {e}")
                    });
                    println!("{}", serde_json::to_string_pretty(&refusal).unwrap());
                    return;
                }
                eprintln!("{} failed to read api fixture: {}", "✗".red(), e);
                std::process::exit(1);
            }
        }
    } else if let Some(url_str) = &args.api_url {
        let timeout = Duration::from_secs(args.timeout_secs.max(1));
        match fetch_http_url(url_str, timeout) {
            Ok(text) => api_json_text = Some(text),
            Err(e) => {
                if args.json {
                    let refusal = serde_json::json!({
                        "status": "refusal",
                        "verdict": "NoEvidence",
                        "reason": format!("failed to fetch api url {url_str}: {e}")
                    });
                    println!("{}", serde_json::to_string_pretty(&refusal).unwrap());
                    return;
                }
                eprintln!("{} failed to fetch api url: {}", "✗".red(), e);
                std::process::exit(1);
            }
        }
    }

    if let Some(pcap_path) = &args.pcap {
        match audit_capport_pcap(pcap_path, api_json_text.as_deref()) {
            Ok(report) => render_report(&report, args.json),
            Err(e) => {
                if args.json {
                    let refusal = serde_json::json!({
                        "status": "refusal",
                        "verdict": "NoEvidence",
                        "reason": format!("failed to process pcap: {e}")
                    });
                    println!("{}", serde_json::to_string_pretty(&refusal).unwrap());
                    return;
                }
                eprintln!("{} failed to process pcap: {}", "✗".red(), e);
                std::process::exit(1);
            }
        }
    } else if let Some(json_content) = api_json_text {
        // API validation only
        let api_res = validate_rfc8908_json(&json_content);
        let verdict = if api_res.is_valid { "Pass" } else { "ApiInvalid" };
        let report = CapportReport {
            status: "completed".to_string(),
            verdict: verdict.to_string(),
            packets_inspected: 0,
            dhcpv4_packets: 0,
            dhcpv6_packets: 0,
            ipv6_ra_packets: 0,
            discovered_uris: Vec::new(),
            api_result: Some(api_res),
            findings: vec!["Audited RFC 8908 JSON API fixture".to_string()],
        };
        render_report(&report, args.json);
    }
}

fn render_report(report: &CapportReport, json: bool) {
    if json {
        println!("{}", serde_json::to_string_pretty(report).unwrap());
        return;
    }

    println!("{}", "== Captive Portal (RFC 8910 / RFC 8908) Audit ==".cyan().bold());
    println!("  Verdict: {}", match report.verdict.as_str() {
        "Pass" => report.verdict.green().bold(),
        "MissingSignalling" => report.verdict.yellow().bold(),
        "ApiInvalid" => report.verdict.red().bold(),
        _ => report.verdict.white().bold(),
    });
    println!(
        "  Packets inspected: {} (DHCPv4: {}, DHCPv6: {}, RA: {})",
        report.packets_inspected, report.dhcpv4_packets, report.dhcpv6_packets, report.ipv6_ra_packets
    );
    for u in &report.discovered_uris {
        println!("  Discovered URI ({:?}): {}", u.source, u.uri);
    }
    if let Some(ref api) = report.api_result {
        println!("  RFC 8908 API: {}", if api.is_valid { "Valid".green() } else { "Invalid".red() });
        if let Some(cap) = api.captive {
            println!("    captive: {}", cap);
        }
        if let Some(ref url) = api.user_portal_url {
            println!("    user-portal-url: {}", url);
        }
        for err in &api.errors {
            println!("    error: {}", err.red());
        }
    }
    if !report.findings.is_empty() {
        println!("  Findings:");
        for f in &report.findings {
            println!("    - {}", f);
        }
    }
}
