//! Passive 802.11 monitor-mode frame analysis (`wifi-passive`).

use colored::*;
use std::collections::HashSet;
use std::path::{Path, PathBuf};

use fraggle_packet::network_tests::wifi_passive::{
    analyze_pcap_file, format_mac, parse_mac_str, PassiveAnalysisReport, RuleStatus,
};

#[derive(clap::Args, Debug, Clone)]
pub struct WifiPassiveArgs {
    /// Monitor mode pcap capture file with radiotap headers.
    #[arg(long)]
    pub pcap: Option<PathBuf>,

    /// Live monitor interface (Linux-only, root-only).
    #[arg(long)]
    pub interface: Option<String>,

    /// Comma-separated list or file containing expected legitimate BSSIDs for evil-twin detection.
    #[arg(long)]
    pub expected_bssids: Option<String>,

    /// Capture or analysis duration limit in seconds.
    #[arg(long)]
    pub duration_secs: Option<u64>,

    /// Show raw MAC and SSID identifiers instead of salted labels.
    #[arg(long)]
    pub show_ids: bool,

    /// Output report as JSON.
    #[arg(long)]
    pub json: bool,
}

pub fn run(args: &WifiPassiveArgs) {
    let salt = fraggle_packet::load_guard::ap_identity::load_or_create_salt()
        .unwrap_or_else(|_| "transient-wifi-passive-salt".to_string());

    let expected_bssid_set = parse_expected_bssids(args.expected_bssids.as_deref());

    if let Some(ref pcap_path) = args.pcap {
        match analyze_pcap_file(pcap_path, expected_bssid_set.as_ref(), args.show_ids, &salt) {
            Ok(report) => render_report(&report, args.json),
            Err(e) => render_refusal(&format!("failed to analyze pcap {}: {e}", pcap_path.display()), args.json),
        }
        return;
    }

    // Live capture mode
    if !fraggle_packet::fuzzing::is_root() {
        render_refusal(
            "live monitor capture is Linux-only and requires root privileges; supply --pcap <file> for offline capture analysis on this host",
            args.json,
        );
        return;
    }

    #[cfg(target_os = "linux")]
    {
        run_live_linux(args, expected_bssid_set.as_ref(), &salt);
    }

    #[cfg(not(target_os = "linux"))]
    {
        render_refusal(
            "live monitor capture is Linux-only and requires root privileges; supply --pcap <file> for offline capture analysis on this host",
            args.json,
        );
    }
}

fn parse_expected_bssids(val: Option<&str>) -> Option<HashSet<String>> {
    let s = val?;
    let mut set = HashSet::new();

    // Check if it's a file path
    let p = Path::new(s);
    if p.exists() {
        if let Ok(content) = std::fs::read_to_string(p) {
            for line in content.lines() {
                let trimmed = line.trim();
                if let Some(mac) = parse_mac_str(trimmed) {
                    set.insert(format_mac(&mac));
                }
            }
            if !set.is_empty() {
                return Some(set);
            }
        }
    }

    // Split by comma or whitespace
    for item in s.split(|c| c == ',' || c == ' ') {
        let trimmed = item.trim();
        if !trimmed.is_empty() {
            if let Some(mac) = parse_mac_str(trimmed) {
                set.insert(format_mac(&mac));
            } else {
                set.insert(trimmed.to_lowercase());
            }
        }
    }

    if set.is_empty() {
        None
    } else {
        Some(set)
    }
}

#[cfg(target_os = "linux")]
fn run_live_linux(
    args: &WifiPassiveArgs,
    expected_bssids: Option<&HashSet<String>>,
    salt: &str,
) {
    use fraggle_packet::network_tests::wifi_passive::{
        evaluate_passive_packets, parse_80211_frame, parse_radiotap, AnalyzedPacket, RadiotapInfo,
    };
    use std::time::Instant;

    let iface = args.interface.as_deref().unwrap_or("mon0");
    let dur = std::time::Duration::from_secs(args.duration_secs.unwrap_or(30));

    // Passive listener using raw socket. Never transmits!
    let filter: fraggle_packet::fuzzing::capture::FilterFn = Box::new(|_| true);
    let handle = match fraggle_packet::fuzzing::capture::start_capture(iface, filter) {
        Ok(h) => h,
        Err(e) => {
            render_refusal(&format!("failed to open monitor interface {iface}: {e}"), args.json);
            return;
        }
    };

    let mut packets = Vec::new();
    let start = Instant::now();

    while start.elapsed() < dur {
        if let Some(frame) = handle.recv_timeout(std::time::Duration::from_millis(100)) {
            let ts = start.elapsed().as_secs_f64();
            let data = &frame.data;
            if let Ok((radiotap, mac_bytes)) = parse_radiotap(data) {
                let f = parse_80211_frame(mac_bytes).ok();
                packets.push(AnalyzedPacket {
                    timestamp_sec: ts,
                    radiotap,
                    frame: f,
                });
            } else if let Ok(f) = parse_80211_frame(data) {
                packets.push(AnalyzedPacket {
                    timestamp_sec: ts,
                    radiotap: RadiotapInfo::default(),
                    frame: Some(f),
                });
            }
        }
    }

    let report = evaluate_passive_packets(&packets, expected_bssids, args.show_ids, salt);
    render_report(&report, args.json);
}

fn render_refusal(reason: &str, json: bool) {
    if json {
        let refusal = serde_json::json!({
            "status": "refusal",
            "verdict": "NoEvidence",
            "reason": reason
        });
        println!("{}", serde_json::to_string_pretty(&refusal).unwrap());
        return;
    }

    eprintln!("{} {}", "✗".red(), reason);
    std::process::exit(1);
}

fn render_report(report: &PassiveAnalysisReport, json: bool) {
    if json {
        println!("{}", serde_json::to_string_pretty(report).unwrap());
        return;
    }

    println!("\n{}", "=== Wi-Fi Passive 802.11 Monitor Analysis ===".bold());
    println!("Verdict: {:?}", report.verdict);
    println!("Capture duration: {:.1} seconds | Packets: {}", report.duration_secs, report.total_packets);
    println!("Valid 802.11 frames: {}", report.valid_80211_frames);

    println!("\n{}", "--- Rule Evaluation ---".cyan());
    print_rule_status("Deauth / Disassoc Rate", &report.deauth_rule_status);
    print_rule_status("Evil Twin SSID / BSSID", &report.evil_twin_rule_status);
    print_rule_status("Data Frame Retry Ratio", &report.retry_rule_status);
    print_rule_status("Radiotap FCS Verification", &report.fcs_rule_status);

    println!("\n{}", "--- Frame Metrics ---".cyan());
    println!("  Data frames: {} | Retries: {} (ratio: {})",
        report.data_frames,
        report.retry_data_frames,
        report.retry_ratio.map(|r| format!("{:.1}%", r * 100.0)).unwrap_or_else(|| "withheld".into())
    );
    println!("  Deauth/Disassoc frames: {} (rate: {})",
        report.deauth_disassoc_frames,
        report.deauth_disassoc_rate_per_sec.map(|r| format!("{:.1}/s", r)).unwrap_or_else(|| "withheld".into())
    );
    println!("  FCS frames checked: {} | Failed: {}", report.fcs_checked_frames, report.fcs_failed_frames);

    if !report.findings.is_empty() {
        println!("\n{}", "Findings:".yellow().bold());
        for f in &report.findings {
            println!("  ! {}", f);
        }
    }

    if !report.withheld_reasons.is_empty() {
        println!("\n{}", "Withheld / Limitations:".dimmed());
        for w in &report.withheld_reasons {
            println!("  - {}", w);
        }
    }
}

fn print_rule_status(name: &str, status: &RuleStatus) {
    match status {
        RuleStatus::Pass => println!("  {}: {}", name, "PASS".green().bold()),
        RuleStatus::Finding(f) => println!("  {}: {} ({})", name, "FAIL/FINDING".red().bold(), f),
        RuleStatus::Withheld(w) => println!("  {}: {} ({})", name, "WITHHELD".yellow(), w),
    }
}
