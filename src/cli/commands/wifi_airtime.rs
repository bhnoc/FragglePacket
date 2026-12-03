//! Wi-Fi airtime and scan analysis (`wifi-airtime`).

use colored::*;
use std::path::{Path, PathBuf};

use fraggle_packet::network_tests::wifi_airtime::{run_airtime_analysis, AirtimeReport};

#[derive(clap::Args, Debug, Clone)]
pub struct WifiAirtimeArgs {
    /// Text file containing `iw dev X scan` output.
    #[arg(long, visible_alias = "input")]
    pub scan_file: Option<PathBuf>,

    /// Directory containing scan_dump.txt or scan.txt.
    #[arg(long)]
    pub from_fixture: Option<PathBuf>,

    /// Show raw MAC and SSID identifiers instead of salted labels.
    #[arg(long)]
    pub show_ids: bool,

    /// Output report as JSON.
    #[arg(long)]
    pub json: bool,
}

pub fn run(args: &WifiAirtimeArgs) {
    let salt = fraggle_packet::load_guard::ap_identity::load_or_create_salt()
        .unwrap_or_else(|_| "transient-wifi-airtime-salt".to_string());

    let scan_text = if let Some(ref path) = args.scan_file {
        match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) => {
                render_refusal(&format!("failed to read scan file {}: {e}", path.display()), args.json);
                return;
            }
        }
    } else if let Some(ref dir) = args.from_fixture {
        match find_scan_file(dir) {
            Some(t) => t,
            None => {
                render_refusal(&format!("no scan_dump.txt or scan.txt found in {}", dir.display()), args.json);
                return;
            }
        }
    } else {
        render_refusal("missing scan input; supply --scan-file <path> or --from-fixture <dir>", args.json);
        return;
    };

    let report = run_airtime_analysis(&scan_text, args.show_ids, &salt);
    render_report(&report, args.json);
}

fn find_scan_file(dir: &Path) -> Option<String> {
    let candidates = ["scan_dump.txt", "scan.txt"];
    for name in &candidates {
        let p = dir.join(name);
        if p.exists() {
            if let Ok(content) = std::fs::read_to_string(&p) {
                return Some(content);
            }
        }
    }
    None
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

fn render_report(report: &AirtimeReport, json: bool) {
    if json {
        println!("{}", serde_json::to_string_pretty(report).unwrap());
        return;
    }

    println!("\n{}", "=== Wi-Fi Airtime & Scan Spectrum Analysis ===".bold());
    println!("Verdict: {:?}", report.verdict);
    println!("Total BSSes analyzed: {}", report.total_bss_count);

    println!("\n{}", "--- Beacon Tax by Channel ---".cyan());
    if report.beacon_tax_by_channel.is_empty() {
        println!("  No channel groups identified");
    } else {
        for bt in &report.beacon_tax_by_channel {
            let ch_disp = bt.channel.map(|c| c.to_string()).unwrap_or_else(|| "?".into());
            let band_disp = bt.band.as_deref().unwrap_or("?");
            let tax_disp = bt.beacon_tax_pct.map(|t| format!("{:.1}%", t)).unwrap_or_else(|| "withheld".into());
            let rate_disp = bt.min_basic_rate_mbps.map(|r| format!("{:.1} Mbps", r)).unwrap_or_else(|| "none".into());
            println!("  Channel {} ({}) - SSIDs: {} | Basic rate: {} | Airtime tax: {}",
                ch_disp, band_disp, bt.ssid_count, rate_disp, tax_disp
            );
        }
    }

    println!("\n{}", "--- Co-Channel & Contention Map ---".cyan());
    for cc in &report.co_channel_map {
        println!("  Channel {} ({} MHz, {} MHz width): {} co-channel, {} overlapping",
            cc.channel, cc.freq_mhz, cc.width_mhz, cc.co_channel_count, cc.overlapping_count
        );
        if let Some(ref warn) = cc.wide_channel_warning {
            println!("    ! {}", warn.yellow());
        }
    }

    println!("\n{}", "--- 6 GHz RNR & Discovery ---".cyan());
    for note in &report.rnr_audit.notes {
        println!("  {}", note);
    }

    println!("\n{}", "--- DFS & Channel Switch (CSA) ---".cyan());
    for note in &report.dfs_csa_audit.notes {
        println!("  {}", note);
    }

    if !report.findings.is_empty() {
        println!("\n{}", "Findings:".yellow().bold());
        for f in &report.findings {
            println!("  ! {}", f);
        }
    }

    if !report.withheld_reasons.is_empty() {
        println!("\n{}", "Withheld Metrics:".dimmed());
        for w in &report.withheld_reasons {
            println!("  - {}", w);
        }
    }
}
