//! Linux nl80211 / iw telemetry inspection (`wifi-nl80211`).

use colored::*;
use std::path::{Path, PathBuf};

use fraggle_packet::network_tests::wifi_nl80211::{
    evaluate_nl80211_report, parse_scan_dump, parse_station_dump, parse_survey_dump,
    FixtureDataSource, Nl80211DataSource, Nl80211Report,
};
#[cfg(target_os = "linux")]
use fraggle_packet::network_tests::wifi_nl80211::LiveLinuxDataSource;

#[derive(clap::Args, Debug, Clone)]
pub struct WifiNl80211Args {
    /// Wireless interface to query on Linux (e.g. wlan0).
    #[arg(long, default_value = "wlan0")]
    pub interface: String,

    /// Text file containing `iw dev X station dump` output.
    #[arg(long)]
    pub station_dump: Option<PathBuf>,

    /// Text file containing `iw dev X survey dump` output.
    #[arg(long)]
    pub survey_dump: Option<PathBuf>,

    /// Text file containing `iw dev X scan` output.
    #[arg(long)]
    pub scan_dump: Option<PathBuf>,

    /// Directory containing station_dump.txt, survey_dump.txt, and/or scan_dump.txt fixtures.
    #[arg(long)]
    pub from_fixture: Option<PathBuf>,

    /// Show raw MAC and SSID identifiers instead of salted labels.
    #[arg(long)]
    pub show_ids: bool,

    /// Output report as JSON.
    #[arg(long)]
    pub json: bool,
}

pub fn run(args: &WifiNl80211Args) {
    let salt = fraggle_packet::load_guard::ap_identity::load_or_create_salt()
        .unwrap_or_else(|_| "transient-wifi-nl80211-salt".to_string());

    if let Some(ref fix_dir) = args.from_fixture {
        run_fixture_dir(args, fix_dir, &salt);
        return;
    }

    if args.station_dump.is_some() || args.survey_dump.is_some() || args.scan_dump.is_some() {
        run_explicit_dumps(args, &salt);
        return;
    }

    // Live mode
    #[cfg(target_os = "linux")]
    {
        run_live_linux(args, &salt);
    }

    #[cfg(not(target_os = "linux"))]
    {
        if args.json {
            let refusal = serde_json::json!({
                "status": "refusal",
                "verdict": "NoEvidence",
                "reason": "live Linux nl80211/iw collection is only supported on Linux (host is not Linux); supply --station-dump, --survey-dump, or --from-fixture <dir> to analyze fixture telemetry on this host"
            });
            println!("{}", serde_json::to_string_pretty(&refusal).unwrap());
            return;
        }

        eprintln!(
            "{} live Linux nl80211 collection requires Linux (`iw`); supply --from-fixture <dir> or --station-dump/--survey-dump to run on this host",
            "✗".red()
        );
        std::process::exit(1);
    }
}

fn run_fixture_dir(args: &WifiNl80211Args, dir: &Path, salt: &str) {
    let st_path = dir.join("station_dump.txt").exists().then(|| dir.join("station_dump.txt"))
        .or_else(|| dir.join("station.txt").exists().then(|| dir.join("station.txt")));
    let sv_path = dir.join("survey_dump.txt").exists().then(|| dir.join("survey_dump.txt"))
        .or_else(|| dir.join("survey.txt").exists().then(|| dir.join("survey.txt")));
    let sc_path = dir.join("scan_dump.txt").exists().then(|| dir.join("scan_dump.txt"))
        .or_else(|| dir.join("scan.txt").exists().then(|| dir.join("scan.txt")));

    let st_text = st_path.and_then(|p| std::fs::read_to_string(p).ok());
    let sv_text = sv_path.and_then(|p| std::fs::read_to_string(p).ok());
    let sc_text = sc_path.and_then(|p| std::fs::read_to_string(p).ok());

    let ds = FixtureDataSource {
        station_text: st_text,
        survey_text: sv_text,
        scan_text: sc_text,
    };

    process_data_source(&ds, &args.interface, args.show_ids, salt, args.json);
}

fn run_explicit_dumps(args: &WifiNl80211Args, salt: &str) {
    let st_text = args.station_dump.as_ref().and_then(|p| std::fs::read_to_string(p).ok());
    let sv_text = args.survey_dump.as_ref().and_then(|p| std::fs::read_to_string(p).ok());
    let sc_text = args.scan_dump.as_ref().and_then(|p| std::fs::read_to_string(p).ok());

    let ds = FixtureDataSource {
        station_text: st_text,
        survey_text: sv_text,
        scan_text: sc_text,
    };

    process_data_source(&ds, &args.interface, args.show_ids, salt, args.json);
}

#[cfg(target_os = "linux")]
fn run_live_linux(args: &WifiNl80211Args, salt: &str) {
    let ds = LiveLinuxDataSource;
    process_data_source(&ds, &args.interface, args.show_ids, salt, args.json);
}

fn process_data_source<D: Nl80211DataSource>(
    ds: &D,
    iface: &str,
    show_ids: bool,
    salt: &str,
    json: bool,
) {
    let st_text = ds.station_dump(iface).unwrap_or_default();
    let sv_text = ds.survey_dump(iface).unwrap_or_default();
    let sc_text = ds.scan_dump(iface).unwrap_or_default();

    let stations = if !st_text.is_empty() {
        parse_station_dump(&st_text, show_ids, salt)
    } else {
        Vec::new()
    };

    let surveys = if !sv_text.is_empty() {
        parse_survey_dump(&sv_text)
    } else {
        Vec::new()
    };

    let scan_records = if !sc_text.is_empty() {
        parse_scan_dump(&sc_text, show_ids, salt)
    } else {
        Vec::new()
    };

    let report = evaluate_nl80211_report(Some(iface.to_string()), stations, surveys, scan_records);
    render_report(&report, json);
}

fn render_report(report: &Nl80211Report, json: bool) {
    if json {
        println!("{}", serde_json::to_string_pretty(report).unwrap());
        return;
    }

    println!("\n{}", "=== Wi-Fi nl80211 Station / Survey / Scan Report ===".bold());
    if let Some(ref iface) = report.interface {
        println!("Interface: {}", iface);
    }
    println!("Verdict: {:?}", report.verdict);

    println!("\n{}", "--- Station Telemetry ---".cyan());
    if report.stations.is_empty() {
        println!("  No station records available");
    } else {
        for st in &report.stations {
            println!("  Station: {}", st.station_mac.bold());
            println!("    Signal: {} dBm (avg: {} dBm)",
                st.signal_dbm.map(|v| v.to_string()).unwrap_or_else(|| "withheld".into()),
                st.signal_avg_dbm.map(|v| v.to_string()).unwrap_or_else(|| "withheld".into())
            );
            println!("    TX retries: {} | TX failed: {}",
                st.tx_retries.map(|v| v.to_string()).unwrap_or_else(|| "withheld".into()),
                st.tx_failed.map(|v| v.to_string()).unwrap_or_else(|| "withheld".into())
            );
            println!("    TX bitrate: {} | RX bitrate: {}",
                st.tx_bitrate_desc.as_deref().unwrap_or("withheld"),
                st.rx_bitrate_desc.as_deref().unwrap_or("withheld")
            );
        }
    }

    println!("\n{}", "--- Survey Telemetry ---".cyan());
    if report.surveys.is_empty() {
        println!("  No survey records available");
    } else {
        for sv in &report.surveys {
            let in_use_mark = if sv.in_use { " [in use]".green().bold().to_string() } else { "".to_string() };
            println!("  Frequency: {} MHz{}", sv.frequency_mhz.unwrap_or(0), in_use_mark);
            if let Some(ratio) = sv.channel_busy_ratio {
                println!("    Occupancy: {:.1}% (busy: {} ms, active: {} ms)",
                    ratio * 100.0,
                    sv.channel_busy_time_ms.unwrap_or(0),
                    sv.channel_active_time_ms.unwrap_or(0)
                );
            } else {
                println!("    Occupancy: withheld (active time absent/zero)");
            }
        }
    }

    if !report.scan_records.is_empty() {
        println!("\n{}", "--- Scan BSS Records ---".cyan());
        for bss in &report.scan_records {
            let ssid_disp = bss.ssid.as_deref().unwrap_or("<hidden>");
            println!("  BSS {} ({}) on ch {} ({}) - Signal: {} dBm",
                bss.bssid,
                ssid_disp,
                bss.channel.unwrap_or(0),
                bss.band.as_deref().unwrap_or("?"),
                bss.signal_dbm.map(|v| format!("{:.0}", v)).unwrap_or_else(|| "?".into())
            );
            if let Some(ref load) = bss.bss_load {
                println!("    BSS Load: stations={}, util={:.1}%, capacity={}",
                    load.station_count.map(|v| v.to_string()).unwrap_or_else(|| "?".into()),
                    load.channel_utilization_pct.unwrap_or(0.0),
                    load.available_admission_capacity.map(|v| v.to_string()).unwrap_or_else(|| "?".into())
                );
            }
        }
    }

    if !report.findings.is_empty() {
        println!("\n{}", "Findings:".yellow().bold());
        for f in &report.findings {
            println!("  ! {}", f);
        }
    }

    if !report.withheld_reasons.is_empty() {
        println!("\n{}", "Withheld / Limitations:".dimmed());
        for r in &report.withheld_reasons {
            println!("  - {}", r);
        }
    }
}
