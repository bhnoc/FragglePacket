//! Linux nl80211 / iw telemetry parser and analysis.
//!
//! Provides station statistics (retries, failed frames, signal, bitrates),
//! survey channel occupancy (channel active/busy time ratios), and scan results
//! (BSS Load, 6 GHz RNR, CSA).
//!
//! On Linux, live telemetry queries `iw` behind the [`Nl80211DataSource`] trait.
//! On any platform, offline text fixture dumps are ingested and analyzed.
//! Fields the platform or driver cannot supply are reported as `None` with a
//! named reason, never an implicit zero.

use serde::{Deserialize, Serialize};
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};

/// Data source trait abstracting `iw` command execution.
///
/// Allows swapping live Linux execution with captured fixture text,
/// and allows adding a netlink backend later.
pub trait Nl80211DataSource {
    fn station_dump(&self, iface: &str) -> Result<String, String>;
    fn survey_dump(&self, iface: &str) -> Result<String, String>;
    fn scan_dump(&self, iface: &str) -> Result<String, String>;
}

/// In-memory fixture data source for offline analysis and tests.
#[derive(Debug, Clone, Default)]
pub struct FixtureDataSource {
    pub station_text: Option<String>,
    pub survey_text: Option<String>,
    pub scan_text: Option<String>,
}

impl Nl80211DataSource for FixtureDataSource {
    fn station_dump(&self, _iface: &str) -> Result<String, String> {
        self.station_text
            .clone()
            .ok_or_else(|| "no station dump text supplied in fixture".to_string())
    }

    fn survey_dump(&self, _iface: &str) -> Result<String, String> {
        self.survey_text
            .clone()
            .ok_or_else(|| "no survey dump text supplied in fixture".to_string())
    }

    fn scan_dump(&self, _iface: &str) -> Result<String, String> {
        self.scan_text
            .clone()
            .ok_or_else(|| "no scan dump text supplied in fixture".to_string())
    }
}

/// Live data source querying `iw` on Linux.
pub struct LiveLinuxDataSource;

#[cfg(target_os = "linux")]
impl Nl80211DataSource for LiveLinuxDataSource {
    fn station_dump(&self, iface: &str) -> Result<String, String> {
        run_iw_with_timeout(&["dev", iface, "station", "dump"], std::time::Duration::from_secs(5))
    }

    fn survey_dump(&self, iface: &str) -> Result<String, String> {
        run_iw_with_timeout(&["dev", iface, "survey", "dump"], std::time::Duration::from_secs(5))
    }

    fn scan_dump(&self, iface: &str) -> Result<String, String> {
        run_iw_with_timeout(&["dev", iface, "scan", "dump"], std::time::Duration::from_secs(10))
    }
}

#[cfg(target_os = "linux")]
fn run_iw_with_timeout(args: &[&str], timeout: std::time::Duration) -> Result<String, String> {
    use std::process::{Command, Stdio};
    use std::time::Instant;

    let mut child = Command::new("iw")
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to execute iw: {e}"))?;

    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let output = child.wait_with_output().map_err(|e| format!("failed to read iw output: {e}"))?;
                if !status.success() {
                    let stderr = String::from_utf8_lossy(&output.stderr);
                    return Err(format!("iw {} failed with status {}: {}", args.join(" "), status, stderr));
                }
                return Ok(String::from_utf8_lossy(&output.stdout).to_string());
            }
            Ok(None) => {
                if start.elapsed() > timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("iw {} timed out after {}s", args.join(" "), timeout.as_secs()));
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("failed to wait on iw: {e}"));
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
impl Nl80211DataSource for LiveLinuxDataSource {
    fn station_dump(&self, _iface: &str) -> Result<String, String> {
        Err("live Linux nl80211 collection is only supported on Linux".to_string())
    }

    fn survey_dump(&self, _iface: &str) -> Result<String, String> {
        Err("live Linux nl80211 collection is only supported on Linux".to_string())
    }

    fn scan_dump(&self, _iface: &str) -> Result<String, String> {
        Err("live Linux nl80211 collection is only supported on Linux".to_string())
    }
}

/// Produces a salted opaque label for an SSID to preserve privacy by default.
pub fn label_for_ssid(ssid: &str, salt: &str) -> String {
    let mut hasher = DefaultHasher::new();
    salt.hash(&mut hasher);
    "ssid".hash(&mut hasher);
    ssid.hash(&mut hasher);
    salt.hash(&mut hasher);
    format!("ssid-{:08x}", hasher.finish() as u32)
}

/// Maps frequency in MHz to (channel_number, band_description).
pub fn freq_to_channel(freq_mhz: u32) -> (Option<u32>, Option<&'static str>) {
    if (2412..=2484).contains(&freq_mhz) {
        if freq_mhz == 2484 {
            (Some(14), Some("2.4 GHz"))
        } else if freq_mhz >= 2412 && (freq_mhz - 2407) % 5 == 0 {
            (Some((freq_mhz - 2407) / 5), Some("2.4 GHz"))
        } else {
            (None, Some("2.4 GHz"))
        }
    } else if (5170..=5885).contains(&freq_mhz) {
        if (freq_mhz - 5000) % 5 == 0 {
            (Some((freq_mhz - 5000) / 5), Some("5 GHz"))
        } else {
            (None, Some("5 GHz"))
        }
    } else if (5955..=7115).contains(&freq_mhz) {
        if (freq_mhz - 5950) % 5 == 0 {
            (Some((freq_mhz - 5950) / 5), Some("6 GHz"))
        } else {
            (None, Some("6 GHz"))
        }
    } else {
        (None, None)
    }
}

/// Identifies whether a 5 GHz channel falls into DFS range (UNII-2A 52-64, UNII-2C 100-144).
pub fn is_dfs_channel(channel: u32, band: &str) -> bool {
    if band == "5 GHz" {
        (52..=64).contains(&channel) || (100..=144).contains(&channel)
    } else {
        false
    }
}

/// Decoded station statistics from `iw dev X station dump`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct StationRecord {
    pub station_mac: String,
    pub inactive_time_ms: Option<u64>,
    pub rx_bytes: Option<u64>,
    pub rx_packets: Option<u64>,
    pub tx_bytes: Option<u64>,
    pub tx_packets: Option<u64>,
    pub tx_retries: Option<u64>,
    pub tx_failed: Option<u64>,
    pub rx_drop_misc: Option<u64>,
    pub signal_dbm: Option<i32>,
    pub signal_avg_dbm: Option<i32>,
    pub tx_bitrate_mbps: Option<f64>,
    pub tx_bitrate_desc: Option<String>,
    pub rx_bitrate_mbps: Option<f64>,
    pub rx_bitrate_desc: Option<String>,
    pub expected_throughput_mbps: Option<f64>,
    pub authorized: Option<bool>,
    pub authenticated: Option<bool>,
    pub associated: Option<bool>,
    pub connected_time_secs: Option<u64>,
    pub platform_limitations: Vec<String>,
}

/// Decoded channel survey data from `iw dev X survey dump`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SurveyRecord {
    pub frequency_mhz: Option<u32>,
    pub in_use: bool,
    pub noise_dbm: Option<i32>,
    pub channel_active_time_ms: Option<u64>,
    pub channel_busy_time_ms: Option<u64>,
    pub channel_receive_time_ms: Option<u64>,
    pub channel_transmit_time_ms: Option<u64>,
    pub channel_busy_ratio: Option<f64>,
    pub platform_limitations: Vec<String>,
}

/// Decoded BSS Load Information Element (ID 11).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BssLoadRecord {
    pub station_count: Option<u16>,
    pub channel_utilization_raw: Option<u8>,
    pub channel_utilization_pct: Option<f64>,
    pub available_admission_capacity: Option<u16>,
    pub withheld_reason: Option<String>,
}

/// Decoded Channel Switch Announcement (CSA) Element (ID 37).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CsaRecord {
    pub channel_switch_mode: u8,
    pub new_channel: u8,
    pub channel_switch_count: u8,
}

/// Decoded scan result BSS from `iw dev X scan`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BssRecord {
    pub bssid: String,
    pub ssid: Option<String>,
    pub freq_mhz: Option<u32>,
    pub channel: Option<u32>,
    pub band: Option<String>,
    pub signal_dbm: Option<f64>,
    pub beacon_interval_tu: Option<u16>,
    pub supported_rates_mbps: Vec<f64>,
    pub basic_rates_mbps: Vec<f64>,
    pub min_basic_rate_mbps: Option<f64>,
    pub bss_load: Option<BssLoadRecord>,
    pub channel_width_mhz: Option<u32>,
    pub rnr_6ghz_present: bool,
    pub rnr_details: Vec<String>,
    pub csa_present: bool,
    pub csa_details: Option<CsaRecord>,
    pub is_dfs: bool,
    pub platform_limitations: Vec<String>,
}

/// Overall verdict for `wifi-nl80211`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Nl80211Verdict {
    Pass,
    HighChannelUtilization,
    HighTxRetries,
    TxFailuresDetected,
    CsaEvacuationInProgress,
    Withheld,
    NoEvidence,
}

/// Complete report of nl80211 station, survey, and scan telemetry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Nl80211Report {
    pub interface: Option<String>,
    pub verdict: Nl80211Verdict,
    pub stations: Vec<StationRecord>,
    pub surveys: Vec<SurveyRecord>,
    pub scan_records: Vec<BssRecord>,
    pub findings: Vec<String>,
    pub withheld_reasons: Vec<String>,
}

/// Parses output of `iw dev X station dump`.
pub fn parse_station_dump(text: &str, show_ids: bool, salt: &str) -> Vec<StationRecord> {
    let mut records = Vec::new();
    let mut current_mac: Option<String> = None;
    let mut lines_for_station = Vec::new();

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("Station ") {
            if let Some(mac) = current_mac.take() {
                records.push(parse_single_station(&mac, &lines_for_station, show_ids, salt));
                lines_for_station.clear();
            }
            let rest = trimmed.strip_prefix("Station ").unwrap_or("");
            let mac = rest.split_whitespace().next().unwrap_or("").trim_end_matches('(');
            current_mac = Some(mac.to_string());
        } else if current_mac.is_some() {
            lines_for_station.push(trimmed);
        }
    }

    if let Some(mac) = current_mac {
        records.push(parse_single_station(&mac, &lines_for_station, show_ids, salt));
    }

    records
}

fn parse_single_station(raw_mac: &str, lines: &[&str], show_ids: bool, salt: &str) -> StationRecord {
    let station_mac = if show_ids {
        raw_mac.to_string()
    } else {
        crate::load_guard::ap_identity::label_for_bssid(raw_mac, salt)
    };

    let mut inactive_time_ms = None;
    let mut rx_bytes = None;
    let mut rx_packets = None;
    let mut tx_bytes = None;
    let mut tx_packets = None;
    let mut tx_retries = None;
    let mut tx_failed = None;
    let mut rx_drop_misc = None;
    let mut signal_dbm = None;
    let mut signal_avg_dbm = None;
    let mut tx_bitrate_mbps = None;
    let mut tx_bitrate_desc = None;
    let mut rx_bitrate_mbps = None;
    let mut rx_bitrate_desc = None;
    let mut expected_throughput_mbps = None;
    let mut authorized = None;
    let mut authenticated = None;
    let mut associated = None;
    let mut connected_time_secs = None;
    let mut platform_limitations = Vec::new();

    for &line in lines {
        if let Some(rest) = line.strip_prefix("inactive time:") {
            inactive_time_ms = rest.split_whitespace().next().and_then(|s| s.parse::<u64>().ok());
        } else if let Some(rest) = line.strip_prefix("rx bytes:") {
            rx_bytes = rest.trim().parse::<u64>().ok();
        } else if let Some(rest) = line.strip_prefix("rx packets:") {
            rx_packets = rest.trim().parse::<u64>().ok();
        } else if let Some(rest) = line.strip_prefix("tx bytes:") {
            tx_bytes = rest.trim().parse::<u64>().ok();
        } else if let Some(rest) = line.strip_prefix("tx packets:") {
            tx_packets = rest.trim().parse::<u64>().ok();
        } else if let Some(rest) = line.strip_prefix("tx retries:") {
            tx_retries = rest.trim().parse::<u64>().ok();
        } else if let Some(rest) = line.strip_prefix("tx failed:") {
            tx_failed = rest.trim().parse::<u64>().ok();
        } else if let Some(rest) = line.strip_prefix("rx drop misc:") {
            rx_drop_misc = rest.trim().parse::<u64>().ok();
        } else if let Some(rest) = line.strip_prefix("signal avg:") {
            signal_avg_dbm = rest.split_whitespace().next().and_then(|s| s.parse::<i32>().ok());
        } else if let Some(rest) = line.strip_prefix("signal:") {
            signal_dbm = rest.split_whitespace().next().and_then(|s| s.parse::<i32>().ok());
        } else if let Some(rest) = line.strip_prefix("tx bitrate:") {
            let desc = rest.trim().to_string();
            tx_bitrate_mbps = rest.split_whitespace().next().and_then(|s| s.parse::<f64>().ok());
            tx_bitrate_desc = Some(desc);
        } else if let Some(rest) = line.strip_prefix("rx bitrate:") {
            let desc = rest.trim().to_string();
            rx_bitrate_mbps = rest.split_whitespace().next().and_then(|s| s.parse::<f64>().ok());
            rx_bitrate_desc = Some(desc);
        } else if let Some(rest) = line.strip_prefix("expected throughput:") {
            let val_str = rest.trim().trim_end_matches("Mbps").trim();
            expected_throughput_mbps = val_str.parse::<f64>().ok();
        } else if let Some(rest) = line.strip_prefix("authorized:") {
            authorized = Some(rest.trim() == "yes");
        } else if let Some(rest) = line.strip_prefix("authenticated:") {
            authenticated = Some(rest.trim() == "yes");
        } else if let Some(rest) = line.strip_prefix("associated:") {
            associated = Some(rest.trim() == "yes");
        } else if let Some(rest) = line.strip_prefix("connected time:") {
            connected_time_secs = rest.split_whitespace().next().and_then(|s| s.parse::<u64>().ok());
        }
    }

    if tx_retries.is_none() {
        platform_limitations.push("tx retries not reported by driver/kernel in station dump".to_string());
    }
    if tx_failed.is_none() {
        platform_limitations.push("tx failed not reported by driver/kernel in station dump".to_string());
    }
    if signal_dbm.is_none() {
        platform_limitations.push("signal dBm not reported in station dump".to_string());
    }
    if tx_bitrate_mbps.is_none() {
        platform_limitations.push("tx bitrate not reported in station dump".to_string());
    }

    StationRecord {
        station_mac,
        inactive_time_ms,
        rx_bytes,
        rx_packets,
        tx_bytes,
        tx_packets,
        tx_retries,
        tx_failed,
        rx_drop_misc,
        signal_dbm,
        signal_avg_dbm,
        tx_bitrate_mbps,
        tx_bitrate_desc,
        rx_bitrate_mbps,
        rx_bitrate_desc,
        expected_throughput_mbps,
        authorized,
        authenticated,
        associated,
        connected_time_secs,
        platform_limitations,
    }
}

/// Parses output of `iw dev X survey dump`.
pub fn parse_survey_dump(text: &str) -> Vec<SurveyRecord> {
    let mut records = Vec::new();
    let mut lines_for_entry = Vec::new();

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("Survey data from") {
            if !lines_for_entry.is_empty() {
                records.push(parse_single_survey(&lines_for_entry));
                lines_for_entry.clear();
            }
        } else if !trimmed.is_empty() {
            lines_for_entry.push(trimmed);
        }
    }

    if !lines_for_entry.is_empty() {
        records.push(parse_single_survey(&lines_for_entry));
    }

    records
}

fn parse_single_survey(lines: &[&str]) -> SurveyRecord {
    let mut frequency_mhz = None;
    let mut in_use = false;
    let mut noise_dbm = None;
    let mut channel_active_time_ms = None;
    let mut channel_busy_time_ms = None;
    let mut channel_receive_time_ms = None;
    let mut channel_transmit_time_ms = None;
    let mut platform_limitations = Vec::new();

    for &line in lines {
        if let Some(rest) = line.strip_prefix("frequency:") {
            if rest.contains("[in use]") {
                in_use = true;
            }
            let freq_str = rest.split_whitespace().next().unwrap_or("");
            frequency_mhz = freq_str.parse::<u32>().ok();
        } else if let Some(rest) = line.strip_prefix("noise:") {
            noise_dbm = rest.split_whitespace().next().and_then(|s| s.parse::<i32>().ok());
        } else if let Some(rest) = line.strip_prefix("channel active time:") {
            channel_active_time_ms = rest.split_whitespace().next().and_then(|s| s.parse::<u64>().ok());
        } else if let Some(rest) = line.strip_prefix("channel busy time:") {
            channel_busy_time_ms = rest.split_whitespace().next().and_then(|s| s.parse::<u64>().ok());
        } else if let Some(rest) = line.strip_prefix("channel receive time:") {
            channel_receive_time_ms = rest.split_whitespace().next().and_then(|s| s.parse::<u64>().ok());
        } else if let Some(rest) = line.strip_prefix("channel transmit time:") {
            channel_transmit_time_ms = rest.split_whitespace().next().and_then(|s| s.parse::<u64>().ok());
        }
    }

    let channel_busy_ratio = match (channel_active_time_ms, channel_busy_time_ms) {
        (Some(act), Some(busy)) if act > 0 => Some(busy as f64 / act as f64),
        (Some(act), None) if act > 0 => {
            platform_limitations.push("channel busy time missing from survey entry".to_string());
            None
        }
        (Some(_), _) => {
            platform_limitations.push("channel active time is zero; busy ratio withheld".to_string());
            None
        }
        (None, _) => {
            platform_limitations.push("channel active time missing from survey entry".to_string());
            None
        }
    };

    SurveyRecord {
        frequency_mhz,
        in_use,
        noise_dbm,
        channel_active_time_ms,
        channel_busy_time_ms,
        channel_receive_time_ms,
        channel_transmit_time_ms,
        channel_busy_ratio,
        platform_limitations,
    }
}

/// Parses output of `iw dev X scan` / `iw dev X scan dump`.
pub fn parse_scan_dump(text: &str, show_ids: bool, salt: &str) -> Vec<BssRecord> {
    let mut records = Vec::new();
    let mut current_bssid: Option<String> = None;
    let mut lines_for_bss = Vec::new();

    for line in text.lines() {
        let trimmed = line.trim();
        if (line.starts_with("BSS ") || trimmed.starts_with("BSS ")) && !trimmed.starts_with("BSS Load") {
            let rest = if let Some(r) = line.strip_prefix("BSS ") {
                r
            } else {
                trimmed.strip_prefix("BSS ").unwrap_or("")
            };
            let bssid_candidate = rest.split('(').next().unwrap_or("").trim();
            if bssid_candidate.contains(':') {
                if let Some(bssid) = current_bssid.take() {
                    records.push(parse_single_bss(&bssid, &lines_for_bss, show_ids, salt));
                    lines_for_bss.clear();
                }
                current_bssid = Some(bssid_candidate.to_string());
                continue;
            }
        }

        if current_bssid.is_some() {
            lines_for_bss.push(trimmed);
        }
    }

    if let Some(bssid) = current_bssid {
        records.push(parse_single_bss(&bssid, &lines_for_bss, show_ids, salt));
    }

    records
}

fn parse_single_bss(raw_bssid: &str, lines: &[&str], show_ids: bool, salt: &str) -> BssRecord {
    let bssid = if show_ids {
        raw_bssid.to_string()
    } else {
        crate::load_guard::ap_identity::label_for_bssid(raw_bssid, salt)
    };

    let mut ssid = None;
    let mut freq_mhz = None;
    let mut signal_dbm = None;
    let mut beacon_interval_tu = None;
    let mut supported_rates_mbps = Vec::new();
    let mut basic_rates_mbps = Vec::new();
    let mut channel_width_mhz = Some(20); // standard 802.11 baseline width
    let mut rnr_6ghz_present = false;
    let mut rnr_details = Vec::new();
    let mut csa_present = false;
    let mut csa_details = None;
    let mut platform_limitations = Vec::new();

    let mut in_bss_load = false;
    let mut bss_station_count = None;
    let mut bss_channel_utilization_raw = None;
    let mut bss_admission_capacity = None;

    let mut in_csa = false;
    let mut csa_mode = None;
    let mut csa_channel = None;
    let mut csa_count = None;

    for &line in lines {
        if line.starts_with("freq:") {
            freq_mhz = line.strip_prefix("freq:").and_then(|s| s.trim().parse::<u32>().ok());
        } else if line.starts_with("signal:") {
            let part = line.strip_prefix("signal:").unwrap_or("").trim();
            let num = part.split_whitespace().next().unwrap_or("");
            signal_dbm = num.parse::<f64>().ok();
        } else if line.starts_with("beacon interval:") {
            let part = line.strip_prefix("beacon interval:").unwrap_or("").trim();
            beacon_interval_tu = part.split_whitespace().next().and_then(|s| s.parse::<u16>().ok());
        } else if line.starts_with("SSID:") {
            let raw_ssid = line.strip_prefix("SSID:").unwrap_or("").trim();
            if !raw_ssid.is_empty() {
                ssid = Some(if show_ids {
                    raw_ssid.to_string()
                } else {
                    label_for_ssid(raw_ssid, salt)
                });
            }
        } else if line.starts_with("Supported rates:") || line.starts_with("Extended supported rates:") {
            let part = if let Some(r) = line.strip_prefix("Supported rates:") {
                r
            } else {
                line.strip_prefix("Extended supported rates:").unwrap_or("")
            };
            for token in part.split_whitespace() {
                let is_basic = token.ends_with('*');
                let clean = token.trim_end_matches('*');
                if let Ok(rate) = clean.parse::<f64>() {
                    supported_rates_mbps.push(rate);
                    if is_basic {
                        basic_rates_mbps.push(rate);
                    }
                }
            }
        } else if line.starts_with("BSS Load:") {
            in_bss_load = true;
            in_csa = false;
        } else if in_bss_load && line.starts_with("* station count:") {
            let part = line.strip_prefix("* station count:").unwrap_or("").trim();
            bss_station_count = part.parse::<u16>().ok();
        } else if in_bss_load && (line.starts_with("* channel utilisation:") || line.starts_with("* channel utilization:")) {
            let part = if let Some(p) = line.strip_prefix("* channel utilisation:") {
                p
            } else {
                line.strip_prefix("* channel utilization:").unwrap_or("")
            };
            let num_part = part.trim().split('/').next().unwrap_or("");
            bss_channel_utilization_raw = num_part.parse::<u8>().ok();
        } else if in_bss_load && line.starts_with("* available admission capacity:") {
            let part = line.strip_prefix("* available admission capacity:").unwrap_or("").trim();
            let num = part.split_whitespace().next().unwrap_or("");
            bss_admission_capacity = num.parse::<u16>().ok();
        } else if line.starts_with("Channel Switch Announcement:") {
            in_csa = true;
            in_bss_load = false;
            csa_present = true;
        } else if in_csa && line.starts_with("* mode:") {
            csa_mode = line.strip_prefix("* mode:").and_then(|s| s.trim().parse::<u8>().ok());
        } else if in_csa && line.starts_with("* new channel:") {
            csa_channel = line.strip_prefix("* new channel:").and_then(|s| s.trim().parse::<u8>().ok());
        } else if in_csa && line.starts_with("* count:") {
            csa_count = line.strip_prefix("* count:").and_then(|s| s.trim().parse::<u8>().ok());
        } else if line.contains("Reduced neighbor report") || line.contains("RNR:") {
            rnr_6ghz_present = true;
            rnr_details.push(line.to_string());
            in_bss_load = false;
            in_csa = false;
        } else if line.starts_with("* STA channel width:") || line.starts_with("STA channel width:") {
            let part = line.split("width:").nth(1).unwrap_or("").trim();
            if part.contains("160") {
                channel_width_mhz = Some(160);
            } else if part.contains("80") {
                channel_width_mhz = Some(80);
            } else if part.contains("40") {
                channel_width_mhz = Some(40);
            } else if part.contains("20") {
                channel_width_mhz = Some(20);
            }
        } else if line.contains("VHT operation:") || line.contains("HE operation:") {
            in_bss_load = false;
            in_csa = false;
        } else if line.contains("channel width: 1") || line.contains("channel width: 80 MHz") {
            channel_width_mhz = Some(80);
        } else if line.contains("channel width: 2") || line.contains("channel width: 160 MHz") {
            channel_width_mhz = Some(160);
        }
    }

    if let (Some(m), Some(ch), Some(cnt)) = (csa_mode, csa_channel, csa_count) {
        csa_details = Some(CsaRecord {
            channel_switch_mode: m,
            new_channel: ch,
            channel_switch_count: cnt,
        });
    }

    let bss_load = if in_bss_load || bss_station_count.is_some() || bss_channel_utilization_raw.is_some() {
        let pct = bss_channel_utilization_raw.map(|raw| (raw as f64 / 255.0) * 100.0);
        Some(BssLoadRecord {
            station_count: bss_station_count,
            channel_utilization_raw: bss_channel_utilization_raw,
            channel_utilization_pct: pct,
            available_admission_capacity: bss_admission_capacity,
            withheld_reason: None,
        })
    } else {
        platform_limitations.push("BSS Load IE (element ID 11) not present in scan record".to_string());
        None
    };

    let (channel, band) = freq_mhz
        .map(freq_to_channel)
        .unwrap_or((None, None));
    let band_str = band.map(|b| b.to_string());
    let is_dfs = match (channel, band) {
        (Some(ch), Some(b)) => is_dfs_channel(ch, b),
        _ => false,
    };

    let min_basic_rate_mbps = basic_rates_mbps
        .iter()
        .copied()
        .min_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal))
        .or_else(|| {
            supported_rates_mbps
                .iter()
                .copied()
                .min_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal))
        });

    if min_basic_rate_mbps.is_none() {
        platform_limitations.push("basic rate missing from scan record".to_string());
    }

    BssRecord {
        bssid,
        ssid,
        freq_mhz,
        channel,
        band: band_str,
        signal_dbm,
        beacon_interval_tu,
        supported_rates_mbps,
        basic_rates_mbps,
        min_basic_rate_mbps,
        bss_load,
        channel_width_mhz,
        rnr_6ghz_present,
        rnr_details,
        csa_present,
        csa_details,
        is_dfs,
        platform_limitations,
    }
}

/// Evaluates nl80211 records and generates an overall verdict and diagnostic findings.
pub fn evaluate_nl80211_report(
    iface: Option<String>,
    stations: Vec<StationRecord>,
    surveys: Vec<SurveyRecord>,
    scan_records: Vec<BssRecord>,
) -> Nl80211Report {
    let mut findings = Vec::new();
    let mut withheld_reasons = Vec::new();
    let mut verdict = Nl80211Verdict::Pass;

    if stations.is_empty() && surveys.is_empty() && scan_records.is_empty() {
        return Nl80211Report {
            interface: iface,
            verdict: Nl80211Verdict::NoEvidence,
            stations,
            surveys,
            scan_records,
            findings: vec!["no nl80211 station, survey, or scan data supplied".to_string()],
            withheld_reasons: vec!["empty input dataset".to_string()],
        };
    }

    // Check station metrics
    for st in &stations {
        if let (Some(retries), Some(tx_pkts)) = (st.tx_retries, st.tx_packets) {
            if tx_pkts > 0 {
                let retry_ratio = retries as f64 / tx_pkts as f64;
                if retry_ratio > 0.30 {
                    findings.push(format!(
                        "station {}: high tx retries: {} retries / {} packets ({:.1}%)",
                        st.station_mac, retries, tx_pkts, retry_ratio * 100.0
                    ));
                    if verdict == Nl80211Verdict::Pass {
                        verdict = Nl80211Verdict::HighTxRetries;
                    }
                }
            }
        }
        if let Some(failed) = st.tx_failed {
            if failed > 0 {
                findings.push(format!("station {}: {} failed transmissions detected", st.station_mac, failed));
                if verdict == Nl80211Verdict::Pass {
                    verdict = Nl80211Verdict::TxFailuresDetected;
                }
            }
        }
        for lim in &st.platform_limitations {
            if !withheld_reasons.contains(lim) {
                withheld_reasons.push(lim.clone());
            }
        }
    }

    // Check survey metrics
    for sv in &surveys {
        if let Some(ratio) = sv.channel_busy_ratio {
            if ratio > 0.85 {
                let freq = sv.frequency_mhz.unwrap_or(0);
                findings.push(format!(
                    "channel {} MHz: high channel occupancy ratio {:.1}% (busy: {} ms, active: {} ms)",
                    freq,
                    ratio * 100.0,
                    sv.channel_busy_time_ms.unwrap_or(0),
                    sv.channel_active_time_ms.unwrap_or(0)
                ));
                verdict = Nl80211Verdict::HighChannelUtilization;
            }
        }
        for lim in &sv.platform_limitations {
            if !withheld_reasons.contains(lim) {
                withheld_reasons.push(lim.clone());
            }
        }
    }

    // Check scan metrics
    for bss in &scan_records {
        if let Some(ref csa) = bss.csa_details {
            findings.push(format!(
                "AP {}: Channel Switch Announcement active (mode: {}, new channel: {}, count: {})",
                bss.bssid, csa.channel_switch_mode, csa.new_channel, csa.channel_switch_count
            ));
            if verdict == Nl80211Verdict::Pass {
                verdict = Nl80211Verdict::CsaEvacuationInProgress;
            }
        }
        if let Some(ref load) = bss.bss_load {
            if let Some(pct) = load.channel_utilization_pct {
                if pct > 85.0 {
                    findings.push(format!(
                        "AP {}: BSS Load utilization saturated at {:.1}% (station count: {})",
                        bss.bssid,
                        pct,
                        load.station_count.unwrap_or(0)
                    ));
                    if verdict == Nl80211Verdict::Pass {
                        verdict = Nl80211Verdict::HighChannelUtilization;
                    }
                }
            }
        }
        for lim in &bss.platform_limitations {
            if !withheld_reasons.contains(lim) {
                withheld_reasons.push(lim.clone());
            }
        }
    }

    Nl80211Report {
        interface: iface,
        verdict,
        stations,
        surveys,
        scan_records,
        findings,
        withheld_reasons,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE_STATION: &str = r#"
Station 02:00:00:00:01:01 (on wlan0)
	inactive time:	304 ms
	rx bytes:	18281028
	rx packets:	24912
	tx bytes:	4920192
	tx packets:	12040
	tx retries:	142
	tx failed:	3
	rx drop misc:	0
	signal:  	-58 dBm
	signal avg:	-56 dBm
	tx bitrate:	866.7 Mbit/s 80MHz short GI VHT-MCS 9 VHT-NSS 2
	rx bitrate:	866.7 Mbit/s 80MHz short GI VHT-MCS 9 VHT-NSS 2
	expected throughput:	512.4Mbps
	authorized:	yes
	authenticated:	yes
	associated:	yes
	connected time:	1234 seconds
"#;

    const FIXTURE_SURVEY: &str = r#"
Survey data from wlan0
	frequency:			5180 MHz [in use]
	noise:				-95 dBm
	channel active time:		1000 ms
	channel busy time:		250 ms
	channel receive time:		180 ms
	channel transmit time:		40 ms
Survey data from wlan0
	frequency:			5200 MHz
	channel active time:		1000 ms
	channel busy time:		50 ms
	channel receive time:		30 ms
	channel transmit time:		10 ms
"#;

    const FIXTURE_SCAN: &str = r#"
BSS 02:00:00:00:01:02(on wlan0)
	TSF: 1234567890 usec (014d, 06:12:34)
	freq: 5180
	beacon interval: 100 TUs
	capability: ESS Privacy ShortSlotTime (0x0411)
	signal: -62.00 dBm
	last seen: 40 ms ago
	SSID: TestVenueWifi
	Supported rates: 6.0* 9.0 12.0* 18.0 24.0* 36.0 48.0 54.0 
	Extended supported rates: 48.0 54.0
	DS Parameter set: channel 36
	BSS Load:
		 * station count: 42
		 * channel utilisation: 180/255
		 * available admission capacity: 23437 (*32us)
	HT operation:
		 * primary channel: 36
		 * secondary channel offset: no secondary
		 * STA channel width: 20 MHz
	VHT operation:
		 * channel width: 1 (80 MHz)
		 * center freq 1: 42
	Reduced neighbor report:
		 * Operating Class: 131, Channel: 37, BSSID: 02:00:00:00:01:03
	Channel Switch Announcement:
		 * mode: 1
		 * new channel: 40
		 * count: 3
"#;

    #[test]
    fn test_station_dump_parsing_and_retries() {
        let salt = "test-salt-1234";
        let records = parse_station_dump(FIXTURE_STATION, true, salt);
        assert_eq!(records.len(), 1);
        let st = &records[0];
        assert_eq!(st.station_mac, "02:00:00:00:01:01");
        assert_eq!(st.inactive_time_ms, Some(304));
        assert_eq!(st.tx_retries, Some(142));
        assert_eq!(st.tx_failed, Some(3));
        assert_eq!(st.signal_dbm, Some(-58));
        assert_eq!(st.signal_avg_dbm, Some(-56));
        assert_eq!(st.tx_bitrate_mbps, Some(866.7));
        assert_eq!(st.rx_bitrate_mbps, Some(866.7));
        assert_eq!(st.expected_throughput_mbps, Some(512.4));
        assert_eq!(st.authorized, Some(true));
        assert_eq!(st.authenticated, Some(true));
        assert_eq!(st.associated, Some(true));
        assert_eq!(st.connected_time_secs, Some(1234));
    }

    #[test]
    fn test_station_redaction_by_default() {
        let salt = "test-salt-1234";
        let records = parse_station_dump(FIXTURE_STATION, false, salt);
        assert_eq!(records.len(), 1);
        let st = &records[0];
        assert!(st.station_mac.starts_with("ap-"), "MAC was not redacted: {}", st.station_mac);
    }

    #[test]
    fn test_survey_dump_parsing_and_busy_ratio() {
        let records = parse_survey_dump(FIXTURE_SURVEY);
        assert_eq!(records.len(), 2);

        let s1 = &records[0];
        assert_eq!(s1.frequency_mhz, Some(5180));
        assert!(s1.in_use);
        assert_eq!(s1.noise_dbm, Some(-95));
        assert_eq!(s1.channel_active_time_ms, Some(1000));
        assert_eq!(s1.channel_busy_time_ms, Some(250));
        assert_eq!(s1.channel_busy_ratio, Some(0.25));

        let s2 = &records[1];
        assert_eq!(s2.frequency_mhz, Some(5200));
        assert!(!s2.in_use);
        assert_eq!(s2.channel_busy_ratio, Some(0.05));
    }

    #[test]
    fn test_scan_dump_parsing_bss_load_rnr_csa() {
        let salt = "test-salt-1234";
        let records = parse_scan_dump(FIXTURE_SCAN, true, salt);
        assert_eq!(records.len(), 1);

        let bss = &records[0];
        assert_eq!(bss.bssid, "02:00:00:00:01:02");
        assert_eq!(bss.ssid.as_deref(), Some("TestVenueWifi"));
        assert_eq!(bss.freq_mhz, Some(5180));
        assert_eq!(bss.channel, Some(36));
        assert_eq!(bss.band.as_deref(), Some("5 GHz"));
        assert_eq!(bss.signal_dbm, Some(-62.0));
        assert_eq!(bss.beacon_interval_tu, Some(100));
        assert_eq!(bss.min_basic_rate_mbps, Some(6.0));
        assert_eq!(bss.channel_width_mhz, Some(80));
        assert!(bss.rnr_6ghz_present);
        assert!(bss.csa_present);

        let load = bss.bss_load.as_ref().expect("bss_load present");
        assert_eq!(load.station_count, Some(42));
        assert_eq!(load.channel_utilization_raw, Some(180));
        let pct = load.channel_utilization_pct.expect("pct present");
        assert!((pct - (180.0 / 255.0 * 100.0)).abs() < 1e-4);

        let csa = bss.csa_details.as_ref().expect("csa present");
        assert_eq!(csa.channel_switch_mode, 1);
        assert_eq!(csa.new_channel, 40);
        assert_eq!(csa.channel_switch_count, 3);
    }

    #[test]
    fn test_missing_fields_report_named_withheld_reasons() {
        let partial_station = "Station 02:00:00:00:01:05\n\trx bytes: 100\n";
        let records = parse_station_dump(partial_station, true, "salt");
        assert_eq!(records.len(), 1);
        let st = &records[0];
        assert!(st.tx_retries.is_none());
        assert!(st.platform_limitations.iter().any(|r| r.contains("tx retries")));

        let partial_survey = "Survey data from wlan0\n\tfrequency: 2412 MHz\n\tchannel active time: 0 ms\n";
        let surveys = parse_survey_dump(partial_survey);
        assert_eq!(surveys.len(), 1);
        assert!(surveys[0].channel_busy_ratio.is_none());
        assert!(surveys[0].platform_limitations.iter().any(|r| r.contains("active time is zero")));
    }

    #[test]
    fn test_malformed_input_no_panics() {
        let garbage = "!@#$%^&*()\n\t\0\u{00ff}\u{00fe}\u{0001}\nStation broken\n\t::\nBSS bad\n";
        let _ = parse_station_dump(garbage, false, "salt");
        let _ = parse_survey_dump(garbage);
        let _ = parse_scan_dump(garbage, false, "salt");
    }
}
