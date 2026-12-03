//! Wi-Fi airtime and scan analysis.
//!
//! Provides pure offline scan analysis:
//! 1. BSS Load IE decode (station count, channel utilization 0-255 & percentage, admission capacity).
//! 2. Beacon-tax estimate (SSID count x basic rate x beacon interval).
//! 3. Co-channel and adjacent overlap map from channel, width, and RSSI.
//! 4. 6 GHz Reduced Neighbor Report (RNR) presence and discovery audit.
//! 5. DFS channels in use and Channel Switch Announcement (CSA) radar/evacuation notes.
//!
//! Every figure whose required inputs are absent is reported as `None` with a named reason.

use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

use super::wifi_nl80211::{parse_scan_dump, BssLoadRecord, BssRecord, CsaRecord};

/// Beacon tax analysis entry for a specific channel.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BeaconTaxEntry {
    pub channel: Option<u32>,
    pub band: Option<String>,
    pub ssid_count: usize,
    pub bss_count: usize,
    pub min_basic_rate_mbps: Option<f64>,
    pub beacon_interval_tu: Option<u16>,
    pub beacon_airtime_ms_per_beacon: Option<f64>,
    pub beacon_tax_pct: Option<f64>,
    pub withheld_reason: Option<String>,
}

/// Co-channel and frequency overlap entry for a specific channel.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CoChannelEntry {
    pub channel: u32,
    pub freq_mhz: u32,
    pub band: String,
    pub width_mhz: u32,
    pub bssids: Vec<String>,
    pub co_channel_count: usize,
    pub overlapping_count: usize,
    pub contending_bssids: Vec<String>,
    pub wide_channel_warning: Option<String>,
}

/// 6 GHz discovery and RNR audit summary.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SixGhzRnrAudit {
    pub total_6ghz_bss_count: usize,
    pub legacy_bss_with_rnr_count: usize,
    pub unadvertised_6ghz_detected: bool,
    pub notes: Vec<String>,
}

/// DFS and Channel Switch Announcement audit summary.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DfsCsaAudit {
    pub dfs_channels_active: Vec<u32>,
    pub csa_events: Vec<CsaRecord>,
    pub notes: Vec<String>,
}

/// Overall verdict for `wifi-airtime`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AirtimeVerdict {
    Pass,
    BeaconTaxHigh,
    SevereContention,
    CsaEvacuationInProgress,
    Unadvertised6GhzBss,
    Withheld,
    NoEvidence,
}

/// Complete report of Wi-Fi airtime and scan analysis.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AirtimeReport {
    pub verdict: AirtimeVerdict,
    pub total_bss_count: usize,
    pub bss_load_records: Vec<(String, Option<String>, BssLoadRecord)>,
    pub beacon_tax_by_channel: Vec<BeaconTaxEntry>,
    pub co_channel_map: Vec<CoChannelEntry>,
    pub rnr_audit: SixGhzRnrAudit,
    pub dfs_csa_audit: DfsCsaAudit,
    pub findings: Vec<String>,
    pub withheld_reasons: Vec<String>,
}

/// Analyzes scan records to compute BSS Load, beacon tax, co-channel overlap, 6 GHz RNR, and DFS/CSA.
pub fn analyze_airtime(records: &[BssRecord]) -> AirtimeReport {
    if records.is_empty() {
        return AirtimeReport {
            verdict: AirtimeVerdict::NoEvidence,
            total_bss_count: 0,
            bss_load_records: Vec::new(),
            beacon_tax_by_channel: Vec::new(),
            co_channel_map: Vec::new(),
            rnr_audit: SixGhzRnrAudit {
                total_6ghz_bss_count: 0,
                legacy_bss_with_rnr_count: 0,
                unadvertised_6ghz_detected: false,
                notes: vec!["no scan records supplied".to_string()],
            },
            dfs_csa_audit: DfsCsaAudit {
                dfs_channels_active: Vec::new(),
                csa_events: Vec::new(),
                notes: vec!["no scan records supplied".to_string()],
            },
            findings: vec!["scan record list is empty".to_string()],
            withheld_reasons: vec!["no scan input provided".to_string()],
        };
    }

    let mut findings = Vec::new();
    let mut withheld_reasons = Vec::new();
    let mut verdict = AirtimeVerdict::Pass;

    // 1. Decode BSS Load records
    let mut bss_load_records = Vec::new();
    for bss in records {
        if let Some(ref load) = bss.bss_load {
            bss_load_records.push((bss.bssid.clone(), bss.ssid.clone(), load.clone()));
            if let Some(pct) = load.channel_utilization_pct {
                if pct > 85.0 {
                    findings.push(format!(
                        "AP {} (SSID {:?}): channel utilization saturated at {:.1}% (station count: {:?})",
                        bss.bssid, bss.ssid, pct, load.station_count
                    ));
                    if verdict == AirtimeVerdict::Pass {
                        verdict = AirtimeVerdict::SevereContention;
                    }
                }
            }
        }
    }

    // 2. Beacon Tax Estimate grouped by (band, channel)
    let mut channel_groups: HashMap<(Option<u32>, Option<String>), Vec<&BssRecord>> = HashMap::new();
    for bss in records {
        channel_groups.entry((bss.channel, bss.band.clone())).or_default().push(bss);
    }

    let mut beacon_tax_by_channel = Vec::new();
    for ((channel, band), bsses) in &channel_groups {
        let mut unique_ssids = HashSet::new();
        for b in bsses {
            if let Some(ref s) = b.ssid {
                unique_ssids.insert(s.clone());
            }
        }
        let ssid_count = if unique_ssids.is_empty() {
            bsses.len() // fallback to BSS count if SSIDs hidden
        } else {
            unique_ssids.len()
        };

        // Determine basic rate across BSSes on channel
        let min_basic = bsses.iter().filter_map(|b| b.min_basic_rate_mbps).min_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        let beacon_int = bsses.iter().filter_map(|b| b.beacon_interval_tu).next().unwrap_or(100);

        let (airtime_ms, tax_pct, withheld) = match min_basic {
            Some(rate_mbps) => {
                // Approximate standard beacon frame length: 300 bytes = 2400 bits
                let bits = 2400.0;
                let preamble_sec = if rate_mbps <= 2.0 {
                    0.000192 // 192 us long preamble (802.11b)
                } else {
                    0.000020 // 20 us preamble (OFDM)
                };
                let airtime_sec = (bits / (rate_mbps * 1_000_000.0)) + preamble_sec;
                let airtime_ms = airtime_sec * 1000.0;
                let beacons_per_sec = 1.0 / (beacon_int as f64 * 0.001024);
                let tax = (ssid_count as f64) * airtime_sec * beacons_per_sec * 100.0;
                (Some(airtime_ms), Some(tax), None)
            }
            None => {
                let reason = format!(
                    "basic rate missing from scan records on channel {:?} ({:?}); beacon tax withheld",
                    channel, band
                );
                withheld_reasons.push(reason.clone());
                (None, None, Some(reason))
            }
        };

        if let Some(tax) = tax_pct {
            if tax > 15.0 {
                findings.push(format!(
                    "channel {:?} ({}): high beacon tax: {:.1}% airtime consumed by {} SSIDs at {:.1} Mbps basic rate",
                    channel.unwrap_or(0),
                    band.as_deref().unwrap_or("unknown"),
                    tax,
                    ssid_count,
                    min_basic.unwrap_or(0.0)
                ));
                if verdict == AirtimeVerdict::Pass {
                    verdict = AirtimeVerdict::BeaconTaxHigh;
                }
            }
        }

        beacon_tax_by_channel.push(BeaconTaxEntry {
            channel: *channel,
            band: band.clone(),
            ssid_count,
            bss_count: bsses.len(),
            min_basic_rate_mbps: min_basic,
            beacon_interval_tu: Some(beacon_int),
            beacon_airtime_ms_per_beacon: airtime_ms,
            beacon_tax_pct: tax_pct,
            withheld_reason: withheld,
        });
    }

    // 3. Co-channel and Adjacent Overlap Map
    let mut co_channel_map = Vec::new();
    let mut valid_bsses: Vec<&BssRecord> = records.iter().filter(|b| b.freq_mhz.is_some() && b.channel.is_some()).collect();
    valid_bsses.sort_by_key(|b| b.freq_mhz.unwrap_or(0));

    // Group by exact primary channel
    let mut by_primary_channel: HashMap<u32, Vec<&BssRecord>> = HashMap::new();
    for b in &valid_bsses {
        if let Some(ch) = b.channel {
            by_primary_channel.entry(ch).or_default().push(b);
        }
    }

    for (ch, bsses_on_ch) in &by_primary_channel {
        let first = bsses_on_ch[0];
        let freq = first.freq_mhz.unwrap_or(0);
        let band = first.band.clone().unwrap_or_else(|| "unknown".to_string());
        let width = bsses_on_ch.iter().map(|b| b.channel_width_mhz.unwrap_or(20)).max().unwrap_or(20);
        let bssids: Vec<String> = bsses_on_ch.iter().map(|b| b.bssid.clone()).collect();
        let co_channel_count = bsses_on_ch.len();

        // Calculate overlapping BSS count
        let f_min = freq as f64 - (width as f64 / 2.0);
        let f_max = freq as f64 + (width as f64 / 2.0);

        let mut contending = Vec::new();
        for other in &valid_bsses {
            let o_freq = other.freq_mhz.unwrap_or(0) as f64;
            let o_width = other.channel_width_mhz.unwrap_or(20) as f64;
            let o_min = o_freq - (o_width / 2.0);
            let o_max = o_freq + (o_width / 2.0);

            // Check range overlap: max(f_min, o_min) < min(f_max, o_max)
            if f_min < o_max && o_min < f_max {
                contending.push(other.bssid.clone());
            }
        }

        let wide_channel_warning = if width >= 40 && contending.len() > 1 {
            let warn = format!(
                "wide channel {} MHz on channel {} overlaps with {} BSSes in dense environment",
                width, ch, contending.len()
            );
            findings.push(warn.clone());
            if verdict == AirtimeVerdict::Pass {
                verdict = AirtimeVerdict::SevereContention;
            }
            Some(warn)
        } else {
            None
        };

        co_channel_map.push(CoChannelEntry {
            channel: *ch,
            freq_mhz: freq,
            band,
            width_mhz: width,
            bssids,
            co_channel_count,
            overlapping_count: contending.len(),
            contending_bssids: contending,
            wide_channel_warning,
        });
    }

    // 4. 6 GHz RNR Presence Audit
    let total_6ghz_bss = records.iter().filter(|b| b.band.as_deref() == Some("6 GHz")).count();
    let legacy_bss_with_rnr = records.iter().filter(|b| b.band.as_deref() != Some("6 GHz") && b.rnr_6ghz_present).count();
    let unadvertised_6ghz = total_6ghz_bss > 0 && legacy_bss_with_rnr == 0;

    let mut rnr_notes = Vec::new();
    if unadvertised_6ghz {
        let note = format!(
            "{} 6 GHz BSSes detected, but zero 2.4/5 GHz BSSes advertise Reduced Neighbor Report (RNR); 6 GHz radios are undiscoverable to out-of-band scanners",
            total_6ghz_bss
        );
        findings.push(note.clone());
        rnr_notes.push(note);
        if verdict == AirtimeVerdict::Pass {
            verdict = AirtimeVerdict::Unadvertised6GhzBss;
        }
    } else if total_6ghz_bss > 0 {
        rnr_notes.push(format!(
            "6 GHz discovery active: {} 6 GHz BSSes advertised via {} legacy RNR elements",
            total_6ghz_bss, legacy_bss_with_rnr
        ));
    } else {
        rnr_notes.push("no 6 GHz BSSes present in scan".to_string());
    }

    let rnr_audit = SixGhzRnrAudit {
        total_6ghz_bss_count: total_6ghz_bss,
        legacy_bss_with_rnr_count: legacy_bss_with_rnr,
        unadvertised_6ghz_detected: unadvertised_6ghz,
        notes: rnr_notes,
    };

    // 5. DFS and CSA Notes
    let mut dfs_channels = HashSet::new();
    let mut csa_events = Vec::new();
    let mut dfs_notes = Vec::new();

    for b in records {
        if b.is_dfs {
            if let Some(ch) = b.channel {
                dfs_channels.insert(ch);
            }
        }
        if let Some(ref csa) = b.csa_details {
            csa_events.push(csa.clone());
            let note = format!(
                "AP {} announced Channel Switch to channel {} (mode: {}, count: {}); channel evacuation in progress",
                b.bssid, csa.new_channel, csa.channel_switch_mode, csa.channel_switch_count
            );
            findings.push(note.clone());
            dfs_notes.push(note);
            if verdict == AirtimeVerdict::Pass {
                verdict = AirtimeVerdict::CsaEvacuationInProgress;
            }
        }
    }

    if !dfs_channels.is_empty() {
        dfs_notes.push(format!("BSSes operating on DFS channels: {:?}", dfs_channels));
    }

    let dfs_csa_audit = DfsCsaAudit {
        dfs_channels_active: dfs_channels.into_iter().collect(),
        csa_events,
        notes: dfs_notes,
    };

    AirtimeReport {
        verdict,
        total_bss_count: records.len(),
        bss_load_records,
        beacon_tax_by_channel,
        co_channel_map,
        rnr_audit,
        dfs_csa_audit,
        findings,
        withheld_reasons,
    }
}

/// Runs pure offline scan airtime analysis on scan dump text.
pub fn run_airtime_analysis(scan_text: &str, show_ids: bool, salt: &str) -> AirtimeReport {
    let records = parse_scan_dump(scan_text, show_ids, salt);
    analyze_airtime(&records)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCAN_FIXTURE_BEACON_TAX: &str = r#"
BSS 02:00:00:00:01:01(on wlan0)
	freq: 2412
	beacon interval: 100 TUs
	SSID: VenuePublic1
	Supported rates: 1.0* 2.0* 5.5* 11.0*
	BSS Load:
		 * station count: 12
		 * channel utilisation: 100/255
BSS 02:00:00:00:01:02(on wlan0)
	freq: 2412
	beacon interval: 100 TUs
	SSID: VenueStaff2
	Supported rates: 1.0* 2.0*
BSS 02:00:00:00:01:03(on wlan0)
	freq: 2412
	beacon interval: 100 TUs
	SSID: VenueMedia3
	Supported rates: 1.0* 2.0*
BSS 02:00:00:00:01:04(on wlan0)
	freq: 2412
	beacon interval: 100 TUs
	SSID: VenueIoT4
	Supported rates: 1.0* 2.0*
BSS 02:00:00:00:01:05(on wlan0)
	freq: 2412
	beacon interval: 100 TUs
	SSID: VenueVip5
	Supported rates: 1.0* 2.0*
BSS 02:00:00:00:01:06(on wlan0)
	freq: 2412
	beacon interval: 100 TUs
	SSID: VenueOps6
	Supported rates: 1.0* 2.0*
BSS 02:00:00:00:01:07(on wlan0)
	freq: 2412
	beacon interval: 100 TUs
	SSID: VenueEmergency7
	Supported rates: 1.0* 2.0*
BSS 02:00:00:00:01:08(on wlan0)
	freq: 2412
	beacon interval: 100 TUs
	SSID: VenueVendor8
	Supported rates: 1.0* 2.0*
"#;

    const SCAN_FIXTURE_6GHZ_UNADVERTISED: &str = r#"
BSS 02:00:00:00:01:09(on wlan0)
	freq: 5180
	beacon interval: 100 TUs
	SSID: VenueDualBand
	Supported rates: 6.0* 12.0* 24.0*
BSS 02:00:00:00:01:10(on wlan0)
	freq: 5975
	beacon interval: 100 TUs
	SSID: VenueDualBand
	Supported rates: 6.0* 12.0* 24.0*
"#;

    #[test]
    fn test_beacon_tax_high_detection() {
        let report = run_airtime_analysis(SCAN_FIXTURE_BEACON_TAX, true, "test-salt");
        assert_eq!(report.verdict, AirtimeVerdict::BeaconTaxHigh);
        assert_eq!(report.total_bss_count, 8);
        assert_eq!(report.beacon_tax_by_channel.len(), 1);
        let ch1 = &report.beacon_tax_by_channel[0];
        assert_eq!(ch1.channel, Some(1));
        assert_eq!(ch1.ssid_count, 8);
        assert_eq!(ch1.min_basic_rate_mbps, Some(1.0));
        let tax = ch1.beacon_tax_pct.expect("beacon tax calculated");
        assert!(tax > 15.0, "Tax should exceed 15%, got {:.1}%", tax);
    }

    #[test]
    fn test_unadvertised_6ghz_detection() {
        let report = run_airtime_analysis(SCAN_FIXTURE_6GHZ_UNADVERTISED, true, "test-salt");
        assert_eq!(report.verdict, AirtimeVerdict::Unadvertised6GhzBss);
        assert!(report.rnr_audit.unadvertised_6ghz_detected);
        assert_eq!(report.rnr_audit.total_6ghz_bss_count, 1);
        assert_eq!(report.rnr_audit.legacy_bss_with_rnr_count, 0);
    }

    #[test]
    fn test_withholding_when_basic_rate_absent() {
        let no_rates = "BSS 02:00:00:00:01:11\n\tfreq: 5180\n\tSSID: TestNet\n";
        let report = run_airtime_analysis(no_rates, true, "test-salt");
        assert_eq!(report.total_bss_count, 1);
        let ch = &report.beacon_tax_by_channel[0];
        assert!(ch.beacon_tax_pct.is_none());
        assert!(ch.withheld_reason.as_ref().unwrap().contains("basic rate missing"));
    }
}
