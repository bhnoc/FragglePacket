//! PTP IEEE 1588 health analysis CLI command (`ptp-health`).

use colored::*;

#[cfg(target_os = "linux")]
use std::time::{Duration, Instant};

use fraggle_packet::fuzzing::is_root;
use fraggle_packet::network_tests::ptp_health::{parse_ptp_pcap, PtpReport};

#[derive(clap::Args, Debug, Clone)]
pub struct PtpHealthArgs {
    /// PCAP or pcapng capture file to analyze (works on any OS without root)
    #[arg(long)]
    pub pcap: Option<String>,

    /// Network interface for live capture (requires root/CAP_NET_RAW)
    #[arg(short, long)]
    pub interface: Option<String>,

    /// Live capture duration in seconds
    #[arg(long, default_value_t = 10)]
    pub duration_secs: u64,

    /// Output report as JSON
    #[arg(long)]
    pub json: bool,
}

pub fn run(args: &PtpHealthArgs) {
    if let Some(pcap_path) = &args.pcap {
        match parse_ptp_pcap(pcap_path) {
            Ok(report) => render_report(&report, args.json),
            Err(e) => {
                if args.json {
                    let refusal = serde_json::json!({
                        "status": "refusal",
                        "verdict": "Error",
                        "reason": format!("failed to read pcap file: {e}")
                    });
                    println!("{}", serde_json::to_string_pretty(&refusal).unwrap());
                    return;
                }
                eprintln!("{} failed to read pcap file: {}", "✗".red(), e);
                std::process::exit(1);
            }
        }
        return;
    }

    // Live capture mode
    if !is_root() {
        if args.json {
            let refusal = serde_json::json!({
                "status": "refusal",
                "verdict": "NoEvidence",
                "reason": "live capture requires root privileges; run with sudo or supply --pcap <file> for offline capture analysis"
            });
            println!("{}", serde_json::to_string_pretty(&refusal).unwrap());
            return;
        }
        eprintln!(
            "{} live capture requires root privileges; run with sudo or supply --pcap <file> for offline capture analysis",
            "✗".red()
        );
        std::process::exit(1);
    }

    // Live capture on supported platform
    #[cfg(target_os = "linux")]
    {
        use fraggle_packet::fuzzing::capture::start_capture;
        use fraggle_packet::network_tests::ptp_health::{
            analyze_ptp_frames, PTP_EVENT_PORT, PTP_GENERAL_PORT, PTP_ETHERTYPE,
        };

        let iface = args.interface.as_deref().unwrap_or("eth0");
        let filter = Box::new(|slice: &[u8]| {
            if slice.len() < 14 {
                return false;
            }
            let ethertype = u16::from_be_bytes([slice[12], slice[13]]);
            if ethertype == PTP_ETHERTYPE {
                return true;
            }
            if ethertype == 0x0800 && slice.len() >= 34 {
                let ihl = ((slice[14] & 0x0F) as usize) * 4;
                if slice[23] == 17 && slice.len() >= 14 + ihl + 4 {
                    let dst_port = u16::from_be_bytes([slice[14 + ihl + 2], slice[14 + ihl + 3]]);
                    if dst_port == PTP_EVENT_PORT || dst_port == PTP_GENERAL_PORT {
                        return true;
                    }
                }
            }
            false
        });

        match start_capture(iface, filter) {
            Ok(handle) => {
                let start = Instant::now();
                let dur = Duration::from_secs(args.duration_secs);
                let mut captured = Vec::new();

                while start.elapsed() < dur {
                    if let Some(frame) = handle.recv_timeout(Duration::from_millis(200)) {
                        captured.push((start.elapsed(), frame.data));
                    }
                }
                handle.stop();

                let report = analyze_ptp_frames(&captured);
                render_report(&report, args.json);
            }
            Err(e) => {
                if args.json {
                    let refusal = serde_json::json!({
                        "status": "refusal",
                        "verdict": "NoEvidence",
                        "reason": format!("failed to start live capture on interface '{iface}': {e}")
                    });
                    println!("{}", serde_json::to_string_pretty(&refusal).unwrap());
                    return;
                }
                eprintln!("{} live capture failed: {}", "✗".red(), e);
                std::process::exit(1);
            }
        }
    }

    #[cfg(not(target_os = "linux"))]
    {
        if args.json {
            let refusal = serde_json::json!({
                "status": "refusal",
                "verdict": "NoEvidence",
                "reason": "raw socket live capture is only supported on Linux; supply --pcap <file> for offline capture analysis on this host"
            });
            println!("{}", serde_json::to_string_pretty(&refusal).unwrap());
            return;
        }
        eprintln!(
            "{} raw socket live capture is only supported on Linux; supply --pcap <file> for offline analysis",
            "✗".red()
        );
        std::process::exit(1);
    }
}

fn render_report(report: &PtpReport, json: bool) {
    if json {
        println!("{}", serde_json::to_string_pretty(report).unwrap());
        return;
    }

    println!("{}", "== IEEE 1588 PTPv2 Health Report ==".cyan().bold());
    println!(
        "  Packets: {} total, {} PTP (Announce: {}, Sync: {}, Follow_Up: {})",
        report.packets_total,
        report.ptp_packets,
        report.announce_count,
        report.sync_count,
        report.follow_up_count
    );
    println!("  Capture window duration: {:.2}s", report.duration_secs);

    if report.domains_observed.is_empty() {
        println!("  Domains observed: {}", "none".yellow());
    } else if report.domains_observed.len() > 1 {
        println!(
            "  Domains observed: {:?} {}",
            report.domains_observed,
            "(MISMATCH DETECTED - Grimlin 4)".red().bold()
        );
    } else {
        println!("  Domains observed: {:?}", report.domains_observed);
    }

    println!("  Grandmasters observed: {}", report.grandmasters.len());
    for gm in &report.grandmasters {
        println!(
            "    - ID: {} | Class: {} ({}) | Accuracy: {} | Source: {}",
            gm.clock_identity.green().bold(),
            gm.clock_class,
            gm.clock_class_description,
            gm.clock_accuracy_description,
            gm.time_source_description
        );
        println!(
            "      Priority1: {} | Priority2: {} | StepsRemoved: {} | Domains: {:?}",
            gm.priority1, gm.priority2, gm.steps_removed, gm.domains
        );
    }

    if let Some(mean_corr) = report.mean_correction_ns {
        println!("  Mean correctionField: {:.3} ns (max: {:.3} ns)", mean_corr, report.max_correction_ns.unwrap_or(0.0));
    }

    if let Some(sync_stat) = &report.sync_intervals {
        println!(
            "  Sync intervals: mean {:.4}s (jitter: {:.2}ms, min: {:.4}s, max: {:.4}s)",
            sync_stat.mean_interval_secs, sync_stat.jitter_ms, sync_stat.min_interval_secs, sync_stat.max_interval_secs
        );
    }

    if let Some(ann_stat) = &report.announce_intervals {
        println!(
            "  Announce intervals: mean {:.4}s (min: {:.4}s, max: {:.4}s)",
            ann_stat.mean_interval_secs, ann_stat.min_interval_secs, ann_stat.max_interval_secs
        );
    }

    println!(
        "  Sub-microsecond accuracy claim: {} ({})",
        report.accuracy_claim.status.yellow().bold(),
        report.accuracy_claim.reason.dimmed()
    );

    println!("  Verdicts:");
    for v in &report.verdicts {
        let tag = match v.severity.as_str() {
            "Healthy" => format!("[{}]", v.severity).green(),
            "Warning" => format!("[{}]", v.severity).yellow().bold(),
            "Error" => format!("[{}]", v.severity).red().bold(),
            _ => format!("[{}]", v.severity).dimmed(),
        };
        println!("    {} {}: {}", tag, v.verdict_type, v.description);
    }
}
