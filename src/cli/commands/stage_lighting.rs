//! Stage lighting (sACN E1.31 and Art-Net) analysis CLI command (`stage-lighting`).

use colored::*;

#[cfg(target_os = "linux")]
use std::time::{Duration, Instant};

use fraggle_packet::fuzzing::is_root;
use fraggle_packet::network_tests::stage_lighting::{parse_lighting_pcap, LightingReport};

#[derive(clap::Args, Debug, Clone)]
pub struct StageLightingArgs {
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

pub fn run(args: &StageLightingArgs) {
    if let Some(pcap_path) = &args.pcap {
        match parse_lighting_pcap(pcap_path) {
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

    #[cfg(target_os = "linux")]
    {
        use fraggle_packet::fuzzing::capture::start_capture;
        use fraggle_packet::network_tests::stage_lighting::{
            analyze_lighting_frames, ARTNET_PORT, SACN_PORT,
        };

        let iface = args.interface.as_deref().unwrap_or("eth0");
        let filter = Box::new(|slice: &[u8]| {
            if slice.len() < 14 {
                return false;
            }
            if slice.len() >= 34 {
                let ihl = ((slice[14] & 0x0F) as usize) * 4;
                if slice[23] == 17 && slice.len() >= 14 + ihl + 4 {
                    let dst_port = u16::from_be_bytes([slice[14 + ihl + 2], slice[14 + ihl + 3]]);
                    if dst_port == SACN_PORT || dst_port == ARTNET_PORT {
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

                let report = analyze_lighting_frames(&captured);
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

fn render_report(report: &LightingReport, json: bool) {
    if json {
        println!("{}", serde_json::to_string_pretty(report).unwrap());
        return;
    }

    println!("{}", "== Stage Lighting Health Report (sACN / Art-Net) ==".cyan().bold());
    println!(
        "  Packets: {} total, {} lighting (sACN: {}, Art-Net: {})",
        report.packets_total, report.lighting_packets, report.sacn_packets, report.artnet_packets
    );
    println!("  Capture window duration: {:.2}s", report.duration_secs);
    println!("  Universes observed: {:?}", report.universes_observed);

    for uni in &report.universes {
        let rate_str = match uni.packet_rate_pps {
            Some(r) => format!("{:.1} pps", r),
            None => "withheld (short window)".yellow().to_string(),
        };
        println!(
            "\n  Universe {} [{}] - {} packets, {}, gaps: {}",
            uni.universe.to_string().green().bold(),
            uni.protocol,
            uni.packet_count,
            rate_str,
            uni.total_sequence_gaps
        );

        if uni.contention.has_contention {
            println!(
                "    Contention: {} - {}",
                uni.contention.contention_type.red().bold(),
                uni.contention.description
            );
        } else {
            println!("    Contention: {}", "None (single source)".green());
        }

        println!("    Sources ({}):", uni.sources.len());
        for src in &uni.sources {
            let name_str = src.source_name.as_deref().unwrap_or(&src.source_id);
            let prio_str = match src.priority {
                Some(p) => format!("priority {}", p),
                None => "no priority (Art-Net)".dimmed().to_string(),
            };
            let rate_str = match src.packet_rate_pps {
                Some(r) => format!("{:.1} pps", r),
                None => "withheld".dimmed().to_string(),
            };
            println!(
                "      - {} [{}] ({}, {}, gaps: {})",
                name_str.cyan(),
                src.protocol,
                prio_str,
                rate_str,
                src.sequence_gaps
            );
        }
    }

    println!("\n  Verdicts:");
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
