//! Audio/Video streaming (RFC 3550 RTP and ST 2110-21 pacing) CLI command (`av-stream`).

use colored::*;

#[cfg(target_os = "linux")]
use std::time::{Duration, Instant};

use fraggle_packet::fuzzing::is_root;
use fraggle_packet::network_tests::av_stream::{parse_av_pcap, AvStreamReport, St2110PacingResult};

#[derive(clap::Args, Debug, Clone)]
pub struct AvStreamArgs {
    /// PCAP or pcapng capture file to analyze (works on any OS without root)
    #[arg(long)]
    pub pcap: Option<String>,

    /// Network interface for live capture (requires root/CAP_NET_RAW)
    #[arg(short, long)]
    pub interface: Option<String>,

    /// Live capture duration in seconds
    #[arg(long, default_value_t = 10)]
    pub duration_secs: u64,

    /// RTP timestamp clock rate in Hz (e.g. 48000 for audio/AES67, 90000 for video)
    #[arg(long, default_value_t = 48000)]
    pub clock_rate: u32,

    /// Declared SMPTE ST 2110-21 frame rate in fps (e.g. 50.0, 59.94, 60.0)
    #[arg(long)]
    pub st2110_fps: Option<f64>,

    /// Declared SMPTE ST 2110-21 packets per frame (e.g. 1080)
    #[arg(long)]
    pub st2110_pkts_per_frame: Option<u32>,

    /// Declared SMPTE ST 2110-21 sender type (narrow, narrow-linear, wide)
    #[arg(long, default_value = "narrow")]
    pub st2110_type: String,

    /// Output report as JSON
    #[arg(long)]
    pub json: bool,
}

pub fn run(args: &AvStreamArgs) {
    if let Some(pcap_path) = &args.pcap {
        match parse_av_pcap(
            pcap_path,
            args.clock_rate,
            args.st2110_fps,
            args.st2110_pkts_per_frame,
            &args.st2110_type,
        ) {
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
        use fraggle_packet::network_tests::av_stream::analyze_av_frames;

        let iface = args.interface.as_deref().unwrap_or("eth0");
        let filter = Box::new(|slice: &[u8]| {
            // Match UDP frames that have at least 12 bytes of RTP payload with version 2
            if slice.len() >= 42 {
                let ihl = ((slice[14] & 0x0F) as usize) * 4;
                if slice[23] == 17 && slice.len() >= 14 + ihl + 8 + 12 {
                    let rtp_start = 14 + ihl + 8;
                    return (slice[rtp_start] >> 6) == 2;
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

                let report = analyze_av_frames(
                    &captured,
                    args.clock_rate,
                    args.st2110_fps,
                    args.st2110_pkts_per_frame,
                    &args.st2110_type,
                );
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

fn render_report(report: &AvStreamReport, json: bool) {
    if json {
        println!("{}", serde_json::to_string_pretty(report).unwrap());
        return;
    }

    println!("{}", "== Audio/Video Stream Quality Report (RFC 3550 RTP) ==".cyan().bold());
    println!(
        "  Packets: {} total, {} RTP packets across {} stream(s)",
        report.packets_total,
        report.rtp_packets,
        report.streams_observed.len()
    );
    println!("  Capture window duration: {:.2}s", report.duration_secs);

    for s in &report.streams {
        println!(
            "\n  Stream SSRC 0x{:08x} (PT: {})",
            s.ssrc, s.payload_type
        );
        println!(
            "    Received: {} packets | Expected: {} | Lost: {} ({:.2}%) | Reordered: {}",
            s.packets_received, s.packets_expected, s.packets_lost, s.loss_rate_pct, s.packets_reordered
        );
        println!(
            "    RFC 3550 Interarrival Jitter: {:.3}ms ({:.1} timestamp units)",
            s.rfc3550_jitter_ms, s.rfc3550_jitter_units
        );
        if let (Some(pps), Some(kbps)) = (s.packet_rate_pps, s.mean_bitrate_kbps) {
            println!("    Throughput: {:.1} pps | Mean Bitrate: {:.1} kbps", pps, kbps);
        }
    }

    println!("\n  SMPTE ST 2110-21 Pacing Model:");
    match &report.st2110_pacing {
        St2110PacingResult::Withheld { reason } => {
            println!("    Status: {} ({})", "Withheld".yellow(), reason.dimmed());
        }
        St2110PacingResult::Evaluated {
            sender_type,
            frame_rate_fps,
            packets_per_frame,
            cmax_packets_threshold,
            max_cmax_observed,
            vrx_fullness_max,
            pacing_compliant,
            violations,
        } => {
            let comp_str = if *pacing_compliant {
                "Compliant".green().bold()
            } else {
                "VIOLATION".red().bold()
            };
            println!(
                "    Sender: {} | Target: {:.2} fps, {} pkts/frame | Result: {}",
                sender_type, frame_rate_fps, packets_per_frame, comp_str
            );
            println!(
                "    CMAX observed: {:.1} pkts (threshold: {:.1}) | Peak VRX: {:.1} pkts",
                max_cmax_observed, cmax_packets_threshold, vrx_fullness_max
            );
            for v in violations {
                println!("    Violation: {}", v.red());
            }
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
