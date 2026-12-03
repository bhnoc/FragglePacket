//! CLI subcommand `rfc6349`: RFC 6349 TCP throughput, BDP, efficiency, and buffer delay benchmark.

use colored::*;
use fraggle_packet::network_tests::perf_responder::{run_perf_responder, PerfResponderConfig};
use fraggle_packet::network_tests::rfc6349::{run_rfc6349_suite, Rfc6349Config};

#[derive(clap::Args, Debug)]
pub struct Rfc6349Args {
    /// Target host:port (e.g. 192.0.2.1:19860 or 'loopback' for offline testing).
    #[arg(long, default_value = "loopback")]
    pub target: String,

    /// Duration of TCP load transfer in seconds (bounding required unless --max-bytes is given).
    #[arg(long)]
    pub duration_secs: Option<u64>,

    /// Maximum bytes to transfer (bounding required unless --duration-secs is given).
    #[arg(long)]
    pub max_bytes: Option<u64>,

    /// Measured or provisioned bottleneck bandwidth in Mbps (required for BDP and TTR).
    #[arg(long)]
    pub bottleneck_mbps: Option<f64>,

    /// Expected TCP MSS in octets.
    #[arg(long)]
    pub mss_bytes: Option<u32>,

    /// Run as responder service instead of test client.
    #[arg(long)]
    pub serve: bool,

    /// Responder listen address when --serve is used.
    #[arg(long, default_value = "0.0.0.0:19860")]
    pub listen: String,

    /// Responder duration in seconds when --serve is used.
    #[arg(long)]
    pub serve_duration_secs: Option<u64>,

    /// Emit JSON output.
    #[arg(long)]
    pub json: bool,
}

pub fn run(args: &Rfc6349Args) {
    if args.serve {
        let resp_report = run_perf_responder(&PerfResponderConfig {
            bind_addr: args.listen.clone(),
            duration_secs: args.serve_duration_secs.or(Some(60)),
            max_packets: None,
        });
        if args.json {
            println!("{}", serde_json::to_string_pretty(&resp_report).unwrap());
            if resp_report.status == "refused" {
                std::process::exit(1);
            }
        } else {
            println!("RFC 6349 responder finished: {:?}", resp_report);
        }
        return;
    }

    let config = Rfc6349Config {
        target: args.target.clone(),
        duration_secs: args.duration_secs,
        max_bytes: args.max_bytes,
        bottleneck_mbps: args.bottleneck_mbps,
        mss_bytes: args.mss_bytes,
        simulate_zero_loaded_samples: false, simulate_negative_buffer_delay: false,
    };

    let report = run_rfc6349_suite(&config);

    if args.json {
        println!("{}", serde_json::to_string_pretty(&report).unwrap());
        if report.status == "refused" {
            std::process::exit(1);
        }
        return;
    }

    if report.status == "refused" {
        eprintln!(
            "{} {}",
            "REFUSED:".red().bold(),
            report.refusal_reason.as_deref().unwrap_or("bounding or target required")
        );
        std::process::exit(1);
    }

    println!("{}", format!("== RFC 6349 Benchmark: {} ==", report.target).cyan().bold());
    let mtu_str = match &report.mtu_bytes.value {
        Some(v) => format!("{} bytes", v),
        None => format!("[Withheld: {}]", report.mtu_bytes.reason.as_deref().unwrap_or("")),
    };
    let mss_str = match &report.mss_bytes.value {
        Some(v) => format!("{} bytes", v),
        None => format!("[Withheld: {}]", report.mss_bytes.reason.as_deref().unwrap_or("")),
    };
    println!("  MTU / MSS: {} / {}", mtu_str, mss_str);

    let baseline = match &report.baseline_rtt_ms.value {
        Some(v) => format!("{:.2} ms", v),
        None => "[Withheld]".to_string(),
    };
    println!("  Baseline RTT: {}", baseline);

    let bdp = match &report.bdp_bytes.value {
        Some(v) => format!("{} bytes ({:.2} KB)", v, *v as f64 / 1024.0),
        None => format!("[Withheld: {}]", report.bdp_bytes.reason.as_deref().unwrap_or("")),
    };
    println!("  BDP: {}", bdp);

    let tp = match &report.actual_throughput_mbps.value {
        Some(v) => format!("{:.2} Mbps", v),
        None => "[Withheld]".to_string(),
    };
    println!("  Actual TCP Throughput: {}", tp);

    let eff = match &report.tcp_efficiency_pct.value {
        Some(v) => format!("{:.2}%", v),
        None => "[Withheld]".to_string(),
    };
    println!("  TCP Efficiency: {}", eff);

    let buf_delay = match &report.buffer_delay_pct.value {
        Some(v) => format!("{:.2}%", v),
        None => format!("[Withheld: {}]", report.buffer_delay_pct.reason.as_deref().unwrap_or("")),
    };
    println!("  Buffer Delay: {}", buf_delay);

    let ttr = match &report.transfer_time_ratio.value {
        Some(v) => format!("{:.2}", v),
        None => format!("[Withheld: {}]", report.transfer_time_ratio.reason.as_deref().unwrap_or("")),
    };
    println!("  Transfer Time Ratio (TTR): {}", ttr);
}
