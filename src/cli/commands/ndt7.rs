//! CLI subcommand `ndt7`: M-Lab ndt7 WebSocket-based active WAN speed test client.

use colored::*;
use fraggle_packet::network_tests::ndt7::{run_ndt7_client, Ndt7Config};
use fraggle_packet::network_tests::perf_responder::{run_perf_responder, PerfResponderConfig};

#[derive(clap::Args, Debug)]
pub struct Ndt7Args {
    /// Operator-supplied server URL (e.g. ws://192.0.2.1:19860 or 'loopback' for offline testing).
    #[arg(long)]
    pub server: Option<String>,

    /// Maximum duration of test in seconds (bounding required unless --max-bytes is given).
    #[arg(long)]
    pub duration_secs: Option<u64>,

    /// Maximum bytes to transfer (bounding required unless --duration-secs is given).
    #[arg(long)]
    pub max_bytes: Option<u64>,

    /// Skip download test.
    #[arg(long)]
    pub no_download: bool,

    /// Skip upload test.
    #[arg(long)]
    pub no_upload: bool,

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

pub fn run(args: &Ndt7Args) {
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
            println!("ndt7 responder finished: {:?}", resp_report);
        }
        return;
    }

    let config = Ndt7Config {
        server: args.server.clone(),
        duration_secs: args.duration_secs,
        max_bytes: args.max_bytes,
        run_download: !args.no_download,
        run_upload: !args.no_upload,
    };

    let report = run_ndt7_client(&config);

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
            report.refusal_reason.as_deref().unwrap_or("operator-supplied --server required")
        );
        std::process::exit(1);
    }

    println!("{}", format!("== ndt7 Speed Test: {} ==", report.server.as_deref().unwrap_or("")).cyan().bold());
    println!("  Protocol: {}", report.protocol_status.yellow());

    let dl = match &report.download_mbps.value {
        Some(v) => format!("{:.2} Mbps", v),
        None => "[Withheld]".to_string(),
    };
    println!("  Download: {} ({} bytes)", dl, report.download_bytes);

    let ul = match &report.upload_mbps.value {
        Some(v) => format!("{:.2} Mbps", v),
        None => "[Withheld]".to_string(),
    };
    println!("  Upload:   {} ({} bytes)", ul, report.upload_bytes);

    let rtt = match &report.min_rtt_ms.value {
        Some(v) => format!("{:.2} ms", v),
        None => "[Withheld]".to_string(),
    };
    println!("  Min RTT:  {}", rtt);
    println!("  Elapsed:  {:.2}s", report.elapsed_secs);
}
