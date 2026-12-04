//! CLI subcommand `dscp-sweep`: DiffServ DSCP priority degradation and marking survival sweep.

use colored::*;
use fraggle_packet::network_tests::dscp_sweep::{
    run_dscp_sweep, DscpSweepConfig, STANDARD_DSCP_CLASSES,
};
use fraggle_packet::network_tests::flow_dscp_matrix::DscpSurvival;
use fraggle_packet::network_tests::perf_responder::{run_perf_responder, PerfResponderConfig};

#[derive(clap::Args, Debug)]
pub struct DscpSweepArgs {
    /// Target host:port (e.g. 192.0.2.1:19860 or 'loopback' for offline testing).
    #[arg(long, default_value = "loopback")]
    pub target: String,

    /// Comma-separated list of DSCP integer values to sweep (default standard CS0..CS6 classes).
    #[arg(long)]
    pub dscp_classes: Option<String>,

    /// Number of probes to transmit per DSCP class (bounding required).
    #[arg(long, default_value_t = 10)]
    pub probes_per_class: usize,

    /// Maximum total duration in seconds.
    #[arg(long)]
    pub duration_secs: Option<u64>,

    /// Per-probe timeout in milliseconds.
    #[arg(long, default_value_t = 500)]
    pub timeout_ms: u64,

    /// Simulate receiver unable to read DSCP back (verifies NoEvidence gating).
    #[arg(long)]
    pub simulate_no_read_back: bool,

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

pub fn run(args: &DscpSweepArgs) {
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
            println!("DSCP sweep responder finished: {:?}", resp_report);
        }
        return;
    }

    let parsed_classes = match &args.dscp_classes {
        Some(s) => s
            .split(',')
            .filter_map(|p| p.trim().parse::<u8>().ok())
            .collect(),
        None => STANDARD_DSCP_CLASSES.to_vec(),
    };

    let config = DscpSweepConfig {
        target: args.target.clone(),
        dscp_classes: parsed_classes,
        probes_per_class: args.probes_per_class,
        duration_secs: args.duration_secs,
        timeout_ms: args.timeout_ms,
        simulate_no_read_back: args.simulate_no_read_back,
    };

    let report = run_dscp_sweep(&config);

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

    println!("{}", format!("== DSCP Sweep: {} ==", report.target).cyan().bold());
    println!("  Receiver Read-Back Confirmed: {}", report.receiver_read_back_confirmed);
    println!("  Verdict: {}", report.verdict);
    println!();
    println!(
        "{:<8} {:<24} {:<14} {:<12} {:<14}",
        "DSCP", "Class Name", "Survival", "Loss (%)", "Latency (ms)"
    );
    println!("{}", "-".repeat(72));

    for r in &report.results {
        let surv_str = match r.survival {
            DscpSurvival::Survived => "Survived".green(),
            DscpSurvival::AlteredOnPath => "Bleached".red(),
            DscpSurvival::Unverified => "Unverified".yellow(),
        };
        let loss_str = match &r.loss_pct.value {
            Some(v) => format!("{:.1}%", v),
            None => "[Withheld]".to_string(),
        };
        let lat_str = match &r.latency_mean_ms.value {
            Some(v) => format!("{:.2}", v),
            None => "[Withheld]".to_string(),
        };
        println!(
            "{:<8} {:<24} {:<14} {:<12} {:<14}",
            r.dscp_val, r.class_name, surv_str, loss_str, lat_str
        );
    }
}
