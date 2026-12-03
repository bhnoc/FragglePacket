//! CLI command for statistical flap detection (`flap-detect`).

use colored::*;
use std::fs;
use std::io::{self, Read};
use std::str::FromStr;

use fraggle_packet::stats::flap_detect::{
    detect_flaps, parse_series_input, FlapDetectOutcome, FlapMethod,
};

#[derive(clap::Args, Debug)]
pub struct FlapDetectArgs {
    /// Input file containing time series (JSON array or one number per line). Defaults to stdin.
    #[arg(long)]
    pub file: Option<String>,

    /// Detection algorithm: cusum, pelt, or both.
    #[arg(long, default_value = "both")]
    pub method: String,

    /// Minimum sample gate threshold. Datasets smaller than this produce a refusal.
    #[arg(long, default_value_t = 20)]
    pub min_samples: usize,

    /// Seed for reproducible RNG operations.
    #[arg(long, default_value_t = 42)]
    pub seed: u64,

    /// Unit label for metric values.
    #[arg(long, default_value = "ms")]
    pub unit: String,

    /// Output format as structured JSON.
    #[arg(long)]
    pub json: bool,
}

pub fn run(args: &FlapDetectArgs) {
    let raw_input = match &args.file {
        Some(path) if path != "-" => match fs::read_to_string(path) {
            Ok(content) => content,
            Err(e) => {
                if args.json {
                    println!(
                        "{}",
                        serde_json::json!({
                            "status": "error",
                            "error": format!("failed to read file '{}': {}", path, e),
                        })
                    );
                } else {
                    eprintln!("Error reading file '{}': {}", path, e);
                }
                return;
            }
        },
        _ => {
            let mut buf = String::new();
            if let Err(e) = io::stdin().read_to_string(&mut buf) {
                if args.json {
                    println!(
                        "{}",
                        serde_json::json!({
                            "status": "error",
                            "error": format!("failed to read stdin: {}", e),
                        })
                    );
                } else {
                    eprintln!("Error reading stdin: {}", e);
                }
                return;
            }
            buf
        }
    };

    let series = match parse_series_input(&raw_input) {
        Ok(s) => s,
        Err(e) => {
            if args.json {
                println!(
                    "{}",
                    serde_json::json!({
                        "status": "error",
                        "error": format!("invalid input series: {}", e),
                    })
                );
            } else {
                eprintln!("Input error: {}", e);
            }
            return;
        }
    };

    let method = match FlapMethod::from_str(&args.method) {
        Ok(m) => m,
        Err(e) => {
            if args.json {
                println!(
                    "{}",
                    serde_json::json!({
                        "status": "error",
                        "error": e,
                    })
                );
            } else {
                eprintln!("Method error: {}", e);
            }
            return;
        }
    };

    let outcome = detect_flaps(&series, method, args.min_samples, &args.unit);

    if args.json {
        println!("{}", serde_json::to_string_pretty(&outcome).unwrap());
        return;
    }

    match &outcome {
        FlapDetectOutcome::Refused {
            reason,
            sample_count,
            min_samples,
        } => {
            println!("{}", "== Flap Detection: WITHHELD ==".yellow().bold());
            println!("  samples: {} (minimum required: {})", sample_count, min_samples);
            println!("  reason: {}", reason.red().bold());
        }
        FlapDetectOutcome::Ok {
            unit,
            method,
            sample_count,
            change_points,
            ..
        } => {
            println!("{}", "== Flap Detection ==".cyan().bold());
            println!(
                "  samples: {} | method: {:?} | unit: {}",
                sample_count, method, unit
            );
            if change_points.is_empty() {
                println!("  {}", "No regime changes or link flaps detected.".green());
            } else {
                println!("  Detected {} change point(s):", change_points.len());
                for (i, cp) in change_points.iter().enumerate() {
                    let sign = if cp.magnitude >= 0.0 { "+" } else { "" };
                    println!(
                        "  #{}: index {} [{}] before: {:.2}{} -> after: {:.2}{} (shift: {}{:.2}{})",
                        i + 1,
                        cp.index,
                        cp.method,
                        cp.before_mean,
                        unit,
                        cp.after_mean,
                        unit,
                        sign,
                        cp.magnitude,
                        unit,
                    );
                }
            }
        }
    }
}
