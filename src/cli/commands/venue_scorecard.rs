//! CLI subcommand for `venue-scorecard`: weighted A-F network venue evaluation with GAP-073 coverage rules.

use colored::*;
use std::collections::HashMap;
use std::fs;
use std::path::Path;

use fraggle_packet::network_tests::result_reader::read_results_from_path;
use fraggle_packet::network_tests::venue_scorecard::compute_venue_scorecard;

#[derive(clap::Args, Debug)]
pub struct VenueScorecardArgs {
    /// Result JSON file or directory containing result JSON files (can be repeated)
    #[arg(short, long = "input")]
    pub input: Vec<String>,

    /// Additional input result JSON files or directories
    #[arg(value_name = "FILES_OR_DIR")]
    pub paths: Vec<String>,

    /// Path to custom weights JSON file or JSON string (e.g. '{"Wireless": 20.0}')
    #[arg(long = "weights")]
    pub weights: Option<String>,

    /// Minimum category coverage required to assign an overall grade (0.0 - 1.0, default: 0.70)
    #[arg(long = "min-coverage", default_value_t = 0.70)]
    pub min_coverage: f64,

    /// Write standalone HTML audit report to file (zero external assets)
    #[arg(long = "html")]
    pub html: Option<String>,

    /// Write JUnit XML report to file
    #[arg(long = "junit")]
    pub junit: Option<String>,

    /// Emit result as JSON
    #[arg(long)]
    pub json: bool,
}

pub fn run(args: &VenueScorecardArgs) {
    let mut input_paths = args.input.clone();
    input_paths.extend(args.paths.clone());

    if input_paths.is_empty() {
        let msg = "missing required input: provide at least one result JSON file or directory via --input or positional arguments";
        if args.json {
            let refusal = serde_json::json!({
                "command": "venue-scorecard",
                "verdict": "Refusal",
                "reason": msg,
            });
            println!("{}", serde_json::to_string_pretty(&refusal).unwrap());
            std::process::exit(1);
        }
        eprintln!("{} {}", "✗".red(), msg);
        std::process::exit(1);
    }

    let mut all_results = Vec::new();
    for p_str in &input_paths {
        let path = Path::new(p_str);
        match read_results_from_path(path) {
            Ok(mut res) => all_results.append(&mut res),
            Err(e) => {
                let msg = format!("failed to read results from {:?}: {}", path, e);
                if args.json {
                    let refusal = serde_json::json!({
                        "command": "venue-scorecard",
                        "verdict": "Refusal",
                        "reason": msg,
                    });
                    println!("{}", serde_json::to_string_pretty(&refusal).unwrap());
                    return;
                }
                eprintln!("{} {}", "✗".red(), msg);
                std::process::exit(1);
            }
        }
    }

    if all_results.is_empty() {
        let msg = "no valid result JSON files found in provided input paths";
        if args.json {
            let refusal = serde_json::json!({
                "command": "venue-scorecard",
                "verdict": "Refusal",
                "reason": msg,
            });
            println!("{}", serde_json::to_string_pretty(&refusal).unwrap());
            return;
        }
        eprintln!("{} {}", "✗".red(), msg);
        std::process::exit(1);
    }

    // Parse optional weights override
    let weights_map: Option<HashMap<String, f64>> = if let Some(ref w_str) = args.weights {
        if let Ok(map) = serde_json::from_str::<HashMap<String, f64>>(w_str) {
            Some(map)
        } else if let Ok(content) = fs::read_to_string(w_str) {
            match serde_json::from_str::<HashMap<String, f64>>(&content) {
                Ok(map) => Some(map),
                Err(e) => {
                    eprintln!("{} Warning: invalid weights JSON in file {:?}: {}", "▲".yellow(), w_str, e);
                    None
                }
            }
        } else {
            eprintln!("{} Warning: could not parse --weights JSON argument", "▲".yellow());
            None
        }
    } else {
        None
    };

    let report = compute_venue_scorecard(&all_results, weights_map.as_ref(), args.min_coverage);

    if let Some(ref html_path) = args.html {
        if let Err(e) = fs::write(html_path, report.render_html()) {
            eprintln!("{} Failed to write HTML scorecard to {:?}: {}", "✗".red(), html_path, e);
        }
    }

    if let Some(ref junit_path) = args.junit {
        if let Err(e) = fs::write(junit_path, report.render_junit()) {
            eprintln!("{} Failed to write JUnit XML to {:?}: {}", "✗".red(), junit_path, e);
        }
    }

    if args.json {
        println!("{}", serde_json::to_string_pretty(&report).unwrap());
    } else {
        println!("{}", "============================================================".blue());
        println!("  VENUE AUDIT SCORECARD: GRADE {}", report.overall_grade.bold());
        println!("{}", "============================================================".blue());

        if let Some(score) = report.overall_score {
            println!("  Overall Score:      {:.1}%", score);
        } else {
            println!("  Overall Score:      WITHHELD");
        }
        println!("  Category Coverage:  {:.1}% (threshold: {:.1}%)", report.category_coverage_pct, report.coverage_threshold_pct);
        println!("  Categories Graded:  {} of {}", report.graded_categories, report.total_categories);
        println!("  Results Ingested:   {}", report.total_results_evaluated);

        if let Some(ref reason) = report.withheld_reason {
            println!();
            println!("  {} {}", "Notice:".yellow().bold(), reason);
        }

        println!();
        println!("{:<22} {:<8} {:<10} {:<10} {:<15}", "Category", "Weight", "Grade", "Score", "Evaluated");
        println!("{}", "-".repeat(65));
        for cat in &report.categories {
            let score_str = cat.score.map(|s| format!("{:.1}%", s)).unwrap_or_else(|| "-".to_string());
            let grade_display = match cat.grade.as_str() {
                "A" | "B" => cat.grade.green().bold(),
                "C" => cat.grade.yellow().bold(),
                "D" | "F" => cat.grade.red().bold(),
                _ => cat.grade.normal(),
            };
            println!(
                "{:<22} {:<8.0}% {:<10} {:<10} {} probes ({} pass, {} find)",
                cat.category,
                cat.weight,
                grade_display,
                score_str,
                cat.commands_evaluated.len(),
                cat.pass_count,
                cat.finding_count
            );
        }
    }
}
