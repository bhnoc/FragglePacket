//! CLI subcommand for `bgp-edge`: BGP edge prefix and RPKI ROA validation.

use colored::*;
use std::fs;
use std::time::SystemTime;

use fraggle_packet::network_tests::bgp_edge::{
    validate_bgp_edge, BgpEdgeReport, RoaValidity, RoasExport, RoutesFeed,
};

#[derive(clap::Args, Debug)]
pub struct BgpEdgeArgs {
    /// Path to JSON file containing announced venue routes (RouteViews/RIPE RIS/MRT style).
    #[arg(long)]
    pub routes: Option<String>,

    /// Path to JSON file containing RPKI ROA export entries.
    #[arg(long)]
    pub roas: Option<String>,

    /// Reference timestamp in Unix epoch seconds for staleness calculation (defaults to current time).
    #[arg(long)]
    pub as_of: Option<u64>,

    /// Maximum permissible age of observation in seconds before data is withheld as stale.
    #[arg(long, default_value_t = 86400)]
    pub max_age_secs: u64,

    /// Expected venue origin ASN to detect route leaks or origin mismatches.
    #[arg(long)]
    pub expect_origin_as: Option<u32>,

    /// Emit output as JSON.
    #[arg(long)]
    pub json: bool,
}

pub fn run(args: &BgpEdgeArgs) {
    if args.routes.is_none() || args.roas.is_none() {
        let msg = "missing required input; provide both --routes <file> and --roas <file>";
        if args.json {
            let refusal = serde_json::json!({
                "status": "refusal",
                "verdict": "NoEvidence",
                "reason": msg,
            });
            println!("{}", serde_json::to_string_pretty(&refusal).unwrap());
            return;
        }
        eprintln!("{} {}", "✗".red(), msg);
        std::process::exit(1);
    }

    let routes_path = args.routes.as_ref().unwrap();
    let roas_path = args.roas.as_ref().unwrap();

    let routes_text = match fs::read_to_string(routes_path) {
        Ok(t) => t,
        Err(e) => {
            if args.json {
                let refusal = serde_json::json!({
                    "status": "refusal",
                    "verdict": "NoEvidence",
                    "reason": format!("cannot read routes file {routes_path}: {e}")
                });
                println!("{}", serde_json::to_string_pretty(&refusal).unwrap());
                return;
            }
            eprintln!("{} cannot read routes file: {}", "✗".red(), e);
            std::process::exit(1);
        }
    };

    let roas_text = match fs::read_to_string(roas_path) {
        Ok(t) => t,
        Err(e) => {
            if args.json {
                let refusal = serde_json::json!({
                    "status": "refusal",
                    "verdict": "NoEvidence",
                    "reason": format!("cannot read roas file {roas_path}: {e}")
                });
                println!("{}", serde_json::to_string_pretty(&refusal).unwrap());
                return;
            }
            eprintln!("{} cannot read roas file: {}", "✗".red(), e);
            std::process::exit(1);
        }
    };

    let routes_feed: RoutesFeed = match serde_json::from_str(&routes_text) {
        Ok(f) => f,
        Err(e) => {
            if args.json {
                let refusal = serde_json::json!({
                    "status": "refusal",
                    "verdict": "NoEvidence",
                    "reason": format!("failed to parse routes JSON: {e}")
                });
                println!("{}", serde_json::to_string_pretty(&refusal).unwrap());
                return;
            }
            eprintln!("{} failed to parse routes JSON: {}", "✗".red(), e);
            std::process::exit(1);
        }
    };

    let roas_export: RoasExport = match serde_json::from_str(&roas_text) {
        Ok(r) => r,
        Err(e) => {
            if args.json {
                let refusal = serde_json::json!({
                    "status": "refusal",
                    "verdict": "NoEvidence",
                    "reason": format!("failed to parse ROAs JSON: {e}")
                });
                println!("{}", serde_json::to_string_pretty(&refusal).unwrap());
                return;
            }
            eprintln!("{} failed to parse ROAs JSON: {}", "✗".red(), e);
            std::process::exit(1);
        }
    };

    let as_of = args.as_of.unwrap_or_else(|| {
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    });

    let report = validate_bgp_edge(
        &routes_feed,
        &roas_export,
        as_of,
        args.max_age_secs,
        args.expect_origin_as,
    );

    if args.json {
        println!("{}", serde_json::to_string_pretty(&report).unwrap());
        return;
    }

    render_cli(&report);
}

fn render_cli(report: &BgpEdgeReport) {
    println!("{}", "== BGP Edge & RPKI ROA Audit ==".cyan().bold());
    println!("  Verdict: {}", match report.verdict.as_str() {
        "Pass" => report.verdict.green().bold(),
        "RoaInvalid" => report.verdict.red().bold(),
        "OriginMismatch" => report.verdict.yellow().bold(),
        "StaleDataWithheld" => report.verdict.purple().bold(),
        _ => report.verdict.white().bold(),
    });
    println!(
        "  Total routes: {}, Valid: {}, Invalid: {}, NotFound: {}, Withheld (stale): {}",
        report.total_routes,
        report.valid_count,
        report.invalid_count,
        report.not_found_count,
        report.withheld_count
    );

    for r in &report.results {
        let v_str = match &r.validity {
            RoaValidity::Valid => "Valid".green(),
            RoaValidity::Invalid { reason } => format!("Invalid ({})", reason).red(),
            RoaValidity::NotFound => "NotFound".yellow(),
            RoaValidity::Withheld { reason } => format!("Withheld ({})", reason).purple(),
        };
        println!("  - Prefix: {}, AS: {}, Age: {}s -> {}", r.prefix, r.origin_as, r.age_secs, v_str);
    }

    if !report.findings.is_empty() {
        println!("  Findings:");
        for f in &report.findings {
            println!("    - {}", f);
        }
    }
}
