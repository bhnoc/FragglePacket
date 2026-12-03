//! Venue scorecard engine: weighted A-F category grading with evidence withholding.
//!
//! Maps diagnostic results to 8 functional network categories.
//! Enforces strict GAP-073 coverage rules:
//! - A category lacking required evidence is UNGRADED (never a default pass).
//! - The overall grade is WITHHELD when category coverage falls below a configurable threshold (default 70%).
//! - Supports custom operator weights via `--weights JSON`.
//! - Generates self-contained HTML (zero external assets, fully escaped) and JUnit XML.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};

use super::coverage::DEFAULT_REQUIRED_COVERAGE;
use super::result_reader::{ResultSummary, VerdictClass};

/// The 8 standard venue scorecard categories.
pub const DEFAULT_CATEGORIES: &[CategoryDefinition] = &[
    CategoryDefinition {
        name: "L2 Hygiene",
        default_weight: 15.0,
        commands: &[
            "arp-watch",
            "l2-listener",
            "multicast-isolation",
            "dhcp-sanity",
            "bacnet-audit",
            "pci-segmentation",
        ],
    },
    CategoryDefinition {
        name: "Wireless",
        default_weight: 15.0,
        commands: &[
            "wifi-airtime",
            "wifi-passive",
            "wifi-nl80211",
            "radio-diagnostic",
            "rf-survey",
            "roaming",
            "ap-compat-matrix",
            "ap-identity",
        ],
    },
    CategoryDefinition {
        name: "WAN Edge",
        default_weight: 15.0,
        commands: &[
            "bgp-edge",
            "cgnat-detect",
            "capport-audit",
            "circuit-compare",
            "site-ab",
            "provider-path",
            "vpn-matrix",
            "vpn",
        ],
    },
    CategoryDefinition {
        name: "Time/AV",
        default_weight: 10.0,
        commands: &[
            "ptp-health",
            "stage-lighting",
            "av-stream",
            "nts-check",
            "clock-guard",
        ],
    },
    CategoryDefinition {
        name: "Name/TLS",
        default_weight: 15.0,
        commands: &[
            "tls-audit",
            "dns-audit",
            "dns-steering",
            "dns-secure",
            "preflight",
            "ipv6-fhs",
            "ipv6-validate",
            "auth-portal",
        ],
    },
    CategoryDefinition {
        name: "Performance",
        default_weight: 15.0,
        commands: &[
            "bufferbloat",
            "capacity-knee",
            "independent-rates",
            "iperf-analyze",
            "throughput-tuner",
            "load-guard",
            "size-rate-matrix",
            "flow-dscp-matrix",
            "protocol-compare",
            "gateway-bracket",
        ],
    },
    CategoryDefinition {
        name: "Stability",
        default_weight: 10.0,
        commands: &[
            "soak",
            "flap-detect",
            "resilience",
            "counter-deltas",
            "counter-liveness",
            "probe-rate",
            "burst-analysis",
        ],
    },
    CategoryDefinition {
        name: "Infrastructure State",
        default_weight: 5.0,
        commands: &[
            "drift",
            "ingest",
            "wired-edge",
            "counter-linux",
            "dependency-health",
            "probe-preflight",
            "fleet-orchestrator",
            "reference-endpoint",
        ],
    },
];

pub struct CategoryDefinition {
    pub name: &'static str,
    pub default_weight: f64,
    pub commands: &'static [&'static str],
}

/// Score and grade for a single category.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CategoryScore {
    pub category: String,
    pub weight: f64,
    pub grade: String, // "A", "B", "C", "D", "F", or "UNGRADED"
    pub score: Option<f64>,
    pub pass_count: usize,
    pub finding_count: usize,
    pub unsubstantiated_count: usize,
    pub status: String, // "Graded" or "UNGRADED"
    pub commands_evaluated: Vec<String>,
    pub findings: Vec<String>,
}

/// Full venue audit scorecard report.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VenueScorecardReport {
    pub command: String,
    pub verdict: String, // "Pass" or "Finding" or "Withheld"
    pub overall_grade: String, // "A", "B", "C", "D", "F", or "WITHHELD"
    pub overall_score: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub withheld_reason: Option<String>,
    pub category_coverage_pct: f64,
    pub coverage_threshold_pct: f64,
    pub graded_categories: usize,
    pub total_categories: usize,
    pub total_results_evaluated: usize,
    pub categories: Vec<CategoryScore>,
}

/// Compute venue scorecard from results.
pub fn compute_venue_scorecard(
    results: &[ResultSummary],
    weights_override: Option<&HashMap<String, f64>>,
    min_coverage_threshold: f64,
) -> VenueScorecardReport {
    let threshold = if min_coverage_threshold.is_finite() && min_coverage_threshold > 0.0 {
        min_coverage_threshold.clamp(0.0, 1.0)
    } else {
        DEFAULT_REQUIRED_COVERAGE
    };

    // Index results by command name
    let mut results_by_cmd: BTreeMap<String, Vec<&ResultSummary>> = BTreeMap::new();
    for r in results {
        results_by_cmd.entry(r.command.clone()).or_default().push(r);
    }

    let mut category_scores = Vec::new();
    let mut graded_count = 0usize;

    for cat_def in DEFAULT_CATEGORIES {
        let weight = weights_override
            .and_then(|w| w.get(cat_def.name).or_else(|| w.get(&cat_def.name.to_lowercase())))
            .copied()
            .unwrap_or(cat_def.default_weight);

        let mut pass_count = 0usize;
        let mut finding_count = 0usize;
        let mut unsubstantiated_count = 0usize;
        let mut commands_evaluated = Vec::new();
        let mut findings = Vec::new();

        for &cmd_name in cat_def.commands {
            if let Some(res_list) = results_by_cmd.get(cmd_name) {
                for r in res_list {
                    commands_evaluated.push(cmd_name.to_string());
                    match r.verdict_class {
                        VerdictClass::Pass => pass_count += 1,
                        VerdictClass::Finding => {
                            finding_count += 1;
                            if let Some(ref r_reason) = r.reason {
                                findings.push(format!("{}: {}", cmd_name, r_reason));
                            } else {
                                findings.push(format!("{}: finding reported", cmd_name));
                            }
                        }
                        VerdictClass::Withheld | VerdictClass::NoEvidence | VerdictClass::Error => {
                            unsubstantiated_count += 1;
                        }
                        VerdictClass::Unrecognized => {
                            unsubstantiated_count += 1;
                        }
                    }
                }
            }
        }

        let evaluated_substantive = pass_count + finding_count;
        if evaluated_substantive == 0 {
            // No substantive evidence: UNGRADED!
            category_scores.push(CategoryScore {
                category: cat_def.name.to_string(),
                weight,
                grade: "UNGRADED".to_string(),
                score: None,
                pass_count,
                finding_count,
                unsubstantiated_count,
                status: "UNGRADED".to_string(),
                commands_evaluated,
                findings,
            });
        } else {
            let score = (pass_count as f64 / evaluated_substantive as f64) * 100.0;
            let grade = score_to_letter_grade(score);
            graded_count += 1;
            category_scores.push(CategoryScore {
                category: cat_def.name.to_string(),
                weight,
                grade,
                score: Some(score),
                pass_count,
                finding_count,
                unsubstantiated_count,
                status: "Graded".to_string(),
                commands_evaluated,
                findings,
            });
        }
    }

    let total_categories = DEFAULT_CATEGORIES.len();
    let coverage_fraction = graded_count as f64 / total_categories as f64;
    let coverage_pct = coverage_fraction * 100.0;
    let threshold_pct = threshold * 100.0;

    let (overall_grade, overall_score, withheld_reason, verdict) = if coverage_fraction + f64::EPSILON < threshold {
        let reason = format!(
            "Overall grade withheld: category coverage {:.1}% is below required threshold {:.1}% ({} of {} categories graded; GAP-073)",
            coverage_pct, threshold_pct, graded_count, total_categories
        );
        ("WITHHELD".to_string(), None, Some(reason), "Withheld".to_string())
    } else {
        // Compute weighted average of graded categories
        let mut total_graded_weight = 0.0;
        let mut weighted_sum = 0.0;
        for c in &category_scores {
            if let Some(s) = c.score {
                total_graded_weight += c.weight;
                weighted_sum += c.weight * s;
            }
        }

        let score = if total_graded_weight > 0.0 {
            weighted_sum / total_graded_weight
        } else {
            0.0
        };
        let grade = score_to_letter_grade(score);
        let verd = if grade == "A" || grade == "B" {
            "Pass".to_string()
        } else {
            "Finding".to_string()
        };
        (grade, Some(score), None, verd)
    };

    VenueScorecardReport {
        command: "venue-scorecard".to_string(),
        verdict,
        overall_grade,
        overall_score,
        withheld_reason,
        category_coverage_pct: coverage_pct,
        coverage_threshold_pct: threshold_pct,
        graded_categories: graded_count,
        total_categories,
        total_results_evaluated: results.len(),
        categories: category_scores,
    }
}

fn score_to_letter_grade(score: f64) -> String {
    if score >= 90.0 {
        "A".to_string()
    } else if score >= 80.0 {
        "B".to_string()
    } else if score >= 70.0 {
        "C".to_string()
    } else if score >= 60.0 {
        "D".to_string()
    } else {
        "F".to_string()
    }
}

pub fn escape_xml(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for c in input.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(c),
        }
    }
    out
}

impl VenueScorecardReport {
    /// Render self-contained HTML venue audit report (zero external assets).
    pub fn render_html(&self) -> String {
        let mut html = String::new();
        html.push_str("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n");
        html.push_str("<meta charset=\"UTF-8\">\n");
        html.push_str("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">\n");
        html.push_str("<title>FragglePacket Venue Scorecard</title>\n");
        html.push_str("<style>\n");
        html.push_str("body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; line-height: 1.5; color: #1f2937; background: #f9fafb; margin: 0; padding: 24px; }\n");
        html.push_str(".container { max-width: 960px; margin: 0 auto; background: #ffffff; border-radius: 8px; box-shadow: 0 1px 3px rgba(0,0,0,0.1); padding: 32px; }\n");
        html.push_str("h1, h2, h3 { color: #111827; margin-top: 0; }\n");
        html.push_str(".header { display: flex; justify-content: space-between; align-items: center; border-bottom: 2px solid #e5e7eb; padding-bottom: 16px; margin-bottom: 24px; }\n");
        html.push_str(".grade-badge { font-size: 2.5rem; font-weight: 800; padding: 6px 20px; border-radius: 8px; text-align: center; display: inline-block; min-width: 60px; }\n");
        html.push_str(".grade-A { background: #def7ec; color: #03543f; border: 2px solid #31c48d; }\n");
        html.push_str(".grade-B { background: #e1effe; color: #1e429f; border: 2px solid #76a9fa; }\n");
        html.push_str(".grade-C { background: #fef08a; color: #854d0e; border: 2px solid #facc15; }\n");
        html.push_str(".grade-D { background: #feecdc; color: #9a3412; border: 2px solid #fb923c; }\n");
        html.push_str(".grade-F { background: #fde8e8; color: #9b1c1c; border: 2px solid #f98080; }\n");
        html.push_str(".grade-WITHHELD { background: #f3f4f6; color: #4b5563; border: 2px dashed #9ca3af; font-size: 1.5rem; }\n");
        html.push_str(".grade-UNGRADED { background: #f3f4f6; color: #9ca3af; border: 1px solid #d1d5db; font-size: 1rem; }\n");
        html.push_str(".stats-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 16px; margin-bottom: 28px; }\n");
        html.push_str(".stat-card { background: #f9fafb; border: 1px solid #e5e7eb; border-radius: 6px; padding: 14px 18px; }\n");
        html.push_str(".stat-card .val { font-size: 1.5rem; font-weight: 700; color: #111827; }\n");
        html.push_str(".stat-card .lbl { font-size: 0.85rem; color: #6b7280; text-transform: uppercase; letter-spacing: 0.05em; }\n");
        html.push_str("table { width: 100%; border-collapse: collapse; margin-top: 12px; margin-bottom: 24px; }\n");
        html.push_str("th, td { border: 1px solid #e5e7eb; padding: 12px 14px; text-align: left; font-size: 0.92rem; }\n");
        html.push_str("th { background: #f3f4f6; font-weight: 600; color: #374151; }\n");
        html.push_str("tr:nth-child(even) { background: #f9fafb; }\n");
        html.push_str(".callout { padding: 14px 18px; border-radius: 6px; margin-bottom: 24px; }\n");
        html.push_str(".callout-warn { background: #fefce8; border-left: 4px solid #eab308; color: #713f12; }\n");
        html.push_str(".tag { display: inline-block; padding: 2px 8px; border-radius: 4px; font-size: 0.8rem; font-weight: 600; }\n");
        html.push_str(".tag-pass { background: #def7ec; color: #03543f; }\n");
        html.push_str(".tag-find { background: #fde8e8; color: #9b1c1c; }\n");
        html.push_str("</style>\n</head>\n<body>\n<div class=\"container\">\n");

        html.push_str("<div class=\"header\">\n");
        html.push_str("<div>\n<h1>Venue Audit Scorecard</h1>\n<p style=\"margin:0;color:#6b7280;\">FragglePacket Automated Evidence Assessment</p>\n</div>\n");
        html.push_str(&format!(
            "<div><div class=\"grade-badge grade-{}\">{}</div></div>\n",
            escape_xml(&self.overall_grade),
            escape_xml(&self.overall_grade)
        ));
        html.push_str("</div>\n");

        if let Some(ref reason) = self.withheld_reason {
            html.push_str(&format!(
                "<div class=\"callout callout-warn\"><strong>Withholding Notice (GAP-073):</strong> {}</div>\n",
                escape_xml(reason)
            ));
        }

        html.push_str("<div class=\"stats-grid\">\n");
        let score_display = self.overall_score.map(|s| format!("{:.1}%", s)).unwrap_or_else(|| "N/A".to_string());
        html.push_str(&format!(
            "<div class=\"stat-card\"><div class=\"lbl\">Overall Score</div><div class=\"val\">{}</div></div>\n",
            escape_xml(&score_display)
        ));
        html.push_str(&format!(
            "<div class=\"stat-card\"><div class=\"lbl\">Category Coverage</div><div class=\"val\">{:.0}%</div></div>\n",
            self.category_coverage_pct
        ));
        html.push_str(&format!(
            "<div class=\"stat-card\"><div class=\"lbl\">Graded Categories</div><div class=\"val\">{} / {}</div></div>\n",
            self.graded_categories, self.total_categories
        ));
        html.push_str(&format!(
            "<div class=\"stat-card\"><div class=\"lbl\">Total Results Ingested</div><div class=\"val\">{}</div></div>\n",
            self.total_results_evaluated
        ));
        html.push_str("</div>\n");

        html.push_str("<h2>Category Breakdown</h2>\n");
        html.push_str("<table>\n<thead><tr>\n");
        html.push_str("<th>Category</th><th>Weight</th><th>Grade</th><th>Score</th><th>Probes (Pass/Find/Missing)</th><th>Evaluated Commands</th>\n");
        html.push_str("</tr></thead>\n<tbody>\n");

        for cat in &self.categories {
            let score_str = cat.score.map(|s| format!("{:.1}%", s)).unwrap_or_else(|| "-".to_string());
            let grade_class = format!("grade-{}", cat.grade);

            html.push_str("<tr>\n");
            html.push_str(&format!("<td><strong>{}</strong></td>\n", escape_xml(&cat.category)));
            html.push_str(&format!("<td>{:.0}%</td>\n", cat.weight));
            html.push_str(&format!("<td><span class=\"grade-badge {}\" style=\"font-size:1rem;padding:2px 8px;\">{}</span></td>\n", grade_class, escape_xml(&cat.grade)));
            html.push_str(&format!("<td>{}</td>\n", escape_xml(&score_str)));
            html.push_str(&format!(
                "<td><span class=\"tag tag-pass\">{} pass</span> <span class=\"tag tag-find\">{} finding</span> ({} unevidenced)</td>\n",
                cat.pass_count, cat.finding_count, cat.unsubstantiated_count
            ));
            let cmds_str = if cat.commands_evaluated.is_empty() {
                "<em>None</em>".to_string()
            } else {
                cat.commands_evaluated.iter().map(|c| format!("<code>{}</code>", escape_xml(c))).collect::<Vec<_>>().join(", ")
            };
            html.push_str(&format!("<td>{}</td>\n", cmds_str));
            html.push_str("</tr>\n");
        }

        html.push_str("</tbody></table>\n");
        html.push_str("</div>\n</body>\n</html>\n");
        html
    }

    /// Render JUnit XML for CI/CD test runners.
    pub fn render_junit(&self) -> String {
        let mut xml = String::new();
        xml.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");

        let total_tests = self.categories.len();
        let failures = self.categories.iter().filter(|c| c.grade == "D" || c.grade == "F").count();
        let skipped = self.categories.iter().filter(|c| c.grade == "UNGRADED").count();

        xml.push_str(&format!(
            "<testsuites name=\"venue-scorecard\" tests=\"{}\" failures=\"{}\" skipped=\"{}\">\n",
            total_tests, failures, skipped
        ));

        for cat in &self.categories {
            xml.push_str(&format!(
                "  <testsuite name=\"{}\" tests=\"1\">\n",
                escape_xml(&cat.category)
            ));
            xml.push_str(&format!(
                "    <testcase name=\"{}\" classname=\"venue.category\">\n",
                escape_xml(&cat.category)
            ));

            if cat.grade == "UNGRADED" {
                xml.push_str("      <skipped message=\"Category UNGRADED: no substantiated evidence provided\" />\n");
            } else if cat.grade == "F" || cat.grade == "D" {
                xml.push_str(&format!(
                    "      <failure message=\"Category grade {}\">Score: {:.1}% with {} finding(s)</failure>\n",
                    escape_xml(&cat.grade),
                    cat.score.unwrap_or(0.0),
                    cat.finding_count
                ));
            }

            xml.push_str("    </testcase>\n");
            xml.push_str("  </testsuite>\n");
        }

        xml.push_str("</testsuites>\n");
        xml
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use crate::network_tests::result_reader::VerdictClass;

    fn make_res(cmd: &str, verdict_class: VerdictClass) -> ResultSummary {
        ResultSummary {
            command: cmd.to_string(),
            verdict_class,
            metrics: BTreeMap::new(),
            sample_counts: BTreeMap::new(),
            raw_samples: BTreeMap::new(),
            reason: None,
            source_file: None,
        }
    }

    #[test]
    fn test_category_lacking_evidence_is_ungraded() {
        let results = vec![
            make_res("clock-guard", VerdictClass::Pass), // in Time/AV
        ];

        let scorecard = compute_venue_scorecard(&results, None, 0.70);

        // Time/AV should be graded
        let time_av = scorecard.categories.iter().find(|c| c.category == "Time/AV").unwrap();
        assert_eq!(time_av.grade, "A");
        assert_eq!(time_av.status, "Graded");

        // L2 Hygiene has no evidence: UNGRADED!
        let l2 = scorecard.categories.iter().find(|c| c.category == "L2 Hygiene").unwrap();
        assert_eq!(l2.grade, "UNGRADED");
        assert_eq!(l2.status, "UNGRADED");
        assert!(l2.score.is_none());

        // Coverage is 1/8 (12.5%) < 70%, so overall grade is WITHHELD!
        assert_eq!(scorecard.overall_grade, "WITHHELD");
        assert!(scorecard.overall_score.is_none());
        assert!(scorecard.withheld_reason.is_some());
    }

    #[test]
    fn test_coverage_threshold_passes_when_sufficient() {
        let results = vec![
            make_res("arp-watch", VerdictClass::Pass),        // L2 Hygiene
            make_res("wifi-airtime", VerdictClass::Pass),     // Wireless
            make_res("bgp-edge", VerdictClass::Pass),         // WAN Edge
            make_res("clock-guard", VerdictClass::Pass),      // Time/AV
            make_res("tls-audit", VerdictClass::Pass),        // Name/TLS
            make_res("bufferbloat", VerdictClass::Pass),      // Performance
        ];
        // 6 of 8 categories graded = 75% >= 70%
        let scorecard = compute_venue_scorecard(&results, None, 0.70);
        assert_eq!(scorecard.overall_grade, "A");
        assert!(scorecard.overall_score.is_some());
        assert_eq!(scorecard.withheld_reason, None);
    }

    #[test]
    fn test_weights_override() {
        let results = vec![
            make_res("arp-watch", VerdictClass::Finding), // 0%
            make_res("wifi-airtime", VerdictClass::Pass),  // 100%
            make_res("bgp-edge", VerdictClass::Pass),
            make_res("clock-guard", VerdictClass::Pass),
            make_res("tls-audit", VerdictClass::Pass),
            make_res("bufferbloat", VerdictClass::Pass),
        ];

        let mut weights = HashMap::new();
        weights.insert("L2 Hygiene".to_string(), 80.0);
        weights.insert("Wireless".to_string(), 20.0);

        let scorecard = compute_venue_scorecard(&results, Some(&weights), 0.50);
        assert!(scorecard.overall_score.is_some());
    }
}
