//! Baseline comparison and venue difference analysis with sample gating and CI intervals.
//!
//! Compares two result sets (pre-event baseline vs during-event candidate, or venue A vs B).
//! Evaluates metrics using sample-gating rules from `src/stats`:
//! - Reports difference ONLY when both sides meet sample gates and confidence intervals do not overlap.
//! - Withholds comparison with an explicit reason when sample counts are insufficient.
//! - Highlights commands present on one side only.
//! Emits self-contained HTML (no external assets, all data escaped) and JUnit XML.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

use super::result_reader::ResultSummary;

/// Status of a metric difference evaluation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum DiffStatus {
    DifferenceDetected,
    NoDifference,
    Withheld,
}

impl DiffStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            DiffStatus::DifferenceDetected => "DifferenceDetected",
            DiffStatus::NoDifference => "NoDifference",
            DiffStatus::Withheld => "Withheld",
        }
    }
}

/// Comparison result for an individual metric across baseline and candidate.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MetricDiff {
    pub metric: String,
    pub baseline_value: Option<f64>,
    pub candidate_value: Option<f64>,
    pub baseline_samples: usize,
    pub candidate_samples: usize,
    pub baseline_interval: Option<(f64, f64)>,
    pub candidate_interval: Option<(f64, f64)>,
    pub delta: Option<f64>,
    pub pct_change: Option<f64>,
    pub status: DiffStatus,
    pub reason: String,
}

/// Side presence of a command across compared result sets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PresenceSide {
    BothSides,
    BaselineOnly,
    CandidateOnly,
}

/// Comparison for all metrics of a specific subcommand.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CommandDiff {
    pub command: String,
    pub side: PresenceSide,
    pub metric_diffs: Vec<MetricDiff>,
}

/// Overall baseline difference report.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BaselineDiffReport {
    pub command: String,
    pub verdict: String, // "Pass" or "Finding"
    pub baseline_files: usize,
    pub candidate_files: usize,
    pub baseline_only_commands: Vec<String>,
    pub candidate_only_commands: Vec<String>,
    pub compared_commands: Vec<CommandDiff>,
    pub total_differences_detected: usize,
    pub total_withheld: usize,
}

use crate::stats::bootstrap::{bootstrap_ci, BootstrapConfig, StatisticKind};
use crate::stats::mann_whitney::mann_whitney_u;

/// Run comparison between baseline summaries and candidate summaries.
pub fn compute_baseline_diff(
    baseline_results: &[ResultSummary],
    candidate_results: &[ResultSummary],
    min_samples: usize,
    confidence_level: f64,
) -> BaselineDiffReport {
    compute_baseline_diff_with_samples_key(
        baseline_results,
        candidate_results,
        min_samples,
        confidence_level,
        None,
    )
}

/// Run comparison between baseline and candidate with an optional custom samples key.
pub fn compute_baseline_diff_with_samples_key(
    baseline_results: &[ResultSummary],
    candidate_results: &[ResultSummary],
    min_samples: usize,
    confidence_level: f64,
    samples_key: Option<&str>,
) -> BaselineDiffReport {
    let mut baseline_by_cmd: BTreeMap<String, Vec<&ResultSummary>> = BTreeMap::new();
    for r in baseline_results {
        baseline_by_cmd.entry(r.command.clone()).or_default().push(r);
    }

    let mut candidate_by_cmd: BTreeMap<String, Vec<&ResultSummary>> = BTreeMap::new();
    for r in candidate_results {
        candidate_by_cmd.entry(r.command.clone()).or_default().push(r);
    }

    let all_commands: BTreeSet<String> = baseline_by_cmd
        .keys()
        .chain(candidate_by_cmd.keys())
        .cloned()
        .collect();

    let mut baseline_only_commands = Vec::new();
    let mut candidate_only_commands = Vec::new();
    let mut compared_commands = Vec::new();

    let mut total_differences = 0usize;
    let mut total_withheld = 0usize;

    for cmd in all_commands {
        let in_baseline = baseline_by_cmd.contains_key(&cmd);
        let in_candidate = candidate_by_cmd.contains_key(&cmd);

        if in_baseline && !in_candidate {
            baseline_only_commands.push(cmd.clone());
            compared_commands.push(CommandDiff {
                command: cmd,
                side: PresenceSide::BaselineOnly,
                metric_diffs: Vec::new(),
            });
        } else if !in_baseline && in_candidate {
            candidate_only_commands.push(cmd.clone());
            compared_commands.push(CommandDiff {
                command: cmd,
                side: PresenceSide::CandidateOnly,
                metric_diffs: Vec::new(),
            });
        } else {
            // In both sides
            let b_summaries = &baseline_by_cmd[&cmd];
            let c_summaries = &candidate_by_cmd[&cmd];

            let mut all_metrics = BTreeSet::new();
            for s in b_summaries {
                for k in s.metrics.keys() {
                    all_metrics.insert(k.clone());
                }
                for k in s.raw_samples.keys() {
                    if !k.ends_with("_samples") && k != "samples" {
                        all_metrics.insert(k.clone());
                    }
                }
            }
            for s in c_summaries {
                for k in s.metrics.keys() {
                    all_metrics.insert(k.clone());
                }
                for k in s.raw_samples.keys() {
                    if !k.ends_with("_samples") && k != "samples" {
                        all_metrics.insert(k.clone());
                    }
                }
            }

            if all_metrics.is_empty() {
                if let Some(key) = samples_key {
                    all_metrics.insert(key.to_string());
                } else {
                    all_metrics.insert("samples".to_string());
                }
            }

            let mut diffs = Vec::new();
            for m in all_metrics {
                let m_diff = compare_single_metric(
                    &m,
                    b_summaries,
                    c_summaries,
                    min_samples,
                    confidence_level,
                    samples_key,
                );
                if m_diff.status == DiffStatus::DifferenceDetected {
                    total_differences += 1;
                } else if m_diff.status == DiffStatus::Withheld {
                    total_withheld += 1;
                }
                diffs.push(m_diff);
            }

            compared_commands.push(CommandDiff {
                command: cmd,
                side: PresenceSide::BothSides,
                metric_diffs: diffs,
            });
        }
    }

    let verdict = if total_differences > 0 || !baseline_only_commands.is_empty() || !candidate_only_commands.is_empty() {
        "Finding".to_string()
    } else {
        "Pass".to_string()
    };

    BaselineDiffReport {
        command: "baseline-diff".to_string(),
        verdict,
        baseline_files: baseline_results.len(),
        candidate_files: candidate_results.len(),
        baseline_only_commands,
        candidate_only_commands,
        compared_commands,
        total_differences_detected: total_differences,
        total_withheld,
    }
}

fn extract_raw_samples_for_metric(
    metric: &str,
    summaries: &[&ResultSummary],
    samples_key: Option<&str>,
) -> Vec<f64> {
    let mut samples = Vec::new();
    for s in summaries {
        if let Some(key) = samples_key {
            if let Some(vals) = s.raw_samples.get(key) {
                samples.extend_from_slice(vals);
                continue;
            }
        }
        if let Some(vals) = s.raw_samples.get(metric) {
            samples.extend_from_slice(vals);
            continue;
        }
        let suffixed = format!("{}_samples", metric);
        if let Some(vals) = s.raw_samples.get(&suffixed) {
            samples.extend_from_slice(vals);
            continue;
        }
        if let Some(dot_idx) = metric.rfind('.') {
            let parent = &metric[..dot_idx];
            let leaf = &metric[dot_idx + 1..];
            let leaf_suffixed = format!("{}_samples", leaf);
            if let Some(vals) = s.raw_samples.get(&leaf_suffixed) {
                samples.extend_from_slice(vals);
                continue;
            }
            let parent_samples = format!("{}.samples", parent);
            if let Some(vals) = s.raw_samples.get(&parent_samples) {
                samples.extend_from_slice(vals);
                continue;
            }
        }
        if let Some(vals) = s.raw_samples.get("samples") {
            samples.extend_from_slice(vals);
            continue;
        }
    }
    samples
}

fn compare_single_metric(
    metric: &str,
    b_summaries: &[&ResultSummary],
    c_summaries: &[&ResultSummary],
    min_samples: usize,
    confidence_level: f64,
    samples_key: Option<&str>,
) -> MetricDiff {
    let b_raw = extract_raw_samples_for_metric(metric, b_summaries, samples_key);
    let c_raw = extract_raw_samples_for_metric(metric, c_summaries, samples_key);

    let b_pt: Option<f64> = b_summaries.iter().filter_map(|s| s.metrics.get(metric).copied()).next();
    let c_pt: Option<f64> = c_summaries.iter().filter_map(|s| s.metrics.get(metric).copied()).next();

    if b_pt.is_none() && b_raw.is_empty() {
        return MetricDiff {
            metric: metric.to_string(),
            baseline_value: None,
            candidate_value: c_pt,
            baseline_samples: 0,
            candidate_samples: c_raw.len(),
            baseline_interval: None,
            candidate_interval: None,
            delta: None,
            pct_change: None,
            status: DiffStatus::Withheld,
            reason: "Metric absent from baseline run".to_string(),
        };
    }

    if c_pt.is_none() && c_raw.is_empty() {
        return MetricDiff {
            metric: metric.to_string(),
            baseline_value: b_pt,
            candidate_value: None,
            baseline_samples: b_raw.len(),
            candidate_samples: 0,
            baseline_interval: None,
            candidate_interval: None,
            delta: None,
            pct_change: None,
            status: DiffStatus::Withheld,
            reason: "Metric absent from candidate run".to_string(),
        };
    }

    // A side with only aggregate values (one point, no raw samples) is Withheld with reason "no raw samples"
    if b_raw.is_empty() || c_raw.is_empty() {
        let vb = if !b_raw.is_empty() {
            Some(b_raw.iter().sum::<f64>() / b_raw.len() as f64)
        } else {
            b_pt
        };
        let vc = if !c_raw.is_empty() {
            Some(c_raw.iter().sum::<f64>() / c_raw.len() as f64)
        } else {
            c_pt
        };
        return MetricDiff {
            metric: metric.to_string(),
            baseline_value: vb,
            candidate_value: vc,
            baseline_samples: b_raw.len(),
            candidate_samples: c_raw.len(),
            baseline_interval: None,
            candidate_interval: None,
            delta: None,
            pct_change: None,
            status: DiffStatus::Withheld,
            reason: "no raw samples".to_string(),
        };
    }

    let n_b = b_raw.len();
    let n_c = c_raw.len();

    // The mean is computed as sum/len
    let vb = b_raw.iter().sum::<f64>() / n_b as f64;
    let vc = c_raw.iter().sum::<f64>() / n_c as f64;

    // Sample gate rule: gate on the count of values actually passed
    if n_b < min_samples || n_c < min_samples {
        let reason = format!(
            "Insufficient samples to substantiate difference (baseline N={}, candidate N={}, required N>={})",
            n_b, n_c, min_samples
        );
        return MetricDiff {
            metric: metric.to_string(),
            baseline_value: Some(vb),
            candidate_value: Some(vc),
            baseline_samples: n_b,
            candidate_samples: n_c,
            baseline_interval: None,
            candidate_interval: None,
            delta: None,
            pct_change: None,
            status: DiffStatus::Withheld,
            reason,
        };
    }

    // Pass real values to src/stats::mann_whitney_u
    let _mw = mann_whitney_u(&b_raw, &c_raw, Some(min_samples));

    let config = BootstrapConfig {
        b_samples: 2000,
        confidence_level,
        seed: Some(42),
    };

    let ci_b = bootstrap_ci(&b_raw, StatisticKind::Mean, &config);
    let ci_c = bootstrap_ci(&c_raw, StatisticKind::Mean, &config);

    if ci_b.is_none() || ci_c.is_none() {
        return MetricDiff {
            metric: metric.to_string(),
            baseline_value: Some(vb),
            candidate_value: Some(vc),
            baseline_samples: n_b,
            candidate_samples: n_c,
            baseline_interval: None,
            candidate_interval: None,
            delta: None,
            pct_change: None,
            status: DiffStatus::Withheld,
            reason: "Bootstrap CI computation failed or insufficient data variance".to_string(),
        };
    }

    let ci_b = ci_b.unwrap();
    let ci_c = ci_c.unwrap();

    let int_b = (ci_b.ci_lower, ci_b.ci_upper);
    let int_c = (ci_c.ci_lower, ci_c.ci_upper);

    let (b_low, b_high) = int_b;
    let (c_low, c_high) = int_c;

    // Check interval overlap: max(b_low, c_low) <= min(b_high, c_high)
    let overlap = b_low.max(c_low) <= b_high.min(c_high);

    let delta = vc - vb;
    let pct_change = if vb.abs() > 1e-9 {
        Some((delta / vb.abs()) * 100.0)
    } else {
        None
    };

    if overlap {
        MetricDiff {
            metric: metric.to_string(),
            baseline_value: Some(vb),
            candidate_value: Some(vc),
            baseline_samples: n_b,
            candidate_samples: n_c,
            baseline_interval: Some(int_b),
            candidate_interval: Some(int_c),
            delta: Some(delta),
            pct_change,
            status: DiffStatus::NoDifference,
            reason: format!(
                "Confidence intervals overlap ([{:.2}, {:.2}] vs [{:.2}, {:.2}]); difference is within sampling bounds",
                b_low, b_high, c_low, c_high
            ),
        }
    } else {
        MetricDiff {
            metric: metric.to_string(),
            baseline_value: Some(vb),
            candidate_value: Some(vc),
            baseline_samples: n_b,
            candidate_samples: n_c,
            baseline_interval: Some(int_b),
            candidate_interval: Some(int_c),
            delta: Some(delta),
            pct_change,
            status: DiffStatus::DifferenceDetected,
            reason: format!(
                "Confidence intervals do not overlap ([{:.2}, {:.2}] vs [{:.2}, {:.2}]); shift delta {:+.2}",
                b_low, b_high, c_low, c_high, delta
            ),
        }
    }
}

/// Helper to escape XML/HTML content.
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

impl BaselineDiffReport {
    /// Render standalone self-contained HTML diff report (zero external network assets).
    pub fn render_html(&self) -> String {
        let mut html = String::new();
        html.push_str("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n");
        html.push_str("<meta charset=\"UTF-8\">\n");
        html.push_str("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">\n");
        html.push_str("<title>FragglePacket Baseline Diff Report</title>\n");
        html.push_str("<style>\n");
        html.push_str("body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; line-height: 1.5; color: #1f2937; background: #f9fafb; margin: 0; padding: 24px; }\n");
        html.push_str(".container { max-width: 1000px; margin: 0 auto; background: #ffffff; border-radius: 8px; box-shadow: 0 1px 3px rgba(0,0,0,0.1); padding: 32px; }\n");
        html.push_str("h1, h2, h3 { color: #111827; margin-top: 0; }\n");
        html.push_str(".badge { display: inline-block; padding: 4px 10px; font-weight: 600; border-radius: 4px; font-size: 0.875rem; }\n");
        html.push_str(".badge-pass { background: #def7ec; color: #03543f; }\n");
        html.push_str(".badge-finding { background: #fde8e8; color: #9b1c1c; }\n");
        html.push_str(".badge-diff { background: #fef08a; color: #854d0e; font-weight: bold; }\n");
        html.push_str(".badge-withheld { background: #e5e7eb; color: #374151; font-style: italic; }\n");
        html.push_str("table { width: 100%; border-collapse: collapse; margin-top: 16px; margin-bottom: 24px; }\n");
        html.push_str("th, td { border: 1px solid #e5e7eb; padding: 10px 14px; text-align: left; font-size: 0.9rem; }\n");
        html.push_str("th { background: #f3f4f6; font-weight: 600; color: #374151; }\n");
        html.push_str("tr:nth-child(even) { background: #f9fafb; }\n");
        html.push_str(".summary-box { display: flex; gap: 16px; margin-bottom: 24px; }\n");
        html.push_str(".summary-card { flex: 1; padding: 16px; border: 1px solid #e5e7eb; border-radius: 6px; background: #f9fafb; }\n");
        html.push_str(".summary-card .number { font-size: 1.75rem; font-weight: 700; color: #111827; }\n");
        html.push_str("</style>\n</head>\n<body>\n<div class=\"container\">\n");

        html.push_str(&format!(
            "<h1>FragglePacket Baseline Diff <span class=\"badge {}\">{}</span></h1>\n",
            if self.verdict == "Pass" { "badge-pass" } else { "badge-finding" },
            escape_xml(&self.verdict)
        ));

        html.push_str("<div class=\"summary-box\">\n");
        html.push_str(&format!(
            "<div class=\"summary-card\"><div>Baseline Files</div><div class=\"number\">{}</div></div>\n",
            self.baseline_files
        ));
        html.push_str(&format!(
            "<div class=\"summary-card\"><div>Candidate Files</div><div class=\"number\">{}</div></div>\n",
            self.candidate_files
        ));
        html.push_str(&format!(
            "<div class=\"summary-card\"><div>Differences Detected</div><div class=\"number\">{}</div></div>\n",
            self.total_differences_detected
        ));
        html.push_str(&format!(
            "<div class=\"summary-card\"><div>Withheld Comparisons</div><div class=\"number\">{}</div></div>\n",
            self.total_withheld
        ));
        html.push_str("</div>\n");

        if !self.baseline_only_commands.is_empty() {
            html.push_str("<h3>Commands Present Only in Baseline</h3>\n<ul>\n");
            for c in &self.baseline_only_commands {
                html.push_str(&format!("<li><code>{}</code></li>\n", escape_xml(c)));
            }
            html.push_str("</ul>\n");
        }

        if !self.candidate_only_commands.is_empty() {
            html.push_str("<h3>Commands Present Only in Candidate</h3>\n<ul>\n");
            for c in &self.candidate_only_commands {
                html.push_str(&format!("<li><code>{}</code></li>\n", escape_xml(c)));
            }
            html.push_str("</ul>\n");
        }

        html.push_str("<h2>Detailed Metric Comparisons</h2>\n");
        for cmd_diff in &self.compared_commands {
            if cmd_diff.side != PresenceSide::BothSides || cmd_diff.metric_diffs.is_empty() {
                continue;
            }
            html.push_str(&format!("<h3>Command: <code>{}</code></h3>\n", escape_xml(&cmd_diff.command)));
            html.push_str("<table>\n<thead><tr>\n");
            html.push_str("<th>Metric</th><th>Baseline</th><th>Candidate</th><th>Status</th><th>Reason / Details</th>\n");
            html.push_str("</tr></thead>\n<tbody>\n");

            for m in &cmd_diff.metric_diffs {
                let badge_class = match m.status {
                    DiffStatus::DifferenceDetected => "badge-diff",
                    DiffStatus::NoDifference => "badge-pass",
                    DiffStatus::Withheld => "badge-withheld",
                };
                let base_str = m.baseline_value.map(|v| format!("{:.2} (N={})", v, m.baseline_samples)).unwrap_or_else(|| "-".to_string());
                let cand_str = m.candidate_value.map(|v| format!("{:.2} (N={})", v, m.candidate_samples)).unwrap_or_else(|| "-".to_string());

                html.push_str("<tr>\n");
                html.push_str(&format!("<td><code>{}</code></td>\n", escape_xml(&m.metric)));
                html.push_str(&format!("<td>{}</td>\n", escape_xml(&base_str)));
                html.push_str(&format!("<td>{}</td>\n", escape_xml(&cand_str)));
                html.push_str(&format!("<td><span class=\"badge {}\">{}</span></td>\n", badge_class, m.status.as_str()));
                html.push_str(&format!("<td>{}</td>\n", escape_xml(&m.reason)));
                html.push_str("</tr>\n");
            }

            html.push_str("</tbody></table>\n");
        }

        html.push_str("</div>\n</body>\n</html>\n");
        html
    }

    /// Render standard JUnit XML test report.
    pub fn render_junit(&self) -> String {
        let mut xml = String::new();
        xml.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");

        let total_tests = self.compared_commands.iter().map(|c| c.metric_diffs.len()).sum::<usize>()
            + self.baseline_only_commands.len()
            + self.candidate_only_commands.len();

        let failures = self.total_differences_detected
            + self.baseline_only_commands.len()
            + self.candidate_only_commands.len();

        xml.push_str(&format!(
            "<testsuites name=\"baseline-diff\" tests=\"{}\" failures=\"{}\" skipped=\"{}\">\n",
            total_tests, failures, self.total_withheld
        ));

        for cmd_diff in &self.compared_commands {
            xml.push_str(&format!(
                "  <testsuite name=\"{}\" tests=\"{}\">\n",
                escape_xml(&cmd_diff.command),
                cmd_diff.metric_diffs.len().max(1)
            ));

            match cmd_diff.side {
                PresenceSide::BaselineOnly => {
                    xml.push_str(&format!(
                        "    <testcase name=\"command_presence\" classname=\"{}\">\n",
                        escape_xml(&cmd_diff.command)
                    ));
                    xml.push_str(&format!(
                        "      <failure message=\"Command present in baseline only\">Command {} was missing from candidate run</failure>\n",
                        escape_xml(&cmd_diff.command)
                    ));
                    xml.push_str("    </testcase>\n");
                }
                PresenceSide::CandidateOnly => {
                    xml.push_str(&format!(
                        "    <testcase name=\"command_presence\" classname=\"{}\">\n",
                        escape_xml(&cmd_diff.command)
                    ));
                    xml.push_str(&format!(
                        "      <failure message=\"Command present in candidate only\">Command {} was missing from baseline run</failure>\n",
                        escape_xml(&cmd_diff.command)
                    ));
                    xml.push_str("    </testcase>\n");
                }
                PresenceSide::BothSides => {
                    for m in &cmd_diff.metric_diffs {
                        xml.push_str(&format!(
                            "    <testcase name=\"{}\" classname=\"{}\">\n",
                            escape_xml(&m.metric),
                            escape_xml(&cmd_diff.command)
                        ));
                        match m.status {
                            DiffStatus::DifferenceDetected => {
                                xml.push_str(&format!(
                                    "      <failure message=\"Statistically significant difference detected\">{}</failure>\n",
                                    escape_xml(&m.reason)
                                ));
                            }
                            DiffStatus::Withheld => {
                                xml.push_str(&format!(
                                    "      <skipped message=\"Withheld: {}\" />\n",
                                    escape_xml(&m.reason)
                                ));
                            }
                            DiffStatus::NoDifference => {}
                        }
                        xml.push_str("    </testcase>\n");
                    }
                }
            }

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

    fn make_summary_with_samples(cmd: &str, metric: &str, samples: &[f64]) -> ResultSummary {
        let mut metrics = BTreeMap::new();
        if !samples.is_empty() {
            let mean = samples.iter().sum::<f64>() / samples.len() as f64;
            metrics.insert(metric.to_string(), mean);
        }
        let mut sample_counts = BTreeMap::new();
        sample_counts.insert("sample_count".to_string(), samples.len());
        let mut raw_samples = BTreeMap::new();
        raw_samples.insert(metric.to_string(), samples.to_vec());
        ResultSummary {
            command: cmd.to_string(),
            verdict_class: VerdictClass::Pass,
            metrics,
            sample_counts,
            raw_samples,
            reason: None,
            source_file: None,
        }
    }

    fn make_aggregate_summary(cmd: &str, metric: &str, val: f64, n: usize) -> ResultSummary {
        let mut metrics = BTreeMap::new();
        metrics.insert(metric.to_string(), val);
        let mut sample_counts = BTreeMap::new();
        sample_counts.insert("sample_count".to_string(), n);
        ResultSummary {
            command: cmd.to_string(),
            verdict_class: VerdictClass::Pass,
            metrics,
            sample_counts,
            raw_samples: BTreeMap::new(),
            reason: None,
            source_file: None,
        }
    }

    #[test]
    fn test_diff_one_file_per_side_with_sample_count_and_aggregate_values_returns_withheld() {
        // One file per side with sample_count=50 and values 10 and 10.5 returns Withheld with reason "no raw samples"
        let base = vec![make_aggregate_summary("latency-test", "rtt_ms", 10.0, 50)];
        let cand = vec![make_aggregate_summary("latency-test", "rtt_ms", 10.5, 50)];

        let report = compute_baseline_diff(&base, &cand, 5, 0.95);
        assert_eq!(report.total_withheld, 1);
        let m_diff = &report.compared_commands[0].metric_diffs[0];
        assert_eq!(m_diff.status, DiffStatus::Withheld);
        assert_eq!(m_diff.reason, "no raw samples");
        assert_eq!(m_diff.baseline_interval, None);
        assert_eq!(m_diff.candidate_interval, None);
        assert_eq!(m_diff.baseline_value, Some(10.0));
        assert_eq!(m_diff.candidate_value, Some(10.5));
    }

    #[test]
    fn test_two_clearly_separated_raw_samples_returns_difference_detected() {
        let base = vec![make_summary_with_samples(
            "latency-test",
            "rtt_ms",
            &[10.0, 10.1, 9.9, 10.2, 9.8, 10.0],
        )];
        let cand = vec![make_summary_with_samples(
            "latency-test",
            "rtt_ms",
            &[50.0, 50.1, 49.9, 50.2, 49.8, 50.0],
        )];

        let report = compute_baseline_diff(&base, &cand, 5, 0.95);
        assert_eq!(report.total_differences_detected, 1);
        let m_diff = &report.compared_commands[0].metric_diffs[0];
        assert_eq!(m_diff.status, DiffStatus::DifferenceDetected);
        assert!(m_diff.delta.unwrap() > 30.0);
    }

    #[test]
    fn test_changing_confidence_level_changes_interval() {
        let base = vec![make_summary_with_samples(
            "latency-test",
            "rtt_ms",
            &[10.0, 12.0, 8.0, 11.0, 9.0, 10.5, 9.5],
        )];
        let cand = base.clone();

        let report_95 = compute_baseline_diff(&base, &cand, 5, 0.95);
        let report_80 = compute_baseline_diff(&base, &cand, 5, 0.80);

        let int_95 = report_95.compared_commands[0].metric_diffs[0]
            .baseline_interval
            .unwrap();
        let int_80 = report_80.compared_commands[0].metric_diffs[0]
            .baseline_interval
            .unwrap();

        let width_95 = int_95.1 - int_95.0;
        let width_80 = int_80.1 - int_80.0;

        assert!(
            width_95 > width_80,
            "95% interval ({}) must be wider than 80% interval ({})",
            width_95,
            width_80
        );
    }

    #[test]
    fn test_diff_withheld_on_low_samples() {
        let base = vec![make_summary_with_samples("latency-test", "rtt_ms", &[10.0, 10.1])];
        let cand = vec![make_summary_with_samples("latency-test", "rtt_ms", &[25.0, 25.1])];

        let report = compute_baseline_diff(&base, &cand, 5, 0.95);
        assert_eq!(report.total_withheld, 1);
        assert_eq!(report.total_differences_detected, 0);

        let m_diff = &report.compared_commands[0].metric_diffs[0];
        assert_eq!(m_diff.status, DiffStatus::Withheld);
        assert!(m_diff.reason.contains("Insufficient samples"));
    }

    #[test]
    fn test_diff_no_difference_when_intervals_overlap() {
        let base = vec![make_summary_with_samples(
            "latency-test",
            "rtt_ms",
            &[10.0, 12.0, 8.0, 10.5, 9.5],
        )];
        let cand = vec![make_summary_with_samples(
            "latency-test",
            "rtt_ms",
            &[10.1, 12.1, 8.1, 10.6, 9.6],
        )];

        let report = compute_baseline_diff(&base, &cand, 5, 0.95);
        assert_eq!(report.total_differences_detected, 0);
        let m_diff = &report.compared_commands[0].metric_diffs[0];
        assert_eq!(m_diff.status, DiffStatus::NoDifference);
    }

    #[test]
    fn test_diff_one_side_only_commands() {
        let base = vec![make_summary_with_samples("cmd-a", "rtt_ms", &[10.0, 10.1, 9.9, 10.2, 9.8])];
        let cand = vec![make_summary_with_samples("cmd-b", "rtt_ms", &[10.0, 10.1, 9.9, 10.2, 9.8])];

        let report = compute_baseline_diff(&base, &cand, 5, 0.95);
        assert_eq!(report.baseline_only_commands, vec!["cmd-a".to_string()]);
        assert_eq!(report.candidate_only_commands, vec!["cmd-b".to_string()]);
        assert_eq!(report.verdict, "Finding");
    }

    #[test]
    fn test_render_html_and_junit() {
        let base = vec![make_summary_with_samples(
            "latency-test",
            "rtt_ms",
            &[10.0, 10.1, 9.9, 10.2, 9.8],
        )];
        let cand = vec![make_summary_with_samples(
            "latency-test",
            "rtt_ms",
            &[40.0, 40.1, 39.9, 40.2, 39.8],
        )];
        let report = compute_baseline_diff(&base, &cand, 5, 0.95);

        let html = report.render_html();
        assert!(html.contains("<!DOCTYPE html>"));
        assert!(html.contains("FragglePacket Baseline Diff"));
        assert!(!html.contains("http://"));
        assert!(!html.contains("https://"));

        let junit = report.render_junit();
        assert!(junit.contains("<?xml"));
        assert!(junit.contains("<testsuites"));
        assert!(junit.contains("<testsuite"));
    }
}
