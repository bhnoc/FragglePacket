//! Generic result reader: extracts ResultSummary from existing CLI JSON outputs.
//!
//! Categorizes results into standardized verdict classes:
//! Pass, Finding, Withheld, NoEvidence, Error, or Unrecognized.
//! Recursively or hierarchically extracts numerical metrics and sample counts.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::Path;

/// Standard verdict classification across heterogeneous subcommand result JSONs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum VerdictClass {
    Pass,
    Finding,
    Withheld,
    NoEvidence,
    Error,
    Unrecognized,
}

impl VerdictClass {
    pub fn as_str(&self) -> &'static str {
        match self {
            VerdictClass::Pass => "Pass",
            VerdictClass::Finding => "Finding",
            VerdictClass::Withheld => "Withheld",
            VerdictClass::NoEvidence => "NoEvidence",
            VerdictClass::Error => "Error",
            VerdictClass::Unrecognized => "Unrecognized",
        }
    }
}

/// Generic summary extracted from any FragglePacket command result JSON.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ResultSummary {
    /// Command or subcommand name (e.g. "clock-guard", "tls-audit")
    pub command: String,
    /// Standardized verdict classification
    pub verdict_class: VerdictClass,
    /// Numerical metrics extracted from the result JSON
    pub metrics: BTreeMap<String, f64>,
    /// Observed sample counts for metrics or probe trials
    pub sample_counts: BTreeMap<String, usize>,
    /// Raw numerical sample arrays extracted from result JSON (for hypothesis tests and bootstrap CI)
    #[serde(default)]
    pub raw_samples: BTreeMap<String, Vec<f64>>,
    /// Optional explanatory reason (especially when Withheld or NoEvidence)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Source file path, if read from disk
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_file: Option<String>,
}

/// Parse a JSON string into a ResultSummary.
pub fn parse_result_json(json_str: &str, file_hint: Option<&str>) -> ResultSummary {
    let val: Value = match serde_json::from_str(json_str) {
        Ok(v) => v,
        Err(e) => {
            return ResultSummary {
                command: file_hint.unwrap_or("unknown").to_string(),
                verdict_class: VerdictClass::Unrecognized,
                metrics: BTreeMap::new(),
                sample_counts: BTreeMap::new(),
                raw_samples: BTreeMap::new(),
                reason: Some(format!("Invalid JSON syntax: {}", e)),
                source_file: file_hint.map(str::to_string),
            };
        }
    };

    extract_summary_from_value(&val, file_hint)
}

/// Read a result JSON file from disk into a ResultSummary.
pub fn read_result_file(path: &Path) -> Result<ResultSummary, io::Error> {
    let content = fs::read_to_string(path)?;
    let filename = path.file_stem().and_then(|s| s.to_str()).unwrap_or("unknown");
    let mut summary = parse_result_json(&content, Some(filename));
    summary.source_file = Some(path.to_string_lossy().to_string());
    Ok(summary)
}

/// Read all `.json` files in a directory into ResultSummary items.
pub fn read_results_from_path(path: &Path) -> Result<Vec<ResultSummary>, io::Error> {
    let mut results = Vec::new();
    if path.is_file() {
        results.push(read_result_file(path)?);
    } else if path.is_dir() {
        let mut entries = fs::read_dir(path)?
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| p.is_file() && p.extension().map_or(false, |ext| ext == "json"))
            .collect::<Vec<_>>();
        entries.sort();
        for entry in entries {
            // Ignore manifest.json from evidence bundles
            if entry.file_name().map_or(false, |n| n == "manifest.json") {
                continue;
            }
            if let Ok(summary) = read_result_file(&entry) {
                results.push(summary);
            }
        }
    }
    Ok(results)
}

fn extract_summary_from_value(val: &Value, file_hint: Option<&str>) -> ResultSummary {
    let command = extract_command_name(val, file_hint);
    let (verdict_class, reason) = classify_verdict(val);

    let mut metrics = BTreeMap::new();
    let mut sample_counts = BTreeMap::new();
    let mut raw_samples = BTreeMap::new();
    extract_metrics_recursive(val, "", &mut metrics, &mut sample_counts, &mut raw_samples);

    ResultSummary {
        command,
        verdict_class,
        metrics,
        sample_counts,
        raw_samples,
        reason,
        source_file: file_hint.map(str::to_string),
    }
}

fn extract_command_name(val: &Value, file_hint: Option<&str>) -> String {
    if let Some(cmd) = val.get("command").and_then(Value::as_str) {
        return cmd.to_string();
    }
    if let Some(cmd) = val.get("subcommand").and_then(Value::as_str) {
        return cmd.to_string();
    }
    if let Some(cmd) = val.get("test").and_then(Value::as_str) {
        return cmd.to_string();
    }
    if let Some(cmd) = val.get("name").and_then(Value::as_str) {
        return cmd.to_string();
    }
    file_hint.unwrap_or("unknown").to_string()
}

fn classify_verdict(val: &Value) -> (VerdictClass, Option<String>) {
    let reason = val.get("reason")
        .or_else(|| val.get("explanation"))
        .or_else(|| val.get("message"))
        .and_then(Value::as_str)
        .map(str::to_string);

    // 1. Check explicit "verdict" field
    if let Some(verdict_val) = val.get("verdict") {
        if let Some(v_str) = verdict_val.as_str() {
            let class = match v_str.to_ascii_lowercase().as_str() {
                "pass" | "passed" | "withintolerance" | "compatible" | "corroborated" | "healthy" | "ok" => {
                    VerdictClass::Pass
                }
                "finding" | "findings" | "degraded" | "incompatible" | "contradicted" | "fault" | "mismatch" | "drift" | "conflict" => {
                    VerdictClass::Finding
                }
                "withheld" => VerdictClass::Withheld,
                "noevidence" | "no_evidence" | "vacuous" | "refusal" | "notattempted" | "missingevidence" => {
                    VerdictClass::NoEvidence
                }
                "error" | "failed" | "failure" => VerdictClass::Error,
                _ => VerdictClass::Unrecognized,
            };
            if class != VerdictClass::Unrecognized {
                return (class, reason);
            }
        }
    }

    // 2. Check "outcome" or "status" fields
    if let Some(outcome) = val.get("outcome").or_else(|| val.get("status")).and_then(Value::as_str) {
        let class = match outcome.to_ascii_lowercase().as_str() {
            "withintolerance" | "pass" | "passed" | "healthy" | "ok" | "within_tolerance" => {
                VerdictClass::Pass
            }
            "finding" | "fault" | "mismatch" | "exceeded" | "drift" | "degraded" => {
                VerdictClass::Finding
            }
            "withheld" => VerdictClass::Withheld,
            "refusal" | "noevidence" | "no_evidence" | "unsupported" | "vacuous" => {
                VerdictClass::NoEvidence
            }
            "error" | "failed" | "failure" => VerdictClass::Error,
            _ => VerdictClass::Unrecognized,
        };
        if class != VerdictClass::Unrecognized {
            return (class, reason);
        }
    }

    // 3. Check "findings" array
    if let Some(findings) = val.get("findings").and_then(Value::as_array) {
        if !findings.is_empty() {
            return (VerdictClass::Finding, reason.or_else(|| Some(format!("{} finding(s) reported", findings.len()))));
        } else {
            return (VerdictClass::Pass, reason);
        }
    }

    // 4. Check "tamper_detected" boolean
    if let Some(tamper) = val.get("tamper_detected").and_then(Value::as_bool) {
        if tamper {
            return (VerdictClass::Finding, reason.or_else(|| Some("Tampering detected".to_string())));
        } else {
            return (VerdictClass::Pass, reason);
        }
    }

    // 5. If nothing recognized
    (VerdictClass::Unrecognized, Some("Unrecognized JSON format: no standard verdict or status key".to_string()))
}

fn extract_metrics_recursive(
    val: &Value,
    prefix: &str,
    metrics: &mut BTreeMap<String, f64>,
    sample_counts: &mut BTreeMap<String, usize>,
    raw_samples: &mut BTreeMap<String, Vec<f64>>,
) {
    match val {
        Value::Object(map) => {
            for (k, v) in map {
                let key_name = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{}.{}", prefix, k)
                };

                // Check for sample counts
                if is_sample_count_key(k) {
                    if let Some(cnt) = v.as_u64() {
                        sample_counts.insert(key_name.clone(), cnt as usize);
                    }
                }

                // Check for numeric values
                if let Some(num) = v.as_f64() {
                    if !is_meta_num_key(k) {
                        metrics.insert(key_name.clone(), num);
                    }
                } else {
                    extract_metrics_recursive(v, &key_name, metrics, sample_counts, raw_samples);
                }
            }
        }
        Value::Array(arr) => {
            // Check if array is purely numeric (raw sample array)
            let nums: Vec<f64> = arr.iter().filter_map(|x| x.as_f64()).collect();
            let is_numeric = !nums.is_empty() && nums.len() == arr.len();

            if is_numeric {
                raw_samples.insert(prefix.to_string(), nums.clone());
                sample_counts.insert(prefix.to_string(), nums.len());

                // If prefix ends with _samples or .samples, also map to the base metric name
                if let Some(base) = prefix.strip_suffix("_samples") {
                    raw_samples.insert(base.to_string(), nums.clone());
                    sample_counts.insert(base.to_string(), nums.len());
                } else if let Some(base) = prefix.strip_suffix(".samples") {
                    raw_samples.insert(base.to_string(), nums.clone());
                    sample_counts.insert(base.to_string(), nums.len());
                }

                // Also if prefix is "samples", map to "samples"
                if prefix == "samples" {
                    raw_samples.insert("samples".to_string(), nums.clone());
                }
                // Do not recurse into individual array indices as separate metrics
                return;
            }

            // Look for sample counts from array lengths
            if !prefix.is_empty() && (prefix.ends_with("samples") || prefix.ends_with("data") || prefix.ends_with("probes")) {
                sample_counts.insert(prefix.to_string(), arr.len());
            }
            for (idx, elem) in arr.iter().enumerate() {
                let key_name = format!("{}[{}]", prefix, idx);
                extract_metrics_recursive(elem, &key_name, metrics, sample_counts, raw_samples);
            }
        }
        _ => {}
    }
}

fn is_sample_count_key(k: &str) -> bool {
    matches!(
        k,
        "sample_count"
            | "samples"
            | "samples_collected"
            | "n_samples"
            | "sample_size"
            | "probes_attempted"
            | "attempted"
            | "measured"
            | "attempts_used"
            | "count"
            | "n1"
            | "n2"
            | "b_samples"
    )
}

fn is_meta_num_key(k: &str) -> bool {
    matches!(
        k,
        "port"
            | "unix_ms"
            | "wall_clock_unix_ms"
            | "timestamp"
            | "monotonic_nanos_since_process_start"
            | "version"
            | "seed"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_pass_result() {
        let json = r#"{
            "command": "clock-guard",
            "verdict": "Pass",
            "offset": { "offset_ms": 1.25, "uncertainty_ms": 0.45 },
            "sample_count": 25,
            "max_skew_ms": 50.0
        }"#;
        let summary = parse_result_json(json, None);
        assert_eq!(summary.command, "clock-guard");
        assert_eq!(summary.verdict_class, VerdictClass::Pass);
        assert_eq!(summary.metrics.get("offset.offset_ms"), Some(&1.25));
        assert_eq!(summary.metrics.get("offset.uncertainty_ms"), Some(&0.45));
        assert_eq!(summary.sample_counts.get("sample_count"), Some(&25));
    }

    #[test]
    fn parses_finding_result() {
        let json = r#"{
            "command": "tls-audit",
            "verdict": "Finding",
            "findings": ["Ossification"],
            "reason": "strict TLS failed"
        }"#;
        let summary = parse_result_json(json, None);
        assert_eq!(summary.command, "tls-audit");
        assert_eq!(summary.verdict_class, VerdictClass::Finding);
        assert_eq!(summary.reason.as_deref(), Some("strict TLS failed"));
    }

    #[test]
    fn parses_no_evidence_result() {
        let json = r#"{
            "command": "wifi-airtime",
            "verdict": "NoEvidence",
            "reason": "requires root privileges"
        }"#;
        let summary = parse_result_json(json, None);
        assert_eq!(summary.command, "wifi-airtime");
        assert_eq!(summary.verdict_class, VerdictClass::NoEvidence);
    }

    #[test]
    fn parses_outcome_tolerance() {
        let json = r#"{
            "node_label": "local",
            "outcome": "WithinTolerance",
            "offset": { "offset_ms": 2.5 }
        }"#;
        let summary = parse_result_json(json, Some("clock_guard"));
        assert_eq!(summary.command, "clock_guard");
        assert_eq!(summary.verdict_class, VerdictClass::Pass);
    }

    #[test]
    fn parses_unrecognized() {
        let json = r#"{ "foo": "bar", "unknown": 123 }"#;
        let summary = parse_result_json(json, Some("odd_file"));
        assert_eq!(summary.verdict_class, VerdictClass::Unrecognized);
    }

    #[test]
    fn parses_raw_samples() {
        let json = r#"{
            "command": "clock-guard",
            "verdict": "Pass",
            "offset_ms": 1.25,
            "offset_ms_samples": [1.1, 1.2, 1.3, 1.25],
            "samples": [10.0, 20.0, 30.0]
        }"#;
        let summary = parse_result_json(json, None);
        assert_eq!(summary.raw_samples.get("offset_ms"), Some(&vec![1.1, 1.2, 1.3, 1.25]));
        assert_eq!(summary.raw_samples.get("offset_ms_samples"), Some(&vec![1.1, 1.2, 1.3, 1.25]));
        assert_eq!(summary.raw_samples.get("samples"), Some(&vec![10.0, 20.0, 30.0]));
    }
}
