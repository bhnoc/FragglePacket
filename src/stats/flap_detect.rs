//! Flap detection and changepoint analysis over time-series data.
//!
//! Evaluates sequential metrics for sudden regime changes using online CUSUM
//! and/or offline PELT. Gated by a minimum sample count threshold: any dataset
//! below the threshold produces a structured refusal.

use serde::{Deserialize, Serialize};

use crate::stats::cusum::OnlineCusum;
use crate::stats::pelt::pelt;

/// Detection method selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FlapMethod {
    Cusum,
    Pelt,
    Both,
}

impl std::str::FromStr for FlapMethod {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "cusum" => Ok(FlapMethod::Cusum),
            "pelt" => Ok(FlapMethod::Pelt),
            "both" => Ok(FlapMethod::Both),
            other => Err(format!(
                "unknown method '{}'; valid options: cusum, pelt, both",
                other
            )),
        }
    }
}

/// A detected changepoint with statistical context.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FlapChangePoint {
    pub index: usize,
    pub method: String,
    pub before_mean: f64,
    pub after_mean: f64,
    pub magnitude: f64,
}

/// Outcome of flap detection: either successful analysis or valid refusal.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "lowercase")]
pub enum FlapDetectOutcome {
    Ok {
        unit: String,
        method: FlapMethod,
        sample_count: usize,
        min_samples: usize,
        change_points: Vec<FlapChangePoint>,
    },
    Refused {
        reason: String,
        sample_count: usize,
        min_samples: usize,
    },
}

/// Parse input string into a series of f64.
/// Supports JSON array format `[1.0, 2.0]` or one number per line (lines starting with # ignored).
pub fn parse_series_input(raw: &str) -> Result<Vec<f64>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }

    if trimmed.starts_with('[') && trimmed.ends_with(']') {
        return serde_json::from_str::<Vec<f64>>(trimmed)
            .map_err(|e| format!("invalid JSON array of numbers: {}", e));
    }

    let mut values = Vec::new();
    for (line_no, line) in trimmed.lines().enumerate() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') || l.starts_with("//") {
            continue;
        }
        // Handle comma or whitespace separated values
        for token in l.split(|c: char| c == ',' || c.is_whitespace()) {
            let t = token.trim();
            if t.is_empty() {
                continue;
            }
            let val = t.parse::<f64>().map_err(|e| {
                format!("failed to parse float at line {}: '{}': {}", line_no + 1, t, e)
            })?;
            values.push(val);
        }
    }

    Ok(values)
}

/// Run flap detection over a series of measurements.
pub fn detect_flaps(
    series: &[f64],
    method: FlapMethod,
    min_samples: usize,
    unit: &str,
) -> FlapDetectOutcome {
    if series.len() < min_samples {
        return FlapDetectOutcome::Refused {
            reason: format!(
                "insufficient sample count: got {} samples, minimum required is {}",
                series.len(),
                min_samples
            ),
            sample_count: series.len(),
            min_samples,
        };
    }

    let mut change_points = Vec::new();

    // 1. PELT offline segmentation
    if method == FlapMethod::Pelt || method == FlapMethod::Both {
        let pelt_cps = pelt(series, None, 3);
        for cp in pelt_cps {
            change_points.push(FlapChangePoint {
                index: cp.index,
                method: "pelt".to_string(),
                before_mean: cp.before_mean,
                after_mean: cp.after_mean,
                magnitude: cp.magnitude,
            });
        }
    }

    // 2. Online CUSUM change detection
    if method == FlapMethod::Cusum || method == FlapMethod::Both {
        // Use initial portion (up to min_samples or 20% of data, min 4) as baseline window
        let baseline_len = min_samples.min((series.len() / 5).max(4));
        if let Ok(mut cusum) = OnlineCusum::from_baseline(&series[..baseline_len], Some(0.5), Some(4.0)) {
            for (offset, &x) in series[baseline_len..].iter().enumerate() {
                if let Some(_alarm) = cusum.update(x) {
                    let abs_idx = baseline_len + offset;
                    // Compute local before and after means around abs_idx
                    let start = abs_idx.saturating_sub(baseline_len);
                    let before_slice = &series[start..abs_idx];
                    let end = (abs_idx + baseline_len).min(series.len());
                    let after_slice = &series[abs_idx..end];

                    let before_mean = if before_slice.is_empty() {
                        x
                    } else {
                        before_slice.iter().sum::<f64>() / before_slice.len() as f64
                    };

                    let after_mean = if after_slice.is_empty() {
                        x
                    } else {
                        after_slice.iter().sum::<f64>() / after_slice.len() as f64
                    };

                    change_points.push(FlapChangePoint {
                        index: abs_idx,
                        method: "cusum".to_string(),
                        before_mean,
                        after_mean,
                        magnitude: after_mean - before_mean,
                    });

                    // Adapt baseline mean to the new regime so subsequent observations in this
                    // regime do not repeatedly re-trigger alarms.
                    cusum.baseline_mean = after_mean;
                    cusum.reset();
                }
            }
        }
    }

    // Sort change points by index ascending
    change_points.sort_by_key(|cp| cp.index);

    FlapDetectOutcome::Ok {
        unit: unit.to_string(),
        method,
        sample_count: series.len(),
        min_samples,
        change_points,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_json_array() {
        let json = "[10.5, 20.1, 30.2, 40.0]";
        let parsed = parse_series_input(json).unwrap();
        assert_eq!(parsed, vec![10.5, 20.1, 30.2, 40.0]);
    }

    #[test]
    fn test_parse_lines_with_comments() {
        let txt = "# latency samples\n10.5\n# blank next\n\n20.1\n30.2\n";
        let parsed = parse_series_input(txt).unwrap();
        assert_eq!(parsed, vec![10.5, 20.1, 30.2]);
    }

    #[test]
    fn test_refusal_when_below_min_samples() {
        let short = vec![1.0, 2.0, 3.0, 4.0, 5.0];
        let outcome = detect_flaps(&short, FlapMethod::Both, 20, "ms");
        match outcome {
            FlapDetectOutcome::Refused { reason, sample_count, min_samples } => {
                assert_eq!(sample_count, 5);
                assert_eq!(min_samples, 20);
                assert!(reason.contains("insufficient sample count"));
            }
            _ => panic!("expected Refused"),
        }
    }

    #[test]
    fn test_flap_detection_finds_changepoint() {
        let mut data = vec![10.0; 30];
        data.extend(vec![60.0; 30]); // Step change at index 30
        let outcome = detect_flaps(&data, FlapMethod::Both, 20, "ms");
        match outcome {
            FlapDetectOutcome::Ok { change_points, sample_count, .. } => {
                assert_eq!(sample_count, 60);
                assert!(!change_points.is_empty());
                let has_cp_around_30 = change_points.iter().any(|cp| cp.index >= 28 && cp.index <= 32);
                assert!(has_cp_around_30);
            }
            _ => panic!("expected Ok"),
        }
    }
}
