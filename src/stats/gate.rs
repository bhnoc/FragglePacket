//! Sample size gating and withholding for statistical metrics.
//!
//! Rule:
//! Estimating a percentile P in (0, 100) requires a minimum sample count:
//!   tail = min(P, 100 - P)
//!   N_min = ceil(100 / tail) * 10
//!
//! For example:
//!   - p50: N >= 20
//!   - p90: N >= 100
//!   - p95: N >= 200
//!   - p99: N >= 1,000
//!   - p99.9: N >= 10,000
//!
//! Any sample size below N_min is WITHHELD (returns None with a named reason),
//! never emitted as a bare or interpolated figure.

use serde::{Deserialize, Serialize};

/// A metric whose value is either available or withheld with a stated reason.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GatedMetric<T> {
    pub value: Option<T>,
    pub reason: Option<String>,
}

impl<T> GatedMetric<T> {
    pub fn available(val: T) -> Self {
        Self {
            value: Some(val),
            reason: None,
        }
    }

    pub fn withheld(reason: impl Into<String>) -> Self {
        Self {
            value: None,
            reason: Some(reason.into()),
        }
    }

    pub fn is_withheld(&self) -> bool {
        self.value.is_none()
    }

    pub fn is_available(&self) -> bool {
        self.value.is_some()
    }
}

/// Compute the minimum sample size required for estimating a percentile `p`.
///
/// Rule:
///   tail_fraction = min(p, 100 - p) / 100.0
///   N_min = ceil(10 / tail_fraction)
///
/// Yields:
///   - p50: N >= 20
///   - p90: N >= 100
///   - p95: N >= 200
///   - p99: N >= 1,000
///   - p99.9: N >= 10,000
pub fn min_sample_for_percentile(p: f64) -> usize {
    if p <= 0.0 || p >= 100.0 {
        return usize::MAX;
    }
    let tail_pct = (100.0 - p).min(p);
    if tail_pct <= 0.0 {
        return usize::MAX;
    }
    let tail_fraction = tail_pct / 100.0;
    // Apply epsilon before ceil to eliminate floating point representation artifacts (e.g. 100 - 99.9 = 0.09999999999999432)
    let n_min_float = (10.0 / tail_fraction) - 1e-7;
    n_min_float.ceil().max(1.0) as usize
}

/// Calculate the raw percentile over a sorted slice using linear interpolation.
pub fn percentile_sorted(sorted: &[f64], p: f64) -> f64 {
    assert!(!sorted.is_empty(), "sorted slice must not be empty");
    if sorted.len() == 1 {
        return sorted[0];
    }
    let rank = (p / 100.0) * (sorted.len() - 1) as f64;
    let low = rank.floor() as usize;
    let high = rank.ceil() as usize;
    let weight = rank - low as f64;
    if low == high {
        sorted[low]
    } else {
        sorted[low] * (1.0 - weight) + sorted[high] * weight
    }
}

/// Sample-gate a percentile: returns `GatedMetric::available` when `N >= N_min`,
/// or `GatedMetric::withheld` with a named reason when `N < N_min`.
pub fn gated_percentile(data: &[f64], p: f64) -> GatedMetric<f64> {
    if data.is_empty() {
        return GatedMetric::withheld("empty dataset");
    }
    if p <= 0.0 || p >= 100.0 {
        return GatedMetric::withheld(format!(
            "invalid percentile p={}: must be in range (0, 100)",
            p
        ));
    }

    let min_n = min_sample_for_percentile(p);
    if data.len() < min_n {
        return GatedMetric::withheld(format!(
            "insufficient sample count for p{}: got {}, required minimum {}",
            p,
            data.len(),
            min_n
        ));
    }

    let mut sorted = data.to_vec();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    GatedMetric::available(percentile_sorted(&sorted, p))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_min_sample_thresholds() {
        assert_eq!(min_sample_for_percentile(50.0), 20);
        assert_eq!(min_sample_for_percentile(90.0), 100);
        assert_eq!(min_sample_for_percentile(95.0), 200);
        assert_eq!(min_sample_for_percentile(99.0), 1000);
        assert_eq!(min_sample_for_percentile(99.9), 10000);
    }

    #[test]
    fn test_gate_withholds_below_threshold() {
        let small: Vec<f64> = (0..500).map(|x| x as f64).collect();
        let result = gated_percentile(&small, 99.0);
        assert!(result.is_withheld());
        assert_eq!(result.value, None);
        let reason = result.reason.unwrap();
        assert!(reason.contains("insufficient sample count for p99"));
        assert!(reason.contains("got 500"));
        assert!(reason.contains("required minimum 1000"));
    }

    #[test]
    fn test_gate_emits_value_at_or_above_threshold() {
        let large: Vec<f64> = (0..1000).map(|x| x as f64).collect();
        let result = gated_percentile(&large, 99.0);
        assert!(result.is_available());
        assert!(result.value.is_some());
        assert!(result.reason.is_none());
        let val = result.value.unwrap();
        assert!((val - 989.01).abs() < 1.0);
    }
}
