//! Non-parametric bootstrap confidence interval estimation.
//!
//! Features:
//! - Configurable iterations `B`, defaulting to 2,000.
//! - Seedable deterministic pseudo-random number generator (`rand::rngs::StdRng`).
//! - Supports mean, median, and arbitrary percentiles.

use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use serde::{Deserialize, Serialize};

use crate::stats::gate::percentile_sorted;

/// Supported summary statistics for bootstrap estimation.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub enum StatisticKind {
    Mean,
    Median,
    Percentile(f64),
}

impl StatisticKind {
    pub fn evaluate(&self, data: &[f64]) -> Option<f64> {
        if data.is_empty() {
            return None;
        }
        match self {
            StatisticKind::Mean => {
                let sum: f64 = data.iter().sum();
                Some(sum / data.len() as f64)
            }
            StatisticKind::Median => {
                let mut sorted = data.to_vec();
                sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
                Some(percentile_sorted(&sorted, 50.0))
            }
            StatisticKind::Percentile(p) => {
                if *p <= 0.0 || *p >= 100.0 {
                    return None;
                }
                let mut sorted = data.to_vec();
                sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
                Some(percentile_sorted(&sorted, *p))
            }
        }
    }
}

/// Configuration for bootstrap resampling.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BootstrapConfig {
    /// Number of bootstrap resamples (default: 2000).
    pub b_samples: usize,
    /// Confidence level in (0, 1), default: 0.95 (95% CI).
    pub confidence_level: f64,
    /// Optional seed for deterministic RNG. Default: Some(42).
    pub seed: Option<u64>,
}

impl Default for BootstrapConfig {
    fn default() -> Self {
        Self {
            b_samples: 2000,
            confidence_level: 0.95,
            seed: Some(42),
        }
    }
}

/// Result of bootstrap confidence interval estimation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BootstrapCi {
    pub point_estimate: f64,
    pub ci_lower: f64,
    pub ci_upper: f64,
    pub confidence_level: f64,
    pub b_samples: usize,
}

/// Compute a bootstrap confidence interval for the chosen statistic.
pub fn bootstrap_ci(
    data: &[f64],
    stat: StatisticKind,
    config: &BootstrapConfig,
) -> Option<BootstrapCi> {
    if data.is_empty() || config.b_samples == 0 {
        return None;
    }
    if config.confidence_level <= 0.0 || config.confidence_level >= 1.0 {
        return None;
    }

    let point_estimate = stat.evaluate(data)?;

    let mut rng: StdRng = match config.seed {
        Some(s) => StdRng::seed_from_u64(s),
        None => StdRng::from_entropy(),
    };

    let n = data.len();
    let mut resampled_buf = vec![0.0; n];
    let mut estimates = Vec::with_capacity(config.b_samples);

    for _ in 0..config.b_samples {
        for slot in resampled_buf.iter_mut() {
            let idx = rng.gen_range(0..n);
            *slot = data[idx];
        }
        if let Some(val) = stat.evaluate(&resampled_buf) {
            estimates.push(val);
        }
    }

    if estimates.is_empty() {
        return None;
    }

    estimates.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));

    let alpha = 1.0 - config.confidence_level;
    let lower_idx = ((alpha / 2.0) * estimates.len() as f64).floor() as usize;
    let upper_idx = (((1.0 - alpha / 2.0) * estimates.len() as f64).ceil() as usize)
        .min(estimates.len() - 1);

    Some(BootstrapCi {
        point_estimate,
        ci_lower: estimates[lower_idx],
        ci_upper: estimates[upper_idx],
        confidence_level: config.confidence_level,
        b_samples: config.b_samples,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bootstrap_deterministic_with_seed() {
        let data: Vec<f64> = (1..=50).map(|x| x as f64).collect();
        let config = BootstrapConfig {
            b_samples: 500,
            confidence_level: 0.95,
            seed: Some(12345),
        };

        let r1 = bootstrap_ci(&data, StatisticKind::Mean, &config).unwrap();
        let r2 = bootstrap_ci(&data, StatisticKind::Mean, &config).unwrap();

        assert_eq!(r1, r2);
        assert!((r1.point_estimate - 25.5).abs() < 1e-6);
        assert!(r1.ci_lower < r1.point_estimate);
        assert!(r1.ci_upper > r1.point_estimate);
    }

    #[test]
    fn test_bootstrap_median_and_percentile() {
        let mut data = vec![1.0; 40];
        data.extend(vec![10.0; 60]); // 100 samples
        let config = BootstrapConfig::default();

        let median_ci = bootstrap_ci(&data, StatisticKind::Median, &config).unwrap();
        assert_eq!(median_ci.point_estimate, 10.0);

        let p25_ci = bootstrap_ci(&data, StatisticKind::Percentile(25.0), &config).unwrap();
        assert_eq!(p25_ci.point_estimate, 1.0);
    }
}
