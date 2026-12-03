//! Mann-Whitney U (Wilcoxon rank-sum) two-sample non-parametric test.
//!
//! Compares two continuous distributions without Gaussian normality assumptions.
//! If either sample has fewer than `min_samples` (default: 5), the test result is
//! WITHHELD with a stated reason rather than computing an unreliable statistic.

use serde::{Deserialize, Serialize};

/// Detailed statistics from a computed Mann-Whitney U test.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MannWhitneyStats {
    pub u_stat: f64,
    pub u1: f64,
    pub u2: f64,
    pub n1: usize,
    pub n2: usize,
    pub z_score: f64,
    pub p_value: f64,
    pub rank_sum_a: f64,
    pub rank_sum_b: f64,
}

/// Result of Mann-Whitney U comparison: computed statistics or withheld.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum MannWhitneyResult {
    Computed(MannWhitneyStats),
    Withheld { reason: String },
}

impl MannWhitneyResult {
    pub fn is_withheld(&self) -> bool {
        matches!(self, MannWhitneyResult::Withheld { .. })
    }

    pub fn stats(&self) -> Option<&MannWhitneyStats> {
        match self {
            MannWhitneyResult::Computed(ref s) => Some(s),
            MannWhitneyResult::Withheld { .. } => None,
        }
    }
}

/// Standard normal CDF approximation (Abramowitz & Stegun 7.1.26, max error < 1.5e-7).
fn standard_normal_cdf(x: f64) -> f64 {
    if x < -8.0 {
        return 0.0;
    }
    if x > 8.0 {
        return 1.0;
    }
    let z = x.abs();
    let p = 0.2316419;
    let b1 = 0.319381530;
    let b2 = -0.356563782;
    let b3 = 1.781477937;
    let b4 = -1.821255978;
    let b5 = 1.330274429;

    let t = 1.0 / (1.0 + p * z);
    let poly = ((((b5 * t + b4) * t + b3) * t + b2) * t + b1) * t;
    let pdf = (-0.5 * z * z).exp() / (2.0 * std::f64::consts::PI).sqrt();
    let cdf = 1.0 - pdf * poly;

    if x >= 0.0 {
        cdf
    } else {
        1.0 - cdf
    }
}

#[derive(Clone, Copy, PartialEq)]
enum SampleId {
    A,
    B,
}

/// Compute the Mann-Whitney U test between sample A and sample B.
///
/// If either sample has fewer than `min_samples` (default: 5), returns `MannWhitneyResult::Withheld`.
pub fn mann_whitney_u(
    sample_a: &[f64],
    sample_b: &[f64],
    min_samples: Option<usize>,
) -> MannWhitneyResult {
    let min_req = min_samples.unwrap_or(5);
    let n1 = sample_a.len();
    let n2 = sample_b.len();

    if n1 < min_req || n2 < min_req {
        return MannWhitneyResult::Withheld {
            reason: format!(
                "insufficient sample size: sample_a has {} items, sample_b has {} items, minimum required is {}",
                n1, n2, min_req
            ),
        };
    }

    // Pool both samples and tag origins
    let mut pooled: Vec<(f64, SampleId)> = Vec::with_capacity(n1 + n2);
    for &x in sample_a {
        pooled.push((x, SampleId::A));
    }
    for &x in sample_b {
        pooled.push((x, SampleId::B));
    }

    // Sort ascending
    pooled.sort_by(|x, y| x.0.partial_cmp(&y.0).unwrap_or(std::cmp::Ordering::Equal));

    // Assign fractional ranks for ties
    let total_n = pooled.len();
    let mut rank_sum_a = 0.0;
    let mut rank_sum_b = 0.0;
    let mut tie_sum = 0.0;

    let mut i = 0;
    while i < total_n {
        let mut j = i + 1;
        while j < total_n && (pooled[j].0 - pooled[i].0).abs() < 1e-12 {
            j += 1;
        }
        let tie_count = (j - i) as f64;
        let avg_rank = ((i + 1) + j) as f64 / 2.0;

        if tie_count > 1.0 {
            tie_sum += tie_count.powi(3) - tie_count;
        }

        for item in &pooled[i..j] {
            match item.1 {
                SampleId::A => rank_sum_a += avg_rank,
                SampleId::B => rank_sum_b += avg_rank,
            }
        }
        i = j;
    }

    let n1_f = n1 as f64;
    let n2_f = n2 as f64;
    let u1 = rank_sum_a - (n1_f * (n1_f + 1.0)) / 2.0;
    let u2 = rank_sum_b - (n2_f * (n2_f + 1.0)) / 2.0;
    let u_stat = u1.min(u2);

    let mu_u = (n1_f * n2_f) / 2.0;
    let n_tot = n1_f + n2_f;
    let tie_adjustment = if n_tot > 1.0 {
        tie_sum / (n_tot * (n_tot - 1.0))
    } else {
        0.0
    };

    let sigma_u_sq = ((n1_f * n2_f) / 12.0) * ((n_tot + 1.0) - tie_adjustment);
    let sigma_u = sigma_u_sq.max(1e-12).sqrt();

    let z = (u_stat - mu_u) / sigma_u;
    let p_value = (2.0 * standard_normal_cdf(-z.abs())).min(1.0);

    MannWhitneyResult::Computed(MannWhitneyStats {
        u_stat,
        u1,
        u2,
        n1,
        n2,
        z_score: z,
        p_value,
        rank_sum_a,
        rank_sum_b,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mann_whitney_withholds_when_too_small() {
        let small_a = vec![1.0, 2.0, 3.0];
        let b = vec![1.0, 2.0, 3.0, 4.0, 5.0, 6.0];
        let res = mann_whitney_u(&small_a, &b, Some(5));
        assert!(res.is_withheld());
        match res {
            MannWhitneyResult::Withheld { reason } => {
                assert!(reason.contains("insufficient sample size"));
                assert!(reason.contains("sample_a has 3 items"));
            }
            _ => panic!("expected Withheld"),
        }
    }

    #[test]
    fn test_mann_whitney_computes_identical_distributions() {
        let a = vec![10.0, 11.0, 12.0, 13.0, 14.0, 15.0];
        let b = vec![10.0, 11.0, 12.0, 13.0, 14.0, 15.0];
        let res = mann_whitney_u(&a, &b, Some(5));
        assert!(!res.is_withheld());
        let stats = res.stats().unwrap();
        assert_eq!(stats.u1, stats.u2);
        assert!((stats.p_value - 1.0).abs() < 0.1);
    }

    #[test]
    fn test_mann_whitney_detects_significant_difference() {
        let a = vec![1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.0, 10.0];
        let b = vec![101.0, 102.0, 103.0, 104.0, 105.0, 106.0, 107.0, 108.0, 109.0, 110.0];
        let res = mann_whitney_u(&a, &b, Some(5));
        let stats = res.stats().unwrap();
        assert_eq!(stats.u_stat, 0.0);
        assert!(stats.p_value < 0.001);
    }
}
