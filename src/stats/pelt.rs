//! Offline PELT (Pruned Exact Linear Time) changepoint detection.
//!
//! Implements exact linear-time offline changepoint detection with a mean-shift
//! quadratic cost function (Killick et al., 2012).

use serde::{Deserialize, Serialize};

/// Segment information resulting from changepoint detection.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Segment {
    pub start: usize,
    pub end: usize,
    pub mean: f64,
}

/// A detected changepoint with boundary information.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PeltChangePoint {
    pub index: usize,
    pub before_mean: f64,
    pub after_mean: f64,
    pub magnitude: f64,
}

/// Compute median of a slice.
fn median(data: &mut [f64]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    data.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let mid = data.len() / 2;
    if data.len() % 2 == 0 {
        (data[mid - 1] + data[mid]) / 2.0
    } else {
        data[mid]
    }
}

/// Estimate noise variance using Median Absolute Deviation (MAD) of first differences.
pub fn estimate_noise_variance(data: &[f64]) -> f64 {
    if data.len() < 2 {
        return 1.0;
    }
    let mut diffs: Vec<f64> = data.windows(2).map(|w| (w[1] - w[0]).abs()).collect();
    let mad = median(&mut diffs);
    // For i.i.d. Gaussian noise, diff variance is 2*sigma^2.
    // MAD = sqrt(2) * sigma * 0.67448975
    let sigma = mad / 0.9538726;
    let var = sigma * sigma;
    if var > 1e-9 {
        var
    } else {
        // Fallback to sample variance
        let n = data.len() as f64;
        let mean = data.iter().sum::<f64>() / n;
        let sample_var = data.iter().map(|&x| (x - mean).powi(2)).sum::<f64>() / (n - 1.0).max(1.0);
        if sample_var > 1e-9 {
            sample_var
        } else {
            1.0
        }
    }
}

/// Run offline PELT changepoint detection over a series of f64.
///
/// If `penalty` is None, an empirical BIC penalty `2.0 * ln(N) * sigma^2` is used.
/// `min_segment_len` defaults to 2 if 0 or 1 is supplied.
pub fn pelt(
    data: &[f64],
    penalty: Option<f64>,
    min_segment_len: usize,
) -> Vec<PeltChangePoint> {
    let n = data.len();
    let min_len = min_segment_len.max(2);
    if n < min_len * 2 {
        return Vec::new();
    }

    let beta = match penalty {
        Some(p) => p.max(1e-9),
        None => {
            let var = estimate_noise_variance(data);
            2.0 * (n as f64).ln() * var
        }
    };

    // Prefix sums: P1[i] = sum_{j=0}^{i-1} y_j, P2[i] = sum_{j=0}^{i-1} y_j^2
    let mut p1 = vec![0.0; n + 1];
    let mut p2 = vec![0.0; n + 1];
    for i in 0..n {
        p1[i + 1] = p1[i] + data[i];
        p2[i + 1] = p2[i] + data[i] * data[i];
    }

    let cost = |s: usize, t: usize| -> f64 {
        let len = (t - s) as f64;
        let sum = p1[t] - p1[s];
        let sum_sq = p2[t] - p2[s];
        (sum_sq - (sum * sum) / len).max(0.0)
    };

    let mut f = vec![0.0; n + 1];
    f[0] = -beta;
    let mut cp = vec![0usize; n + 1];
    let mut r = vec![0usize]; // Candidate changepoint set

    for t in 1..=n {
        let mut best_val = f64::INFINITY;
        let mut best_s = 0;

        for &s in &r {
            if t >= s + min_len || (s == 0 && t >= min_len) {
                let val = f[s] + cost(s, t) + beta;
                if val < best_val {
                    best_val = val;
                    best_s = s;
                }
            }
        }

        if best_val.is_infinite() {
            // No candidate meets min_len; default to s = 0
            best_val = f[0] + cost(0, t) + beta;
            best_s = 0;
        }

        f[t] = best_val;
        cp[t] = best_s;

        // Pruning: keep s in R if F[s] + C(s, t) <= F[t]
        r.retain(|&s| f[s] + cost(s, t) <= f[t]);
        r.push(t);
    }

    // Backtrack changepoint boundaries
    let mut boundaries = Vec::new();
    let mut curr = cp[n];
    while curr > 0 {
        boundaries.push(curr);
        curr = cp[curr];
    }
    boundaries.reverse();

    // Construct changepoint details with before and after means
    let mut change_points = Vec::new();
    let mut prev = 0;
    for &boundary in &boundaries {
        let before_sum = p1[boundary] - p1[prev];
        let before_len = (boundary - prev) as f64;
        let before_mean = before_sum / before_len;

        // Next boundary or end
        let next_bound = boundaries.iter().copied().find(|&b| b > boundary).unwrap_or(n);
        let after_sum = p1[next_bound] - p1[boundary];
        let after_len = (next_bound - boundary) as f64;
        let after_mean = after_sum / after_len;

        change_points.push(PeltChangePoint {
            index: boundary,
            before_mean,
            after_mean,
            magnitude: after_mean - before_mean,
        });

        prev = boundary;
    }

    change_points
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pelt_constant_series_has_no_changepoints() {
        let data = vec![10.0; 100];
        let cps = pelt(&data, None, 5);
        assert!(cps.is_empty());
    }

    #[test]
    fn test_pelt_detects_single_step_change() {
        let mut data = vec![10.0; 50];
        data.extend(vec![50.0; 50]); // Step change at index 50

        let cps = pelt(&data, None, 5);
        assert_eq!(cps.len(), 1);
        assert_eq!(cps[0].index, 50);
        assert!((cps[0].before_mean - 10.0).abs() < 1e-6);
        assert!((cps[0].after_mean - 50.0).abs() < 1e-6);
        assert!((cps[0].magnitude - 40.0).abs() < 1e-6);
    }

    #[test]
    fn test_pelt_detects_flap() {
        let mut data = vec![10.0; 30];
        data.extend(vec![80.0; 30]); // Flap up at index 30
        data.extend(vec![10.0; 30]); // Flap down at index 60

        let cps = pelt(&data, None, 5);
        assert_eq!(cps.len(), 2);
        assert_eq!(cps[0].index, 30);
        assert_eq!(cps[1].index, 60);
        assert!(cps[0].magnitude > 0.0);
        assert!(cps[1].magnitude < 0.0);
    }
}
