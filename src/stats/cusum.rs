//! Online two-sided CUSUM (Cumulative Sum Control Chart) for change-point detection.
//!
//! Detects sudden upward or downward shifts in streaming observations relative to
//! a known or calibrated baseline window.

use serde::{Deserialize, Serialize};

/// Direction of detected shift.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CusumDirection {
    Increase,
    Decrease,
}

/// An alarm triggered when the cumulative sum exceeds the decision threshold.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CusumAlarm {
    pub index: usize,
    pub value: f64,
    pub direction: CusumDirection,
    pub score: f64,
    pub threshold: f64,
}

/// State for online two-sided CUSUM tracking.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OnlineCusum {
    pub baseline_mean: f64,
    pub reference_k: f64,
    pub threshold_h: f64,
    pub current_index: usize,
    pub s_pos: f64,
    pub s_neg: f64,
}

impl OnlineCusum {
    /// Create a new CUSUM detector with explicit target, slack parameter `k`, and threshold `h`.
    pub fn new(baseline_mean: f64, reference_k: f64, threshold_h: f64) -> Self {
        Self {
            baseline_mean,
            reference_k: reference_k.abs(),
            threshold_h: threshold_h.abs(),
            current_index: 0,
            s_pos: 0.0,
            s_neg: 0.0,
        }
    }

    /// Calibrate CUSUM from a baseline window.
    ///
    /// Computes baseline mean and standard deviation.
    /// Default `k_mult` is 0.5 * sigma.
    /// Default `h_mult` is 4.0 * sigma.
    pub fn from_baseline(
        baseline: &[f64],
        k_mult: Option<f64>,
        h_mult: Option<f64>,
    ) -> Result<Self, String> {
        if baseline.len() < 2 {
            return Err("baseline requires at least 2 samples".to_string());
        }

        let n = baseline.len() as f64;
        let mean = baseline.iter().sum::<f64>() / n;
        let variance = baseline.iter().map(|&x| (x - mean).powi(2)).sum::<f64>() / (n - 1.0);
        let std_dev = variance.sqrt();

        let km = k_mult.unwrap_or(0.5);
        let hm = h_mult.unwrap_or(4.0);

        let (k, h) = if std_dev > 1e-9 {
            (km * std_dev, hm * std_dev)
        } else {
            let base_scale = if mean.abs() > 1e-6 { mean.abs() } else { 1.0 };
            (0.1 * base_scale, 0.5 * base_scale)
        };

        Ok(Self::new(mean, k, h))
    }

    /// Process the next observation `x`. Returns an alarm if either upper or lower threshold is breached.
    pub fn update(&mut self, x: f64) -> Option<CusumAlarm> {
        let idx = self.current_index;
        self.current_index += 1;

        // S_pos = max(0, S_pos + (x - mu - k))
        self.s_pos = (self.s_pos + (x - self.baseline_mean - self.reference_k)).max(0.0);
        // S_neg = max(0, S_neg + (mu - k - x))
        self.s_neg = (self.s_neg + (self.baseline_mean - self.reference_k - x)).max(0.0);

        if self.s_pos > self.threshold_h {
            let score = self.s_pos;
            self.s_pos = 0.0; // Reset accumulator on alarm
            Some(CusumAlarm {
                index: idx,
                value: x,
                direction: CusumDirection::Increase,
                score,
                threshold: self.threshold_h,
            })
        } else if self.s_neg > self.threshold_h {
            let score = self.s_neg;
            self.s_neg = 0.0; // Reset accumulator on alarm
            Some(CusumAlarm {
                index: idx,
                value: x,
                direction: CusumDirection::Decrease,
                score,
                threshold: self.threshold_h,
            })
        } else {
            None
        }
    }

    /// Reset accumulators and index.
    pub fn reset(&mut self) {
        self.current_index = 0;
        self.s_pos = 0.0;
        self.s_neg = 0.0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cusum_detects_step_increase() {
        let baseline = vec![10.0, 10.2, 9.8, 10.1, 9.9, 10.0, 10.1, 9.9, 10.0, 10.2];
        let mut cusum = OnlineCusum::from_baseline(&baseline, Some(0.5), Some(4.0)).unwrap();

        // Feed baseline-like data: no alarms
        for &v in &baseline {
            assert!(cusum.update(v).is_none());
        }

        // Sudden increase to 20.0
        let mut triggered = false;
        for _ in 0..10 {
            if let Some(alarm) = cusum.update(20.0) {
                assert_eq!(alarm.direction, CusumDirection::Increase);
                triggered = true;
                break;
            }
        }
        assert!(triggered, "CUSUM should detect step increase");
    }

    #[test]
    fn test_cusum_detects_step_decrease() {
        let baseline = vec![50.0, 50.1, 49.9, 50.0, 50.2, 49.8];
        let mut cusum = OnlineCusum::from_baseline(&baseline, Some(0.5), Some(3.0)).unwrap();

        let mut triggered = false;
        for _ in 0..10 {
            if let Some(alarm) = cusum.update(20.0) {
                assert_eq!(alarm.direction, CusumDirection::Decrease);
                triggered = true;
                break;
            }
        }
        assert!(triggered, "CUSUM should detect step decrease");
    }
}
