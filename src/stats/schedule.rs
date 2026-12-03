//! Open-loop prober scheduling and Coordinated Omission correction.
//!
//! In traditional closed-loop probers, a stall in the network causes the prober
//! to sleep or block, omitting probes that should have been sent during the stall.
//! When the network unfreezes, only a single high-latency sample is recorded,
//! masking the true impact of the outage (Coordinated Omission).
//!
//! This module provides:
//! 1. `OpenLoopSchedule`: Probes have pre-scheduled absolute dispatch times:
//!    T_i = T_0 + i * interval.
//!    Effective latency is measured against the SCHEDULED time:
//!    Latency = T_received - T_scheduled.
//!    Missing replies are tracked as losses.
//! 2. `correct_coordinated_omission`: Virtual backfill (Gil Tene / HdrHistogram)
//!    for closed-loop series where requests delayed beyond the expected interval
//!    are expanded into intermediate samples.

use std::time::Duration;
use serde::{Deserialize, Serialize};

/// Result of an individual probe slot in an open-loop schedule.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ProbeSlotResult {
    /// Probe received with effective latency measured from scheduled dispatch time.
    Received {
        slot_index: usize,
        scheduled_time: Duration,
        recv_time: Duration,
        effective_latency: Duration,
    },
    /// Probe timed out or was dropped.
    Lost {
        slot_index: usize,
        scheduled_time: Duration,
    },
}

/// Constant-cadence open-loop prober schedule.
#[derive(Debug, Clone)]
pub struct OpenLoopSchedule {
    pub t0: Duration,
    pub interval: Duration,
    pub total_slots: usize,
}

impl OpenLoopSchedule {
    pub fn new(t0: Duration, interval: Duration, total_slots: usize) -> Self {
        Self {
            t0,
            interval,
            total_slots,
        }
    }

    /// Calculate the absolute scheduled send time for slot `index`.
    pub fn scheduled_time(&self, index: usize) -> Duration {
        self.t0 + self.interval * (index as u32)
    }

    /// Record a received reply at `recv_time`.
    /// Latency is calculated against the scheduled send time, never the actual send time.
    pub fn record_reply(&self, index: usize, recv_time: Duration) -> ProbeSlotResult {
        let scheduled = self.scheduled_time(index);
        let effective_latency = recv_time.saturating_sub(scheduled);
        ProbeSlotResult::Received {
            slot_index: index,
            scheduled_time: scheduled,
            recv_time,
            effective_latency,
        }
    }

    /// Record a probe loss for slot `index`.
    pub fn record_loss(&self, index: usize) -> ProbeSlotResult {
        ProbeSlotResult::Lost {
            slot_index: index,
            scheduled_time: self.scheduled_time(index),
        }
    }
}

/// Backfill stalled intervals to correct for coordinated omission
/// using HdrHistogram's virtual backfill algorithm.
pub fn correct_coordinated_omission(
    latencies: &[Duration],
    expected_interval: Duration,
) -> Vec<Duration> {
    if expected_interval.is_zero() {
        return latencies.to_vec();
    }
    let mut corrected = Vec::with_capacity(latencies.len() * 2);
    for &d in latencies {
        corrected.push(d);
        if d > expected_interval {
            let mut missing = d.saturating_sub(expected_interval);
            while missing > Duration::ZERO {
                corrected.push(missing);
                if missing <= expected_interval {
                    break;
                }
                missing = missing.saturating_sub(expected_interval);
            }
        }
    }
    corrected
}

/// Floating-point (seconds) version of coordinated omission correction.
pub fn correct_coordinated_omission_secs(
    latencies: &[f64],
    expected_interval_secs: f64,
) -> Vec<f64> {
    if expected_interval_secs <= 0.0 {
        return latencies.to_vec();
    }
    let mut corrected = Vec::with_capacity(latencies.len() * 2);
    for &d in latencies {
        corrected.push(d);
        if d > expected_interval_secs {
            let mut missing = d - expected_interval_secs;
            while missing > 1e-9 {
                corrected.push(missing);
                missing -= expected_interval_secs;
            }
        }
    }
    corrected
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stats::gate::percentile_sorted;

    #[test]
    fn test_open_loop_schedule_measures_from_scheduled_send() {
        let t0 = Duration::from_secs(10);
        let interval = Duration::from_millis(100);
        let schedule = OpenLoopSchedule::new(t0, interval, 50);

        // Slot 5 was scheduled at 10.0s + 500ms = 10.500s.
        assert_eq!(schedule.scheduled_time(5), Duration::from_millis(10500));

        // If received at 10.520s, effective latency is 20ms.
        let reply = schedule.record_reply(5, Duration::from_millis(10520));
        match reply {
            ProbeSlotResult::Received { effective_latency, .. } => {
                assert_eq!(effective_latency, Duration::from_millis(20));
            }
            _ => panic!("expected Received"),
        }

        // If send was delayed and reply received at 11.000s, effective latency is 500ms.
        let delayed_reply = schedule.record_reply(5, Duration::from_millis(11000));
        match delayed_reply {
            ProbeSlotResult::Received { effective_latency, .. } => {
                assert_eq!(effective_latency, Duration::from_millis(500));
            }
            _ => panic!("expected Received"),
        }
    }

    /// Unit test reproducing Coordinated Omission:
    /// A closed-loop series with one 4s stall reports a tiny p99 (~1ms),
    /// while the open-loop correction reports ~4s (~3.8s).
    /// If correction is removed, the assertion fails.
    #[test]
    fn test_coordinated_omission_reproduction() {
        let expected_interval = 0.1; // 100ms interval
        // 200 total samples: 199 fast probes (1ms = 0.001s) and 1 stall (4.000s).
        let mut closed_loop_series: Vec<f64> = vec![0.001; 199];
        closed_loop_series.push(4.0);

        let mut sorted_closed = closed_loop_series.clone();
        sorted_closed.sort_by(|a, b| a.partial_cmp(b).unwrap());

        // Naive closed-loop percentile:
        let closed_p99 = percentile_sorted(&sorted_closed, 99.0);
        // The closed loop series reports a tiny p99 of 1ms!
        assert!(
            closed_p99 < 0.010,
            "Closed loop p99 must be tiny (got {:.4}s)",
            closed_p99
        );

        // Apply open-loop coordinated omission correction:
        let corrected_series = correct_coordinated_omission_secs(&closed_loop_series, expected_interval);

        let mut sorted_corrected = corrected_series.clone();
        sorted_corrected.sort_by(|a, b| a.partial_cmp(b).unwrap());

        let corrected_p99 = percentile_sorted(&sorted_corrected, 99.0);

        // Corrected p99 must report ~4s (around 3.7s - 4.0s).
        // If the correction is removed (e.g. if we evaluated sorted_closed), this assertion fails.
        assert!(
            corrected_p99 >= 3.5 && corrected_p99 <= 4.0,
            "Corrected p99 must be ~4s (got {:.4}s)",
            corrected_p99
        );
    }
}
