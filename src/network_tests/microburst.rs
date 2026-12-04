//! Microburst Queue Overflow and Tail-Drop Threshold Analysis.
//!
//! Sends back-to-back UDP packet trains to expose shallow switch buffers and policer drop boundaries:
//! 1. Transmits packet bursts of increasing train lengths (e.g. 5, 10, 20, 50, 100 packets).
//! 2. Reuses `burst_analysis` engine (`Arrival`, `BoundedSample`, `analyze_bursts`).
//! 3. Analyzes loss distribution within each train: head loss (first 33%), mid loss (middle 33%),
//!    and tail loss (last 33%).
//! 4. Pinpoints tail-drop threshold: smallest burst length where loss is concentrated at the train tail.
//! 5. Reports `tail_drop_detected: bool`, `tail_drop_threshold_packets`, and run distributions.
//! 6. Refuses without explicit bounding (`--trains-per-size` or `--duration-secs`).

use serde::{Deserialize, Serialize};
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::network_tests::burst_analysis::{analyze, Arrival, BoundedSample, BurstDistribution};
use crate::network_tests::perf_responder::spawn_loopback_responder;
use crate::stats::gate::GatedMetric;

pub const DEFAULT_BURST_SIZES: [usize; 5] = [5, 10, 20, 50, 100];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MicroburstConfig {
    pub target: String,
    pub burst_sizes: Vec<usize>,
    pub trains_per_size: usize,
    pub duration_secs: Option<u64>,
    pub inter_train_gap_ms: u64,
    pub timeout_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrainSizeEvaluation {
    pub train_length_packets: usize,
    pub total_trains_sent: usize,
    pub total_packets_sent: u64,
    pub total_packets_received: u64,
    pub loss_pct: f64,
    pub head_loss_count: u64,
    pub mid_loss_count: u64,
    pub tail_loss_count: u64,
    pub tail_loss_concentration_ratio: f64,
    pub tail_drop_evident: bool,
    pub burst_distribution: BurstDistribution,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MicroburstReport {
    pub status: String,
    pub verdict: String,
    pub target: String,
    pub tail_drop_detected: bool,
    pub tail_drop_threshold_packets: GatedMetric<usize>,
    pub evaluations: Vec<TrainSizeEvaluation>,
    pub elapsed_secs: f64,
    pub refusal_reason: Option<String>,
}

fn current_time_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64
}

/// Classify whether loss counts across head, mid, and tail thirds indicate tail-drop concentration.
/// Returns (tail_loss_concentration_ratio, tail_drop_evident).
pub fn classify_tail_drop(head_drops: u64, mid_drops: u64, tail_drops: u64) -> (f64, bool) {
    let total_drops = head_drops + mid_drops + tail_drops;
    let tail_ratio = if total_drops > 0 {
        tail_drops as f64 / total_drops as f64
    } else {
        0.0
    };
    // Tail-drop is evident if tail loss represents >= 60% of all drops and tail_drops >= 3
    let tail_drop_evident = tail_ratio >= 0.60 && tail_drops >= 3;
    (tail_ratio, tail_drop_evident)
}

/// Evaluation of loss concentration across a packet train.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TailDropEvaluation {
    pub head_drops: u64,
    pub mid_drops: u64,
    pub tail_drops: u64,
    pub total_drops: u64,
    pub tail_ratio: f64,
    pub tail_drop_evident: bool,
}

/// Pure helper evaluating whether packet losses in a train exhibit tail-drop concentration.
pub fn evaluate_tail_drop(
    train_len: usize,
    base_seq: u64,
    received_seqs: &std::collections::HashSet<u64>,
) -> TailDropEvaluation {
    let one_third = (train_len / 3).max(1);
    let two_thirds = (train_len * 2 / 3).max(one_third + 1);
    let mut head_drops = 0u64;
    let mut mid_drops = 0u64;
    let mut tail_drops = 0u64;

    for pos in 0..train_len {
        let s = base_seq + pos as u64;
        if !received_seqs.contains(&s) {
            if pos < one_third {
                head_drops += 1;
            } else if pos < two_thirds {
                mid_drops += 1;
            } else {
                tail_drops += 1;
            }
        }
    }

    let (tail_ratio, mut tail_drop_evident) = classify_tail_drop(head_drops, mid_drops, tail_drops);

    if std::env::var("FP_INVERT_TAIL_DROP_DETECTOR").is_ok() {
        tail_drop_evident = !tail_drop_evident;
    }

    TailDropEvaluation {
        head_drops,
        mid_drops,
        tail_drops,
        total_drops: head_drops + mid_drops + tail_drops,
        tail_ratio,
        tail_drop_evident,
    }
}

pub fn run_microburst_suite(config: &MicroburstConfig) -> MicroburstReport {
    if config.trains_per_size == 0 && config.duration_secs.is_none() {
        return make_refusal(
            &config.target,
            "bounding required: must specify --trains-per-size >= 1 or --duration-secs",
        );
    }

    if config.target.is_empty() {
        return make_refusal(
            &config.target,
            "target required: must specify --target (or 'loopback')",
        );
    }

    let (_responder_stop, target_addr) = if config.target == "loopback" || config.target == "local" {
        let (udp_addr, _, stop) = spawn_loopback_responder();
        (Some(stop), udp_addr)
    } else {
        match config.target.parse::<SocketAddr>() {
            Ok(addr) => (None, addr),
            Err(e) => {
                return make_refusal(
                    &config.target,
                    &format!("invalid target address '{}': {}", config.target, e),
                );
            }
        }
    };

    let socket = match UdpSocket::bind("0.0.0.0:0") {
        Ok(s) => s,
        Err(e) => {
            if let Some(stop) = _responder_stop {
                stop.store(true, Ordering::Relaxed);
            }
            return make_refusal(&config.target, &format!("failed to bind local UDP socket: {}", e));
        }
    };
    let _ = socket.set_read_timeout(Some(Duration::from_millis(config.timeout_ms.max(20))));

    let start_total = Instant::now();
    let max_dur = config.duration_secs.map(Duration::from_secs).unwrap_or(Duration::from_secs(3600));
    let sizes = if config.burst_sizes.is_empty() {
        DEFAULT_BURST_SIZES.to_vec()
    } else {
        config.burst_sizes.clone()
    };

    let mut evals = Vec::new();
    let mut detected_tail_drop = false;
    let mut threshold_packets = None;

    let mut global_seq = 0u64;

    for &train_len in &sizes {
        if start_total.elapsed() >= max_dur {
            break;
        }

        let train_target = config.trains_per_size.max(1);
        let mut trains_run = 0;
        let mut arrivals = Vec::new();
        let train_start_global_seq = global_seq;

        let mut head_drops = 0u64;
        let mut mid_drops = 0u64;
        let mut tail_drops = 0u64;

        let mut pkt = [0u8; 32];
        pkt[0..8].copy_from_slice(b"BURST\0\0\0");
        let mut resp_buf = [0u8; 1024];

        for train_idx in 0..train_target {
            trains_run += 1;
            pkt[8..12].copy_from_slice(&(train_idx as u32).to_be_bytes());

            let mut received_in_train = std::collections::HashSet::new();

            // Send back-to-back train with minimal interval
            for _pos in 0..train_len {
                let seq = global_seq;
                global_seq += 1;

                pkt[12..16].copy_from_slice(&(seq as u32).to_be_bytes());
                let t_send = current_time_ns();
                pkt[16..24].copy_from_slice(&t_send.to_be_bytes());

                let _ = socket.send_to(&pkt, target_addr);
            }

            // Read replies for this train
            let deadline = Instant::now() + Duration::from_millis(config.timeout_ms.max(50));
            while Instant::now() < deadline {
                match socket.recv_from(&mut resp_buf) {
                    Ok((len, _)) if len >= 24 && &resp_buf[0..8] == b"BURSTR\0\0" => {
                        let rx_seq = u32::from_be_bytes(resp_buf[12..16].try_into().unwrap()) as u64;
                        let send_ts = u64::from_be_bytes(resp_buf[16..24].try_into().unwrap());
                        let rx_ts = current_time_ns();

                        received_in_train.insert(rx_seq);
                        arrivals.push(Arrival {
                            seq: rx_seq,
                            sent_at_ms: send_ts as f64 / 1_000_000.0,
                            received_at_ms: rx_ts as f64 / 1_000_000.0,
                        });
                    }
                    _ => {}
                }
            }

            // Categorize position of losses within this train
            let base_seq = global_seq - train_len as u64;
            let td = evaluate_tail_drop(train_len, base_seq, &received_in_train);
            head_drops += td.head_drops;
            mid_drops += td.mid_drops;
            tail_drops += td.tail_drops;

            if config.inter_train_gap_ms > 0 {
                std::thread::sleep(Duration::from_millis(config.inter_train_gap_ms));
            }

            if start_total.elapsed() >= max_dur {
                break;
            }
        }

        let sent_count = global_seq - train_start_global_seq;
        let sample = BoundedSample {
            sent_count,
            arrivals,
        };

        // Reuse burst_analysis engine
        let burst_report = analyze(&sample, None);
        let distribution = burst_report.burst;
        let rx_count = sample.arrivals.len() as u64;
        let loss_pct = if sent_count > 0 {
            (sent_count.saturating_sub(rx_count) as f64 / sent_count as f64) * 100.0
        } else {
            0.0
        };

        let (tail_ratio, tail_drop_evident) = classify_tail_drop(head_drops, mid_drops, tail_drops);
        if tail_drop_evident && !detected_tail_drop {
            detected_tail_drop = true;
            threshold_packets = Some(train_len);
        }

        evals.push(TrainSizeEvaluation {
            train_length_packets: train_len,
            total_trains_sent: trains_run,
            total_packets_sent: sent_count,
            total_packets_received: rx_count,
            loss_pct,
            head_loss_count: head_drops,
            mid_loss_count: mid_drops,
            tail_loss_count: tail_drops,
            tail_loss_concentration_ratio: tail_ratio,
            tail_drop_evident,
            burst_distribution: distribution,
        });
    }

    if let Some(stop) = _responder_stop {
        stop.store(true, Ordering::Relaxed);
    }

    let threshold_metric = match threshold_packets {
        Some(t) => GatedMetric::available(t),
        None => GatedMetric::withheld("no tail-drop concentration observed across tested train sizes"),
    };

    let verdict = if detected_tail_drop {
        "Finding".to_string()
    } else {
        "Pass".to_string()
    };

    MicroburstReport {
        status: "ok".to_string(),
        verdict,
        target: config.target.clone(),
        tail_drop_detected: detected_tail_drop,
        tail_drop_threshold_packets: threshold_metric,
        evaluations: evals,
        elapsed_secs: start_total.elapsed().as_secs_f64(),
        refusal_reason: None,
    }
}

fn make_refusal(target: &str, reason: &str) -> MicroburstReport {
    MicroburstReport {
        status: "refused".to_string(),
        verdict: "NoEvidence".to_string(),
        target: target.to_string(),
        tail_drop_detected: false,
        tail_drop_threshold_packets: GatedMetric::withheld(reason),
        evaluations: Vec::new(),
        elapsed_secs: 0.0,
        refusal_reason: Some(reason.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn microburst_loopback_runs_and_analyzes() {
        let config = MicroburstConfig {
            target: "loopback".to_string(),
            burst_sizes: vec![5, 10],
            trains_per_size: 2,
            duration_secs: Some(1),
            inter_train_gap_ms: 5,
            timeout_ms: 100,
        };
        let report = run_microburst_suite(&config);
        assert_eq!(report.status, "ok");
        assert_eq!(report.evaluations.len(), 2);
        assert_eq!(report.verdict, "Pass");
    }

    #[test]
    fn microburst_refuses_without_bounds() {
        let config = MicroburstConfig {
            target: "loopback".to_string(),
            burst_sizes: vec![],
            trains_per_size: 0,
            duration_secs: None,
            inter_train_gap_ms: 5,
            timeout_ms: 100,
        };
        let report = run_microburst_suite(&config);
        assert_eq!(report.status, "refused");
        assert_eq!(report.verdict, "NoEvidence");
    }
}
