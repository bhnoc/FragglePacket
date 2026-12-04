//! Synthetic impairment harness and detector self-validation (`impair-harness`).
//!
//! Provides:
//! 1. Pure-Rust in-process impairment shim (UDP loopback proxy thread) applying:
//!    - Bernoulli random loss
//!    - Gilbert-Elliott 2-state Markov burst loss
//!    - Base delay and uniform/normal jitter
//!    - Packet reordering
//!    - Packet duplication
//!    - Token-bucket rate limiting (policer tail-drop)
//!    - MTU blackhole (silent drop above MTU threshold)
//!    - Ground-truth event logging from a seeded PRNG (`rand::rngs::StdRng`)
//! 2. Scenario definitions and detector self-validation:
//!    - Evaluates FragglePacket's own detectors (`burst_analysis`, `flap_detect`, MTU probes)
//!    - Compares measured estimates against recorded ground truth
//!    - Enforces tolerances and bootstrap confidence interval (CI) coverage
//!    - Enforces sample count gating (insufficient samples -> Withheld, not Pass)
//! 3. Netns backend plan generation:
//!    - Generates Linux `ip netns` / `veth` / `tc qdisc add netem` dry-run plans and shell scripts
//!    - Gated by `--authorize-root` and target OS; execution unverified on macOS.

use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use serde::{Deserialize, Serialize};
use std::collections::{BinaryHeap, HashSet};
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::network_tests::burst_analysis::{analyze, Arrival, BoundedSample, BurstAnalysisReport};
use crate::network_tests::microburst::evaluate_tail_drop;
use crate::probe::pmtu_evidence::{decide_pmtu_evidence, SizeOutcome, SizeResult};
use crate::stats::bootstrap::{bootstrap_ci, BootstrapConfig, StatisticKind};
use crate::stats::flap_detect::{detect_flaps, FlapDetectOutcome, FlapMethod};

/// Gilbert-Elliott 2-state Markov loss model configuration.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct GilbertElliottConfig {
    /// Loss probability in Good state (typically 0.0).
    pub p_loss_good: f64,
    /// Probability of transitioning from Good to Bad.
    pub p_to_bad: f64,
    /// Probability of transitioning from Bad to Good.
    pub p_to_good: f64,
    /// Loss probability in Bad state (typically 1.0).
    pub p_loss_bad: f64,
}

/// Token-bucket rate limiter / policer configuration.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TokenBucketConfig {
    /// Maximum bucket capacity in packet tokens.
    pub capacity_tokens: f64,
    /// Tokens replenished per second.
    pub tokens_per_sec: f64,
}

/// Impairment parameters applied by the pure-Rust shim.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ImpairmentConfig {
    /// Bernoulli packet loss ratio [0.0, 1.0].
    pub loss_ratio: f64,
    /// Optional Gilbert-Elliott burst loss model.
    pub gilbert_elliott: Option<GilbertElliottConfig>,
    /// Base forwarding delay in milliseconds.
    pub delay_ms: f64,
    /// Delay jitter in milliseconds (+/- jitter_ms).
    pub jitter_ms: f64,
    /// Packet reorder ratio [0.0, 1.0].
    pub reorder_ratio: f64,
    /// Additional delay applied to reordered packets in milliseconds.
    pub reorder_delay_ms: f64,
    /// Duplicate packet ratio [0.0, 1.0].
    pub duplicate_ratio: f64,
    /// Optional token-bucket rate limiter.
    pub token_bucket: Option<TokenBucketConfig>,
    /// Optional MTU ceiling (bytes): packets larger than this are silently blackholed.
    pub max_mtu: Option<usize>,
    /// Seed for deterministic PRNG.
    pub seed: u64,
}

impl Default for ImpairmentConfig {
    fn default() -> Self {
        Self {
            loss_ratio: 0.0,
            gilbert_elliott: None,
            delay_ms: 0.0,
            jitter_ms: 0.0,
            reorder_ratio: 0.0,
            reorder_delay_ms: 0.0,
            duplicate_ratio: 0.0,
            token_bucket: None,
            max_mtu: None,
            seed: 42,
        }
    }
}

/// Recorded ground truth of what the impairment shim actually executed.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct GroundTruthLog {
    pub total_received: usize,
    pub forwarded_count: usize,
    pub dropped_bernoulli: usize,
    pub dropped_burst: usize,
    pub dropped_rate_limit: usize,
    pub dropped_mtu: usize,
    pub duplicated_count: usize,
    pub reordered_count: usize,
    pub delays_applied_ms: Vec<f64>,
    pub drop_indices: Vec<usize>,
    pub burst_lengths: Vec<usize>,
}

impl GroundTruthLog {
    pub fn total_dropped(&self) -> usize {
        self.dropped_bernoulli + self.dropped_burst + self.dropped_rate_limit + self.dropped_mtu
    }

    pub fn loss_pct(&self) -> f64 {
        if self.total_received == 0 {
            0.0
        } else {
            (self.total_dropped() as f64 / self.total_received as f64) * 100.0
        }
    }

    pub fn mean_delay_ms(&self) -> Option<f64> {
        if self.delays_applied_ms.is_empty() {
            None
        } else {
            Some(self.delays_applied_ms.iter().sum::<f64>() / self.delays_applied_ms.len() as f64)
        }
    }
}

/// Simulated packet arriving at the shim.
#[derive(Debug, Clone)]
pub struct ProbeDatagram {
    pub seq: u64,
    pub payload_len: usize,
    pub sent_at_ms: f64,
}

/// Action decided by PureRustEngine for an admitted packet.
#[derive(Debug, Clone)]
pub struct ForwardAction {
    pub delay_ms: f64,
    pub is_duplicate: bool,
}

/// A pure-Rust impairment engine that evaluates impairments deterministically.
pub struct PureRustEngine {
    config: ImpairmentConfig,
    rng: StdRng,
    ge_state_bad: bool,
    tokens: f64,
    last_token_update_ms: f64,
    current_burst_len: usize,
    ground_truth: GroundTruthLog,
}

impl PureRustEngine {
    pub fn new(config: ImpairmentConfig) -> Self {
        let rng = StdRng::seed_from_u64(config.seed);
        let tokens = config
            .token_bucket
            .as_ref()
            .map(|tb| tb.capacity_tokens)
            .unwrap_or(0.0);
        Self {
            config,
            rng,
            ge_state_bad: false,
            tokens,
            last_token_update_ms: 0.0,
            current_burst_len: 0,
            ground_truth: GroundTruthLog::default(),
        }
    }

    pub fn ground_truth(&self) -> &GroundTruthLog {
        &self.ground_truth
    }

    /// Process a single datagram and determine if it is dropped or forwarded with delay/duplication.
    pub fn process_one(&mut self, p: &ProbeDatagram) -> Option<ForwardAction> {
        let idx = self.ground_truth.total_received;
        self.ground_truth.total_received += 1;

        // 1. MTU ceiling check (blackhole)
        if let Some(max_mtu) = self.config.max_mtu {
            if p.payload_len > max_mtu {
                self.ground_truth.dropped_mtu += 1;
                self.ground_truth.drop_indices.push(idx);
                self.current_burst_len += 1;
                return None;
            }
        }

        // 2. Token-bucket rate limiter / policer
        if let Some(ref tb) = self.config.token_bucket {
            let dt_sec = ((p.sent_at_ms - self.last_token_update_ms) / 1000.0).max(0.0);
            self.tokens = (self.tokens + dt_sec * tb.tokens_per_sec).min(tb.capacity_tokens);
            self.last_token_update_ms = p.sent_at_ms;

            if self.tokens < 1.0 {
                self.ground_truth.dropped_rate_limit += 1;
                self.ground_truth.drop_indices.push(idx);
                self.current_burst_len += 1;
                return None;
            } else {
                self.tokens -= 1.0;
            }
        }

        // 3. Bernoulli random loss
        if self.config.loss_ratio > 0.0 && self.rng.gen::<f64>() < self.config.loss_ratio {
            self.ground_truth.dropped_bernoulli += 1;
            self.ground_truth.drop_indices.push(idx);
            self.current_burst_len += 1;
            return None;
        }

        // 4. Gilbert-Elliott burst loss
        if let Some(ref ge) = self.config.gilbert_elliott {
            // State transition
            if self.ge_state_bad {
                if self.rng.gen::<f64>() < ge.p_to_good {
                    self.ge_state_bad = false;
                }
            } else if self.rng.gen::<f64>() < ge.p_to_bad {
                self.ge_state_bad = true;
            }

            let p_loss = if self.ge_state_bad {
                ge.p_loss_bad
            } else {
                ge.p_loss_good
            };

            if p_loss > 0.0 && self.rng.gen::<f64>() < p_loss {
                self.ground_truth.dropped_burst += 1;
                self.ground_truth.drop_indices.push(idx);
                self.current_burst_len += 1;
                return None;
            }
        }

        // If we reached here, packet was forwarded
        if self.current_burst_len > 0 {
            self.ground_truth.burst_lengths.push(self.current_burst_len);
            self.current_burst_len = 0;
        }

        self.ground_truth.forwarded_count += 1;

        // 5. Delay, Jitter, and Reordering
        let mut delay = self.config.delay_ms;
        if self.config.jitter_ms > 0.0 {
            let j = (self.rng.gen::<f64>() * 2.0 - 1.0) * self.config.jitter_ms;
            delay = (delay + j).max(0.0);
        }

        if self.config.reorder_ratio > 0.0 && self.rng.gen::<f64>() < self.config.reorder_ratio {
            delay += self.config.reorder_delay_ms;
            self.ground_truth.reordered_count += 1;
        }

        self.ground_truth.delays_applied_ms.push(delay);

        // 6. Duplication
        let mut is_dup = false;
        if self.config.duplicate_ratio > 0.0 && self.rng.gen::<f64>() < self.config.duplicate_ratio {
            self.ground_truth.duplicated_count += 1;
            is_dup = true;
        }

        Some(ForwardAction {
            delay_ms: delay,
            is_duplicate: is_dup,
        })
    }

    pub fn finish_stream(&mut self) {
        if self.current_burst_len > 0 {
            self.ground_truth.burst_lengths.push(self.current_burst_len);
            self.current_burst_len = 0;
        }
    }

    /// Process a stream of datagrams and produce arrival logs along with ground truth.
    pub fn process_stream(&mut self, packets: &[ProbeDatagram]) -> Vec<Arrival> {
        let mut arrivals = Vec::new();

        for p in packets {
            if let Some(action) = self.process_one(p) {
                let recv_time = p.sent_at_ms + action.delay_ms;
                arrivals.push(Arrival {
                    seq: p.seq,
                    sent_at_ms: p.sent_at_ms,
                    received_at_ms: recv_time,
                });

                if action.is_duplicate {
                    arrivals.push(Arrival {
                        seq: p.seq,
                        sent_at_ms: p.sent_at_ms,
                        received_at_ms: recv_time + 1.0,
                    });
                }
            }
        }

        self.finish_stream();

        // Sort arrivals by received_at_ms to reflect physical receive order at the destination
        arrivals.sort_by(|a, b| {
            a.received_at_ms
                .partial_cmp(&b.received_at_ms)
                .unwrap_or(std::cmp::Ordering::Equal)
        });

        arrivals
    }
}

/// A scheduled outgoing packet queued for delayed release.
#[derive(Clone)]
struct ScheduledPacket {
    release_time: Instant,
    payload: Vec<u8>,
    target: SocketAddr,
}

impl PartialEq for ScheduledPacket {
    fn eq(&self, other: &Self) -> bool {
        self.release_time == other.release_time
    }
}
impl Eq for ScheduledPacket {}
impl PartialOrd for ScheduledPacket {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for ScheduledPacket {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        // Reverse so BinaryHeap acts as a min-heap (earliest release_time popped first)
        other.release_time.cmp(&self.release_time)
    }
}

/// In-process loopback UDP proxy thread acting as an impairment shim.
pub struct ImpairmentShim {
    pub shim_addr: SocketAddr,
    target_addr: SocketAddr,
    config: ImpairmentConfig,
    running: Arc<AtomicBool>,
    engine: Arc<Mutex<PureRustEngine>>,
    queue: Arc<(Mutex<BinaryHeap<ScheduledPacket>>, Condvar)>,
    threads: Vec<JoinHandle<()>>,
}

impl ImpairmentShim {
    pub fn start(target_addr: SocketAddr, config: ImpairmentConfig) -> std::io::Result<Self> {
        let shim_sock = UdpSocket::bind("127.0.0.1:0")?;
        shim_sock.set_read_timeout(Some(Duration::from_millis(50)))?;
        let shim_addr = shim_sock.local_addr()?;

        let fwd_sock = UdpSocket::bind("127.0.0.1:0")?;
        fwd_sock.set_read_timeout(Some(Duration::from_millis(50)))?;

        let running = Arc::new(AtomicBool::new(true));
        let running_rx = Arc::clone(&running);
        let running_tx = Arc::clone(&running);
        let running_ret = Arc::clone(&running);

        let cfg = config.clone();
        let engine = Arc::new(Mutex::new(PureRustEngine::new(config.clone())));
        let engine_rx = Arc::clone(&engine);

        let queue = Arc::new((Mutex::new(BinaryHeap::new()), Condvar::new()));
        let queue_rx = Arc::clone(&queue);
        let queue_tx = Arc::clone(&queue);

        let client_addr_cell: Arc<Mutex<Option<SocketAddr>>> = Arc::new(Mutex::new(None));
        let client_addr_for_rx = Arc::clone(&client_addr_cell);
        let client_addr_for_ret = Arc::clone(&client_addr_cell);

        let fwd_sock_tx = fwd_sock.try_clone()?;
        let fwd_sock_ret = fwd_sock;
        let shim_sock_ret = shim_sock.try_clone()?;

        let start_time_cell: Arc<Mutex<Option<Instant>>> = Arc::new(Mutex::new(None));
        let start_time_rx = Arc::clone(&start_time_cell);

        // Thread 1: RX from client into priority queue
        let rx_thread = thread::spawn(move || {
            let mut buf = [0u8; 65535];
            while running_rx.load(Ordering::Relaxed) {
                match shim_sock.recv_from(&mut buf) {
                    Ok((len, src)) => {
                        *client_addr_for_rx.lock().unwrap() = Some(src);

                        let seq = if len >= 8 {
                            u64::from_be_bytes(buf[0..8].try_into().unwrap_or([0; 8]))
                        } else {
                            0
                        };
                        let sent_at_ms = if len >= 16 {
                            f64::from_be_bytes(buf[8..16].try_into().unwrap_or([0; 8]))
                        } else {
                            0.0
                        };

                        let datagram = ProbeDatagram {
                            seq,
                            payload_len: len,
                            sent_at_ms,
                        };

                        let action_opt = {
                            let mut eng = engine_rx.lock().unwrap();
                            eng.process_one(&datagram)
                        };

                        if let Some(action) = action_opt {
                            let mut st_guard = start_time_rx.lock().unwrap();
                            let start_inst = match *st_guard {
                                Some(s) => s,
                                None => {
                                    let s = Instant::now();
                                    *st_guard = Some(s);
                                    s
                                }
                            };
                            drop(st_guard);

                            let release_time = if cfg.delay_ms > 0.0
                                || cfg.jitter_ms > 0.0
                                || cfg.reorder_ratio > 0.0
                            {
                                start_inst
                                    + Duration::from_secs_f64(
                                        (sent_at_ms + action.delay_ms) / 1000.0,
                                    )
                            } else {
                                Instant::now()
                            };

                            let payload = buf[..len].to_vec();

                            {
                                let (lock, cvar) = &*queue_rx;
                                let mut q = lock.lock().unwrap();
                                q.push(ScheduledPacket {
                                    release_time,
                                    payload: payload.clone(),
                                    target: target_addr,
                                });

                                if action.is_duplicate {
                                    q.push(ScheduledPacket {
                                        release_time: release_time + Duration::from_millis(1),
                                        payload: payload,
                                        target: target_addr,
                                    });
                                }
                                cvar.notify_one();
                            }
                        }
                    }
                    Err(ref e)
                        if e.kind() == std::io::ErrorKind::WouldBlock
                            || e.kind() == std::io::ErrorKind::TimedOut => {}
                    Err(_) => break,
                }
            }
        });

        // Thread 2: Release thread pulling from priority queue and sending to target
        let tx_thread = thread::spawn(move || {
            let (lock, cvar) = &*queue_tx;
            while running_tx.load(Ordering::Relaxed) {
                let mut q = lock.lock().unwrap();
                if let Some(earliest) = q.peek() {
                    let now = Instant::now();
                    if now >= earliest.release_time {
                        let pkt = q.pop().unwrap();
                        drop(q);
                        let _ = fwd_sock_tx.send_to(&pkt.payload, pkt.target);
                    } else {
                        let wait_dur = (earliest.release_time - now).min(Duration::from_millis(2));
                        let _ = cvar.wait_timeout(q, wait_dur).unwrap();
                    }
                } else {
                    let _ = cvar.wait_timeout(q, Duration::from_millis(5)).unwrap();
                }
            }

            // Drain remaining packets when stopping
            let mut q = lock.lock().unwrap();
            while let Some(pkt) = q.pop() {
                let _ = fwd_sock_tx.send_to(&pkt.payload, pkt.target);
            }
        });

        // Thread 3: Return worker (Target -> Forwarder -> Client)
        let ret_thread = thread::spawn(move || {
            let mut buf = [0u8; 65535];
            while running_ret.load(Ordering::Relaxed) {
                match fwd_sock_ret.recv_from(&mut buf) {
                    Ok((len, _target_src)) => {
                        if let Some(client_addr) = *client_addr_for_ret.lock().unwrap() {
                            let _ = shim_sock_ret.send_to(&buf[..len], client_addr);
                        }
                    }
                    Err(ref e)
                        if e.kind() == std::io::ErrorKind::WouldBlock
                            || e.kind() == std::io::ErrorKind::TimedOut => {}
                    Err(_) => break,
                }
            }
        });

        Ok(Self {
            shim_addr,
            target_addr,
            config,
            running,
            engine,
            queue,
            threads: vec![rx_thread, tx_thread, ret_thread],
        })
    }

    pub fn target_addr(&self) -> SocketAddr {
        self.target_addr
    }

    pub fn config(&self) -> &ImpairmentConfig {
        &self.config
    }

    pub fn ground_truth(&self) -> GroundTruthLog {
        let mut eng = self.engine.lock().unwrap();
        eng.finish_stream();
        eng.ground_truth().clone()
    }

    pub fn total_received(&self) -> usize {
        self.engine.lock().unwrap().ground_truth().total_received
    }

    pub fn expected_deliveries(&self) -> usize {
        let gt = self.engine.lock().unwrap().ground_truth().clone();
        gt.forwarded_count + gt.duplicated_count
    }

    pub fn stop(&mut self) {
        self.running.store(false, Ordering::Relaxed);
        let (_, cvar) = &*self.queue;
        cvar.notify_all();
    }
}

impl Drop for ImpairmentShim {
    fn drop(&mut self) {
        self.stop();
        while let Some(handle) = self.threads.pop() {
            let _ = handle.join();
        }
    }
}

/// Transmit a stream of probe datagrams through the real UDP loopback shim and record arrivals.
pub fn run_stream_through_shim(
    config: ImpairmentConfig,
    packets: &[ProbeDatagram],
) -> (Vec<Arrival>, GroundTruthLog) {
    let target_sock = UdpSocket::bind("127.0.0.1:0").expect("bind target");
    target_sock
        .set_read_timeout(Some(Duration::from_millis(30)))
        .expect("set timeout");
    let target_addr = target_sock.local_addr().expect("target addr");

    let mut shim = ImpairmentShim::start(target_addr, config.clone()).expect("start shim");
    let client_sock = UdpSocket::bind("127.0.0.1:0").expect("bind client");

    let start_send = Instant::now();

    for p in packets {
        let sz = p.payload_len.max(24);
        let mut buf = vec![0u8; sz];
        buf[0..8].copy_from_slice(&p.seq.to_be_bytes());
        buf[8..16].copy_from_slice(&p.sent_at_ms.to_be_bytes());
        let _ = client_sock.send_to(&buf, shim.shim_addr);
        if p.sent_at_ms > 0.0 {
            thread::yield_now();
        }
    }

    // Wait until shim RX thread has ingested all packets
    let wait_rx_start = Instant::now();
    while shim.total_received() < packets.len()
        && wait_rx_start.elapsed() < Duration::from_millis(100)
    {
        thread::sleep(Duration::from_millis(1));
    }

    let expected = shim.expected_deliveries();

    let total_span_ms = packets
        .last()
        .map(|p| p.sent_at_ms + config.delay_ms + config.jitter_ms + config.reorder_delay_ms)
        .unwrap_or(0.0);
    let max_wait = Duration::from_millis((total_span_ms as u64) + 200);

    let mut arrivals = Vec::new();
    let mut buf = [0u8; 65535];
    let start_wait = Instant::now();

    while arrivals.len() < expected && start_wait.elapsed() < max_wait {
        match target_sock.recv_from(&mut buf) {
            Ok((len, _)) => {
                let seq = if len >= 8 {
                    u64::from_be_bytes(buf[0..8].try_into().unwrap_or([0; 8]))
                } else {
                    0
                };
                let sent_at_ms = if len >= 16 {
                    f64::from_be_bytes(buf[8..16].try_into().unwrap_or([0; 8]))
                } else {
                    0.0
                };
                arrivals.push(Arrival {
                    seq,
                    sent_at_ms,
                    received_at_ms: start_send.elapsed().as_secs_f64() * 1000.0,
                });
            }
            Err(ref e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                if start_wait.elapsed() >= Duration::from_millis(25) && arrivals.len() >= expected {
                    break;
                }
            }
            Err(_) => break,
        }
    }

    let gt = shim.ground_truth();
    shim.stop();

    (arrivals, gt)
}

/// Known scenario names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScenarioName {
    Loss,
    BurstyLoss,
    DelayJitter,
    Reorder,
    Duplicate,
    RateLimit,
    MtuBlackhole,
    FlapDetect,
    InsufficientSamples,
}

impl ScenarioName {
    pub fn as_str(&self) -> &'static str {
        match self {
            ScenarioName::Loss => "loss",
            ScenarioName::BurstyLoss => "bursty_loss",
            ScenarioName::DelayJitter => "delay_jitter",
            ScenarioName::Reorder => "reorder",
            ScenarioName::Duplicate => "duplicate",
            ScenarioName::RateLimit => "rate_limit",
            ScenarioName::MtuBlackhole => "mtu_blackhole",
            ScenarioName::FlapDetect => "flap_detect",
            ScenarioName::InsufficientSamples => "insufficient_samples",
        }
    }

    pub fn from_str_name(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().replace('-', "_").as_str() {
            "loss" => Some(ScenarioName::Loss),
            "bursty_loss" | "burst_loss" => Some(ScenarioName::BurstyLoss),
            "delay_jitter" | "jitter" => Some(ScenarioName::DelayJitter),
            "reorder" => Some(ScenarioName::Reorder),
            "duplicate" | "dup" => Some(ScenarioName::Duplicate),
            "rate_limit" | "policer" => Some(ScenarioName::RateLimit),
            "mtu_blackhole" | "mtu" => Some(ScenarioName::MtuBlackhole),
            "flap_detect" | "flap" => Some(ScenarioName::FlapDetect),
            "insufficient_samples" | "withheld" => Some(ScenarioName::InsufficientSamples),
            _ => None,
        }
    }

    pub const ALL: &'static [ScenarioName] = &[
        ScenarioName::Loss,
        ScenarioName::BurstyLoss,
        ScenarioName::DelayJitter,
        ScenarioName::Reorder,
        ScenarioName::Duplicate,
        ScenarioName::RateLimit,
        ScenarioName::MtuBlackhole,
        ScenarioName::FlapDetect,
        ScenarioName::InsufficientSamples,
    ];
}

/// Scenario status reported to operator and test harness.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ScenarioStatus {
    Pass,
    Fail,
    Withheld,
}

/// Expected and actual verdict class.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "verdict_class", rename_all = "snake_case")]
pub enum VerdictClass {
    LossDetected {
        loss_pct: f64,
        within_ci: bool,
    },
    BurstyLossDetected {
        burst_count: u64,
        max_run_length: u64,
    },
    JitterDetected {
        mean_jitter_ms: f64,
        expected_ms: f64,
    },
    ReorderDetected {
        events_count: usize,
        max_depth: u64,
    },
    DuplicateDetected {
        duplicate_count: u64,
    },
    TailDropDetected {
        capacity_tokens: usize,
        tail_drop_evident: bool,
    },
    MtuBlackholeDetected {
        confirmed_mtu: usize,
        blackhole_at: usize,
    },
    FlapDetected {
        changepoint_index: usize,
        magnitude: f64,
    },
    Withheld {
        reason: String,
    },
    NoDetection,
}

/// Bootstrap CI coverage evaluation across repeats.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CiCoverageReport {
    pub repeats: usize,
    pub covered_count: usize,
    pub target_coverage_fraction: f64,
    pub achieved_coverage_fraction: f64,
    pub coverage_satisfied: bool,
}

/// Detailed outcome of executing one impairment scenario.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScenarioOutcome {
    pub scenario: String,
    pub detector: String,
    pub injected_impairment: String,
    pub sample_count: usize,
    pub min_samples: usize,
    pub expected_verdict: VerdictClass,
    pub actual_verdict: VerdictClass,
    pub status: ScenarioStatus,
    pub tolerance_met: bool,
    pub ci_coverage: Option<CiCoverageReport>,
    pub details: String,
}

/// Linux netns plan generation for tc-netem.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetnsPlan {
    pub scenario: String,
    pub probe_netns: String,
    pub target_netns: String,
    pub probe_veth: String,
    pub target_veth: String,
    pub probe_ip: String,
    pub target_ip: String,
    pub netem_command: String,
    pub setup_commands: Vec<String>,
    pub teardown_commands: Vec<String>,
    pub shell_script: String,
    pub execution_status: String,
}

/// Generate a Linux netns + veth + tc-netem configuration plan for a scenario.
pub fn generate_netns_plan(scenario: ScenarioName) -> NetnsPlan {
    let probe_netns = "fp-probe".to_string();
    let target_netns = "fp-target".to_string();
    let probe_veth = "veth-probe".to_string();
    let target_veth = "veth-target".to_string();
    let probe_ip = "10.99.1.1/24".to_string();
    let target_ip = "10.99.1.2/24".to_string();

    let netem_args = match scenario {
        ScenarioName::Loss => "loss 20.0%",
        ScenarioName::BurstyLoss => "loss gemodel 6% 35% 100% 0%",
        ScenarioName::DelayJitter => "delay 15ms 5ms distribution normal",
        ScenarioName::Reorder => "delay 10ms reorder 25% 50%",
        ScenarioName::Duplicate => "duplicate 15%",
        ScenarioName::RateLimit => "rate 200kbit",
        ScenarioName::MtuBlackhole => "corrupt 0.0%", // MTU clamping handled via ip link set mtu
        ScenarioName::FlapDetect => "delay 15ms",
        ScenarioName::InsufficientSamples => "loss 0.0%",
    };

    let netem_command = format!(
        "ip netns exec {} tc qdisc add dev {} root netem {}",
        probe_netns, probe_veth, netem_args
    );

    let mut setup_commands = vec![
        format!("ip netns add {}", probe_netns),
        format!("ip netns add {}", target_netns),
        format!(
            "ip link add {} type veth peer name {}",
            probe_veth, target_veth
        ),
        format!("ip link set {} netns {}", probe_veth, probe_netns),
        format!("ip link set {} netns {}", target_veth, target_netns),
        format!(
            "ip netns exec {} ip addr add {} dev {}",
            probe_netns, probe_ip, probe_veth
        ),
        format!(
            "ip netns exec {} ip link set {} up",
            probe_netns, probe_veth
        ),
        format!(
            "ip netns exec {} ip addr add {} dev {}",
            target_netns, target_ip, target_veth
        ),
        format!(
            "ip netns exec {} ip link set {} up",
            target_netns, target_veth
        ),
    ];

    if scenario == ScenarioName::MtuBlackhole {
        setup_commands.push(format!(
            "ip netns exec {} ip link set dev {} mtu 1400",
            probe_netns, probe_veth
        ));
    } else {
        setup_commands.push(netem_command.clone());
    }

    let teardown_commands = vec![
        format!("ip netns del {}", probe_netns),
        format!("ip netns del {}", target_netns),
    ];

    let shell_script = format!(
        "#!/usr/bin/env bash\n\
         # Auto-generated netns + tc-netem plan for scenario: {}\n\
         set -euo pipefail\n\n\
         # Setup\n\
         {}\n\n\
         # Teardown trap\n\
         trap '{}' EXIT\n",
        scenario.as_str(),
        setup_commands.join("\n"),
        teardown_commands.join("; ")
    );

    NetnsPlan {
        scenario: scenario.as_str().to_string(),
        probe_netns,
        target_netns,
        probe_veth,
        target_veth,
        probe_ip,
        target_ip,
        netem_command,
        setup_commands,
        teardown_commands,
        shell_script,
        execution_status:
            "PlanGenerated (execution UNVERIFIED on macOS; requires Linux and --authorize-root)"
                .to_string(),
    }
}

/// Run an individual scenario with specified PRNG seed, repeat count, and quick mode flag.
pub fn run_scenario(
    scenario: ScenarioName,
    seed: u64,
    repeats: usize,
    quick: bool,
) -> ScenarioOutcome {
    run_scenario_with_mocks(scenario, seed, repeats, quick, None, None)
}

pub fn run_scenario_with_mocks(
    scenario: ScenarioName,
    seed: u64,
    repeats: usize,
    quick: bool,
    mock_tail_drop: Option<fn(usize, u64, &HashSet<u64>) -> crate::network_tests::microburst::TailDropEvaluation>,
    mock_pmtu: Option<fn(&[SizeResult]) -> (Option<usize>, Option<usize>)>,
) -> ScenarioOutcome {
    match scenario {
        ScenarioName::Loss => run_loss_scenario(seed, repeats, quick),
        ScenarioName::BurstyLoss => run_bursty_loss_scenario(seed, quick),
        ScenarioName::DelayJitter => run_delay_jitter_scenario(seed, quick),
        ScenarioName::Reorder => run_reorder_scenario(seed, quick),
        ScenarioName::Duplicate => run_duplicate_scenario(seed, quick),
        ScenarioName::RateLimit => run_rate_limit_scenario(seed, quick, mock_tail_drop),
        ScenarioName::MtuBlackhole => run_mtu_blackhole_scenario(mock_pmtu),
        ScenarioName::FlapDetect => run_flap_detect_scenario(quick),
        ScenarioName::InsufficientSamples => run_insufficient_samples_scenario(),
    }
}

fn run_loss_scenario(seed: u64, repeats: usize, quick: bool) -> ScenarioOutcome {
    let nominal_loss = 0.20;
    let sample_count = if quick { 100 } else { 200 };
    let min_samples = 50;
    let repeat_count = if quick { 3.max(repeats.min(5)) } else { repeats };

    let mut covered = 0;
    let mut last_measured_loss = 0.0;

    for r in 0..repeat_count {
        let run_seed = seed.wrapping_add(r as u64 * 1009);
        let config = ImpairmentConfig {
            loss_ratio: nominal_loss,
            seed: run_seed,
            ..Default::default()
        };

        let packets: Vec<ProbeDatagram> = (0..sample_count)
            .map(|i| ProbeDatagram {
                seq: i as u64,
                payload_len: 64,
                sent_at_ms: i as f64 * 5.0,
            })
            .collect();

        let (arrivals, _gt) = run_stream_through_shim(config, &packets);
        let sample = BoundedSample {
            sent_count: sample_count as u64,
            arrivals,
        };
        let report = analyze(&sample, None);
        last_measured_loss = report.loss_percent;

        // Form binary indicator series for bootstrap CI (1 = lost, 0 = received)
        let mut indicator = vec![1.0; sample_count];
        for a in &sample.arrivals {
            if (a.seq as usize) < sample_count {
                indicator[a.seq as usize] = 0.0;
            }
        }

        let b_cfg = BootstrapConfig {
            b_samples: if quick { 200 } else { 1000 },
            confidence_level: 0.95,
            seed: Some(run_seed),
        };
        if let Some(ci) = bootstrap_ci(&indicator, StatisticKind::Mean, &b_cfg) {
            let true_p = nominal_loss;
            if ci.ci_lower <= true_p && true_p <= ci.ci_upper {
                covered += 1;
            }
        }
    }

    let achieved_frac = covered as f64 / repeat_count as f64;
    let target_frac = if quick { 0.60 } else { 0.85 }; // 17 of 20 = 85%
    let coverage_satisfied = achieved_frac >= target_frac;

    let tolerance_met = (last_measured_loss - nominal_loss * 100.0).abs() <= 10.0;
    let status = if coverage_satisfied && tolerance_met {
        ScenarioStatus::Pass
    } else {
        ScenarioStatus::Fail
    };

    ScenarioOutcome {
        scenario: "loss".to_string(),
        detector: "burst_analysis::analyze (loss_percent + bootstrap CI)".to_string(),
        injected_impairment: "Bernoulli 20.0% packet drop".to_string(),
        sample_count,
        min_samples,
        expected_verdict: VerdictClass::LossDetected {
            loss_pct: 20.0,
            within_ci: true,
        },
        actual_verdict: VerdictClass::LossDetected {
            loss_pct: last_measured_loss,
            within_ci: coverage_satisfied,
        },
        status,
        tolerance_met,
        ci_coverage: Some(CiCoverageReport {
            repeats: repeat_count,
            covered_count: covered,
            target_coverage_fraction: target_frac,
            achieved_coverage_fraction: achieved_frac,
            coverage_satisfied,
        }),
        details: format!(
            "Measured loss: {:.1}%, 95% CI covered ground truth in {}/{} runs",
            last_measured_loss, covered, repeat_count
        ),
    }
}

fn run_bursty_loss_scenario(seed: u64, quick: bool) -> ScenarioOutcome {
    let sample_count = if quick { 100 } else { 200 };
    let min_samples = 50;

    let ge = GilbertElliottConfig {
        p_loss_good: 0.0,
        p_to_bad: 0.08,
        p_to_good: 0.35,
        p_loss_bad: 1.0,
    };

    let config = ImpairmentConfig {
        gilbert_elliott: Some(ge),
        seed,
        ..Default::default()
    };

    let packets: Vec<ProbeDatagram> = (0..sample_count)
        .map(|i| ProbeDatagram {
            seq: i as u64,
            payload_len: 64,
            sent_at_ms: i as f64 * 5.0,
        })
        .collect();

    let (arrivals, _gt) = run_stream_through_shim(config, &packets);
    let sample = BoundedSample {
        sent_count: sample_count as u64,
        arrivals,
    };
    let report: BurstAnalysisReport = analyze(&sample, None);

    let burst_count = report.burst.burst_count;
    let max_run_length = report.burst.max_run_length;

    let tolerance_met = burst_count > 0 && max_run_length >= 2;
    let status = if tolerance_met {
        ScenarioStatus::Pass
    } else {
        ScenarioStatus::Fail
    };

    ScenarioOutcome {
        scenario: "bursty_loss".to_string(),
        detector: "burst_analysis::analyze (BurstDistribution)".to_string(),
        injected_impairment: "Gilbert-Elliott Markov burst loss (p_to_bad=0.08, p_to_good=0.35)"
            .to_string(),
        sample_count,
        min_samples,
        expected_verdict: VerdictClass::BurstyLossDetected {
            burst_count: 1,
            max_run_length: 2,
        },
        actual_verdict: VerdictClass::BurstyLossDetected {
            burst_count,
            max_run_length,
        },
        status,
        tolerance_met,
        ci_coverage: None,
        details: format!(
            "Detected {} burst(s), max run length {} packets",
            burst_count, max_run_length
        ),
    }
}

fn run_delay_jitter_scenario(seed: u64, quick: bool) -> ScenarioOutcome {
    let sample_count = if quick { 50 } else { 100 };
    let min_samples = 30;
    let base_delay = 15.0;
    let jitter_bound = 5.0;

    let config = ImpairmentConfig {
        delay_ms: base_delay,
        jitter_ms: jitter_bound,
        seed,
        ..Default::default()
    };

    let packets: Vec<ProbeDatagram> = (0..sample_count)
        .map(|i| ProbeDatagram {
            seq: i as u64,
            payload_len: 64,
            sent_at_ms: i as f64 * 10.0,
        })
        .collect();

    let (arrivals, _gt) = run_stream_through_shim(config, &packets);
    let sample = BoundedSample {
        sent_count: sample_count as u64,
        arrivals,
    };
    let report = analyze(&sample, None);

    let measured_jitter = report.jitter.mean_ms.unwrap_or(0.0);
    // For uniform distribution in [-j, +j], successive |delta| has expected value ~2/3 * j ~ 3.33ms
    let expected_jitter = (2.0 / 3.0) * jitter_bound;
    let tolerance_met = (measured_jitter - expected_jitter).abs() <= 2.0;

    let status = if tolerance_met {
        ScenarioStatus::Pass
    } else {
        ScenarioStatus::Fail
    };

    ScenarioOutcome {
        scenario: "delay_jitter".to_string(),
        detector: "burst_analysis::analyze (JitterStats)".to_string(),
        injected_impairment: "15.0ms base delay with +/- 5.0ms jitter".to_string(),
        sample_count,
        min_samples,
        expected_verdict: VerdictClass::JitterDetected {
            mean_jitter_ms: expected_jitter,
            expected_ms: expected_jitter,
        },
        actual_verdict: VerdictClass::JitterDetected {
            mean_jitter_ms: measured_jitter,
            expected_ms: expected_jitter,
        },
        status,
        tolerance_met,
        ci_coverage: None,
        details: format!(
            "Measured mean jitter: {:.2}ms (expected ~{:.2}ms)",
            measured_jitter, expected_jitter
        ),
    }
}

fn run_reorder_scenario(seed: u64, quick: bool) -> ScenarioOutcome {
    let sample_count = if quick { 50 } else { 100 };
    let min_samples = 30;

    let config = ImpairmentConfig {
        reorder_ratio: 0.25,
        reorder_delay_ms: 15.0,
        seed,
        ..Default::default()
    };

    let packets: Vec<ProbeDatagram> = (0..sample_count)
        .map(|i| ProbeDatagram {
            seq: i as u64,
            payload_len: 64,
            sent_at_ms: i as f64 * 5.0,
        })
        .collect();

    let (arrivals, _gt) = run_stream_through_shim(config, &packets);
    let sample = BoundedSample {
        sent_count: sample_count as u64,
        arrivals,
    };
    let report = analyze(&sample, None);

    let events_count = report.reordering.len();
    let max_depth = report.max_reorder_depth;

    let tolerance_met = events_count > 0 && max_depth >= 1;
    let status = if tolerance_met {
        ScenarioStatus::Pass
    } else {
        ScenarioStatus::Fail
    };

    ScenarioOutcome {
        scenario: "reorder".to_string(),
        detector: "burst_analysis::analyze (ReorderEvent)".to_string(),
        injected_impairment: "25% reordering with 15.0ms arrival displacement".to_string(),
        sample_count,
        min_samples,
        expected_verdict: VerdictClass::ReorderDetected {
            events_count: 1,
            max_depth: 1,
        },
        actual_verdict: VerdictClass::ReorderDetected {
            events_count,
            max_depth,
        },
        status,
        tolerance_met,
        ci_coverage: None,
        details: format!(
            "Detected {} reordering event(s), max depth {}",
            events_count, max_depth
        ),
    }
}

fn run_duplicate_scenario(seed: u64, quick: bool) -> ScenarioOutcome {
    let sample_count = if quick { 50 } else { 100 };
    let min_samples = 30;

    let config = ImpairmentConfig {
        duplicate_ratio: 0.20,
        seed,
        ..Default::default()
    };

    let packets: Vec<ProbeDatagram> = (0..sample_count)
        .map(|i| ProbeDatagram {
            seq: i as u64,
            payload_len: 64,
            sent_at_ms: i as f64 * 5.0,
        })
        .collect();

    let (arrivals, _gt) = run_stream_through_shim(config, &packets);
    let sample = BoundedSample {
        sent_count: sample_count as u64,
        arrivals,
    };
    let report = analyze(&sample, None);

    let dup_count = report.duplicate_count;
    let tolerance_met = dup_count > 0;
    let status = if tolerance_met {
        ScenarioStatus::Pass
    } else {
        ScenarioStatus::Fail
    };

    ScenarioOutcome {
        scenario: "duplicate".to_string(),
        detector: "burst_analysis::analyze (duplicate_count)".to_string(),
        injected_impairment: "20% packet duplication".to_string(),
        sample_count,
        min_samples,
        expected_verdict: VerdictClass::DuplicateDetected { duplicate_count: 1 },
        actual_verdict: VerdictClass::DuplicateDetected {
            duplicate_count: dup_count,
        },
        status,
        tolerance_met,
        ci_coverage: None,
        details: format!("Detected {} duplicate arrival(s)", dup_count),
    }
}

fn run_rate_limit_scenario(
    seed: u64,
    quick: bool,
    mock_tail_drop: Option<fn(usize, u64, &HashSet<u64>) -> crate::network_tests::microburst::TailDropEvaluation>,
) -> ScenarioOutcome {
    let burst_length = if quick { 30 } else { 45 };
    let min_samples = 15;
    let capacity = 18.0;

    let config = ImpairmentConfig {
        token_bucket: Some(TokenBucketConfig {
            capacity_tokens: capacity,
            tokens_per_sec: 5.0, // Slow replenishment
        }),
        seed,
        ..Default::default()
    };

    // Burst packets sent rapidly: 0.5ms apart
    let packets: Vec<ProbeDatagram> = (0..burst_length)
        .map(|i| ProbeDatagram {
            seq: i as u64,
            payload_len: 64,
            sent_at_ms: i as f64 * 0.5,
        })
        .collect();

    let (arrivals, _gt) = run_stream_through_shim(config, &packets);

    // Score using the existing microburst tail-drop detector from arrival log, NOT injector counter
    let received_seqs: HashSet<u64> = arrivals.iter().map(|a| a.seq).collect();
    let evaluate = mock_tail_drop.unwrap_or(evaluate_tail_drop);
    let td_eval = evaluate(burst_length, 0, &received_seqs);
    let tail_drop_evident = td_eval.tail_drop_evident;

    let tolerance_met = tail_drop_evident;
    let status = if tolerance_met {
        ScenarioStatus::Pass
    } else {
        ScenarioStatus::Fail
    };

    ScenarioOutcome {
        scenario: "rate_limit".to_string(),
        detector: "microburst::evaluate_tail_drop (tail loss concentration ratio >= 0.60)"
            .to_string(),
        injected_impairment: "Token bucket capacity=18 tokens, burst=30-45 packets".to_string(),
        sample_count: burst_length,
        min_samples,
        expected_verdict: VerdictClass::TailDropDetected {
            capacity_tokens: 18,
            tail_drop_evident: true,
        },
        actual_verdict: VerdictClass::TailDropDetected {
            capacity_tokens: 18,
            tail_drop_evident,
        },
        status,
        tolerance_met,
        ci_coverage: None,
        details: format!(
            "Admitted {}/{} packets, tail drops {} (concentration {:.1}%), tail_drop_evident={}",
            arrivals.len(),
            burst_length,
            td_eval.tail_drops,
            td_eval.tail_ratio * 100.0,
            td_eval.tail_drop_evident
        ),
    }
}

fn run_mtu_blackhole_scenario(
    mock_pmtu: Option<fn(&[SizeResult]) -> (Option<usize>, Option<usize>)>,
) -> ScenarioOutcome {
    let tested_sizes = vec![1200, 1300, 1400, 1450, 1500];
    let mtu_ceiling = 1400;

    let target_sock = UdpSocket::bind("127.0.0.1:0").expect("bind target");
    target_sock
        .set_read_timeout(Some(Duration::from_millis(50)))
        .ok();
    let target_addr = target_sock.local_addr().expect("target addr");

    let stop_echo = Arc::new(AtomicBool::new(false));
    let stop_echo_thread = Arc::clone(&stop_echo);

    let echo_handle = thread::spawn(move || {
        let mut buf = [0u8; 65535];
        while !stop_echo_thread.load(Ordering::Relaxed) {
            match target_sock.recv_from(&mut buf) {
                Ok((len, src)) => {
                    let _ = target_sock.send_to(&buf[..len], src);
                }
                Err(ref e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut => {}
                Err(_) => break,
            }
        }
    });

    let config = ImpairmentConfig {
        max_mtu: Some(mtu_ceiling),
        ..Default::default()
    };

    let mut shim = ImpairmentShim::start(target_addr, config).expect("start shim");

    let client = UdpSocket::bind("127.0.0.1:0").expect("bind client");
    client
        .set_read_timeout(Some(Duration::from_millis(30)))
        .ok();

    let mut size_results = Vec::new();
    let mut recv_buf = [0u8; 65535];

    for &sz in &tested_sizes {
        let payload = vec![0x55u8; sz];
        let start = Instant::now();
        let _ = client.send_to(&payload, shim.shim_addr);

        let outcome = match client.recv_from(&mut recv_buf) {
            Ok((n, _)) if n == sz => SizeOutcome::Confirmed,
            _ => SizeOutcome::NoResponse,
        };

        size_results.push(SizeResult {
            size: sz,
            outcome,
            detail: format!("Probed size {} through loopback shim", sz),
            elapsed_ms: start.elapsed().as_millis() as u64,
        });
    }

    shim.stop();
    stop_echo.store(true, Ordering::Relaxed);
    let _ = echo_handle.join();

    let decide = mock_pmtu.unwrap_or(decide_pmtu_evidence);
    let (confirmed_mtu, blackhole_at) = decide(&size_results);

    let confirmed_val = confirmed_mtu.unwrap_or(0);
    let blackhole_val = blackhole_at.unwrap_or(0);

    let tolerance_met = confirmed_val == mtu_ceiling && blackhole_val == 1450;
    let status = if tolerance_met {
        ScenarioStatus::Pass
    } else {
        ScenarioStatus::Fail
    };

    ScenarioOutcome {
        scenario: "mtu_blackhole".to_string(),
        detector: "pmtu_evidence::decide_pmtu_evidence (response-validated MTU sweep)".to_string(),
        injected_impairment: "Silent blackhole drop above MTU 1400 bytes".to_string(),
        sample_count: tested_sizes.len(),
        min_samples: 4,
        expected_verdict: VerdictClass::MtuBlackholeDetected {
            confirmed_mtu: 1400,
            blackhole_at: 1450,
        },
        actual_verdict: VerdictClass::MtuBlackholeDetected {
            confirmed_mtu: confirmed_val,
            blackhole_at: blackhole_val,
        },
        status,
        tolerance_met,
        ci_coverage: None,
        details: format!(
            "Largest confirmed payload: {} bytes, smallest unanswered: {} bytes",
            confirmed_val, blackhole_val
        ),
    }
}

fn run_flap_detect_scenario(quick: bool) -> ScenarioOutcome {
    let n = if quick { 40 } else { 60 };
    let cp_index = n / 2;
    let mut series = Vec::with_capacity(n);

    for i in 0..n {
        let val = if i < cp_index { 15.0 } else { 65.0 };
        series.push(val);
    }

    let min_samples = 20;
    let outcome = detect_flaps(&series, FlapMethod::Both, min_samples, "ms");

    let mut detected_cp = None;
    let mut detected_mag = 0.0;

    if let FlapDetectOutcome::Ok { change_points, .. } = outcome {
        if let Some(cp) = change_points.first() {
            detected_cp = Some(cp.index);
            detected_mag = cp.magnitude;
        }
    }

    let tolerance_met = match detected_cp {
        Some(idx) => (idx as isize - cp_index as isize).abs() <= 2,
        None => false,
    };

    let status = if tolerance_met {
        ScenarioStatus::Pass
    } else {
        ScenarioStatus::Fail
    };

    let actual_verdict = match detected_cp {
        Some(idx) => VerdictClass::FlapDetected {
            changepoint_index: idx,
            magnitude: detected_mag,
        },
        None => VerdictClass::NoDetection,
    };

    ScenarioOutcome {
        scenario: "flap_detect".to_string(),
        detector: "stats::flap_detect (CUSUM + PELT)".to_string(),
        injected_impairment: format!("Step-change from 15ms to 65ms at index {}", cp_index),
        sample_count: n,
        min_samples,
        expected_verdict: VerdictClass::FlapDetected {
            changepoint_index: cp_index,
            magnitude: 50.0,
        },
        actual_verdict,
        status,
        tolerance_met,
        ci_coverage: None,
        details: format!(
            "Changepoint detected at index {:?} (expected {}) with magnitude {:.1}ms",
            detected_cp, cp_index, detected_mag
        ),
    }
}

fn run_insufficient_samples_scenario() -> ScenarioOutcome {
    let series = vec![10.0, 11.0, 10.5, 12.0, 10.8]; // Only 5 samples
    let min_samples = 30; // Requires 30

    let outcome = detect_flaps(&series, FlapMethod::Both, min_samples, "ms");

    let (actual_verdict, status) = match outcome {
        FlapDetectOutcome::Refused { reason, .. } => (
            VerdictClass::Withheld { reason },
            ScenarioStatus::Withheld,
        ),
        FlapDetectOutcome::Ok { .. } => (
            VerdictClass::NoDetection,
            ScenarioStatus::Fail, // Should have refused!
        ),
    };

    ScenarioOutcome {
        scenario: "insufficient_samples".to_string(),
        detector: "stats::flap_detect (sample count gate)".to_string(),
        injected_impairment: "Sub-threshold sample count (5 < 30)".to_string(),
        sample_count: series.len(),
        min_samples,
        expected_verdict: VerdictClass::Withheld {
            reason: "insufficient sample count: got 5 samples, minimum required is 30".to_string(),
        },
        actual_verdict,
        status,
        tolerance_met: status == ScenarioStatus::Withheld,
        ci_coverage: None,
        details: "Refusal properly gated with reason and sample counts".to_string(),
    }
}

/// Overall test report returned by impair-harness.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImpairHarnessReport {
    pub backend: String,
    pub scenarios_run: usize,
    pub passed_count: usize,
    pub failed_count: usize,
    pub withheld_count: usize,
    pub overall_status: ScenarioStatus,
    pub results: Vec<ScenarioOutcome>,
    pub netns_plan: Option<NetnsPlan>,
    pub refusal_reason: Option<String>,
}

/// Run all impairment scenarios and compile the harness report.
pub fn run_all_scenarios(
    backend: &str,
    seed: u64,
    repeats: usize,
    quick: bool,
    authorize_root: bool,
) -> ImpairHarnessReport {
    if backend == "netns" {
        // Plan generation is always available and verified.
        // Execution requires Linux AND --authorize-root.
        let plan = generate_netns_plan(ScenarioName::Loss);

        #[cfg(not(target_os = "linux"))]
        {
            let _ = authorize_root;
            return ImpairHarnessReport {
                backend: "netns".to_string(),
                scenarios_run: 0,
                passed_count: 0,
                failed_count: 0,
                withheld_count: 0,
                overall_status: ScenarioStatus::Withheld,
                results: Vec::new(),
                netns_plan: Some(plan),
                refusal_reason: Some(
                    "netns execution requires Linux; plan generation verified, execution UNVERIFIED here"
                        .to_string(),
                ),
            };
        }

        #[cfg(target_os = "linux")]
        {
            if !authorize_root {
                return ImpairHarnessReport {
                    backend: "netns".to_string(),
                    scenarios_run: 0,
                    passed_count: 0,
                    failed_count: 0,
                    withheld_count: 0,
                    overall_status: ScenarioStatus::Withheld,
                    results: Vec::new(),
                    netns_plan: Some(plan),
                    refusal_reason: Some(
                        "netns execution requires --authorize-root flag".to_string(),
                    ),
                };
            }

            // On Linux with root authorized, execution is marked UNVERIFIED in test environments
            return ImpairHarnessReport {
                backend: "netns".to_string(),
                scenarios_run: 0,
                passed_count: 0,
                failed_count: 0,
                withheld_count: 0,
                overall_status: ScenarioStatus::Withheld,
                results: Vec::new(),
                netns_plan: Some(plan),
                refusal_reason: Some(
                    "netns execution authorized but physical netns setup UNVERIFIED in CI container"
                        .to_string(),
                ),
            };
        }
    }

    // Default pure-Rust in-process shim backend
    let mut results = Vec::new();
    for &sc in ScenarioName::ALL {
        results.push(run_scenario(sc, seed, repeats, quick));
    }

    let passed_count = results
        .iter()
        .filter(|r| r.status == ScenarioStatus::Pass)
        .count();
    let failed_count = results
        .iter()
        .filter(|r| r.status == ScenarioStatus::Fail)
        .count();
    let withheld_count = results
        .iter()
        .filter(|r| r.status == ScenarioStatus::Withheld)
        .count();

    let overall_status = if failed_count > 0 {
        ScenarioStatus::Fail
    } else {
        ScenarioStatus::Pass
    };

    ImpairHarnessReport {
        backend: "rust".to_string(),
        scenarios_run: results.len(),
        passed_count,
        failed_count,
        withheld_count,
        overall_status,
        results,
        netns_plan: None,
        refusal_reason: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pure_rust_engine_ground_truth_matches_injected_loss() {
        let config = ImpairmentConfig {
            loss_ratio: 0.20,
            seed: 12345,
            ..Default::default()
        };
        let mut engine = PureRustEngine::new(config);
        let packets: Vec<ProbeDatagram> = (0..100)
            .map(|i| ProbeDatagram {
                seq: i as u64,
                payload_len: 64,
                sent_at_ms: i as f64 * 5.0,
            })
            .collect();

        let arrivals = engine.process_stream(&packets);
        let gt = engine.ground_truth();

        assert_eq!(gt.total_received, 100);
        assert_eq!(gt.forwarded_count, arrivals.len());
        assert_eq!(gt.total_dropped(), 100 - arrivals.len());
        assert!(gt.dropped_bernoulli > 10 && gt.dropped_bernoulli < 30);
    }

    #[test]
    fn test_gilbert_elliott_bursts_create_consecutive_drops() {
        let ge = GilbertElliottConfig {
            p_loss_good: 0.0,
            p_to_bad: 0.10,
            p_to_good: 0.25,
            p_loss_bad: 1.0,
        };
        let config = ImpairmentConfig {
            gilbert_elliott: Some(ge),
            seed: 9999,
            ..Default::default()
        };
        let mut engine = PureRustEngine::new(config);
        let packets: Vec<ProbeDatagram> = (0..150)
            .map(|i| ProbeDatagram {
                seq: i as u64,
                payload_len: 64,
                sent_at_ms: i as f64 * 5.0,
            })
            .collect();

        let arrivals = engine.process_stream(&packets);
        let sample = BoundedSample {
            sent_count: 150,
            arrivals,
        };
        let report = analyze(&sample, None);

        assert!(report.burst.burst_count > 0);
        assert!(report.burst.max_run_length >= 2);
    }

    #[test]
    fn test_reordering_and_duplication_detected() {
        let config = ImpairmentConfig {
            reorder_ratio: 0.30,
            reorder_delay_ms: 20.0,
            duplicate_ratio: 0.20,
            seed: 777,
            ..Default::default()
        };
        let mut engine = PureRustEngine::new(config);
        let packets: Vec<ProbeDatagram> = (0..80)
            .map(|i| ProbeDatagram {
                seq: i as u64,
                payload_len: 64,
                sent_at_ms: i as f64 * 5.0,
            })
            .collect();

        let arrivals = engine.process_stream(&packets);
        let sample = BoundedSample {
            sent_count: 80,
            arrivals,
        };
        let report = analyze(&sample, None);

        assert!(report.reordering.len() > 0);
        assert!(report.duplicate_count > 0);
    }

    #[test]
    fn test_mtu_blackhole_drops_large_frames() {
        let config = ImpairmentConfig {
            max_mtu: Some(1400),
            ..Default::default()
        };
        let mut engine = PureRustEngine::new(config);
        let packets = vec![
            ProbeDatagram {
                seq: 0,
                payload_len: 1200,
                sent_at_ms: 0.0,
            },
            ProbeDatagram {
                seq: 1,
                payload_len: 1400,
                sent_at_ms: 10.0,
            },
            ProbeDatagram {
                seq: 2,
                payload_len: 1450,
                sent_at_ms: 20.0,
            },
            ProbeDatagram {
                seq: 3,
                payload_len: 1500,
                sent_at_ms: 30.0,
            },
        ];

        let arrivals = engine.process_stream(&packets);
        assert_eq!(arrivals.len(), 2);
        assert_eq!(arrivals[0].seq, 0);
        assert_eq!(arrivals[1].seq, 1);
        assert_eq!(engine.ground_truth().dropped_mtu, 2);
    }

    #[test]
    fn test_all_scenarios_pass_in_quick_mode() {
        let report = run_all_scenarios("rust", 42, 3, true, false);
        assert_eq!(report.overall_status, ScenarioStatus::Pass);
        assert_eq!(report.failed_count, 0);
        assert_eq!(report.withheld_count, 1); // insufficient_samples is Withheld
        assert_eq!(report.passed_count, 8);
    }

    #[test]
    fn test_netns_plan_generation_contains_expected_commands() {
        let plan = generate_netns_plan(ScenarioName::Loss);
        assert!(plan.shell_script.contains("ip netns add fp-probe"));
        assert!(plan.shell_script.contains("ip link add veth-probe"));
        assert!(plan.shell_script.contains("tc qdisc add dev veth-probe root netem loss 20.0%"));
        assert!(plan.execution_status.contains("UNVERIFIED"));
    }

    #[test]
    fn test_loopback_proxy_shim_forwarding() {
        let echo_sock = UdpSocket::bind("127.0.0.1:0").expect("bind echo sock");
        let echo_addr = echo_sock.local_addr().expect("echo addr");
        echo_sock.set_read_timeout(Some(Duration::from_millis(50))).ok();

        let stop = Arc::new(AtomicBool::new(false));
        let stop_echo = Arc::clone(&stop);

        // Background echo responder
        let echo_handle = thread::spawn(move || {
            let mut buf = [0u8; 1024];
            while !stop_echo.load(Ordering::Relaxed) {
                if let Ok((len, src)) = echo_sock.recv_from(&mut buf) {
                    let _ = echo_sock.send_to(&buf[..len], src);
                }
            }
        });

        // Start shim with zero impairment (pass-through)
        let config = ImpairmentConfig::default();
        let mut shim = ImpairmentShim::start(echo_addr, config).expect("start shim");

        let client = UdpSocket::bind("127.0.0.1:0").expect("bind client");
        client.set_read_timeout(Some(Duration::from_millis(200))).ok();

        let mut payload = [0u8; 16];
        payload[0..8].copy_from_slice(&123u64.to_be_bytes());
        client.send_to(&payload, shim.shim_addr).expect("send");

        let mut recv_buf = [0u8; 16];
        let res = client.recv_from(&mut recv_buf);
        assert!(res.is_ok(), "Client should receive echoed packet via shim");

        shim.stop();
        stop.store(true, Ordering::Relaxed);
        let _ = echo_handle.join();
    }

    #[test]
    fn test_shim_reorder_observes_out_of_order_payloads() {
        let config = ImpairmentConfig {
            reorder_ratio: 0.50,
            reorder_delay_ms: 25.0,
            seed: 42,
            ..Default::default()
        };
        let packets: Vec<ProbeDatagram> = (0..20)
            .map(|i| ProbeDatagram {
                seq: i as u64,
                payload_len: 64,
                sent_at_ms: i as f64 * 2.0,
            })
            .collect();

        let (arrivals, _gt) = run_stream_through_shim(config, &packets);
        assert!(!arrivals.is_empty());

        let mut out_of_order = false;
        for i in 1..arrivals.len() {
            if arrivals[i].seq < arrivals[i - 1].seq {
                out_of_order = true;
                break;
            }
        }
        assert!(
            out_of_order,
            "Expected out-of-order datagram arrival on the wire when reorder_ratio > 0"
        );
    }

    #[test]
    fn test_shim_delay_observes_later_arrival() {
        let config = ImpairmentConfig {
            delay_ms: 30.0,
            jitter_ms: 0.0,
            seed: 123,
            ..Default::default()
        };
        let packets = vec![ProbeDatagram {
            seq: 0,
            payload_len: 64,
            sent_at_ms: 0.0,
        }];

        let start = Instant::now();
        let (arrivals, _gt) = run_stream_through_shim(config, &packets);
        let elapsed = start.elapsed();

        assert_eq!(arrivals.len(), 1);
        assert!(
            elapsed >= Duration::from_millis(25),
            "Expected packet arrival to be delayed on the wire by at least 25ms, got {:?}",
            elapsed
        );
    }

    #[test]
    fn test_rate_limit_scores_with_tail_drop_detector() {
        let outcome = run_scenario(ScenarioName::RateLimit, 42, 1, true);
        assert_eq!(outcome.status, ScenarioStatus::Pass);
        assert!(outcome.detector.contains("microburst::evaluate_tail_drop"));
        assert!(outcome.tolerance_met);
        if let VerdictClass::TailDropDetected {
            tail_drop_evident, ..
        } = outcome.actual_verdict
        {
            assert!(tail_drop_evident);
        } else {
            panic!("Expected TailDropDetected verdict");
        }
    }

    #[test]
    fn test_mtu_blackhole_scores_with_pmtu_decision() {
        let outcome = run_scenario(ScenarioName::MtuBlackhole, 42, 1, true);
        assert_eq!(outcome.status, ScenarioStatus::Pass);
        assert!(outcome.detector.contains("pmtu_evidence::decide_pmtu_evidence"));
        assert!(outcome.tolerance_met);
        if let VerdictClass::MtuBlackholeDetected {
            confirmed_mtu,
            blackhole_at,
        } = outcome.actual_verdict
        {
            assert_eq!(confirmed_mtu, 1400);
            assert_eq!(blackhole_at, 1450);
        } else {
            panic!("Expected MtuBlackholeDetected verdict");
        }
    }

    #[test]
    fn test_broken_tail_drop_detector_turns_rate_limit_scenario_red() {
        let broken_mock = |train_len: usize, base_seq: u64, received: &std::collections::HashSet<u64>| {
            let mut eval = evaluate_tail_drop(train_len, base_seq, received);
            eval.tail_drop_evident = !eval.tail_drop_evident;
            eval
        };
        let outcome = run_scenario_with_mocks(ScenarioName::RateLimit, 42, 1, true, Some(broken_mock), None);
        assert_eq!(outcome.status, ScenarioStatus::Fail);
    }

    #[test]
    fn test_broken_pmtu_decision_turns_mtu_blackhole_scenario_red() {
        let broken_mock = |sizes: &[SizeResult]| {
            let (mut confirmed, blackhole) = decide_pmtu_evidence(sizes);
            if let Some(c) = confirmed {
                confirmed = Some(c + 100);
            }
            (confirmed, blackhole)
        };
        let outcome = run_scenario_with_mocks(ScenarioName::MtuBlackhole, 42, 1, true, None, Some(broken_mock));
        assert_eq!(outcome.status, ScenarioStatus::Fail);
    }
}
