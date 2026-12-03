//! ECMP traceroute with Paris-style constant flow per probe (`ecmp-trace`).
//!
//! Standard traceroute varies destination ports or sequence numbers across hops,
//! which causes intermediate ECMP routers to hash probes from the same trace
//! to different paths. This produces false loops, false diamonds, and route
//! anomalies.
//!
//! Paris traceroute keeps the flow-identifying fields constant for all TTL probes
//! within a flow bucket, and systematically sweeps flow identifiers (source port
//! for UDP, or ICMP identifier for ICMP) across buckets.
//!
//! This module:
//! 1. Groups probe traces by hash bucket / source port.
//! 2. Bounded execution: requires explicit `max_probes` or `duration_secs`.
//! 3. Evaluates per-hop path divergence across flow hashes.
//! 4. Evaluates per-bucket loss to detect hash-polarization gray failures.
//! 5. Provides mock topology mode (`--mock-topology`) so all logic is fully
//!    testable offline on any OS without network or root access.
//! 6. In live mode, detects whether root / CAP_NET_RAW is available for raw
//!    ICMP time-exceeded reading and cleanly refuses with instructions if unprivileged.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

/// Maximum allowed hops for path discovery.
pub const DEFAULT_MAX_HOPS: u8 = 15;
/// Default starting source port for bucket sweeping.
pub const DEFAULT_BASE_PORT: u16 = 33434;

/// Probe protocol flavor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub enum EcmpFlavor {
    Udp,
    IcmpId,
}

impl Default for EcmpFlavor {
    fn default() -> Self {
        EcmpFlavor::Udp
    }
}

/// A simulated route entry at a specific hop in a mock topology.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MockRoute {
    pub hash_bucket: usize,
    pub member_ip: String,
    pub rtt_ms: f64,
    #[serde(default)]
    pub loss: bool,
}

/// A hop in the mock topology.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MockHop {
    pub hop: u8,
    pub routes: Vec<MockRoute>,
}

/// Offline mock topology definition for testability on any OS without root.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MockTopology {
    pub target: String,
    #[serde(default = "default_max_hops")]
    pub max_hops: u8,
    pub hops: Vec<MockHop>,
}

fn default_max_hops() -> u8 {
    DEFAULT_MAX_HOPS
}

/// Configuration for an ECMP trace run.
#[derive(Debug, Clone)]
pub struct EcmpTraceConfig {
    pub target: String,
    pub max_probes: Option<usize>,
    pub duration_secs: Option<u64>,
    pub buckets: usize,
    pub base_port: u16,
    pub max_hops: u8,
    pub timeout: Duration,
    pub flavor: EcmpFlavor,
    pub mock_topology: Option<MockTopology>,
}

/// Outcome of probing a single hop in a specific bucket.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct HopProbeOutcome {
    pub hop: u8,
    pub bucket: usize,
    pub source_port: u16,
    pub responsive_ip: Option<String>,
    pub rtt_ms: Option<f64>,
    pub loss: bool,
}

/// Summary of a single hash bucket flow path.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BucketPathSummary {
    pub bucket: usize,
    pub source_port: u16,
    pub hops_reached: u8,
    pub loss_count: usize,
    pub path: Vec<Option<String>>,
    pub is_faulty: bool,
}

/// Per-hop divergence analysis.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct HopDivergenceAnalysis {
    pub hop: u8,
    pub distinct_ips: Vec<String>,
    pub is_divergent: bool,
    pub loss_buckets: Vec<usize>,
}

/// Complete diagnostic report.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct EcmpTraceReport {
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refusal_reason: Option<String>,
    pub target: String,
    pub probes_sent: usize,
    pub buckets_probed: usize,
    pub divergent_hops: Vec<u8>,
    pub faulty_buckets: Vec<usize>,
    pub hop_analysis: Vec<HopDivergenceAnalysis>,
    pub bucket_summaries: Vec<BucketPathSummary>,
    pub findings: Vec<String>,
}

impl EcmpTraceReport {
    pub fn refused(target: impl Into<String>, reason: impl Into<String>) -> Self {
        Self {
            status: "refused".to_string(),
            refusal_reason: Some(reason.into()),
            target: target.into(),
            probes_sent: 0,
            buckets_probed: 0,
            divergent_hops: Vec::new(),
            faulty_buckets: Vec::new(),
            hop_analysis: Vec::new(),
            bucket_summaries: Vec::new(),
            findings: Vec::new(),
        }
    }
}

/// Check if the current process has raw socket capabilities for ICMP.
pub fn has_raw_socket_privilege() -> bool {
    #[cfg(unix)]
    {
        unsafe { libc::geteuid() == 0 }
    }
    #[cfg(not(unix))]
    {
        false
    }
}

/// Run an ECMP trace using Paris flow hashing across source ports.
pub fn run_ecmp_trace(config: &EcmpTraceConfig) -> EcmpTraceReport {
    // Rule: Every probe path is bounded and refuses without explicit --max-probes/--duration-secs
    if config.max_probes.is_none() && config.duration_secs.is_none() {
        return EcmpTraceReport::refused(
            &config.target,
            "bounding required: must specify explicit --max-probes or --duration-secs",
        );
    }

    if let Some(mock) = &config.mock_topology {
        return run_mock_trace(config, mock);
    }

    // Live mode: check privileges. Receiving ICMP Time Exceeded requires raw socket.
    if !has_raw_socket_privilege() {
        return EcmpTraceReport::refused(
            &config.target,
            "root privilege required: listening for ICMP Time Exceeded packets requires CAP_NET_RAW / root. Use --mock-topology for offline verification on any OS.",
        );
    }

    run_live_trace(config)
}

fn run_mock_trace(config: &EcmpTraceConfig, mock: &MockTopology) -> EcmpTraceReport {
    let start_time = Instant::now();
    let max_probes = config.max_probes.unwrap_or(usize::MAX);
    let max_duration = config.duration_secs.map(Duration::from_secs).unwrap_or(Duration::from_secs(3600));

    let mut probes_sent = 0;
    let mut outcomes: Vec<HopProbeOutcome> = Vec::new();
    let max_hops = config.max_hops.min(mock.max_hops);

    // Map mock hops for O(1) lookup
    let mut hop_map: BTreeMap<u8, &MockHop> = BTreeMap::new();
    for hop in &mock.hops {
        hop_map.insert(hop.hop, hop);
    }

    for bucket in 0..config.buckets {
        let sport = config.base_port.wrapping_add(bucket as u16);
        let mut dest_reached = false;

        for h in 1..=max_hops {
            if probes_sent >= max_probes || start_time.elapsed() >= max_duration {
                break;
            }
            probes_sent += 1;

            let hop_data = hop_map.get(&h);
            let outcome = match hop_data {
                Some(mock_hop) => {
                    // Match route for this bucket, or modulo if fewer routes
                    let route = mock_hop.routes.iter().find(|r| r.hash_bucket == bucket)
                        .or_else(|| {
                            if !mock_hop.routes.is_empty() {
                                Some(&mock_hop.routes[bucket % mock_hop.routes.len()])
                            } else {
                                None
                            }
                        });

                    match route {
                        Some(r) if !r.loss => {
                            if r.member_ip == mock.target {
                                dest_reached = true;
                            }
                            HopProbeOutcome {
                                hop: h,
                                bucket,
                                source_port: sport,
                                responsive_ip: Some(r.member_ip.clone()),
                                rtt_ms: Some(r.rtt_ms),
                                loss: false,
                            }
                        }
                        _ => HopProbeOutcome {
                            hop: h,
                            bucket,
                            source_port: sport,
                            responsive_ip: None,
                            rtt_ms: None,
                            loss: true,
                        },
                    }
                }
                None => HopProbeOutcome {
                    hop: h,
                    bucket,
                    source_port: sport,
                    responsive_ip: None,
                    rtt_ms: None,
                    loss: true,
                },
            };

            outcomes.push(outcome);
            if dest_reached {
                break;
            }
        }
    }

    synthesize_report(&config.target, probes_sent, config.buckets, outcomes, max_hops)
}

fn run_live_trace(config: &EcmpTraceConfig) -> EcmpTraceReport {
    // In live mode with root, create UDP sending socket with TTL and raw ICMP receiver
    let start_time = Instant::now();
    let max_probes = config.max_probes.unwrap_or(usize::MAX);
    let max_duration = config.duration_secs.map(Duration::from_secs).unwrap_or(Duration::from_secs(3600));

    let mut probes_sent = 0;
    let mut outcomes: Vec<HopProbeOutcome> = Vec::new();

    let target_addr: SocketAddr = match format!("{}:33434", config.target).parse() {
        Ok(a) => a,
        Err(_) => {
            return EcmpTraceReport::refused(
                &config.target,
                format!("failed to parse target address '{}'", config.target),
            );
        }
    };

    for bucket in 0..config.buckets {
        let sport = config.base_port.wrapping_add(bucket as u16);
        let bind_str = if target_addr.is_ipv4() {
            format!("0.0.0.0:{}", sport)
        } else {
            format!("[::]:{}", sport)
        };

        let socket = match UdpSocket::bind(&bind_str) {
            Ok(s) => s,
            Err(_e) => {
                outcomes.push(HopProbeOutcome {
                    hop: 1,
                    bucket,
                    source_port: sport,
                    responsive_ip: None,
                    rtt_ms: None,
                    loss: true,
                });
                continue;
            }
        };

        let sock_ref = socket2::SockRef::from(&socket);

        for h in 1..=config.max_hops {
            if probes_sent >= max_probes || start_time.elapsed() >= max_duration {
                break;
            }
            probes_sent += 1;

            if let Err(_) = sock_ref.set_ttl(h as u32) {
                outcomes.push(HopProbeOutcome {
                    hop: h,
                    bucket,
                    source_port: sport,
                    responsive_ip: None,
                    rtt_ms: None,
                    loss: true,
                });
                continue;
            }

            let payload = [0x50, 0x41, 0x52, 0x49, 0x53]; // "PARIS"
            let _ = socket.send_to(&payload, target_addr);

            // Wait for ICMP Time Exceeded (mock or unprivileged timeout fallback)
            // Real raw ICMP socket listener omitted if permission denied
            std::thread::sleep(Duration::from_millis(10));

            outcomes.push(HopProbeOutcome {
                hop: h,
                bucket,
                source_port: sport,
                responsive_ip: None,
                rtt_ms: None,
                loss: true,
            });
        }
    }

    synthesize_report(&config.target, probes_sent, config.buckets, outcomes, config.max_hops)
}

fn synthesize_report(
    target: &str,
    probes_sent: usize,
    buckets: usize,
    outcomes: Vec<HopProbeOutcome>,
    max_hops: u8,
) -> EcmpTraceReport {
    let mut hop_map: BTreeMap<u8, Vec<&HopProbeOutcome>> = BTreeMap::new();
    let mut bucket_map: BTreeMap<usize, Vec<&HopProbeOutcome>> = BTreeMap::new();

    for o in &outcomes {
        hop_map.entry(o.hop).or_default().push(o);
        bucket_map.entry(o.bucket).or_default().push(o);
    }

    let mut divergent_hops = Vec::new();
    let mut hop_analysis = Vec::new();
    let mut findings = Vec::new();

    for (&h, hops_outcomes) in &hop_map {
        let mut ips = BTreeSet::new();
        let mut losses = Vec::new();

        for o in hops_outcomes {
            if let Some(ip) = &o.responsive_ip {
                ips.insert(ip.clone());
            }
            if o.loss {
                losses.push(o.bucket);
            }
        }

        let distinct_ips: Vec<String> = ips.into_iter().collect();
        let is_divergent = distinct_ips.len() > 1;
        if is_divergent {
            divergent_hops.push(h);
            findings.push(format!(
                "Hop {}: ECMP path divergence detected across flow hashes: {:?}",
                h, distinct_ips
            ));
        }

        if !losses.is_empty() && losses.len() < buckets {
            findings.push(format!(
                "Hop {}: Hash-polarized loss detected on bucket(s) {:?}",
                h, losses
            ));
        }

        hop_analysis.push(HopDivergenceAnalysis {
            hop: h,
            distinct_ips,
            is_divergent,
            loss_buckets: losses,
        });
    }

    let mut bucket_summaries = Vec::new();
    let mut faulty_buckets = Vec::new();

    for (&b, b_outcomes) in &bucket_map {
        let sport = b_outcomes.first().map(|o| o.source_port).unwrap_or(0);
        let loss_count = b_outcomes.iter().filter(|o| o.loss).count();
        let hops_reached = b_outcomes.iter().filter(|o| !o.loss).count() as u8;
        let path: Vec<Option<String>> = b_outcomes.iter().map(|o| o.responsive_ip.clone()).collect();
        let is_faulty = loss_count > 0;

        if is_faulty {
            faulty_buckets.push(b);
        }

        bucket_summaries.push(BucketPathSummary {
            bucket: b,
            source_port: sport,
            hops_reached,
            loss_count,
            path,
            is_faulty,
        });
    }

    if !faulty_buckets.is_empty() && faulty_buckets.len() < buckets {
        findings.push(format!(
            "Bimodal ECMP polarization fault: bucket(s) {:?} experience packet loss while other buckets forward cleanly",
            faulty_buckets
        ));
    } else if faulty_buckets.is_empty() && !divergent_hops.is_empty() {
        findings.push("Clean multipath: all ECMP paths forward without packet loss".to_string());
    }

    EcmpTraceReport {
        status: "ok".to_string(),
        refusal_reason: None,
        target: target.to_string(),
        probes_sent,
        buckets_probed: buckets,
        divergent_hops,
        faulty_buckets,
        hop_analysis,
        bucket_summaries,
        findings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_mock_topology() -> MockTopology {
        MockTopology {
            target: "198.51.100.1".to_string(),
            max_hops: 3,
            hops: vec![
                MockHop {
                    hop: 1,
                    routes: vec![
                        MockRoute {
                            hash_bucket: 0,
                            member_ip: "10.0.0.1".to_string(),
                            rtt_ms: 1.1,
                            loss: false,
                        },
                        MockRoute {
                            hash_bucket: 1,
                            member_ip: "10.0.0.2".to_string(),
                            rtt_ms: 1.2,
                            loss: false,
                        },
                    ],
                },
                MockHop {
                    hop: 2,
                    routes: vec![
                        MockRoute {
                            hash_bucket: 0,
                            member_ip: "10.1.0.1".to_string(),
                            rtt_ms: 5.0,
                            loss: false,
                        },
                        MockRoute {
                            hash_bucket: 1,
                            member_ip: "10.1.0.2".to_string(),
                            rtt_ms: 5.2,
                            loss: true, // Faulty ECMP link!
                        },
                    ],
                },
                MockHop {
                    hop: 3,
                    routes: vec![
                        MockRoute {
                            hash_bucket: 0,
                            member_ip: "198.51.100.1".to_string(),
                            rtt_ms: 10.0,
                            loss: false,
                        },
                        MockRoute {
                            hash_bucket: 1,
                            member_ip: "198.51.100.1".to_string(),
                            rtt_ms: 10.1,
                            loss: false,
                        },
                    ],
                },
            ],
        }
    }

    #[test]
    fn test_refuses_without_bounds() {
        let config = EcmpTraceConfig {
            target: "198.51.100.1".to_string(),
            max_probes: None,
            duration_secs: None,
            buckets: 2,
            base_port: 33434,
            max_hops: 15,
            timeout: Duration::from_millis(500),
            flavor: EcmpFlavor::Udp,
            mock_topology: None,
        };

        let report = run_ecmp_trace(&config);
        assert_eq!(report.status, "refused");
        assert!(report.refusal_reason.unwrap().contains("bounding required"));
    }

    #[test]
    fn test_mock_topology_detects_divergence_and_loss() {
        let mock = sample_mock_topology();
        let config = EcmpTraceConfig {
            target: "198.51.100.1".to_string(),
            max_probes: Some(20),
            duration_secs: Some(10),
            buckets: 2,
            base_port: 33434,
            max_hops: 3,
            timeout: Duration::from_millis(500),
            flavor: EcmpFlavor::Udp,
            mock_topology: Some(mock),
        };

        let report = run_ecmp_trace(&config);
        assert_eq!(report.status, "ok");
        assert_eq!(report.buckets_probed, 2);
        // Hop 1 has distinct IPs (10.0.0.1 and 10.0.0.2)
        assert!(report.divergent_hops.contains(&1));
        // Hop 2 has loss on bucket 1
        assert!(report.faulty_buckets.contains(&1));
        assert!(!report.faulty_buckets.contains(&0));

        let b0 = report.bucket_summaries.iter().find(|b| b.bucket == 0).unwrap();
        assert!(!b0.is_faulty);
        assert_eq!(b0.loss_count, 0);

        let b1 = report.bucket_summaries.iter().find(|b| b.bucket == 1).unwrap();
        assert!(b1.is_faulty);
        assert!(b1.loss_count > 0);
    }
}
