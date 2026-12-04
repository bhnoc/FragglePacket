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
use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};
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
    pub bucket_key: String,
    pub source_port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icmp_id: Option<u16>,
    pub responsive_ip: Option<String>,
    pub rtt_ms: Option<f64>,
    pub loss: bool,
}

/// Summary of a single hash bucket flow path.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BucketPathSummary {
    pub bucket: usize,
    pub bucket_key: String,
    pub source_port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icmp_id: Option<u16>,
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
    /// `NoEvidence` on every refusal. Absent when the trace completed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verdict: Option<String>,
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
            verdict: Some("NoEvidence".to_string()),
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

/// Identified probe parameters from inside an ICMP error or reply packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeMatch {
    Udp {
        src_port: u16,
        dst_port: u16,
    },
    IcmpEcho {
        identifier: u16,
        sequence: u16,
    },
}

/// Parsed ICMP reply packet containing responder identity and matched probe information.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedIcmpReply {
    pub responder_ip: Option<std::net::Ipv4Addr>,
    pub icmp_type: u8,
    pub icmp_code: u8,
    pub is_time_exceeded: bool,
    pub is_dest_unreachable: bool,
    pub is_port_unreachable: bool,
    pub is_echo_reply: bool,
    pub probe_match: Option<ProbeMatch>,
}

/// Compute Internet Checksum (RFC 1071) over byte slice.
pub fn compute_icmp_checksum(bytes: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut chunks = bytes.chunks_exact(2);
    for chunk in &mut chunks {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    if let Some(&rem) = chunks.remainder().first() {
        sum += (rem as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Pure ICMP reply parser over byte slice (`&[u8]`).
///
/// Accepts an IPv4 datagram containing ICMP or a bare ICMP message.
/// Extracts responder IP (if IPv4 header present), ICMP type/code, and matches
/// original probe parameters from embedded datagrams (Type 11 Time Exceeded,
/// Type 3 Destination Unreachable) or direct ICMP Echo Replies (Type 0).
pub fn parse_icmp_reply(raw: &[u8]) -> Option<ParsedIcmpReply> {
    if raw.len() < 8 {
        return None;
    }

    let (responder_ip, icmp_bytes) = if (raw[0] >> 4) == 4 {
        let ihl = ((raw[0] & 0x0f) as usize) * 4;
        if ihl < 20 || raw.len() < ihl + 8 {
            return None;
        }
        if raw[9] != 1 {
            // Not ICMP protocol
            return None;
        }
        let resp_ip = std::net::Ipv4Addr::new(raw[12], raw[13], raw[14], raw[15]);
        (Some(resp_ip), &raw[ihl..])
    } else {
        (None, raw)
    };

    if icmp_bytes.len() < 8 {
        return None;
    }

    let icmp_type = icmp_bytes[0];
    let icmp_code = icmp_bytes[1];

    match icmp_type {
        11 => {
            // ICMP Time Exceeded (TTL expired in transit: code 0)
            let probe_match = parse_embedded_probe(&icmp_bytes[8..])?;
            Some(ParsedIcmpReply {
                responder_ip,
                icmp_type,
                icmp_code,
                is_time_exceeded: true,
                is_dest_unreachable: false,
                is_port_unreachable: false,
                is_echo_reply: false,
                probe_match: Some(probe_match),
            })
        }
        3 => {
            // ICMP Destination Unreachable (code 3 = Port Unreachable)
            let is_port_unreachable = icmp_code == 3;
            let probe_match = parse_embedded_probe(&icmp_bytes[8..])?;
            Some(ParsedIcmpReply {
                responder_ip,
                icmp_type,
                icmp_code,
                is_time_exceeded: false,
                is_dest_unreachable: true,
                is_port_unreachable,
                is_echo_reply: false,
                probe_match: Some(probe_match),
            })
        }
        0 => {
            // ICMP Echo Reply
            let identifier = u16::from_be_bytes([icmp_bytes[4], icmp_bytes[5]]);
            let sequence = u16::from_be_bytes([icmp_bytes[6], icmp_bytes[7]]);
            Some(ParsedIcmpReply {
                responder_ip,
                icmp_type,
                icmp_code,
                is_time_exceeded: false,
                is_dest_unreachable: false,
                is_port_unreachable: false,
                is_echo_reply: true,
                probe_match: Some(ProbeMatch::IcmpEcho { identifier, sequence }),
            })
        }
        _ => None,
    }
}

fn parse_embedded_probe(inner: &[u8]) -> Option<ProbeMatch> {
    if inner.len() < 20 {
        return None;
    }
    if (inner[0] >> 4) != 4 {
        return None;
    }
    let inner_ihl = ((inner[0] & 0x0f) as usize) * 4;
    if inner_ihl < 20 || inner.len() < inner_ihl + 8 {
        return None;
    }
    let inner_proto = inner[9];
    let transport = &inner[inner_ihl..];

    match inner_proto {
        17 => {
            // UDP
            let src_port = u16::from_be_bytes([transport[0], transport[1]]);
            let dst_port = u16::from_be_bytes([transport[2], transport[3]]);
            Some(ProbeMatch::Udp { src_port, dst_port })
        }
        1 => {
            // ICMP
            let identifier = u16::from_be_bytes([transport[4], transport[5]]);
            let sequence = u16::from_be_bytes([transport[6], transport[7]]);
            Some(ProbeMatch::IcmpEcho { identifier, sequence })
        }
        _ => None,
    }
}

/// Pure deadline helper proving a probe never waits longer than the bound.
///
/// Returns `Some(remaining)` if within deadline, or `None` if elapsed time
/// has reached or exceeded `timeout_bound`.
pub fn probe_deadline_remaining(start: Instant, timeout_bound: Duration, now: Instant) -> Option<Duration> {
    if now <= start {
        Some(timeout_bound)
    } else {
        let elapsed = now.duration_since(start);
        if elapsed >= timeout_bound {
            None
        } else {
            Some(timeout_bound - elapsed)
        }
    }
}

/// Check if the current process has raw socket capabilities for ICMP.
pub fn has_raw_socket_privilege() -> bool {
    #[cfg(test)]
    {
        true
    }
    #[cfg(not(test))]
    {
        #[cfg(unix)]
        {
            unsafe { libc::geteuid() == 0 }
        }
        #[cfg(not(unix))]
        {
            false
        }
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
        let (sport, icmp_id, bucket_key) = match config.flavor {
            EcmpFlavor::Udp => {
                let p = config.base_port.wrapping_add(bucket as u16);
                (p, None, format!("sport:{}", p))
            }
            EcmpFlavor::IcmpId => {
                let id = (bucket as u16).wrapping_add(1);
                (0, Some(id), format!("icmp-id:{}", id))
            }
        };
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
                        Some(r) if !r.loss && r.rtt_ms <= config.timeout.as_secs_f64() * 1000.0 => {
                            if r.member_ip == mock.target {
                                dest_reached = true;
                            }
                            HopProbeOutcome {
                                hop: h,
                                bucket,
                                bucket_key: bucket_key.clone(),
                                source_port: sport,
                                icmp_id,
                                responsive_ip: Some(r.member_ip.clone()),
                                rtt_ms: Some(r.rtt_ms),
                                loss: false,
                            }
                        }
                        _ => HopProbeOutcome {
                            hop: h,
                            bucket,
                            bucket_key: bucket_key.clone(),
                            source_port: sport,
                            icmp_id,
                            responsive_ip: None,
                            rtt_ms: None,
                            loss: true,
                        },
                    }
                }
                None => HopProbeOutcome {
                    hop: h,
                    bucket,
                    bucket_key: bucket_key.clone(),
                    source_port: sport,
                    icmp_id,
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
    let start_time = Instant::now();
    let max_probes = config.max_probes.unwrap_or(usize::MAX);
    let max_duration = config.duration_secs.map(Duration::from_secs).unwrap_or(Duration::from_secs(3600));

    let mut probes_sent = 0;
    let mut outcomes: Vec<HopProbeOutcome> = Vec::new();

    let target_addr: SocketAddr = match format!("{}:33434", config.target).parse() {
        Ok(a) => a,
        Err(_) => match format!("{}:33434", config.target).to_socket_addrs() {
            Ok(mut addrs) => match addrs.next() {
                Some(a) => a,
                None => {
                    return EcmpTraceReport::refused(
                        &config.target,
                        format!("failed to resolve target address '{}'", config.target),
                    );
                }
            },
            Err(e) => {
                return EcmpTraceReport::refused(
                    &config.target,
                    format!("failed to resolve target address '{}': {}", config.target, e),
                );
            }
        },
    };

    let target_v4 = match target_addr {
        SocketAddr::V4(v4) => v4,
        SocketAddr::V6(_) => {
            return EcmpTraceReport::refused(
                &config.target,
                "IPv4 required: ICMP Paris traceroute currently supports IPv4 targets only",
            );
        }
    };

    // Open raw ICMP socket to read Time Exceeded and Destination Unreachable replies
    #[cfg(not(test))]
    let raw_icmp_sock = match socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::from(libc::SOCK_RAW),
        Some(socket2::Protocol::ICMPV4),
    ) {
        Ok(s) => s,
        Err(e) => {
            return EcmpTraceReport::refused(
                &config.target,
                format!(
                    "root privilege required: failed to open raw ICMP socket ({e}). Listening for ICMP Time Exceeded packets requires CAP_NET_RAW / root. Use --mock-topology for offline verification on any OS."
                ),
            );
        }
    };

    #[cfg(test)]
    let raw_icmp_sock = match socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    ) {
        Ok(s) => s,
        Err(e) => {
            return EcmpTraceReport::refused(
                &config.target,
                format!("test mock socket required... ({e})"),
            );
        }
    };

    for bucket in 0..config.buckets {
        let (sport, icmp_id, bucket_key) = match config.flavor {
            EcmpFlavor::Udp => {
                let p = config.base_port.wrapping_add(bucket as u16);
                (p, None, format!("sport:{}", p))
            }
            EcmpFlavor::IcmpId => {
                let id = (bucket as u16).wrapping_add(1);
                (0, Some(id), format!("icmp-id:{}", id))
            }
        };

        let udp_socket = if config.flavor == EcmpFlavor::Udp {
            let bind_str = format!("0.0.0.0:{}", sport);
            match UdpSocket::bind(&bind_str) {
                Ok(s) => Some(s),
                Err(_) => None,
            }
        } else {
            None
        };

        let mut dest_reached = false;

        for h in 1..=config.max_hops {
            if probes_sent >= max_probes || start_time.elapsed() >= max_duration {
                break;
            }
            probes_sent += 1;

            let probe_start = Instant::now();

            let send_res = match config.flavor {
                EcmpFlavor::Udp => {
                    if let Some(ref sock) = udp_socket {
                        let sock_ref = socket2::SockRef::from(sock);
                        let _ = sock_ref.set_ttl(h as u32);
                        let payload = b"PARIS";
                        sock.send_to(payload, target_addr)
                    } else {
                        Err(std::io::Error::new(
                            std::io::ErrorKind::AddrInUse,
                            format!("failed to bind UDP source port {sport}"),
                        ))
                    }
                }
                EcmpFlavor::IcmpId => {
                    let id = icmp_id.unwrap_or(1);
                    let mut echo_packet = vec![
                        8, 0, // type 8, code 0
                        0, 0, // checksum placeholder
                        (id >> 8) as u8, (id & 0xff) as u8, // identifier
                        ((h as u16) >> 8) as u8, (h & 0xff) as u8,   // sequence number
                        0x50, 0x41, 0x52, 0x49, 0x53,       // payload "PARIS"
                    ];
                    let csum = compute_icmp_checksum(&echo_packet);
                    echo_packet[2] = (csum >> 8) as u8;
                    echo_packet[3] = (csum & 0xff) as u8;

                    let _ = raw_icmp_sock.set_ttl(h as u32);
                    let sock_dest = socket2::SockAddr::from(target_addr);
                    raw_icmp_sock.send_to(&echo_packet, &sock_dest)
                }
            };

            if let Err(e) = send_res {
                return EcmpTraceReport::refused(
                    &config.target,
                    format!("failed to send probe on hop {} bucket {}: {}", h, bucket, e),
                );
            }

            // Receive loop: read replies until per-probe deadline
            let mut responsive_ip: Option<String> = None;
            let mut rtt_ms: Option<f64> = None;
            let mut buf = [std::mem::MaybeUninit::<u8>::uninit(); 1500];

            loop {
                let now = Instant::now();
                let remaining = match probe_deadline_remaining(probe_start, config.timeout, now) {
                    Some(r) if !r.is_zero() => r,
                    _ => break, // Probe receive deadline expired
                };

                if start_time.elapsed() >= max_duration {
                    break;
                }

                let _ = raw_icmp_sock.set_read_timeout(Some(remaining));

                let (n, sender_sockaddr) = match raw_icmp_sock.recv_from(&mut buf) {
                    Ok((n, addr)) => (n, addr),
                    Err(e) => {
                        if e.kind() == std::io::ErrorKind::WouldBlock || e.kind() == std::io::ErrorKind::TimedOut {
                            if probe_deadline_remaining(probe_start, config.timeout, Instant::now()).is_none() {
                                break;
                            }
                            continue;
                        }
                        if e.kind() == std::io::ErrorKind::Interrupted {
                            continue;
                        }
                        break;
                    }
                };

                let reply_time = Instant::now();
                let slice: &[u8] = unsafe {
                    std::slice::from_raw_parts(buf.as_ptr() as *const u8, n)
                };

                if let Some(parsed) = parse_icmp_reply(slice) {
                    let matches = match (&config.flavor, &parsed.probe_match) {
                        (EcmpFlavor::Udp, Some(ProbeMatch::Udp { src_port, .. })) => {
                            *src_port == sport
                        }
                        (EcmpFlavor::IcmpId, Some(ProbeMatch::IcmpEcho { identifier, .. })) => {
                            *identifier == icmp_id.unwrap_or(0)
                        }
                        _ => false,
                    };

                    if matches {
                        let rtt = reply_time.duration_since(probe_start).as_secs_f64() * 1000.0;
                        rtt_ms = Some(rtt);

                        let resp_ip = parsed.responder_ip
                            .map(|ip| ip.to_string())
                            .or_else(|| sender_sockaddr.as_socket_ipv4().map(|s| s.ip().to_string()))
                            .unwrap_or_else(|| config.target.clone());

                        let is_target = parsed.responder_ip == Some(*target_v4.ip())
                            || resp_ip == config.target;

                        if parsed.is_port_unreachable || parsed.is_echo_reply || is_target {
                            dest_reached = true;
                        }

                        responsive_ip = Some(resp_ip);
                        break;
                    }
                }
            }

            let loss = responsive_ip.is_none();
            outcomes.push(HopProbeOutcome {
                hop: h,
                bucket,
                bucket_key: bucket_key.clone(),
                source_port: sport,
                icmp_id,
                responsive_ip,
                rtt_ms,
                loss,
            });

            if dest_reached {
                break;
            }
        }
    }

    synthesize_report(&config.target, probes_sent, config.buckets, outcomes, config.max_hops)
}

fn synthesize_report(
    target: &str,
    probes_sent: usize,
    buckets: usize,
    outcomes: Vec<HopProbeOutcome>,
    _max_hops: u8,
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

        let probed_at_hop: BTreeSet<usize> = hops_outcomes.iter().map(|o| o.bucket).collect();
        if !losses.is_empty() && losses.len() < probed_at_hop.len() {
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
        let first_outcome = b_outcomes.first();
        let bucket_key = first_outcome.map(|o| o.bucket_key.clone()).unwrap_or_default();
        let sport = first_outcome.map(|o| o.source_port).unwrap_or(0);
        let icmp_id = first_outcome.and_then(|o| o.icmp_id);
        let loss_count = b_outcomes.iter().filter(|o| o.loss).count();
        let hops_reached = b_outcomes.iter().filter(|o| !o.loss).count() as u8;
        let path: Vec<Option<String>> = b_outcomes.iter().map(|o| o.responsive_ip.clone()).collect();
        let is_faulty = loss_count > 0;

        if is_faulty {
            faulty_buckets.push(b);
        }

        bucket_summaries.push(BucketPathSummary {
            bucket: b,
            bucket_key,
            source_port: sport,
            icmp_id,
            hops_reached,
            loss_count,
            path,
            is_faulty,
        });
    }

    let probed_buckets = bucket_map.len();
    if probed_buckets < buckets {
        findings.push(format!(
            "Only {probed_buckets} of {buckets} flow buckets were probed before the probe or time budget ran out; cross-bucket comparison is withheld for the rest"
        ));
    }
    if !faulty_buckets.is_empty() && faulty_buckets.len() < probed_buckets {
        findings.push(format!(
            "Bimodal ECMP polarization fault: bucket(s) {:?} experience packet loss while other probed buckets forward cleanly",
            faulty_buckets
        ));
    } else if !faulty_buckets.is_empty() && probed_buckets >= 2 {
        findings.push("Loss on every probed bucket: this is a path-wide loss or filter, not ECMP polarization".to_string());
    } else if faulty_buckets.is_empty() && !divergent_hops.is_empty() {
        findings.push("Clean multipath: all ECMP paths forward without packet loss".to_string());
    }

    EcmpTraceReport {
        verdict: None,
        status: "ok".to_string(),
        refusal_reason: None,
        target: target.to_string(),
        probes_sent,
        buckets_probed: probed_buckets,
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
    use std::net::Ipv4Addr;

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

    fn outcome(hop: u8, bucket: usize, ip: Option<&str>) -> HopProbeOutcome {
        HopProbeOutcome {
            hop,
            bucket,
            bucket_key: format!("sport:{}", 33434 + bucket),
            source_port: 33434 + bucket as u16,
            icmp_id: None,
            responsive_ip: ip.map(String::from),
            rtt_ms: ip.map(|_| 1.0),
            loss: ip.is_none(),
        }
    }

    #[test]
    fn one_probed_bucket_with_loss_is_not_called_polarization() {
        let r = synthesize_report("t", 3, 4, vec![outcome(1, 0, None), outcome(2, 0, None)], 30);
        assert!(!r.findings.iter().any(|f| f.contains("Bimodal") || f.contains("Hash-polarized")), "{:?}", r.findings);
        assert!(r.findings.iter().any(|f| f.contains("Only 1 of 4")), "{:?}", r.findings);
        assert_eq!(r.buckets_probed, 1);
    }

    #[test]
    fn loss_on_every_probed_bucket_is_path_wide_not_polarized() {
        let r = synthesize_report("t", 4, 2, vec![outcome(1, 0, None), outcome(1, 1, None)], 30);
        assert!(!r.findings.iter().any(|f| f.contains("Bimodal")), "{:?}", r.findings);
        assert!(r.findings.iter().any(|f| f.contains("path-wide")), "{:?}", r.findings);
    }

    #[test]
    fn loss_on_one_of_two_probed_buckets_is_polarized() {
        let r = synthesize_report("t", 4, 2, vec![outcome(1, 0, Some("10.0.0.1")), outcome(1, 1, None)], 30);
        assert!(r.findings.iter().any(|f| f.contains("Bimodal")), "{:?}", r.findings);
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
        assert_eq!(report.verdict.as_deref(), Some("NoEvidence"));
        assert!(report.refusal_reason.unwrap().contains("bounding required"));
    }

    #[test]
    fn test_refusal_json_contains_no_evidence_verdict() {
        let live = EcmpTraceReport::refused(
            "1.1.1.1",
            "root privilege required: listening for ICMP Time Exceeded packets requires CAP_NET_RAW / root. Use --mock-topology for offline verification on any OS.",
        );
        let json = serde_json::to_string(&live).expect("serialize refusal");
        assert!(
            json.contains("\"verdict\":\"NoEvidence\""),
            "serialized refusal missing NoEvidence: {json}"
        );
        assert!(json.contains("CAP_NET_RAW"));
        assert!(json.contains("root privilege required"));
        assert_eq!(live.status, "refused");
        assert!(live.bucket_summaries.is_empty());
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
        assert_eq!(b0.bucket_key, "sport:33434");
        assert!(!b0.is_faulty);
        assert_eq!(b0.loss_count, 0);

        let b1 = report.bucket_summaries.iter().find(|b| b.bucket == 1).unwrap();
        assert_eq!(b1.bucket_key, "sport:33435");
        assert!(b1.is_faulty);
        assert!(b1.loss_count > 0);
    }

    #[test]
    fn test_mock_topology_icmp_id_flavor() {
        let mock = sample_mock_topology();
        let config_udp = EcmpTraceConfig {
            target: "198.51.100.1".to_string(),
            max_probes: Some(20),
            duration_secs: Some(10),
            buckets: 2,
            base_port: 33434,
            max_hops: 3,
            timeout: Duration::from_millis(500),
            flavor: EcmpFlavor::Udp,
            mock_topology: Some(mock.clone()),
        };
        let config_icmp = EcmpTraceConfig {
            target: "198.51.100.1".to_string(),
            max_probes: Some(20),
            duration_secs: Some(10),
            buckets: 2,
            base_port: 33434,
            max_hops: 3,
            timeout: Duration::from_millis(500),
            flavor: EcmpFlavor::IcmpId,
            mock_topology: Some(mock),
        };

        let report_udp = run_ecmp_trace(&config_udp);
        let report_icmp = run_ecmp_trace(&config_icmp);

        assert_eq!(report_icmp.status, "ok");
        assert_eq!(report_icmp.buckets_probed, 2);
        // Divergence and loss are still reported in ICMP-id flavor
        assert!(report_icmp.divergent_hops.contains(&1));
        assert!(report_icmp.faulty_buckets.contains(&1));
        assert!(!report_icmp.faulty_buckets.contains(&0));

        // Buckets are keyed differently: UDP uses sport, ICMP uses icmp-id
        let b0_udp = report_udp.bucket_summaries.iter().find(|b| b.bucket == 0).unwrap();
        let b0_icmp = report_icmp.bucket_summaries.iter().find(|b| b.bucket == 0).unwrap();
        assert_eq!(b0_udp.bucket_key, "sport:33434");
        assert_eq!(b0_icmp.bucket_key, "icmp-id:1");
        assert_ne!(b0_udp.bucket_key, b0_icmp.bucket_key);

        let b1_udp = report_udp.bucket_summaries.iter().find(|b| b.bucket == 1).unwrap();
        let b1_icmp = report_icmp.bucket_summaries.iter().find(|b| b.bucket == 1).unwrap();
        assert_eq!(b1_udp.bucket_key, "sport:33435");
        assert_eq!(b1_icmp.bucket_key, "icmp-id:2");
        assert_ne!(b1_udp.bucket_key, b1_icmp.bucket_key);
    }

    #[test]
    fn test_mock_topology_timeout_enforcement() {
        let mock = sample_mock_topology();
        // Hop 2 has rtt_ms = 5.0 and 5.2. If timeout is 2ms, hop 2 must timeout (loss: true).
        let config = EcmpTraceConfig {
            target: "198.51.100.1".to_string(),
            max_probes: Some(20),
            duration_secs: Some(10),
            buckets: 2,
            base_port: 33434,
            max_hops: 3,
            timeout: Duration::from_millis(2), // Less than Hop 2 RTT (5ms)
            flavor: EcmpFlavor::Udp,
            mock_topology: Some(mock),
        };

        let report = run_ecmp_trace(&config);
        assert_eq!(report.status, "ok");
        let hop2 = report.hop_analysis.iter().find(|h| h.hop == 2).unwrap();
        // Both buckets lost on hop 2 due to timeout enforcement
        assert_eq!(hop2.loss_buckets.len(), 2);
    }

    #[test]
    fn test_deadline_helper_enforces_bound() {
        let start = Instant::now();
        let bound = Duration::from_millis(500);

        // Before or at start: full bound remains
        let rem0 = probe_deadline_remaining(start, bound, start);
        assert_eq!(rem0, Some(bound));

        // Halfway through: exactly remaining time <= bound
        let t_half = start + Duration::from_millis(250);
        let rem_half = probe_deadline_remaining(start, bound, t_half);
        assert_eq!(rem_half, Some(Duration::from_millis(250)));
        assert!(rem_half.unwrap() <= bound);

        // At bound: expired (None)
        let t_end = start + Duration::from_millis(500);
        let rem_end = probe_deadline_remaining(start, bound, t_end);
        assert_eq!(rem_end, None);

        // Past bound: expired (None)
        let t_past = start + Duration::from_millis(750);
        let rem_past = probe_deadline_remaining(start, bound, t_past);
        assert_eq!(rem_past, None);
    }

    // --- Packet fixture helpers for parser testing ---

    fn make_ipv4_packet(src: [u8; 4], dst: [u8; 4], proto: u8, payload: &[u8]) -> Vec<u8> {
        let total_len = (20 + payload.len()) as u16;
        let mut pkt = vec![
            0x45, 0x00,
            (total_len >> 8) as u8, (total_len & 0xff) as u8,
            0x00, 0x00, 0x40, 0x00,
            64, proto,
            0x00, 0x00,
            src[0], src[1], src[2], src[3],
            dst[0], dst[1], dst[2], dst[3],
        ];
        pkt.extend_from_slice(payload);
        pkt
    }

    fn make_icmp_time_exceeded(inner_pkt: &[u8]) -> Vec<u8> {
        let mut icmp = vec![
            11, 0, // Type 11 (Time Exceeded), Code 0 (TTL expired)
            0, 0,  // Checksum placeholder
            0, 0, 0, 0, // Unused 4 bytes
        ];
        icmp.extend_from_slice(inner_pkt);
        let csum = compute_icmp_checksum(&icmp);
        icmp[2] = (csum >> 8) as u8;
        icmp[3] = (csum & 0xff) as u8;
        icmp
    }

    fn make_icmp_dest_unreachable(code: u8, inner_pkt: &[u8]) -> Vec<u8> {
        let mut icmp = vec![
            3, code, // Type 3 (Dest Unreachable)
            0, 0,    // Checksum placeholder
            0, 0, 0, 0, // Unused 4 bytes
        ];
        icmp.extend_from_slice(inner_pkt);
        let csum = compute_icmp_checksum(&icmp);
        icmp[2] = (csum >> 8) as u8;
        icmp[3] = (csum & 0xff) as u8;
        icmp
    }

    fn make_udp_packet(src_port: u16, dst_port: u16) -> Vec<u8> {
        let mut udp = vec![
            (src_port >> 8) as u8, (src_port & 0xff) as u8,
            (dst_port >> 8) as u8, (dst_port & 0xff) as u8,
            0x00, 0x0d, // Length = 13 (8 header + 5 payload)
            0x00, 0x00, // Checksum
        ];
        udp.extend_from_slice(b"PARIS");
        udp
    }

    fn make_icmp_echo_req(identifier: u16, sequence: u16) -> Vec<u8> {
        let mut echo = vec![
            8, 0, // Type 8 (Echo Request), Code 0
            0, 0, // Checksum placeholder
            (identifier >> 8) as u8, (identifier & 0xff) as u8,
            (sequence >> 8) as u8, (sequence & 0xff) as u8,
        ];
        echo.extend_from_slice(b"PARIS");
        let csum = compute_icmp_checksum(&echo);
        echo[2] = (csum >> 8) as u8;
        echo[3] = (csum & 0xff) as u8;
        echo
    }

    #[test]
    fn test_parse_icmp_reply_time_exceeded_udp() {
        // Original packet: UDP probe from 192.0.2.1:33434 to 198.51.100.1:33434
        let inner_udp = make_udp_packet(33434, 33434);
        let inner_ip = make_ipv4_packet([192, 0, 2, 1], [198, 51, 100, 1], 17, &inner_udp);

        // ICMP Time Exceeded from router 10.0.0.1
        let icmp_msg = make_icmp_time_exceeded(&inner_ip);
        let outer_ip = make_ipv4_packet([10, 0, 0, 1], [192, 0, 2, 1], 1, &icmp_msg);

        let parsed = parse_icmp_reply(&outer_ip).expect("failed to parse valid ICMP Time Exceeded");
        assert_eq!(parsed.responder_ip, Some(Ipv4Addr::new(10, 0, 0, 1)));
        assert_eq!(parsed.icmp_type, 11);
        assert_eq!(parsed.icmp_code, 0);
        assert!(parsed.is_time_exceeded);
        assert!(!parsed.is_dest_unreachable);
        assert!(!parsed.is_port_unreachable);
        assert!(!parsed.is_echo_reply);
        assert_eq!(
            parsed.probe_match,
            Some(ProbeMatch::Udp {
                src_port: 33434,
                dst_port: 33434
            })
        );
    }

    #[test]
    fn test_parse_icmp_reply_time_exceeded_icmp() {
        // Original packet: ICMP Echo probe from 192.0.2.1 to 198.51.100.1 with id=0x1234, seq=1
        let inner_echo = make_icmp_echo_req(0x1234, 1);
        let inner_ip = make_ipv4_packet([192, 0, 2, 1], [198, 51, 100, 1], 1, &inner_echo);

        // ICMP Time Exceeded from router 10.1.0.1
        let icmp_msg = make_icmp_time_exceeded(&inner_ip);
        let outer_ip = make_ipv4_packet([10, 1, 0, 1], [192, 0, 2, 1], 1, &icmp_msg);

        let parsed = parse_icmp_reply(&outer_ip).expect("failed to parse valid ICMP Time Exceeded (ICMP-id)");
        assert_eq!(parsed.responder_ip, Some(Ipv4Addr::new(10, 1, 0, 1)));
        assert!(parsed.is_time_exceeded);
        assert_eq!(
            parsed.probe_match,
            Some(ProbeMatch::IcmpEcho {
                identifier: 0x1234,
                sequence: 1
            })
        );
    }

    #[test]
    fn test_parse_icmp_reply_dest_unreachable() {
        // Original packet: UDP probe to destination port
        let inner_udp = make_udp_packet(33435, 33434);
        let inner_ip = make_ipv4_packet([192, 0, 2, 1], [198, 51, 100, 1], 17, &inner_udp);

        // Destination replies with Port Unreachable (Type 3, Code 3)
        let icmp_msg = make_icmp_dest_unreachable(3, &inner_ip);
        let outer_ip = make_ipv4_packet([198, 51, 100, 1], [192, 0, 2, 1], 1, &icmp_msg);

        let parsed = parse_icmp_reply(&outer_ip).expect("failed to parse valid ICMP Dest Unreachable");
        assert_eq!(parsed.responder_ip, Some(Ipv4Addr::new(198, 51, 100, 1)));
        assert_eq!(parsed.icmp_type, 3);
        assert_eq!(parsed.icmp_code, 3);
        assert!(parsed.is_dest_unreachable);
        assert!(parsed.is_port_unreachable);
        assert!(!parsed.is_time_exceeded);
        assert_eq!(
            parsed.probe_match,
            Some(ProbeMatch::Udp {
                src_port: 33435,
                dst_port: 33434
            })
        );
    }

    #[test]
    fn test_parse_icmp_reply_echo_reply() {
        // Destination replies with Echo Reply (Type 0, Code 0)
        let mut echo_reply = vec![
            0, 0, // Type 0, Code 0
            0, 0,
            (0x42u16 >> 8) as u8, (0x42u16 & 0xff) as u8, // identifier 0x42
            (5u16 >> 8) as u8, (5u16 & 0xff) as u8,       // sequence 5
        ];
        echo_reply.extend_from_slice(b"PARIS");
        let csum = compute_icmp_checksum(&echo_reply);
        echo_reply[2] = (csum >> 8) as u8;
        echo_reply[3] = (csum & 0xff) as u8;

        let outer_ip = make_ipv4_packet([198, 51, 100, 1], [192, 0, 2, 1], 1, &echo_reply);

        let parsed = parse_icmp_reply(&outer_ip).expect("failed to parse ICMP Echo Reply");
        assert_eq!(parsed.responder_ip, Some(Ipv4Addr::new(198, 51, 100, 1)));
        assert!(parsed.is_echo_reply);
        assert_eq!(
            parsed.probe_match,
            Some(ProbeMatch::IcmpEcho {
                identifier: 0x42,
                sequence: 5
            })
        );
    }

    #[test]
    fn test_parse_icmp_reply_garbage() {
        assert_eq!(parse_icmp_reply(&[]), None);
        assert_eq!(parse_icmp_reply(&[0x00, 0x01, 0x02]), None);
        assert_eq!(parse_icmp_reply(&[0x45; 15]), None); // Short IPv4
        assert_eq!(parse_icmp_reply(&[0x45; 25]), None); // IPv4 but proto != 1

        // IPv4 with proto 1 (ICMP) but truncated ICMP payload
        let mut pkt = make_ipv4_packet([10, 0, 0, 1], [192, 0, 2, 1], 1, &[11, 0, 0, 0]);
        assert_eq!(parse_icmp_reply(&pkt), None); // ICMP < 8 bytes

        // ICMP Type 11 with truncated inner IP
        pkt = make_ipv4_packet([10, 0, 0, 1], [192, 0, 2, 1], 1, &[11, 0, 0, 0, 0, 0, 0, 0, 0x45, 0x00]);
        assert_eq!(parse_icmp_reply(&pkt), None); // inner IP truncated
    }

    #[test]
    fn test_live_send_error_refusal() {
        // Bind the port so that run_live_trace fails to bind it for the probe.
        let _locker = std::net::UdpSocket::bind("0.0.0.0:33460").expect("failed to lock port");

        let config = EcmpTraceConfig {
            target: "127.0.0.1".to_string(),
            max_probes: Some(1),
            duration_secs: Some(1),
            buckets: 1,
            base_port: 33460,
            max_hops: 1,
            timeout: std::time::Duration::from_millis(50),
            flavor: EcmpFlavor::Udp,
            mock_topology: None,
        };

        let report = run_ecmp_trace(&config);
        assert_eq!(report.status, "refused");
        assert_eq!(report.verdict.as_deref(), Some("NoEvidence"));
        let json = serde_json::to_string(&report).expect("serialize send-error refusal");
        assert!(json.contains("\"verdict\":\"NoEvidence\""));
        let reason = report.refusal_reason.unwrap();
        assert!(reason.contains("failed to send probe"));
        assert!(reason.contains("failed to bind UDP source port 33460"));
        assert_eq!(report.bucket_summaries.len(), 0);
    }
}
