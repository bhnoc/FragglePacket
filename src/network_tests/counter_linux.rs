//! Linux interface telemetry and counter delta analysis (`counter-linux`).
//!
//! Parses `/proc/net/dev`, `/proc/net/snmp`, `/proc/net/netstat`, and `ethtool -S`
//! output into per-phase normalized counter deltas with wraparound handling
//! and evidence-qualified fault verdicts.
//!
//! Reuses [`InterfaceCounters`] from `load_guard::counters` and [`CounterDelta`]
//! from `load_guard::counter_deltas`.

use crate::load_guard::counter_deltas::{compute_delta, CounterDelta};
use crate::load_guard::counters::InterfaceCounters;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

/// Counter register width for wraparound arithmetic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CounterWidth {
    /// 32-bit unsigned register (wraps at 2^32 = 4,294,967,296).
    /// Used by classic SNMP MIB-II counters and common NIC hardware error registers.
    U32,
    /// 64-bit unsigned register (wraps at 2^64).
    /// Used by Linux `/proc/net/dev` byte/packet counters and 64-bit kernel counters.
    U64,
}

/// Classifies counter field width based on telemetry source and counter name.
pub fn counter_field_width(source: &str, counter_name: &str) -> CounterWidth {
    match source {
        "snmp" => {
            // RFC 1213 / RFC 2012 / RFC 2013 SNMP MIB-II defines standard counters as Counter32
            CounterWidth::U32
        }
        "ethtool" => {
            // Hardware MAC/PHY error registers on Intel/Broadcom/Realtek controllers are 32-bit
            match counter_name {
                "rx_crc_errors"
                | "rx_missed_errors"
                | "rx_no_buffer_count"
                | "rx_fifo_errors"
                | "rx_frame_errors"
                | "port_rx_nodesc_drops"
                | "rx_length_errors"
                | "align_errors"
                | "rx_align_errors"
                | "dot3StatsAlignmentErrors"
                | "dot3StatsFCSErrors"
                | "dot3StatsFrameTooLongs"
                | "dot3StatsSymbolErrors" => CounterWidth::U32,
                _ => CounterWidth::U64,
            }
        }
        _ => CounterWidth::U64,
    }
}

/// Computes the delta between two counter readings with wraparound handling.
///
/// Returns `(delta, wrapped)` where `wrapped` is true if a backwards step
/// occurred and was resolved by modular arithmetic.
pub fn compute_delta_with_wrap(before: u64, after: u64, width: CounterWidth) -> (u64, bool) {
    if after >= before {
        (after - before, false)
    } else {
        match width {
            CounterWidth::U32 => {
                let delta = (after as u64).wrapping_add((1u64 << 32).wrapping_sub(before));
                (delta, true)
            }
            CounterWidth::U64 => {
                let delta = (after as u128 + (1u128 << 64)) - (before as u128);
                (delta as u64, true)
            }
        }
    }
}

/// A parsed row from `/proc/net/dev`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcNetDevRow {
    pub interface: String,
    pub rx_bytes: u64,
    pub rx_packets: u64,
    pub rx_errs: u64,
    pub rx_drop: u64,
    pub rx_fifo: u64,
    pub rx_frame: u64,
    pub rx_compressed: u64,
    pub rx_multicast: u64,
    pub tx_bytes: u64,
    pub tx_packets: u64,
    pub tx_errs: u64,
    pub tx_drop: u64,
    pub tx_fifo: u64,
    pub tx_colls: u64,
    pub tx_carrier: u64,
    pub tx_compressed: u64,
}

impl From<&ProcNetDevRow> for InterfaceCounters {
    fn from(row: &ProcNetDevRow) -> Self {
        InterfaceCounters {
            rx_packets: row.rx_packets,
            tx_packets: row.tx_packets,
            rx_bytes: row.rx_bytes,
            tx_bytes: row.tx_bytes,
            rx_errors: row.rx_errs,
            tx_errors: row.tx_errs,
        }
    }
}

/// Parses the contents of `/proc/net/dev`.
pub fn parse_proc_net_dev(text: &str) -> Result<BTreeMap<String, ProcNetDevRow>, String> {
    let mut rows = BTreeMap::new();
    let mut found_data = false;

    for (lineno, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.contains("Inter-|") || trimmed.contains("face |") {
            continue;
        }

        let parts: Vec<&str> = trimmed.split(':').collect();
        if parts.len() != 2 {
            return Err(format!(
                "malformed /proc/net/dev at line {}: expected 'iface: stats'",
                lineno + 1
            ));
        }

        let iface = parts[0].trim().to_string();
        if iface.is_empty() {
            return Err(format!("empty interface name at line {}", lineno + 1));
        }

        let cols: Vec<&str> = parts[1].split_whitespace().collect();
        if cols.len() < 16 {
            return Err(format!(
                "malformed /proc/net/dev at line {}: expected 16 numeric columns, got {}",
                lineno + 1,
                cols.len()
            ));
        }

        let mut nums = Vec::with_capacity(16);
        for (col_idx, token) in cols.iter().take(16).enumerate() {
            let val = token.parse::<u64>().map_err(|e| {
                format!(
                    "malformed number '{}' at line {} column {}: {}",
                    token,
                    lineno + 1,
                    col_idx + 1,
                    e
                )
            })?;
            nums.push(val);
        }

        rows.insert(
            iface.clone(),
            ProcNetDevRow {
                interface: iface,
                rx_bytes: nums[0],
                rx_packets: nums[1],
                rx_errs: nums[2],
                rx_drop: nums[3],
                rx_fifo: nums[4],
                rx_frame: nums[5],
                rx_compressed: nums[6],
                rx_multicast: nums[7],
                tx_bytes: nums[8],
                tx_packets: nums[9],
                tx_errs: nums[10],
                tx_drop: nums[11],
                tx_fifo: nums[12],
                tx_colls: nums[13],
                tx_carrier: nums[14],
                tx_compressed: nums[15],
            },
        );
        found_data = true;
    }

    if !found_data {
        return Err("empty or invalid /proc/net/dev: no interface rows found".to_string());
    }

    Ok(rows)
}

/// Parses `/proc/net/snmp` or `/proc/net/netstat` header/value line pairs.
pub fn parse_snmp_like_format(
    text: &str,
    source_label: &str,
) -> Result<BTreeMap<String, BTreeMap<String, u64>>, String> {
    let mut result: BTreeMap<String, BTreeMap<String, u64>> = BTreeMap::new();
    let mut pending_headers: BTreeMap<String, Vec<String>> = BTreeMap::new();

    for (lineno, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let colon_idx = trimmed.find(':').ok_or_else(|| {
            format!(
                "malformed {} at line {}: missing ':' delimiter",
                source_label,
                lineno + 1
            )
        })?;

        let proto = trimmed[..colon_idx].trim().to_string();
        let tokens: Vec<&str> = trimmed[colon_idx + 1..].split_whitespace().collect();

        if tokens.is_empty() {
            return Err(format!(
                "malformed {} at line {}: empty column list for {}",
                source_label,
                lineno + 1,
                proto
            ));
        }

        // Determine if this line is header or values
        if let Some(headers) = pending_headers.remove(&proto) {
            // This is the values line corresponding to headers
            if tokens.len() != headers.len() {
                return Err(format!(
                    "malformed {} at line {}: header had {} columns, value line has {}",
                    source_label,
                    lineno + 1,
                    headers.len(),
                    tokens.len()
                ));
            }

            let entry = result.entry(proto.clone()).or_default();
            for (header, val_str) in headers.into_iter().zip(tokens.into_iter()) {
                // Some values like MaxConn can be -1; parse as i64 and clamp to 0 or parse as u64
                let val: u64 = val_str.parse::<u64>().or_else(|_| {
                    val_str.parse::<i64>().map(|v| v.max(0) as u64)
                }).map_err(|e| {
                    format!(
                        "malformed number '{}' for {}.{} at line {}: {}",
                        val_str,
                        proto,
                        header,
                        lineno + 1,
                        e
                    )
                })?;
                entry.insert(header, val);
            }
        } else {
            // First time seeing proto or previous pair was consumed: treat as headers
            pending_headers.insert(proto, tokens.into_iter().map(String::from).collect());
        }
    }

    if !pending_headers.is_empty() {
        let unclosed: Vec<String> = pending_headers.into_keys().collect();
        return Err(format!(
            "malformed {}: headers without matching values for: {}",
            source_label,
            unclosed.join(", ")
        ));
    }

    Ok(result)
}

/// Parses `ethtool -S <iface>` output (`name: value` lines).
pub fn parse_ethtool_stats(text: &str) -> Result<BTreeMap<String, u64>, String> {
    let mut stats = BTreeMap::new();
    let mut found = false;

    for (lineno, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("NIC statistics:") {
            continue;
        }

        let colon_idx = match trimmed.find(':') {
            Some(idx) => idx,
            None => {
                return Err(format!(
                    "malformed ethtool output at line {}: missing ':' in '{}'",
                    lineno + 1,
                    trimmed
                ));
            }
        };

        let key = trimmed[..colon_idx].trim().to_string();
        let val_str = trimmed[colon_idx + 1..].trim();

        if key.is_empty() {
            return Err(format!(
                "malformed ethtool output at line {}: empty key name",
                lineno + 1
            ));
        }

        let val = val_str.parse::<u64>().map_err(|e| {
            format!(
                "malformed ethtool value '{}' for '{}' at line {}: {}",
                val_str,
                key,
                lineno + 1,
                e
            )
        })?;

        stats.insert(key, val);
        found = true;
    }

    if !found {
        return Err("empty or invalid ethtool output: no statistics rows found".to_string());
    }

    Ok(stats)
}

/// Complete Linux telemetry snapshot for an observation point.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct LinuxCounterSnapshot {
    pub dev: BTreeMap<String, ProcNetDevRow>,
    pub snmp: BTreeMap<String, BTreeMap<String, u64>>,
    pub netstat: BTreeMap<String, BTreeMap<String, u64>>,
    pub ethtool: BTreeMap<String, u64>,
}

impl LinuxCounterSnapshot {
    /// Loads a snapshot from explicit text representations.
    pub fn from_raw_texts(
        dev_text: &str,
        snmp_text: &str,
        netstat_text: &str,
        ethtool_text: Option<&str>,
    ) -> Result<Self, String> {
        let dev = parse_proc_net_dev(dev_text)?;
        let snmp = parse_snmp_like_format(snmp_text, "/proc/net/snmp")?;
        let netstat = parse_snmp_like_format(netstat_text, "/proc/net/netstat")?;
        let ethtool = match ethtool_text {
            Some(t) if !t.trim().is_empty() => parse_ethtool_stats(t)?,
            _ => BTreeMap::new(),
        };

        Ok(Self {
            dev,
            snmp,
            netstat,
            ethtool,
        })
    }

    /// Loads a snapshot from a directory containing fixture files.
    pub fn from_fixture_dir(dir: &Path) -> Result<Self, String> {
        let dev_text = read_any_candidate(
            dir,
            &["proc_net_dev", "proc_net_dev.txt", "dev", "proc/net/dev"],
        )
        .ok_or_else(|| format!("missing /proc/net/dev in {}", dir.display()))?;

        let snmp_text = read_any_candidate(
            dir,
            &["proc_net_snmp", "proc_net_snmp.txt", "snmp", "proc/net/snmp"],
        )
        .ok_or_else(|| format!("missing /proc/net/snmp in {}", dir.display()))?;

        let netstat_text = read_any_candidate(
            dir,
            &[
                "proc_net_netstat",
                "proc_net_netstat.txt",
                "netstat",
                "proc/net/netstat",
            ],
        )
        .ok_or_else(|| format!("missing /proc/net/netstat in {}", dir.display()))?;

        let ethtool_text = read_any_candidate(
            dir,
            &[
                "ethtool.txt",
                "ethtool",
                "ethtool_S.txt",
                "ethtool-S.txt",
                "ethtool_eth0.txt",
            ],
        );

        Self::from_raw_texts(
            &dev_text,
            &snmp_text,
            &netstat_text,
            ethtool_text.as_deref(),
        )
    }
}

fn read_any_candidate(dir: &Path, candidates: &[&str]) -> Option<String> {
    for c in candidates {
        let p = dir.join(c);
        if p.is_file() {
            if let Ok(content) = fs::read_to_string(&p) {
                return Some(content);
            }
        }
    }
    None
}

/// Qualified fault verdict categories.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FaultVerdictKind {
    /// CRC or FCS frame errors observed without link flap transitions.
    CrcFcsErrorsNoLinkFlap,
    /// CRC or FCS frame errors observed coinciding with link flap / carrier transitions.
    CrcFcsErrorsWithLinkFlap,
    /// Ring buffer exhaustion (rx_no_buffer_count, port_rx_nodesc_drops, rx_discards).
    RingBufferDrops,
    /// Application listen queue backlog overflow (ListenOverflows, ListenDrops).
    ListenOverflowDrops,
    /// TCP retransmission and RTO timeout growth (RetransSegs, TCPTimeouts, TCPSynRetrans).
    TcpRetransAndRtoGrowth,
    /// Hardware FIFO overrun or adapter missed packets (rx_fifo_errors, rx_missed_errors).
    RxFifoMissedErrors,
    /// Zero-drop verdict withheld because no packet traffic was observed to exercise counters (GAP-043).
    ZeroDropVerdictWithheld,
    /// Verified zero drops and errors across active packet flow.
    ZeroDropsAttested,
}

/// Supporting evidence for a verdict.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CounterEvidence {
    pub counter_name: String,
    pub source: String,
    pub before: u64,
    pub after: u64,
    pub delta: u64,
    pub wrapped: bool,
}

/// An evidence-qualified verdict.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CounterVerdict {
    pub verdict: FaultVerdictKind,
    pub description: String,
    pub evidence: Vec<CounterEvidence>,
}

/// Normalized report of deltas and verdicts across an observation window.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LinuxCounterReport {
    pub interface: Option<String>,
    pub elapsed_secs: f64,
    pub base_delta: Option<CounterDelta>,
    pub dev_deltas: BTreeMap<String, BTreeMap<String, (u64, bool)>>,
    pub snmp_deltas: BTreeMap<String, BTreeMap<String, (u64, bool)>>,
    pub netstat_deltas: BTreeMap<String, BTreeMap<String, (u64, bool)>>,
    pub ethtool_deltas: BTreeMap<String, (u64, bool)>,
    pub verdicts: Vec<CounterVerdict>,
}

/// Compares two snapshots and produces qualified verdicts.
pub fn analyze_linux_counter_delta(
    before: &LinuxCounterSnapshot,
    after: &LinuxCounterSnapshot,
    interface: Option<&str>,
    elapsed_secs: f64,
    assume_isolated: bool,
) -> LinuxCounterReport {
    let mut dev_deltas = BTreeMap::new();
    for (iface, b_row) in &before.dev {
        if let Some(a_row) = after.dev.get(iface) {
            let mut deltas = BTreeMap::new();
            let fields: [(&str, u64, u64); 16] = [
                ("rx_bytes", b_row.rx_bytes, a_row.rx_bytes),
                ("rx_packets", b_row.rx_packets, a_row.rx_packets),
                ("rx_errs", b_row.rx_errs, a_row.rx_errs),
                ("rx_drop", b_row.rx_drop, a_row.rx_drop),
                ("rx_fifo", b_row.rx_fifo, a_row.rx_fifo),
                ("rx_frame", b_row.rx_frame, a_row.rx_frame),
                ("rx_compressed", b_row.rx_compressed, a_row.rx_compressed),
                ("rx_multicast", b_row.rx_multicast, a_row.rx_multicast),
                ("tx_bytes", b_row.tx_bytes, a_row.tx_bytes),
                ("tx_packets", b_row.tx_packets, a_row.tx_packets),
                ("tx_errs", b_row.tx_errs, a_row.tx_errs),
                ("tx_drop", b_row.tx_drop, a_row.tx_drop),
                ("tx_fifo", b_row.tx_fifo, a_row.tx_fifo),
                ("tx_colls", b_row.tx_colls, a_row.tx_colls),
                ("tx_carrier", b_row.tx_carrier, a_row.tx_carrier),
                ("tx_compressed", b_row.tx_compressed, a_row.tx_compressed),
            ];
            for (name, b_val, a_val) in fields {
                let width = counter_field_width("dev", name);
                deltas.insert(name.to_string(), compute_delta_with_wrap(b_val, a_val, width));
            }
            dev_deltas.insert(iface.clone(), deltas);
        }
    }

    let mut snmp_deltas = BTreeMap::new();
    for (proto, b_map) in &before.snmp {
        if let Some(a_map) = after.snmp.get(proto) {
            let mut deltas = BTreeMap::new();
            for (k, b_val) in b_map {
                if let Some(a_val) = a_map.get(k) {
                    let width = counter_field_width("snmp", k);
                    deltas.insert(k.clone(), compute_delta_with_wrap(*b_val, *a_val, width));
                }
            }
            snmp_deltas.insert(proto.clone(), deltas);
        }
    }

    let mut netstat_deltas = BTreeMap::new();
    for (proto, b_map) in &before.netstat {
        if let Some(a_map) = after.netstat.get(proto) {
            let mut deltas = BTreeMap::new();
            for (k, b_val) in b_map {
                if let Some(a_val) = a_map.get(k) {
                    let width = counter_field_width("netstat", k);
                    deltas.insert(k.clone(), compute_delta_with_wrap(*b_val, *a_val, width));
                }
            }
            netstat_deltas.insert(proto.clone(), deltas);
        }
    }

    let mut ethtool_deltas = BTreeMap::new();
    for (k, b_val) in &before.ethtool {
        if let Some(a_val) = after.ethtool.get(k) {
            let width = counter_field_width("ethtool", k);
            ethtool_deltas.insert(k.clone(), compute_delta_with_wrap(*b_val, *a_val, width));
        }
    }

    // Determine targeted interface: explicit, or first non-loopback from dev, or "eth0"
    let target_iface = interface.map(String::from).or_else(|| {
        before
            .dev
            .keys()
            .find(|k| *k != "lo" && !k.starts_with("lo:"))
            .cloned()
    });

    let base_delta = if let Some(ref iface) = target_iface {
        if let (Some(b_row), Some(a_row)) = (before.dev.get(iface), after.dev.get(iface)) {
            let b_ic = InterfaceCounters::from(b_row);
            let a_ic = InterfaceCounters::from(a_row);
            Some(compute_delta(
                iface,
                b_ic,
                a_ic,
                elapsed_secs,
                assume_isolated,
            ))
        } else {
            None
        }
    } else {
        None
    };

    let mut verdicts = Vec::new();

    // 1. CRC / FCS errors with no link flap
    let crc_counter_names = [
        "rx_crc_errors",
        "rx_frame_errors",
        "align_errors",
        "rx_align_errors",
        "dot3StatsAlignmentErrors",
        "dot3StatsFCSErrors",
        "rx_fcs_errors",
        "rx_crc_errors_phy",
    ];
    let mut crc_evidence = Vec::new();
    for name in &crc_counter_names {
        if let Some(&(delta, wrapped)) = ethtool_deltas.get(*name) {
            if delta > 0 {
                crc_evidence.push(CounterEvidence {
                    counter_name: (*name).to_string(),
                    source: "ethtool".to_string(),
                    before: before.ethtool[*name],
                    after: after.ethtool[*name],
                    delta,
                    wrapped,
                });
            }
        }
    }
    // Also check rx_frame from dev
    if let Some(ref iface) = target_iface {
        if let Some(iface_dev) = dev_deltas.get(iface) {
            if let Some(&(delta, wrapped)) = iface_dev.get("rx_frame") {
                if delta > 0 {
                    crc_evidence.push(CounterEvidence {
                        counter_name: "rx_frame".to_string(),
                        source: "/proc/net/dev".to_string(),
                        before: before.dev[iface].rx_frame,
                        after: after.dev[iface].rx_frame,
                        delta,
                        wrapped,
                    });
                }
            }
        }
    }

    if !crc_evidence.is_empty() {
        // Check link flap / carrier errors
        let mut carrier_delta = 0u64;
        let mut carrier_evidence = None;
        if let Some(&(delta, wrapped)) = ethtool_deltas.get("tx_carrier_errors") {
            carrier_delta += delta;
            carrier_evidence = Some(CounterEvidence {
                counter_name: "tx_carrier_errors".to_string(),
                source: "ethtool".to_string(),
                before: before.ethtool["tx_carrier_errors"],
                after: after.ethtool["tx_carrier_errors"],
                delta,
                wrapped,
            });
        }
        if let Some(ref iface) = target_iface {
            if let Some(iface_dev) = dev_deltas.get(iface) {
                if let Some(&(delta, wrapped)) = iface_dev.get("tx_carrier") {
                    carrier_delta += delta;
                    if carrier_evidence.is_none() {
                        carrier_evidence = Some(CounterEvidence {
                            counter_name: "tx_carrier".to_string(),
                            source: "/proc/net/dev".to_string(),
                            before: before.dev[iface].tx_carrier,
                            after: after.dev[iface].tx_carrier,
                            delta,
                            wrapped,
                        });
                    }
                }
            }
        }

        if carrier_delta == 0 {
            let mut ev = crc_evidence;
            if let Some(cev) = carrier_evidence {
                ev.push(cev);
            }
            verdicts.push(CounterVerdict {
                verdict: FaultVerdictKind::CrcFcsErrorsNoLinkFlap,
                description: "CRC/FCS physical layer framing errors accumulated without link flap: signal integrity, cable, or transceiver impairment".to_string(),
                evidence: ev,
            });
        } else {
            let mut ev = crc_evidence;
            if let Some(cev) = carrier_evidence {
                ev.push(cev);
            }
            verdicts.push(CounterVerdict {
                verdict: FaultVerdictKind::CrcFcsErrorsWithLinkFlap,
                description: "CRC/FCS errors coincided with link flap or carrier state changes: interface bounce or physical link renegotiation".to_string(),
                evidence: ev,
            });
        }
    }

    // 2. Ring buffer drops
    let ring_buffer_names = [
        "rx_no_buffer_count",
        "port_rx_nodesc_drops",
        "rx_discards",
        "rx_out_of_buffer",
        "alloc_rx_buff_failed",
        "rx_buf_discard",
        "rx_discards_phy",
    ];
    let mut ring_evidence = Vec::new();
    for name in &ring_buffer_names {
        if let Some(&(delta, wrapped)) = ethtool_deltas.get(*name) {
            if delta > 0 {
                ring_evidence.push(CounterEvidence {
                    counter_name: (*name).to_string(),
                    source: "ethtool".to_string(),
                    before: before.ethtool[*name],
                    after: after.ethtool[*name],
                    delta,
                    wrapped,
                });
            }
        }
    }
    // Also check rx_drop from dev
    if let Some(ref iface) = target_iface {
        if let Some(iface_dev) = dev_deltas.get(iface) {
            if let Some(&(delta, wrapped)) = iface_dev.get("rx_drop") {
                if delta > 0 {
                    ring_evidence.push(CounterEvidence {
                        counter_name: "rx_drop".to_string(),
                        source: "/proc/net/dev".to_string(),
                        before: before.dev[iface].rx_drop,
                        after: after.dev[iface].rx_drop,
                        delta,
                        wrapped,
                    });
                }
            }
        }
    }

    if !ring_evidence.is_empty() {
        verdicts.push(CounterVerdict {
            verdict: FaultVerdictKind::RingBufferDrops,
            description: "Ring buffer exhaustion: adapter receive descriptors exhausted before CPU drained DMA ring".to_string(),
            evidence: ring_evidence,
        });
    }

    // 3. ListenOverflows / ListenDrops
    let mut listen_evidence = Vec::new();
    if let Some(tcp_ext) = netstat_deltas.get("TcpExt") {
        for name in &["ListenOverflows", "ListenDrops"] {
            if let Some(&(delta, wrapped)) = tcp_ext.get(*name) {
                if delta > 0 {
                    listen_evidence.push(CounterEvidence {
                        counter_name: (*name).to_string(),
                        source: "/proc/net/netstat (TcpExt)".to_string(),
                        before: before.netstat["TcpExt"][*name],
                        after: after.netstat["TcpExt"][*name],
                        delta,
                        wrapped,
                    });
                }
            }
        }
    }
    if !listen_evidence.is_empty() {
        verdicts.push(CounterVerdict {
            verdict: FaultVerdictKind::ListenOverflowDrops,
            description: "Application listen backlog overflow: connection handshakes dropped because listener queue was full".to_string(),
            evidence: listen_evidence,
        });
    }

    // 4. TCP retransmission and RTO growth
    let mut tcp_growth_evidence = Vec::new();
    if let Some(tcp_snmp) = snmp_deltas.get("Tcp") {
        if let Some(&(delta, wrapped)) = tcp_snmp.get("RetransSegs") {
            if delta > 0 {
                tcp_growth_evidence.push(CounterEvidence {
                    counter_name: "RetransSegs".to_string(),
                    source: "/proc/net/snmp (Tcp)".to_string(),
                    before: before.snmp["Tcp"]["RetransSegs"],
                    after: after.snmp["Tcp"]["RetransSegs"],
                    delta,
                    wrapped,
                });
            }
        }
    }
    if let Some(tcp_ext) = netstat_deltas.get("TcpExt") {
        let rto_names = [
            "TCPTimeouts",
            "TCPSynRetrans",
            "TCPRetransFail",
            "TCPLossFailures",
            "TCPOFODrop",
            "TCPRcvQDrop",
            "TCPBacklogDrop",
            "TCPAbortOnTimeout",
            "PruneCalled",
        ];
        for name in &rto_names {
            if let Some(&(delta, wrapped)) = tcp_ext.get(*name) {
                if delta > 0 {
                    tcp_growth_evidence.push(CounterEvidence {
                        counter_name: (*name).to_string(),
                        source: "/proc/net/netstat (TcpExt)".to_string(),
                        before: before.netstat["TcpExt"][*name],
                        after: after.netstat["TcpExt"][*name],
                        delta,
                        wrapped,
                    });
                }
            }
        }
    }
    if !tcp_growth_evidence.is_empty() {
        verdicts.push(CounterVerdict {
            verdict: FaultVerdictKind::TcpRetransAndRtoGrowth,
            description: "TCP transport retransmissions or RTO timeout spikes observed across interval".to_string(),
            evidence: tcp_growth_evidence,
        });
    }

    // 5. rx_fifo / missed errors
    let mut fifo_evidence = Vec::new();
    for name in &["rx_fifo_errors", "rx_missed_errors"] {
        if let Some(&(delta, wrapped)) = ethtool_deltas.get(*name) {
            if delta > 0 {
                fifo_evidence.push(CounterEvidence {
                    counter_name: (*name).to_string(),
                    source: "ethtool".to_string(),
                    before: before.ethtool[*name],
                    after: after.ethtool[*name],
                    delta,
                    wrapped,
                });
            }
        }
    }
    if let Some(ref iface) = target_iface {
        if let Some(iface_dev) = dev_deltas.get(iface) {
            if let Some(&(delta, wrapped)) = iface_dev.get("rx_fifo") {
                if delta > 0 {
                    fifo_evidence.push(CounterEvidence {
                        counter_name: "rx_fifo".to_string(),
                        source: "/proc/net/dev".to_string(),
                        before: before.dev[iface].rx_fifo,
                        after: after.dev[iface].rx_fifo,
                        delta,
                        wrapped,
                    });
                }
            }
        }
    }
    if !fifo_evidence.is_empty() {
        verdicts.push(CounterVerdict {
            verdict: FaultVerdictKind::RxFifoMissedErrors,
            description: "NIC FIFO overrun or missed frames: adapter internal FIFO filled before PCIe bus transfer".to_string(),
            evidence: fifo_evidence,
        });
    }

    // 6. Zero-drop verdict & Counter Liveness rule
    let mut total_rx_packets_delta = 0u64;
    let mut total_rx_packets_before = 0u64;
    let mut total_rx_packets_after = 0u64;

    if let Some(ref iface) = target_iface {
        if let Some(iface_dev) = dev_deltas.get(iface) {
            if let Some(&(delta, _)) = iface_dev.get("rx_packets") {
                total_rx_packets_delta = delta;
                total_rx_packets_before = before.dev[iface].rx_packets;
                total_rx_packets_after = after.dev[iface].rx_packets;
            }
        }
    }

    let no_faults_observed = verdicts.is_empty();
    if no_faults_observed {
        if total_rx_packets_delta == 0 {
            verdicts.push(CounterVerdict {
                verdict: FaultVerdictKind::ZeroDropVerdictWithheld,
                description: "No packet traffic observed on interface during sampling window; zero-drop verdict withheld per GAP-043 counter-liveness rule (an inactive or frozen counter cannot be distinguished from zero drops without verified traffic stimulus)".to_string(),
                evidence: vec![CounterEvidence {
                    counter_name: "rx_packets".to_string(),
                    source: "/proc/net/dev".to_string(),
                    before: total_rx_packets_before,
                    after: total_rx_packets_after,
                    delta: 0,
                    wrapped: false,
                }],
            });
        } else {
            verdicts.push(CounterVerdict {
                verdict: FaultVerdictKind::ZeroDropsAttested,
                description: format!(
                    "Interface received {} packets across window with zero drops or errors (counter liveness verified by packet progression)",
                    total_rx_packets_delta
                ),
                evidence: vec![CounterEvidence {
                    counter_name: "rx_packets".to_string(),
                    source: "/proc/net/dev".to_string(),
                    before: total_rx_packets_before,
                    after: total_rx_packets_after,
                    delta: total_rx_packets_delta,
                    wrapped: false,
                }],
            });
        }
    }

    LinuxCounterReport {
        interface: target_iface,
        elapsed_secs,
        base_delta,
        dev_deltas,
        snmp_deltas,
        netstat_deltas,
        ethtool_deltas,
        verdicts,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_DEV: &str = "\
Inter-|   Receive                                                |  Transmit\n\
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n\
    lo: 1000        10    0    0    0     0          0         0     1000        10    0    0    0     0       0          0\n\
  eth0: 5000000   40000   1    2    0     0          0         0  3000000   25000    0    0    0     0       0          0\n";

    const SAMPLE_SNMP: &str = "\
Ip: Forwarding DefaultTTL InReceives InHdrErrors InAddrErrors ForwDatagrams InUnknownProtos InDiscards InDelivers OutRequests OutDiscards OutNoRoutes ReasmTimeout ReasmReqds ReasmOKs ReasmFails FragOKs FragFails FragCreates\n\
Ip: 1 64 250000 0 0 0 0 0 250000 210000 0 0 0 0 0 0 0 0 0\n\
Tcp: RtoAlgorithm RtoMin RtoMax MaxConn ActiveOpens PassiveOpens AttemptFails EstabResets CurrEstab InSegs OutSegs RetransSegs InErrs OutRsts InCsumErrors\n\
Tcp: 1 200 120000 -1 450 120 2 5 8 180000 160000 12 0 10 0\n";

    const SAMPLE_NETSTAT: &str = "\
TcpExt: SyncookiesSent SyncookiesRecv SyncookiesFailed ListenOverflows ListenDrops TCPTimeouts TCPSynRetrans\n\
TcpExt: 0 0 0 5 5 2 3\n\
IpExt: InNoRoutes InTruncatedPkts InOctets OutOctets\n\
IpExt: 0 0 5000000 3000000\n";

    const SAMPLE_ETHTOOL: &str = "\
NIC statistics:\n\
     rx_packets: 40000\n\
     tx_packets: 25000\n\
     rx_crc_errors: 12\n\
     rx_no_buffer_count: 5\n\
     rx_fifo_errors: 0\n\
     rx_missed_errors: 0\n\
     tx_carrier_errors: 0\n\
     custom_driver_counter: 42\n";

    #[test]
    fn parses_proc_net_dev_correctly() {
        let rows = parse_proc_net_dev(SAMPLE_DEV).expect("parses dev");
        assert_eq!(rows.len(), 2);
        let eth0 = &rows["eth0"];
        assert_eq!(eth0.rx_bytes, 5000000);
        assert_eq!(eth0.rx_packets, 40000);
        assert_eq!(eth0.rx_errs, 1);
        assert_eq!(eth0.rx_drop, 2);
        assert_eq!(eth0.tx_bytes, 3000000);
        assert_eq!(eth0.tx_packets, 25000);
    }

    #[test]
    fn parses_snmp_correctly() {
        let snmp = parse_snmp_like_format(SAMPLE_SNMP, "snmp").expect("parses snmp");
        assert_eq!(snmp["Ip"]["InReceives"], 250000);
        assert_eq!(snmp["Tcp"]["RetransSegs"], 12);
        // -1 for MaxConn parsed gracefully
        assert_eq!(snmp["Tcp"]["MaxConn"], 0);
    }

    #[test]
    fn parses_netstat_correctly() {
        let netstat = parse_snmp_like_format(SAMPLE_NETSTAT, "netstat").expect("parses netstat");
        assert_eq!(netstat["TcpExt"]["ListenOverflows"], 5);
        assert_eq!(netstat["TcpExt"]["TCPTimeouts"], 2);
    }

    #[test]
    fn parses_ethtool_correctly() {
        let ethtool = parse_ethtool_stats(SAMPLE_ETHTOOL).expect("parses ethtool");
        assert_eq!(ethtool["rx_packets"], 40000);
        assert_eq!(ethtool["rx_crc_errors"], 12);
        assert_eq!(ethtool["rx_no_buffer_count"], 5);
        assert_eq!(ethtool["custom_driver_counter"], 42);
    }

    #[test]
    fn handles_32bit_wraparound() {
        // 32-bit counter near 2^32
        let before = 4_294_967_290u64; // 2^32 - 6
        let after = 4u64;
        let (delta, wrapped) = compute_delta_with_wrap(before, after, CounterWidth::U32);
        assert!(wrapped, "must detect wraparound");
        assert_eq!(delta, 10, "delta across 2^32 boundary is (4 + 6) = 10");
    }

    #[test]
    fn handles_64bit_wraparound() {
        // 64-bit counter near 2^64
        let before = 18_446_744_073_709_551_610u64; // 2^64 - 6
        let after = 4u64;
        let (delta, wrapped) = compute_delta_with_wrap(before, after, CounterWidth::U64);
        assert!(wrapped, "must detect wraparound");
        assert_eq!(delta, 10, "delta across 2^64 boundary is (4 + 6) = 10");
    }

    #[test]
    fn rejects_malformed_proc_net_dev() {
        let malformed = "eth0: 123 456 invalid_not_numbers\n";
        let res = parse_proc_net_dev(malformed);
        assert!(res.is_err(), "must reject non-numeric dev line");
    }

    #[test]
    fn rejects_malformed_snmp_mismatched_columns() {
        let malformed = "Tcp: Col1 Col2\nTcp: 10 20 30 40\n";
        let res = parse_snmp_like_format(malformed, "snmp");
        assert!(res.is_err(), "must reject mismatched header/value columns");
    }

    #[test]
    fn rejects_malformed_ethtool() {
        let malformed = "NIC statistics:\n     not_a_key_val_pair\n";
        let res = parse_ethtool_stats(malformed);
        assert!(res.is_err(), "must reject line without colon");
    }

    #[test]
    fn flags_crc_errors_with_no_link_flap() {
        let mut before = LinuxCounterSnapshot::default();
        let mut after = LinuxCounterSnapshot::default();

        before.dev.insert("eth0".into(), ProcNetDevRow {
            interface: "eth0".into(),
            rx_bytes: 1000,
            rx_packets: 10,
            rx_errs: 0,
            rx_drop: 0,
            rx_fifo: 0,
            rx_frame: 0,
            rx_compressed: 0,
            rx_multicast: 0,
            tx_bytes: 1000,
            tx_packets: 10,
            tx_errs: 0,
            tx_drop: 0,
            tx_fifo: 0,
            tx_colls: 0,
            tx_carrier: 0,
            tx_compressed: 0,
        });
        let mut after_row = before.dev["eth0"].clone();
        after_row.rx_packets += 500;
        after.dev.insert("eth0".into(), after_row);

        before.ethtool.insert("rx_crc_errors".into(), 0);
        before.ethtool.insert("tx_carrier_errors".into(), 0);
        after.ethtool.insert("rx_crc_errors".into(), 15);
        after.ethtool.insert("tx_carrier_errors".into(), 0);

        let report = analyze_linux_counter_delta(&before, &after, Some("eth0"), 1.0, true);
        assert!(report.verdicts.iter().any(|v| v.verdict == FaultVerdictKind::CrcFcsErrorsNoLinkFlap));
    }

    #[test]
    fn withholds_zero_drop_verdict_when_no_traffic() {
        let mut before = LinuxCounterSnapshot::default();
        let mut after = LinuxCounterSnapshot::default();

        before.dev.insert("eth0".into(), ProcNetDevRow {
            interface: "eth0".into(),
            rx_bytes: 1000,
            rx_packets: 10,
            rx_errs: 0,
            rx_drop: 0,
            rx_fifo: 0,
            rx_frame: 0,
            rx_compressed: 0,
            rx_multicast: 0,
            tx_bytes: 1000,
            tx_packets: 10,
            tx_errs: 0,
            tx_drop: 0,
            tx_fifo: 0,
            tx_colls: 0,
            tx_carrier: 0,
            tx_compressed: 0,
        });
        // after has identical packet counts (delta = 0)
        after.dev.insert("eth0".into(), before.dev["eth0"].clone());

        let report = analyze_linux_counter_delta(&before, &after, Some("eth0"), 1.0, true);
        assert!(
            report.verdicts.iter().any(|v| v.verdict == FaultVerdictKind::ZeroDropVerdictWithheld),
            "zero drop verdict must be withheld when no traffic exercised the counter"
        );
    }
}
