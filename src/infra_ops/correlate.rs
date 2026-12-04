//! Event correlation over a test window (--start/--end UTC RFC3339).
//! Identifies infra events inside the window and which test claims they could confound.
//! Wording rule: 'coincides with' only, never 'caused', unless a log line names a
//! mechanism (commit-timer rollback end).
//! Evidence older than the window or with unknown UTC offset is withheld.
//! Two sources that disagree on the same event time (>2s) produce a finding, not a winner.

use std::path::Path;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CorrelatedEvent {
    pub timestamp_utc: String,
    pub source: String,
    pub device: String,
    pub raw_text: String,
    pub wording: String,
    pub potential_confounds: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WithheldEvidenceItem {
    pub raw_item: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DisagreementFinding {
    pub switch_source: String,
    pub switch_time_utc: String,
    pub firewall_source: String,
    pub firewall_time_utc: String,
    pub delta_seconds: f64,
    pub finding: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InfraCorrelateReport {
    pub verdict: String, // "Pass", "NoEvidence", or "Confounded"
    pub window_start_utc: String,
    pub window_end_utc: String,
    pub events_in_window: Vec<CorrelatedEvent>,
    pub withheld_evidence: Vec<WithheldEvidenceItem>,
    pub disagreement_findings: Vec<DisagreementFinding>,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FirewallRowFixture {
    pub time: String,
    pub host: String,
    pub event: String,
    pub desc: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CombinedCorrelationFixture {
    pub start: String,
    pub end: String,
    #[serde(default)]
    pub switch_logs: Vec<String>,
    #[serde(default)]
    pub firewall_rows: Vec<FirewallRowFixture>,
}

/// Helper to parse a timestamp string ensuring it has an explicit UTC timezone offset.
pub fn parse_utc_timestamp(s: &str) -> Result<DateTime<Utc>, &'static str> {
    let s = s.trim();
    if s.is_empty() {
        return Err("empty timestamp");
    }
    // Must parse as RFC3339 with timezone
    match DateTime::parse_from_rfc3339(s) {
        Ok(dt) => Ok(dt.with_timezone(&Utc)),
        Err(_) => Err("unknown UTC offset"),
    }
}

/// Correlate switch and firewall evidence against the test window.
pub fn run_correlation(
    start_utc: DateTime<Utc>,
    end_utc: DateTime<Utc>,
    switch_lines: &[String],
    firewall_rows: &[FirewallRowFixture],
) -> InfraCorrelateReport {
    let mut in_window_events = Vec::new();
    let mut withheld = Vec::new();
    let mut switch_events_for_diff = Vec::new();
    let mut fw_events_for_diff = Vec::new();

    // 1. Process switch lines
    for line in switch_lines {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        // Try extracting timestamp from leading token
        let tokens: Vec<&str> = trimmed.split_whitespace().collect();
        if tokens.is_empty() {
            withheld.push(WithheldEvidenceItem {
                raw_item: trimmed.to_string(),
                reason: "withheld: malformed switch log entry".to_string(),
            });
            continue;
        }

        let parsed_ts = parse_utc_timestamp(tokens[0]);
        let ts = match parsed_ts {
            Ok(t) => t,
            Err(reason) => {
                withheld.push(WithheldEvidenceItem {
                    raw_item: trimmed.to_string(),
                    reason: format!("withheld: {reason} for timestamp '{}'", tokens[0]),
                });
                continue;
            }
        };

        if ts < start_utc {
            withheld.push(WithheldEvidenceItem {
                raw_item: trimmed.to_string(),
                reason: format!(
                    "withheld: evidence at {} is older than test window start {}",
                    ts.to_rfc3339(),
                    start_utc.to_rfc3339()
                ),
            });
            continue;
        }

        if ts > end_utc {
            withheld.push(WithheldEvidenceItem {
                raw_item: trimmed.to_string(),
                reason: format!(
                    "withheld: evidence at {} is after test window end {}",
                    ts.to_rfc3339(),
                    end_utc.to_rfc3339()
                ),
            });
            continue;
        }

        // Inside window
        let device = if tokens.len() > 1 {
            tokens[1].to_string()
        } else {
            "unknown".to_string()
        };

        // Wording rule: 'coincides with' only, never 'caused', unless a log line names a mechanism
        let has_mechanism = trimmed.contains("commit-timer rollback")
            || trimmed.contains("CONFIG_SESSION_COMMIT_TIMER_TIMEDOUT");

        let wording = if has_mechanism {
            format!("mechanism: commit-timer rollback end caused disruption on {device}")
        } else {
            format!("event coincides with test window on {device}")
        };

        // Determine potential confounds
        let mut confounds = Vec::new();
        if trimmed.contains("LINEPROTO") || trimmed.contains("SPANTREE") || trimmed.contains("MLAG") {
            confounds.push("packet_loss".to_string());
            confounds.push("latency_jitter".to_string());
            confounds.push("path_mtu".to_string());
        }
        if trimmed.contains("PWRMGMT") || trimmed.contains("Reload") {
            confounds.push("uptime_continuity".to_string());
            confounds.push("packet_loss".to_string());
        }
        if trimmed.contains("CONNECTIVITYMON") || trimmed.contains("DHCP") {
            confounds.push("wan_reachability".to_string());
            confounds.push("dns_resolution".to_string());
        }
        if trimmed.contains("CONFIG_") || has_mechanism {
            confounds.push("policy_drift".to_string());
            confounds.push("routing_stability".to_string());
            confounds.push("throughput".to_string());
        }
        if confounds.is_empty() {
            confounds.push("general_network_stability".to_string());
        }

        switch_events_for_diff.push((ts, device.clone(), trimmed.to_string()));

        in_window_events.push(CorrelatedEvent {
            timestamp_utc: ts.to_rfc3339(),
            source: "switch".to_string(),
            device,
            raw_text: trimmed.to_string(),
            wording,
            potential_confounds: confounds,
        });
    }

    // 2. Process firewall rows
    for row in firewall_rows {
        let parsed_ts = parse_utc_timestamp(&row.time);
        let ts = match parsed_ts {
            Ok(t) => t,
            Err(reason) => {
                withheld.push(WithheldEvidenceItem {
                    raw_item: format!("{}: {}", row.host, row.desc),
                    reason: format!("withheld: {reason} for timestamp '{}'", row.time),
                });
                continue;
            }
        };

        if ts < start_utc {
            withheld.push(WithheldEvidenceItem {
                raw_item: format!("{}: {}", row.host, row.desc),
                reason: format!(
                    "withheld: evidence at {} is older than test window start {}",
                    ts.to_rfc3339(),
                    start_utc.to_rfc3339()
                ),
            });
            continue;
        }

        if ts > end_utc {
            withheld.push(WithheldEvidenceItem {
                raw_item: format!("{}: {}", row.host, row.desc),
                reason: format!(
                    "withheld: evidence at {} is after test window end {}",
                    ts.to_rfc3339(),
                    end_utc.to_rfc3339()
                ),
            });
            continue;
        }

        // Inside window: firewall rows use 'coincides with' (no mechanism named)
        let wording = format!("firewall event coincides with test window on {}", row.host);
        let mut confounds = Vec::new();
        if row.event.contains("ha") || row.event.contains("state-change") {
            confounds.push("session_persistence".to_string());
            confounds.push("firewall_failover".to_string());
            confounds.push("egress_traffic".to_string());
        } else {
            confounds.push("security_inspection".to_string());
        }

        fw_events_for_diff.push((ts, row.host.clone(), format!("{}: {}", row.event, row.desc)));

        in_window_events.push(CorrelatedEvent {
            timestamp_utc: ts.to_rfc3339(),
            source: "firewall".to_string(),
            device: row.host.clone(),
            raw_text: format!("{}: {}", row.event, row.desc),
            wording,
            potential_confounds: confounds,
        });
    }

    // 3. Check for time disagreement between switch and firewall (>2s)
    let mut disagreements = Vec::new();
    for (sw_ts, sw_dev, sw_raw) in &switch_events_for_diff {
        for (fw_ts, fw_dev, fw_raw) in &fw_events_for_diff {
            let diff_s = (*sw_ts - *fw_ts).num_milliseconds().abs() as f64 / 1000.0;
            if diff_s > 2.0 && diff_s < 60.0 {
                // Relevant correlated event window with >2s delta
                disagreements.push(DisagreementFinding {
                    switch_source: format!("{sw_dev} ({sw_raw})"),
                    switch_time_utc: sw_ts.to_rfc3339(),
                    firewall_source: format!("{fw_dev} ({fw_raw})"),
                    firewall_time_utc: fw_ts.to_rfc3339(),
                    delta_seconds: diff_s,
                    finding: format!(
                        "Source disagreement: switch event at {} and firewall event at {} differ by {:.1}s (>2.0s); neither source declared winner",
                        sw_ts.to_rfc3339(),
                        fw_ts.to_rfc3339(),
                        diff_s
                    ),
                });
            }
        }
    }

    let verdict = if in_window_events.is_empty() && withheld.is_empty() {
        "NoEvidence".to_string()
    } else if !in_window_events.is_empty() {
        "Confounded".to_string()
    } else {
        "Pass".to_string()
    };

    let summary = format!(
        "Window [{} .. {}]: {} infra event(s) inside window, {} withheld, {} source disagreement(s)",
        start_utc.to_rfc3339(),
        end_utc.to_rfc3339(),
        in_window_events.len(),
        withheld.len(),
        disagreements.len()
    );

    InfraCorrelateReport {
        verdict,
        window_start_utc: start_utc.to_rfc3339(),
        window_end_utc: end_utc.to_rfc3339(),
        events_in_window: in_window_events,
        withheld_evidence: withheld,
        disagreement_findings: disagreements,
        summary,
    }
}

/// Load correlation inputs from combined fixture or individual files.
pub fn load_correlation_fixture(fixture_path: Option<&str>) -> Result<CombinedCorrelationFixture, String> {
    let content = match fixture_path {
        Some("default") | None => {
            include_str!("../../harness/fixtures/infra-ops/correlation_fixture.json").to_string()
        }
        Some(p_str) => {
            let p = Path::new(p_str);
            if !p.exists() {
                return Err(format!("fixture file not found: {}", p.display()));
            }
            std::fs::read_to_string(p)
                .map_err(|e| format!("failed to read fixture {}: {e}", p.display()))?
        }
    };

    serde_json::from_str(&content).map_err(|e| format!("failed to parse correlation fixture JSON: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_correlation_wording_and_withholding() {
        let start = parse_utc_timestamp("2026-12-03T10:10:00Z").unwrap();
        let end = parse_utc_timestamp("2026-12-03T10:20:00Z").unwrap();

        let switch_lines = vec![
            // Mechanism: commit timer rollback
            "2026-12-03T10:13:00Z sw-spine-01 %CONFIG_SESSION_COMMIT_TIMER_TIMEDOUT: commit-timer rollback end".to_string(),
            // Non-mechanism: link down (must NOT say caused)
            "2026-12-03T10:14:00Z sw-spine-01 %LINEPROTO-5-UPDOWN: Line protocol on Interface Ethernet1, changed state to down".to_string(),
            // Older than window -> withheld
            "2026-12-03T10:05:00Z sw-spine-01 %LINEPROTO-5-UPDOWN: Line protocol on Interface Ethernet2, changed state to down".to_string(),
            // Unknown UTC offset -> withheld
            "10:15:00 sw-spine-01 %LINEPROTO-5-UPDOWN: Line protocol on Interface Ethernet3, changed state to down".to_string(),
        ];

        let firewall_rows = vec![
            FirewallRowFixture {
                time: "2026-12-03T10:14:05Z".to_string(), // 5s after 10:14:00Z (>2s disagreement)
                host: "palo-fw-01".to_string(),
                event: "ha2-link-change".to_string(),
                desc: "link-change Port HA2".to_string(),
            },
        ];

        let report = run_correlation(start, end, &switch_lines, &firewall_rows);

        // Check mechanism wording
        let mech_ev = report.events_in_window.iter().find(|e| e.raw_text.contains("commit-timer")).unwrap();
        assert!(mech_ev.wording.contains("caused"));

        // Check non-mechanism wording: must NOT contain caused
        let link_ev = report.events_in_window.iter().find(|e| e.raw_text.contains("Ethernet1")).unwrap();
        assert!(link_ev.wording.contains("coincides with"));
        assert!(!link_ev.wording.contains("caused"));

        // Check withholding: older than window and unknown UTC offset
        assert_eq!(report.withheld_evidence.len(), 2);
        assert!(report.withheld_evidence.iter().any(|w| w.reason.contains("older than test window")));
        assert!(report.withheld_evidence.iter().any(|w| w.reason.contains("unknown UTC offset")));

        // Check disagreement finding: >2s difference, neither declared winner
        assert_eq!(report.disagreement_findings.len(), 1);
        assert!(report.disagreement_findings[0].finding.contains(">2.0s"));
        assert!(report.disagreement_findings[0].finding.contains("neither source declared winner"));
    }
}
