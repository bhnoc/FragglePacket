//! Pure-function ZTP state machine port from poll_compact.py.
//! States: OK, NO STREAM, WAITING ON CLOUDVISION, BOOTSTRAP RUNNING, STUCK(n), NO CONFIG.
//! A missing fact withholds that state with a named reason.
//! NO STREAM must never read as healthy.

use std::path::Path;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", content = "details")]
pub enum ZtpState {
    Ok,
    NoStream,
    WaitingOnCloudvision { since: Option<String> },
    BootstrapRunning { since: Option<String> },
    Stuck { fails_10m: u32 },
    NoConfig,
    Withheld { reason: String },
}

impl ZtpState {
    pub fn name(&self) -> String {
        match self {
            ZtpState::Ok => "OK".to_string(),
            ZtpState::NoStream => "NO STREAM".to_string(),
            ZtpState::WaitingOnCloudvision { .. } => "WAITING ON CLOUDVISION".to_string(),
            ZtpState::BootstrapRunning { .. } => "BOOTSTRAP RUNNING".to_string(),
            ZtpState::Stuck { fails_10m } => format!("STUCK({fails_10m})"),
            ZtpState::NoConfig => "NO CONFIG".to_string(),
            ZtpState::Withheld { reason } => format!("WITHHELD: {reason}"),
        }
    }

    /// Pure predicate: is this state considered healthy?
    /// Enforces the requirement that NO STREAM must NEVER read as healthy.
    pub fn is_healthy(&self) -> bool {
        match self {
            ZtpState::Ok => true,
            ZtpState::NoStream => false,
            ZtpState::WaitingOnCloudvision { .. } => false,
            ZtpState::BootstrapRunning { .. } => false,
            ZtpState::Stuck { .. } => false,
            ZtpState::NoConfig => false,
            ZtpState::Withheld { .. } => false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceZtpFacts {
    pub device_id: String,
    pub stub_config_seen: Option<bool>,
    pub config_empty: Option<bool>,
    pub stream_active: Option<bool>,
    #[serde(default)]
    pub last_exec_script_ns: Option<u64>,
    #[serde(default)]
    pub last_exec_script_time: Option<String>,
    #[serde(default)]
    pub last_loop_ns: Option<u64>,
    #[serde(default)]
    pub cloudvision_requested_time: Option<String>,
    #[serde(default)]
    pub fails_10m: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceZtpEvaluation {
    pub device_id: String,
    pub state: ZtpState,
    pub state_label: String,
    pub healthy: bool,
    pub withheld_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ZtpFixtureData {
    pub devices: Vec<DeviceZtpFacts>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InfraZtpReport {
    pub verdict: String, // "Pass", "NoEvidence", or "Degraded"
    pub total_devices: usize,
    pub healthy_devices: usize,
    pub withheld_count: usize,
    pub devices: Vec<DeviceZtpEvaluation>,
    pub summary: String,
}

/// Pure function to evaluate a single device's facts into a ZtpState.
pub fn evaluate_device_ztp(facts: &DeviceZtpFacts) -> (ZtpState, Option<String>) {
    // Check for missing facts: missing fact withholds state with named reason
    if facts.stub_config_seen.is_none() {
        let reason = "missing fact: stub_config_seen".to_string();
        return (ZtpState::Withheld { reason: reason.clone() }, Some(reason));
    }
    if facts.config_empty.is_none() {
        let reason = "missing fact: config_empty".to_string();
        return (ZtpState::Withheld { reason: reason.clone() }, Some(reason));
    }
    if facts.stream_active.is_none() {
        let reason = "missing fact: stream_active".to_string();
        return (ZtpState::Withheld { reason: reason.clone() }, Some(reason));
    }

    let stub = facts.stub_config_seen.unwrap();
    let empty = facts.config_empty.unwrap();
    let stream_active = facts.stream_active.unwrap();

    if stub {
        let is_exec_latest = match (facts.last_exec_script_ns, facts.last_loop_ns) {
            (Some(exec), Some(loop_t)) => exec >= loop_t,
            (Some(_), None) => true,
            _ => false,
        };

        if is_exec_latest {
            if let Some(ref req_t) = facts.cloudvision_requested_time {
                if !req_t.trim().is_empty() {
                    return (
                        ZtpState::WaitingOnCloudvision {
                            since: Some(req_t.clone()),
                        },
                        None,
                    );
                }
            }
            return (
                ZtpState::BootstrapRunning {
                    since: facts.last_exec_script_time.clone(),
                },
                None,
            );
        } else {
            return (ZtpState::Stuck { fails_10m: facts.fails_10m }, None);
        }
    }

    if empty {
        return (ZtpState::NoConfig, None);
    }

    if stream_active {
        (ZtpState::Ok, None)
    } else {
        // NO STREAM must never read as healthy
        (ZtpState::NoStream, None)
    }
}

/// Evaluate all devices in a ZtpFixtureData.
pub fn evaluate_ztp_fixture(fixture: &ZtpFixtureData) -> InfraZtpReport {
    let mut evaluations = Vec::with_capacity(fixture.devices.len());
    let mut healthy_count = 0;
    let mut withheld_count = 0;

    for dev in &fixture.devices {
        let (state, withheld_reason) = evaluate_device_ztp(dev);
        let healthy = state.is_healthy();
        if healthy {
            healthy_count += 1;
        }
        if withheld_reason.is_some() {
            withheld_count += 1;
        }

        evaluations.push(DeviceZtpEvaluation {
            device_id: dev.device_id.clone(),
            state_label: state.name(),
            healthy,
            state,
            withheld_reason,
        });
    }

    let verdict = if fixture.devices.is_empty() {
        "NoEvidence".to_string()
    } else if withheld_count > 0 {
        "NoEvidence".to_string()
    } else if healthy_count == fixture.devices.len() {
        "Pass".to_string()
    } else {
        "Degraded".to_string()
    };

    let summary = format!(
        "Total devices: {}, Healthy (OK): {}, Withheld: {}",
        fixture.devices.len(),
        healthy_count,
        withheld_count
    );

    InfraZtpReport {
        verdict,
        total_devices: fixture.devices.len(),
        healthy_devices: healthy_count,
        withheld_count,
        devices: evaluations,
        summary,
    }
}

/// Load ZtpFixtureData from a file path or bundled fixture.
pub fn load_ztp_fixture(fixture_opt: Option<&str>) -> Result<ZtpFixtureData, String> {
    let content = match fixture_opt {
        Some("default") | None => {
            include_str!("../../harness/fixtures/infra-ops/ztp_fixture.json").to_string()
        }
        Some(path_str) => {
            let p = Path::new(path_str);
            if !p.exists() {
                return Err(format!("fixture file not found: {}", p.display()));
            }
            std::fs::read_to_string(p)
                .map_err(|e| format!("failed to read fixture file {}: {e}", p.display()))?
        }
    };

    serde_json::from_str(&content).map_err(|e| format!("failed to parse ZTP fixture JSON: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ztp_states_and_health() {
        // 1. Healthy / OK
        let facts_ok = DeviceZtpFacts {
            device_id: "sw-1".to_string(),
            stub_config_seen: Some(false),
            config_empty: Some(false),
            stream_active: Some(true),
            last_exec_script_ns: None,
            last_exec_script_time: None,
            last_loop_ns: None,
            cloudvision_requested_time: None,
            fails_10m: 0,
        };
        let (state_ok, reason) = evaluate_device_ztp(&facts_ok);
        assert_eq!(state_ok, ZtpState::Ok);
        assert!(state_ok.is_healthy());
        assert!(reason.is_none());

        // 2. NO STREAM (must never read as healthy)
        let facts_nostream = DeviceZtpFacts {
            device_id: "sw-2".to_string(),
            stub_config_seen: Some(false),
            config_empty: Some(false),
            stream_active: Some(false),
            last_exec_script_ns: None,
            last_exec_script_time: None,
            last_loop_ns: None,
            cloudvision_requested_time: None,
            fails_10m: 0,
        };
        let (state_ns, reason) = evaluate_device_ztp(&facts_nostream);
        assert_eq!(state_ns, ZtpState::NoStream);
        assert!(!state_ns.is_healthy(), "NO STREAM must never read as healthy");
        assert!(reason.is_none());

        // 3. WAITING ON CLOUDVISION
        let facts_wait = DeviceZtpFacts {
            device_id: "sw-3".to_string(),
            stub_config_seen: Some(true),
            config_empty: Some(false),
            stream_active: Some(true),
            last_exec_script_ns: Some(2000),
            last_exec_script_time: Some("2026-12-03T10:10:00Z".to_string()),
            last_loop_ns: Some(1000),
            cloudvision_requested_time: Some("2026-12-03T10:15:00Z".to_string()),
            fails_10m: 0,
        };
        let (state_wait, _) = evaluate_device_ztp(&facts_wait);
        assert!(matches!(state_wait, ZtpState::WaitingOnCloudvision { .. }));
        assert!(!state_wait.is_healthy());

        // 4. BOOTSTRAP RUNNING
        let facts_boot = DeviceZtpFacts {
            device_id: "sw-4".to_string(),
            stub_config_seen: Some(true),
            config_empty: Some(false),
            stream_active: Some(true),
            last_exec_script_ns: Some(2000),
            last_exec_script_time: Some("2026-12-03T10:10:00Z".to_string()),
            last_loop_ns: Some(1000),
            cloudvision_requested_time: None,
            fails_10m: 0,
        };
        let (state_boot, _) = evaluate_device_ztp(&facts_boot);
        assert!(matches!(state_boot, ZtpState::BootstrapRunning { .. }));
        assert!(!state_boot.is_healthy());

        // 5. STUCK(n)
        let facts_stuck = DeviceZtpFacts {
            device_id: "sw-5".to_string(),
            stub_config_seen: Some(true),
            config_empty: Some(false),
            stream_active: Some(true),
            last_exec_script_ns: Some(1000),
            last_exec_script_time: None,
            last_loop_ns: Some(2000),
            cloudvision_requested_time: None,
            fails_10m: 3,
        };
        let (state_stuck, _) = evaluate_device_ztp(&facts_stuck);
        assert_eq!(state_stuck, ZtpState::Stuck { fails_10m: 3 });
        assert_eq!(state_stuck.name(), "STUCK(3)");
        assert!(!state_stuck.is_healthy());

        // 6. NO CONFIG
        let facts_empty = DeviceZtpFacts {
            device_id: "sw-6".to_string(),
            stub_config_seen: Some(false),
            config_empty: Some(true),
            stream_active: Some(true),
            last_exec_script_ns: None,
            last_exec_script_time: None,
            last_loop_ns: None,
            cloudvision_requested_time: None,
            fails_10m: 0,
        };
        let (state_empty, _) = evaluate_device_ztp(&facts_empty);
        assert_eq!(state_empty, ZtpState::NoConfig);
        assert!(!state_empty.is_healthy());

        // 7. Missing fact withholds with named reason
        let facts_missing = DeviceZtpFacts {
            device_id: "sw-7".to_string(),
            stub_config_seen: None,
            config_empty: Some(false),
            stream_active: Some(true),
            last_exec_script_ns: None,
            last_exec_script_time: None,
            last_loop_ns: None,
            cloudvision_requested_time: None,
            fails_10m: 0,
        };
        let (state_missing, reason) = evaluate_device_ztp(&facts_missing);
        assert!(matches!(state_missing, ZtpState::Withheld { .. }));
        assert_eq!(reason, Some("missing fact: stub_config_seen".to_string()));
        assert!(!state_missing.is_healthy());
    }
}
