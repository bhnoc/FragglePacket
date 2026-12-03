//! Idle TCP session lifetime measurement against an operator-named reflector.
//!
//! Research context (r6 / Grimlin 6):
//! POS payment terminals, turnstiles, and badge readers maintain quiet, long-lived
//! TCP connections. Stateful firewalls or NAT gateways silently purge state table
//! entries after an aggressive idle timeout. Throughput and ping tests never sit idle
//! and miss this defect.
//!
//! Acceptance criteria:
//! - Opens a few TCP sessions to an operator-named reflector
//! - Holds them idle on a time ladder
//! - Writes one byte, records the longest idle that still gets an ACK/echo
//! - Requires explicit --authorize-idle and --target
//! - Refuses by default with valid JSON (verdict NoEvidence)
//! - Loopback mock for offline deterministic testing

use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Sender};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

pub use crate::network_tests::nat_capacity::require_authorization_for;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IdleLadderStep {
    pub idle_secs: u64,
    pub sessions_attempted: u32,
    pub sessions_survived: u32,
    pub sessions_dropped: u32,
    pub success: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_detail: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IdleTcpReport {
    pub status: String,
    pub verdict: String,
    pub target: String,
    pub authorized: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authorization_statement: Option<String>,
    pub longest_idle_survived_secs: Option<u64>,
    pub ladder_secs: Vec<u64>,
    pub sessions_per_step: u32,
    pub steps: Vec<IdleLadderStep>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

pub fn refusal_report(reason: &str) -> IdleTcpReport {
    IdleTcpReport {
        status: "refusal".to_string(),
        verdict: "NoEvidence".to_string(),
        target: String::new(),
        authorized: false,
        authorization_statement: None,
        longest_idle_survived_secs: None,
        ladder_secs: Vec::new(),
        sessions_per_step: 0,
        steps: Vec::new(),
        reason: Some(reason.to_string()),
    }
}

pub fn run_idle_ladder(
    target: &str,
    ladder_secs: &[u64],
    sessions_per_step: u32,
    timeout: Duration,
    auth_statement: Option<&str>,
) -> IdleTcpReport {
    let auth = match require_authorization_for(auth_statement, "hold TCP sessions idle on a time ladder") {
        Ok(s) => s,
        Err(err) => return refusal_report(&err),
    };

    if target.trim().is_empty() {
        return refusal_report("missing required --target");
    }

    // Resolve target
    let addrs: Vec<SocketAddr> = match target.to_socket_addrs() {
        Ok(iter) => iter.collect(),
        Err(e) => {
            return IdleTcpReport {
                status: "completed".to_string(),
                verdict: "NoEvidence".to_string(),
                target: target.to_string(),
                authorized: true,
                authorization_statement: Some(auth),
                longest_idle_survived_secs: None,
                ladder_secs: ladder_secs.to_vec(),
                sessions_per_step,
                steps: Vec::new(),
                reason: Some(format!("failed to resolve target {target}: {e}")),
            };
        }
    };

    let target_addr = match addrs.into_iter().next() {
        Some(a) => a,
        None => {
            return IdleTcpReport {
                status: "completed".to_string(),
                verdict: "NoEvidence".to_string(),
                target: target.to_string(),
                authorized: true,
                authorization_statement: Some(auth),
                longest_idle_survived_secs: None,
                ladder_secs: ladder_secs.to_vec(),
                sessions_per_step,
                steps: Vec::new(),
                reason: Some(format!("no socket address resolved for target {target}")),
            };
        }
    };

    let mut steps = Vec::new();
    let mut longest_survived: Option<u64> = None;
    let mut any_connected = false;

    for &idle_secs in ladder_secs {
        let mut streams = Vec::new();
        let mut connect_err = None;

        for _ in 0..sessions_per_step {
            match TcpStream::connect_timeout(&target_addr, timeout) {
                Ok(s) => {
                    s.set_read_timeout(Some(timeout)).ok();
                    s.set_write_timeout(Some(timeout)).ok();
                    streams.push(s);
                    any_connected = true;
                }
                Err(e) => {
                    connect_err = Some(e.to_string());
                }
            }
        }

        if streams.is_empty() {
            steps.push(IdleLadderStep {
                idle_secs,
                sessions_attempted: sessions_per_step,
                sessions_survived: 0,
                sessions_dropped: sessions_per_step,
                success: false,
                error_detail: connect_err.or_else(|| Some("failed to open sessions".to_string())),
            });
            continue;
        }

        // Hold idle
        if idle_secs > 0 {
            thread::sleep(Duration::from_secs(idle_secs));
        }

        // Write one byte and read response/echo
        let mut survived = 0;
        let mut drop_detail = None;

        for mut stream in streams {
            // Write 1 byte
            let probe_byte = [0x54]; // 'T'
            if let Err(e) = stream.write_all(&probe_byte) {
                drop_detail = Some(format!("write failed after idle: {e}"));
                continue;
            }
            if let Err(e) = stream.flush() {
                drop_detail = Some(format!("flush failed after idle: {e}"));
                continue;
            }

            // Read echo byte
            let mut reply = [0u8; 1];
            match stream.read_exact(&mut reply) {
                Ok(_) => {
                    if reply[0] == probe_byte[0] {
                        survived += 1;
                    } else {
                        drop_detail = Some(format!(
                            "echo byte mismatch: sent 0x{:02x}, got 0x{:02x}",
                            probe_byte[0], reply[0]
                        ));
                    }
                }
                Err(e) => {
                    drop_detail = Some(format!("read failed after idle: {e}"));
                }
            }
        }

        let step_success = survived == sessions_per_step;
        if step_success {
            longest_survived = Some(idle_secs);
        }

        steps.push(IdleLadderStep {
            idle_secs,
            sessions_attempted: sessions_per_step,
            sessions_survived: survived,
            sessions_dropped: sessions_per_step.saturating_sub(survived),
            success: step_success,
            error_detail: if step_success { None } else { drop_detail },
        });
    }

    let verdict = if !any_connected {
        "NoEvidence".to_string()
    } else if steps.iter().all(|s| s.success) {
        "Pass".to_string()
    } else if steps.iter().any(|s| s.sessions_dropped > 0) {
        "IdleSessionDropped".to_string()
    } else {
        "NoEvidence".to_string()
    };

    let reason = match verdict.as_str() {
        "Pass" => Some(format!(
            "all sessions survived idle ladder up to {}s",
            longest_survived.unwrap_or(0)
        )),
        "IdleSessionDropped" => Some(format!(
            "sessions dropped on ladder; longest idle survived: {}s",
            longest_survived.map(|s| s.to_string()).unwrap_or_else(|| "0".to_string())
        )),
        "NoEvidence" => Some("target reflector unreachable or refused connections".to_string()),
        _ => None,
    };

    IdleTcpReport {
        status: "completed".to_string(),
        verdict,
        target: target.to_string(),
        authorized: true,
        authorization_statement: Some(auth),
        longest_idle_survived_secs: longest_survived,
        ladder_secs: ladder_secs.to_vec(),
        sessions_per_step,
        steps,
        reason,
    }
}

/// Loopback mock TCP reflector for tests and offline validation.
pub struct MockReflector {
    pub addr: SocketAddr,
    shutdown: Sender<()>,
}

impl MockReflector {
    pub fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let (tx, rx) = channel::<()>();
        let running = Arc::new(AtomicBool::new(true));
        let running_clone = running.clone();

        listener.set_nonblocking(true).ok();

        thread::spawn(move || {
            let mut clients: Vec<TcpStream> = Vec::new();
            while running_clone.load(Ordering::SeqCst) {
                if rx.try_recv().is_ok() {
                    break;
                }
                match listener.accept() {
                    Ok((stream, _)) => {
                        stream.set_nonblocking(true).ok();
                        clients.push(stream);
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }

                // Echo data on active streams
                let mut active = Vec::new();
                for mut stream in clients {
                    let mut buf = [0u8; 128];
                    match stream.read(&mut buf) {
                        Ok(0) => {} // EOF
                        Ok(n) => {
                            let _ = stream.write_all(&buf[..n]);
                            let _ = stream.flush();
                            active.push(stream);
                        }
                        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            active.push(stream);
                        }
                        Err(_) => {}
                    }
                }
                clients = active;
            }
        });

        MockReflector { addr, shutdown: tx }
    }
}

impl Drop for MockReflector {
    fn drop(&mut self) {
        let _ = self.shutdown.send(());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refusal_when_unauthorized() {
        let report = run_idle_ladder("127.0.0.1:80", &[1, 2], 2, Duration::from_secs(1), None);
        assert_eq!(report.status, "refusal");
        assert_eq!(report.verdict, "NoEvidence");
        assert!(report.reason.unwrap().contains("requires --authorized"));
    }

    #[test]
    fn refusal_when_empty_authorization() {
        let report = run_idle_ladder("127.0.0.1:80", &[1, 2], 2, Duration::from_secs(1), Some("   "));
        assert_eq!(report.status, "refusal");
        assert_eq!(report.verdict, "NoEvidence");
    }

    #[test]
    fn refusal_when_empty_target() {
        let report = run_idle_ladder("", &[1, 2], 2, Duration::from_secs(1), Some("approved test"));
        assert_eq!(report.status, "refusal");
        assert_eq!(report.verdict, "NoEvidence");
        assert!(report.reason.unwrap().contains("missing required --target"));
    }

    #[test]
    fn mock_loopback_reflector_ladder_pass() {
        let mock = MockReflector::start();
        let target = mock.addr.to_string();
        let report = run_idle_ladder(
            &target,
            &[0, 1],
            2,
            Duration::from_secs(2),
            Some("approved unit test"),
        );
        assert_eq!(report.status, "completed");
        assert_eq!(report.verdict, "Pass");
        assert_eq!(report.longest_idle_survived_secs, Some(1));
        assert_eq!(report.steps.len(), 2);
        assert!(report.steps[0].success);
        assert!(report.steps[1].success);
    }

    #[test]
    fn unreachable_target_gives_no_evidence() {
        // Connect to an unused port on loopback where nothing is listening
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener); // Close listener immediately

        let target = format!("127.0.0.1:{port}");
        let report = run_idle_ladder(
            &target,
            &[0],
            1,
            Duration::from_millis(200),
            Some("approved unit test"),
        );
        assert_eq!(report.status, "completed");
        assert_eq!(report.verdict, "NoEvidence");
        assert_eq!(report.longest_idle_survived_secs, None);
    }
}
