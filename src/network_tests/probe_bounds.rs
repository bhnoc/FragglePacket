//! Shared bounds for the tls-audit, dns-audit, quic-audit, and nts-check probes.
//!
//! One owner for the timeout and attempt caps. Callers record both the
//! requested value and the applied value. A zero is a refusal, not a silent
//! default.

use serde::{Deserialize, Serialize};

pub const MAX_TIMEOUT_MS: u64 = 30_000;
pub const MAX_ATTEMPTS: u32 = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Verdict {
    Pass,
    Finding,
    NoEvidence,
    Withheld,
    Unavailable,
    Refusal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppliedBounds {
    pub requested_timeout_ms: u64,
    pub applied_timeout_ms: u64,
    pub requested_max_attempts: u32,
    pub applied_max_attempts: u32,
}

pub fn apply_bounds(timeout_ms: u64, max_attempts: u32) -> Result<AppliedBounds, String> {
    if timeout_ms == 0 {
        return Err("timeout-ms must be at least 1".to_string());
    }
    if max_attempts == 0 {
        return Err("max-attempts must be at least 1".to_string());
    }
    Ok(AppliedBounds {
        requested_timeout_ms: timeout_ms,
        applied_timeout_ms: timeout_ms.min(MAX_TIMEOUT_MS),
        requested_max_attempts: max_attempts,
        applied_max_attempts: max_attempts.min(MAX_ATTEMPTS),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_timeout_is_a_refusal() {
        let err = apply_bounds(0, 1).unwrap_err();
        assert!(err.contains("timeout-ms"));
    }

    #[test]
    fn zero_attempts_is_a_refusal() {
        let err = apply_bounds(100, 0).unwrap_err();
        assert!(err.contains("max-attempts"));
    }

    #[test]
    fn huge_values_are_capped() {
        let b = apply_bounds(999_999, 90).unwrap();
        assert_eq!(b.applied_timeout_ms, MAX_TIMEOUT_MS);
        assert_eq!(b.applied_max_attempts, MAX_ATTEMPTS);
        assert_eq!(b.requested_timeout_ms, 999_999);
        assert_eq!(b.requested_max_attempts, 90);
    }
}
