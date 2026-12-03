//! Ingest-only BGP edge routing and RPKI ROA validation (`bgp-edge`).
//!
//! Research context (r8 / Candidate 11 & 12 / Grimlin 6):
//! Venue networks use multi-WAN uplinks and public prefixes. Misconfigurations,
//! upstream route leaks, or RPKI invalid announcements cause tier-1 transit providers
//! to drop venue traffic.
//!
//! Acceptance criteria:
//! - Ingests operator-supplied RIPE RIS / RouteViews / MRT-derived route JSON
//! - Ingests RPKI ROA JSON export
//! - Validates origin AS and prefix length against covering ROAs per RFC 6483
//! - Reports origin AS mismatch, ROA invalid / not-found, and stale data withheld
//! - NO live API client in this unit (pure deterministic ingest)
//! - Documents JSON input schema in docs/BGP_EDGE_SCHEMA.md

use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::str::FromStr;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpPrefix {
    pub network: IpAddr,
    pub length: u8,
}

impl IpPrefix {
    pub fn new(network: IpAddr, length: u8) -> Self {
        Self { network, length }
    }

    pub fn covers(&self, other: &IpPrefix) -> bool {
        match (self.network, other.network) {
            (IpAddr::V4(a), IpAddr::V4(b)) => {
                if self.length > other.length {
                    return false;
                }
                let mask = if self.length == 0 {
                    0u32
                } else {
                    !((1u32 << (32 - self.length)) - 1)
                };
                let a_val = u32::from_be_bytes(a.octets()) & mask;
                let b_val = u32::from_be_bytes(b.octets()) & mask;
                a_val == b_val
            }
            (IpAddr::V6(a), IpAddr::V6(b)) => {
                if self.length > other.length {
                    return false;
                }
                let mask = if self.length == 0 {
                    0u128
                } else {
                    !((1u128 << (128 - self.length)) - 1)
                };
                let a_val = u128::from_be_bytes(a.octets()) & mask;
                let b_val = u128::from_be_bytes(b.octets()) & mask;
                a_val == b_val
            }
            _ => false,
        }
    }
}

impl FromStr for IpPrefix {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let parts: Vec<&str> = s.split('/').collect();
        if parts.len() != 2 {
            return Err(format!("invalid prefix format, expected ip/len: {s}"));
        }
        let addr = parts[0]
            .trim()
            .parse::<IpAddr>()
            .map_err(|e| format!("invalid IP in prefix: {e}"))?;
        let len = parts[1]
            .trim()
            .parse::<u8>()
            .map_err(|e| format!("invalid prefix length: {e}"))?;
        let max_len = if addr.is_ipv4() { 32 } else { 128 };
        if len > max_len {
            return Err(format!("prefix length {len} exceeds max {max_len}"));
        }
        Ok(IpPrefix::new(addr, len))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteEntry {
    pub prefix: String,
    pub origin_as: u32,
    pub observed_at: u64, // Unix timestamp in seconds
    #[serde(default)]
    pub as_path: Vec<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoutesFeed {
    #[serde(default)]
    pub observed_at: Option<u64>,
    #[serde(default)]
    pub collector: Option<String>,
    pub routes: Vec<RouteEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoaEntry {
    pub prefix: String,
    pub max_length: u8,
    pub asn: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoasExport {
    #[serde(default)]
    pub exported_at: Option<u64>,
    pub roas: Vec<RoaEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RoaValidity {
    Valid,
    Invalid { reason: String },
    NotFound,
    Withheld { reason: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteValidationResult {
    pub prefix: String,
    pub origin_as: u32,
    pub observed_at: u64,
    pub age_secs: u64,
    pub validity: RoaValidity,
    pub covering_roas: Vec<RoaEntry>,
    pub origin_mismatch: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BgpEdgeReport {
    pub status: String,
    pub verdict: String, // "Pass", "RoaInvalid", "OriginMismatch", "StaleDataWithheld", "NoEvidence"
    pub total_routes: usize,
    pub total_roas: usize,
    pub valid_count: usize,
    pub invalid_count: usize,
    pub not_found_count: usize,
    pub withheld_count: usize,
    pub results: Vec<RouteValidationResult>,
    pub findings: Vec<String>,
}

pub fn validate_bgp_edge(
    routes_feed: &RoutesFeed,
    roas_export: &RoasExport,
    as_of: u64,
    max_age_secs: u64,
    expected_origin_as: Option<u32>,
) -> BgpEdgeReport {
    let mut results = Vec::new();
    let mut valid_count = 0;
    let mut invalid_count = 0;
    let mut not_found_count = 0;
    let mut withheld_count = 0;
    let mut findings = Vec::new();

    // Parse all ROAs
    let mut parsed_roas: Vec<(IpPrefix, &RoaEntry)> = Vec::new();
    for r in &roas_export.roas {
        if let Ok(p) = IpPrefix::from_str(&r.prefix) {
            parsed_roas.push((p, r));
        }
    }

    for route in &routes_feed.routes {
        let route_prefix = match IpPrefix::from_str(&route.prefix) {
            Ok(p) => p,
            Err(e) => {
                findings.push(format!("Malformed route prefix {}: {}", route.prefix, e));
                continue;
            }
        };

        let age_secs = as_of.saturating_sub(route.observed_at);
        let is_stale = age_secs > max_age_secs;

        // Origin AS check against expected operator ASN
        let mut origin_mismatch = false;
        if let Some(exp_asn) = expected_origin_as {
            if route.origin_as != exp_asn {
                origin_mismatch = true;
                findings.push(format!(
                    "Origin AS mismatch for {}: expected AS{}, observed AS{}",
                    route.prefix, exp_asn, route.origin_as
                ));
            }
        }

        if is_stale {
            withheld_count += 1;
            findings.push(format!(
                "StaleDataWithheld: route {} age ({}s) exceeds max allowed age ({}s)",
                route.prefix, age_secs, max_age_secs
            ));
            results.push(RouteValidationResult {
                prefix: route.prefix.clone(),
                origin_as: route.origin_as,
                observed_at: route.observed_at,
                age_secs,
                validity: RoaValidity::Withheld {
                    reason: format!("observation age {}s exceeds threshold {}s", age_secs, max_age_secs),
                },
                covering_roas: Vec::new(),
                origin_mismatch,
            });
            continue;
        }

        // Find covering ROAs
        let mut covering = Vec::new();
        for (roa_prefix, roa_entry) in &parsed_roas {
            if roa_prefix.covers(&route_prefix) {
                covering.push((*roa_entry).clone());
            }
        }

        let validity = if covering.is_empty() {
            not_found_count += 1;
            findings.push(format!("ROA NotFound for prefix {}", route.prefix));
            RoaValidity::NotFound
        } else {
            // Check if any covering ROA validates this route
            let mut matched_asn = false;
            let mut valid_roa = false;
            for roa in &covering {
                if roa.asn == route.origin_as {
                    matched_asn = true;
                    if route_prefix.length <= roa.max_length {
                        valid_roa = true;
                        break;
                    }
                }
            }

            if valid_roa {
                valid_count += 1;
                RoaValidity::Valid
            } else if matched_asn {
                invalid_count += 1;
                let reason = format!(
                    "MaxLengthExceeded: route prefix length /{} exceeds allowed max_length",
                    route_prefix.length
                );
                findings.push(format!("ROA Invalid for {}: {}", route.prefix, reason));
                RoaValidity::Invalid { reason }
            } else {
                invalid_count += 1;
                let reason = format!(
                    "OriginAsMismatch: route origin AS{} not authorized by covering ROAs",
                    route.origin_as
                );
                findings.push(format!("ROA Invalid for {}: {}", route.prefix, reason));
                RoaValidity::Invalid { reason }
            }
        };

        results.push(RouteValidationResult {
            prefix: route.prefix.clone(),
            origin_as: route.origin_as,
            observed_at: route.observed_at,
            age_secs,
            validity,
            covering_roas: covering,
            origin_mismatch,
        });
    }

    let verdict = if results.is_empty() {
        "NoEvidence".to_string()
    } else if invalid_count > 0 {
        "RoaInvalid".to_string()
    } else if results.iter().any(|r| r.origin_mismatch) {
        "OriginMismatch".to_string()
    } else if withheld_count > 0 && valid_count == 0 {
        "StaleDataWithheld".to_string()
    } else if not_found_count > 0 {
        "PassWithWarnings".to_string()
    } else {
        "Pass".to_string()
    };

    BgpEdgeReport {
        status: "completed".to_string(),
        verdict,
        total_routes: routes_feed.routes.len(),
        total_roas: roas_export.roas.len(),
        valid_count,
        invalid_count,
        not_found_count,
        withheld_count,
        results,
        findings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefix_covers_ipv4() {
        let parent = IpPrefix::from_str("198.51.100.0/24").unwrap();
        let child = IpPrefix::from_str("198.51.100.0/25").unwrap();
        let other = IpPrefix::from_str("198.51.101.0/24").unwrap();

        assert!(parent.covers(&parent));
        assert!(parent.covers(&child));
        assert!(!child.covers(&parent));
        assert!(!parent.covers(&other));
    }

    #[test]
    fn valid_roa_match() {
        let feed = RoutesFeed {
            observed_at: Some(1000),
            collector: Some("rrc00".into()),
            routes: vec![RouteEntry {
                prefix: "198.51.100.0/24".into(),
                origin_as: 65001,
                observed_at: 1000,
                as_path: vec![65001],
            }],
        };
        let roas = RoasExport {
            exported_at: Some(1000),
            roas: vec![RoaEntry {
                prefix: "198.51.100.0/24".into(),
                max_length: 24,
                asn: 65001,
            }],
        };

        let report = validate_bgp_edge(&feed, &roas, 1050, 3600, None);
        assert_eq!(report.verdict, "Pass");
        assert_eq!(report.valid_count, 1);
        assert_eq!(report.invalid_count, 0);
    }

    #[test]
    fn invalid_origin_as_mismatch() {
        let feed = RoutesFeed {
            observed_at: Some(1000),
            collector: Some("rrc00".into()),
            routes: vec![RouteEntry {
                prefix: "198.51.100.0/24".into(),
                origin_as: 65002, // Wrong ASN!
                observed_at: 1000,
                as_path: vec![65002],
            }],
        };
        let roas = RoasExport {
            exported_at: Some(1000),
            roas: vec![RoaEntry {
                prefix: "198.51.100.0/24".into(),
                max_length: 24,
                asn: 65001,
            }],
        };

        let report = validate_bgp_edge(&feed, &roas, 1050, 3600, None);
        assert_eq!(report.verdict, "RoaInvalid");
        assert_eq!(report.invalid_count, 1);
        assert!(matches!(report.results[0].validity, RoaValidity::Invalid { .. }));
    }

    #[test]
    fn stale_data_withheld() {
        let feed = RoutesFeed {
            observed_at: Some(1000),
            collector: Some("rrc00".into()),
            routes: vec![RouteEntry {
                prefix: "198.51.100.0/24".into(),
                origin_as: 65001,
                observed_at: 1000,
                as_path: vec![65001],
            }],
        };
        let roas = RoasExport {
            exported_at: Some(1000),
            roas: vec![RoaEntry {
                prefix: "198.51.100.0/24".into(),
                max_length: 24,
                asn: 65001,
            }],
        };

        // as_of = 5000, age = 4000s, max_age_secs = 3600s
        let report = validate_bgp_edge(&feed, &roas, 5000, 3600, None);
        assert_eq!(report.verdict, "StaleDataWithheld");
        assert_eq!(report.withheld_count, 1);
        assert!(matches!(report.results[0].validity, RoaValidity::Withheld { .. }));
    }
}
