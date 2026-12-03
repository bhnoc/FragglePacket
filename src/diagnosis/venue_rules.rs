//! Venue-specific diagnosis rules consuming field evidence from venue diagnostics.
//!
//! Each rule enforces strict withholding: when any required evidence field is
//! absent, it yields `RuleStatus::Withheld` and explicitly lists the missing fields.
//! A rule yields `RuleStatus::Triggered` only with substantiated evidence,
//! and `RuleStatus::Pass` when required evidence is present and free of defects.

use super::{Diagnosis, DiagnosisEvidence, DiagnosisIssue, DiagnosisRule, RuleEvaluation, RuleStatus, Severity};

fn get_cited(evidence: &DiagnosisEvidence, keys: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    for &k in keys {
        if let Some(src) = evidence.file_sources.get(k) {
            out.push(src.clone());
        }
    }
    out
}

// 1. Missing IGMP Querier with AV Traffic
pub struct RuleMissingIgmpQuerierAvTraffic;

impl DiagnosisRule for RuleMissingIgmpQuerierAvTraffic {
    fn name(&self) -> &str {
        "Missing IGMP Querier with AV Traffic"
    }

    fn check(&self, evidence: &DiagnosisEvidence) -> Option<Diagnosis> {
        self.evaluate(evidence).diagnosis
    }

    fn evaluate(&self, evidence: &DiagnosisEvidence) -> RuleEvaluation {
        let mut missing = Vec::new();
        if evidence.igmp_health.is_none() {
            missing.push("igmp_health".to_string());
        }
        if evidence.av_stream.is_none() {
            missing.push("av_stream".to_string());
        }

        if !missing.is_empty() {
            return RuleEvaluation {
                rule_name: self.name().to_string(),
                status: RuleStatus::Withheld,
                diagnosis: None,
                missing_fields: missing,
                details: "Withheld: Required IGMP health and AV stream evidence missing".to_string(),
                cited_files: Vec::new(),
            };
        }

        let igmp = evidence.igmp_health.as_ref().unwrap();
        let av = evidence.av_stream.as_ref().unwrap();
        let cited = get_cited(evidence, &["igmp_health", "av_stream"]);

        let av_traffic_active = av.rtp_packets > 0 || !av.streams.is_empty();
        let querier_missing = !igmp.querier_present || igmp.igmp_query_count == 0;

        if av_traffic_active && querier_missing {
            RuleEvaluation {
                rule_name: self.name().to_string(),
                status: RuleStatus::Triggered,
                diagnosis: Some(Diagnosis {
                    issue: DiagnosisIssue::MissingIgmpQuerier,
                    severity: Severity::Critical,
                    description: "Active AV multicast stream observed without an active IGMP querier on the subnet. \
                        Managed switches will prune multicast groups after membership timeout (~260s), \
                        causing sudden media blackouts.".to_string(),
                    recommendation: "Enable an active IGMP querier on the core switch or router (query interval 60-125s).".to_string(),
                    related_tests: vec!["igmp-health".to_string(), "av-stream".to_string()],
                }),
                missing_fields: Vec::new(),
                details: "Active AV stream with missing IGMP querier detected".to_string(),
                cited_files: cited,
            }
        } else {
            RuleEvaluation {
                rule_name: self.name().to_string(),
                status: RuleStatus::Pass,
                diagnosis: None,
                missing_fields: Vec::new(),
                details: "IGMP querier present and functioning for AV traffic".to_string(),
                cited_files: cited,
            }
        }
    }
}

// 2. Duplicate IP / Proxy ARP
pub struct RuleDuplicateIpProxyArp;

impl DiagnosisRule for RuleDuplicateIpProxyArp {
    fn name(&self) -> &str {
        "Duplicate IP or Proxy ARP Detector"
    }

    fn check(&self, evidence: &DiagnosisEvidence) -> Option<Diagnosis> {
        self.evaluate(evidence).diagnosis
    }

    fn evaluate(&self, evidence: &DiagnosisEvidence) -> RuleEvaluation {
        if evidence.arp_watch.is_none() {
            return RuleEvaluation {
                rule_name: self.name().to_string(),
                status: RuleStatus::Withheld,
                diagnosis: None,
                missing_fields: vec!["arp_watch".to_string()],
                details: "Withheld: Required ARP watch evidence missing".to_string(),
                cited_files: Vec::new(),
            };
        }

        let arp = evidence.arp_watch.as_ref().unwrap();
        let cited = get_cited(evidence, &["arp_watch"]);

        let has_duplicate = arp.ip_to_macs.values().any(|macs| macs.len() > 1)
            || arp.findings.iter().any(|f| {
                f.rule.contains("Duplicate")
                    || f.rule.contains("Proxy")
                    || f.description.contains("multiple MACs")
                    || f.description.contains("Proxy ARP")
            });

        if has_duplicate {
            RuleEvaluation {
                rule_name: self.name().to_string(),
                status: RuleStatus::Triggered,
                diagnosis: Some(Diagnosis {
                    issue: DiagnosisIssue::DuplicateIpProxyArp,
                    severity: Severity::Critical,
                    description: "Duplicate IP address or Proxy-ARP masking detected on the local subnet. \
                        Multiple physical MAC addresses are answering for the same IP address.".to_string(),
                    recommendation: "Isolate conflicting MACs, check static IP assignments against DHCP pools, and disable gratuitous Proxy-ARP.".to_string(),
                    related_tests: vec!["arp-watch".to_string()],
                }),
                missing_fields: Vec::new(),
                details: "Duplicate IP or Proxy-ARP conflict confirmed".to_string(),
                cited_files: cited,
            }
        } else {
            RuleEvaluation {
                rule_name: self.name().to_string(),
                status: RuleStatus::Pass,
                diagnosis: None,
                missing_fields: Vec::new(),
                details: "No duplicate IP or Proxy-ARP conflicts observed".to_string(),
                cited_files: cited,
            }
        }
    }
}

// 3. Rogue RA / Rogue DHCP
pub struct RuleRogueRaDhcp;

impl DiagnosisRule for RuleRogueRaDhcp {
    fn name(&self) -> &str {
        "Rogue IPv6 RA or Rogue DHCP Server"
    }

    fn check(&self, evidence: &DiagnosisEvidence) -> Option<Diagnosis> {
        self.evaluate(evidence).diagnosis
    }

    fn evaluate(&self, evidence: &DiagnosisEvidence) -> RuleEvaluation {
        let mut missing = Vec::new();
        if evidence.ipv6_fhs.is_none() {
            missing.push("ipv6_fhs".to_string());
        }
        if evidence.dhcp_sanity.is_none() {
            missing.push("dhcp_sanity".to_string());
        }

        if !missing.is_empty() {
            return RuleEvaluation {
                rule_name: self.name().to_string(),
                status: RuleStatus::Withheld,
                diagnosis: None,
                missing_fields: missing,
                details: "Withheld: Required IPv6 FHS and DHCP sanity evidence missing".to_string(),
                cited_files: Vec::new(),
            };
        }

        let fhs = evidence.ipv6_fhs.as_ref().unwrap();
        let dhcp = evidence.dhcp_sanity.as_ref().unwrap();
        let cited = get_cited(evidence, &["ipv6_fhs", "dhcp_sanity"]);

        let rogue_ra = fhs.findings.iter().any(|f| f.rule.contains("Rogue") || f.rule.contains("Unauthorized") || f.description.contains("rogue"));
        let rogue_dhcp = dhcp.findings.iter().any(|f| f.rule.contains("Rogue") || f.rule.contains("Unauthorized") || f.description.contains("rogue"))
            || dhcp.servers.len() > 1;

        if rogue_ra || rogue_dhcp {
            let mut desc = Vec::new();
            if rogue_ra {
                desc.push("Rogue IPv6 Router Advertisement detected");
            }
            if rogue_dhcp {
                desc.push("Rogue or multiple unauthorized DHCPv4 servers detected");
            }
            RuleEvaluation {
                rule_name: self.name().to_string(),
                status: RuleStatus::Triggered,
                diagnosis: Some(Diagnosis {
                    issue: DiagnosisIssue::RogueRaDhcp,
                    severity: Severity::Critical,
                    description: format!("{}. Network traffic may be hijacked or misrouted.", desc.join(" and ")),
                    recommendation: "Enable IPv6 RA Guard and DHCP Snooping on all switch access ports.".to_string(),
                    related_tests: vec!["ipv6-fhs".to_string(), "dhcp-sanity".to_string()],
                }),
                missing_fields: Vec::new(),
                details: desc.join("; "),
                cited_files: cited,
            }
        } else {
            RuleEvaluation {
                rule_name: self.name().to_string(),
                status: RuleStatus::Pass,
                diagnosis: None,
                missing_fields: Vec::new(),
                details: "Only authorized default routers and DHCP servers observed".to_string(),
                cited_files: cited,
            }
        }
    }
}

// 4. STP TCN Storm
pub struct RuleStpTcnStorm;

impl DiagnosisRule for RuleStpTcnStorm {
    fn name(&self) -> &str {
        "STP Topology Change Notification Storm"
    }

    fn check(&self, evidence: &DiagnosisEvidence) -> Option<Diagnosis> {
        self.evaluate(evidence).diagnosis
    }

    fn evaluate(&self, evidence: &DiagnosisEvidence) -> RuleEvaluation {
        if evidence.l2_listener.is_none() {
            return RuleEvaluation {
                rule_name: self.name().to_string(),
                status: RuleStatus::Withheld,
                diagnosis: None,
                missing_fields: vec!["l2_listener".to_string()],
                details: "Withheld: Required L2 listener evidence missing".to_string(),
                cited_files: Vec::new(),
            };
        }

        let l2 = evidence.l2_listener.as_ref().unwrap();
        let cited = get_cited(evidence, &["l2_listener"]);

        let is_storm = l2.stp_tcn_count >= 5 || l2.tcn_rate_per_sec > 1.0
            || l2.findings.iter().any(|f| f.rule.contains("TCN") || f.description.contains("TCN"));

        if is_storm {
            RuleEvaluation {
                rule_name: self.name().to_string(),
                status: RuleStatus::Triggered,
                diagnosis: Some(Diagnosis {
                    issue: DiagnosisIssue::StpTcnStorm,
                    severity: Severity::High,
                    description: format!(
                        "Spanning Tree Protocol TCN storm detected: {} TCN BPDUs observed ({:.2}/sec). \
                        Frequent topology changes purge CAM tables prematurely, triggering unicast flooding.",
                        l2.stp_tcn_count, l2.tcn_rate_per_sec
                    ),
                    recommendation: "Configure PortFast / Edge Port on all access ports and locate flapping switch-to-switch links.".to_string(),
                    related_tests: vec!["l2-listener".to_string()],
                }),
                missing_fields: Vec::new(),
                details: format!("STP TCN count={}, rate={:.2}/s", l2.stp_tcn_count, l2.tcn_rate_per_sec),
                cited_files: cited,
            }
        } else {
            RuleEvaluation {
                rule_name: self.name().to_string(),
                status: RuleStatus::Pass,
                diagnosis: None,
                missing_fields: Vec::new(),
                details: "STP topology is stable; no TCN storm detected".to_string(),
                cited_files: cited,
            }
        }
    }
}

// 5. PTP Domain Mismatch
pub struct RulePtpDomainMismatch;

impl DiagnosisRule for RulePtpDomainMismatch {
    fn name(&self) -> &str {
        "PTP Domain Mismatch Detector"
    }

    fn check(&self, evidence: &DiagnosisEvidence) -> Option<Diagnosis> {
        self.evaluate(evidence).diagnosis
    }

    fn evaluate(&self, evidence: &DiagnosisEvidence) -> RuleEvaluation {
        if evidence.ptp_health.is_none() {
            return RuleEvaluation {
                rule_name: self.name().to_string(),
                status: RuleStatus::Withheld,
                diagnosis: None,
                missing_fields: vec!["ptp_health".to_string()],
                details: "Withheld: Required PTP health evidence missing".to_string(),
                cited_files: Vec::new(),
            };
        }

        let ptp = evidence.ptp_health.as_ref().unwrap();
        let cited = get_cited(evidence, &["ptp_health"]);

        let mismatch = ptp.domains_observed.len() > 1
            || ptp.verdicts.iter().any(|v| v.verdict_type.contains("DomainMismatch") || v.description.contains("domain"));

        if mismatch {
            RuleEvaluation {
                rule_name: self.name().to_string(),
                status: RuleStatus::Triggered,
                diagnosis: Some(Diagnosis {
                    issue: DiagnosisIssue::PtpDomainMismatch,
                    severity: Severity::High,
                    description: format!(
                        "PTP domain mismatch detected: multiple domains observed {:?}. \
                        Nodes on different domains cannot synchronize clock time, resulting in audio pops or video tearing.",
                        ptp.domains_observed
                    ),
                    recommendation: "Align all media devices to a single PTP domain (Domain 0 for Dante/AES67, Domain 127 for SMPTE ST 2059-2).".to_string(),
                    related_tests: vec!["ptp-health".to_string()],
                }),
                missing_fields: Vec::new(),
                details: format!("Observed PTP domains: {:?}", ptp.domains_observed),
                cited_files: cited,
            }
        } else {
            RuleEvaluation {
                rule_name: self.name().to_string(),
                status: RuleStatus::Pass,
                diagnosis: None,
                missing_fields: Vec::new(),
                details: "PTP domain configuration is uniform across observed clocks".to_string(),
                cited_files: cited,
            }
        }
    }
}

// 6. ECMP Bucket Loss
pub struct RuleEcmpBucketLoss;

impl DiagnosisRule for RuleEcmpBucketLoss {
    fn name(&self) -> &str {
        "ECMP Bucket Loss and Polarization Detector"
    }

    fn check(&self, evidence: &DiagnosisEvidence) -> Option<Diagnosis> {
        self.evaluate(evidence).diagnosis
    }

    fn evaluate(&self, evidence: &DiagnosisEvidence) -> RuleEvaluation {
        if evidence.ecmp_trace.is_none() {
            return RuleEvaluation {
                rule_name: self.name().to_string(),
                status: RuleStatus::Withheld,
                diagnosis: None,
                missing_fields: vec!["ecmp_trace".to_string()],
                details: "Withheld: Required ECMP trace evidence missing".to_string(),
                cited_files: Vec::new(),
            };
        }

        let ecmp = evidence.ecmp_trace.as_ref().unwrap();
        let cited = get_cited(evidence, &["ecmp_trace"]);

        let has_faulty = !ecmp.faulty_buckets.is_empty()
            || ecmp.findings.iter().any(|f| f.contains("faulty") || f.contains("loss") || f.contains("divergence"));

        if has_faulty {
            RuleEvaluation {
                rule_name: self.name().to_string(),
                status: RuleStatus::Triggered,
                diagnosis: Some(Diagnosis {
                    issue: DiagnosisIssue::EcmpBucketLoss,
                    severity: Severity::High,
                    description: format!(
                        "ECMP multipath failure: {} faulty bucket(s) detected out of {} probed with path loss. \
                        Specific flow hashes encounter packet loss along asymmetric paths.",
                        ecmp.faulty_buckets.len(), ecmp.buckets_probed
                    ),
                    recommendation: "Isolate and replace the degraded multipath next-hop router or line card.".to_string(),
                    related_tests: vec!["ecmp-trace".to_string()],
                }),
                missing_fields: Vec::new(),
                details: format!("Faulty ECMP buckets: {:?}", ecmp.faulty_buckets),
                cited_files: cited,
            }
        } else {
            RuleEvaluation {
                rule_name: self.name().to_string(),
                status: RuleStatus::Pass,
                diagnosis: None,
                missing_fields: Vec::new(),
                details: "All ECMP multipath hash buckets delivered packets successfully".to_string(),
                cited_files: cited,
            }
        }
    }
}

// 7. TLS Interception
pub struct RuleTlsInterception;

impl DiagnosisRule for RuleTlsInterception {
    fn name(&self) -> &str {
        "TLS Interception and Middlebox Inspection Detector"
    }

    fn check(&self, evidence: &DiagnosisEvidence) -> Option<Diagnosis> {
        self.evaluate(evidence).diagnosis
    }

    fn evaluate(&self, evidence: &DiagnosisEvidence) -> RuleEvaluation {
        if evidence.tls_audit.is_none() {
            return RuleEvaluation {
                rule_name: self.name().to_string(),
                status: RuleStatus::Withheld,
                diagnosis: None,
                missing_fields: vec!["tls_audit".to_string()],
                details: "Withheld: Required TLS audit evidence missing".to_string(),
                cited_files: Vec::new(),
            };
        }

        let tls = evidence.tls_audit.as_ref().unwrap();
        let cited = get_cited(evidence, &["tls_audit"]);

        let intercepted = tls.issuer.status.contains("private")
            || tls.issuer.status.contains("intercept")
            || tls.findings.iter().any(|f| f.contains("private issuer") || f.contains("interception") || f.contains("ossif"));

        if intercepted {
            RuleEvaluation {
                rule_name: self.name().to_string(),
                status: RuleStatus::Triggered,
                diagnosis: Some(Diagnosis {
                    issue: DiagnosisIssue::TlsInterception,
                    severity: Severity::High,
                    description: format!(
                        "TLS interception or middlebox interference detected: {}. \
                        An intermediate proxy terminates TLS sessions or modifies ClientHello parameters.",
                        tls.reason
                    ),
                    recommendation: "Verify enterprise proxy certificate trust roots or configure bypass rules for sensitive applications.".to_string(),
                    related_tests: vec!["tls-audit".to_string()],
                }),
                missing_fields: Vec::new(),
                details: tls.reason.clone(),
                cited_files: cited,
            }
        } else {
            RuleEvaluation {
                rule_name: self.name().to_string(),
                status: RuleStatus::Pass,
                diagnosis: None,
                missing_fields: Vec::new(),
                details: "Direct end-to-end TLS connection without middlebox certificate substitution".to_string(),
                cited_files: cited,
            }
        }
    }
}

// 8. DNS Black Hole
pub struct RuleDnsBlackHole;

impl DiagnosisRule for RuleDnsBlackHole {
    fn name(&self) -> &str {
        "DNS Black Hole and Hijacking Detector"
    }

    fn check(&self, evidence: &DiagnosisEvidence) -> Option<Diagnosis> {
        self.evaluate(evidence).diagnosis
    }

    fn evaluate(&self, evidence: &DiagnosisEvidence) -> RuleEvaluation {
        if evidence.dns_audit.is_none() {
            return RuleEvaluation {
                rule_name: self.name().to_string(),
                status: RuleStatus::Withheld,
                diagnosis: None,
                missing_fields: vec!["dns_audit".to_string()],
                details: "Withheld: Required DNS audit evidence missing".to_string(),
                cited_files: Vec::new(),
            };
        }

        let dns = evidence.dns_audit.as_ref().unwrap();
        let cited = get_cited(evidence, &["dns_audit"]);

        let has_blackhole = dns.findings.iter().any(|f| {
            f.contains("blackhole")
                || f.contains("hijack")
                || f.contains("NXDOMAIN")
                || f.contains("dropped")
                || f.contains("timeout")
        }) || (dns.nxdomain.venue_rcode == "NOERROR" && dns.nxdomain.public_rcode == "NXDOMAIN");

        if has_blackhole {
            RuleEvaluation {
                rule_name: self.name().to_string(),
                status: RuleStatus::Triggered,
                diagnosis: Some(Diagnosis {
                    issue: DiagnosisIssue::DnsBlackHole,
                    severity: Severity::High,
                    description: format!(
                        "DNS resolution defect or hijacking detected: {}. Queries are dropped or redirected to captive endpoints.",
                        dns.reason
                    ),
                    recommendation: "Audit upstream DNS resolver configuration and inspect firewall UDP/TCP port 53 filtering rules.".to_string(),
                    related_tests: vec!["dns-audit".to_string()],
                }),
                missing_fields: Vec::new(),
                details: dns.reason.clone(),
                cited_files: cited,
            }
        } else {
            RuleEvaluation {
                rule_name: self.name().to_string(),
                status: RuleStatus::Pass,
                diagnosis: None,
                missing_fields: Vec::new(),
                details: "DNS queries resolve accurately across venue and public resolvers".to_string(),
                cited_files: cited,
            }
        }
    }
}

// 9. QUIC Blocked
pub struct RuleQuicBlocked;

impl DiagnosisRule for RuleQuicBlocked {
    fn name(&self) -> &str {
        "QUIC Blocked on UDP Port 443"
    }

    fn check(&self, evidence: &DiagnosisEvidence) -> Option<Diagnosis> {
        self.evaluate(evidence).diagnosis
    }

    fn evaluate(&self, evidence: &DiagnosisEvidence) -> RuleEvaluation {
        if evidence.quic_audit.is_none() {
            return RuleEvaluation {
                rule_name: self.name().to_string(),
                status: RuleStatus::Withheld,
                diagnosis: None,
                missing_fields: vec!["quic_audit".to_string()],
                details: "Withheld: Required QUIC audit evidence missing".to_string(),
                cited_files: Vec::new(),
            };
        }

        let quic = evidence.quic_audit.as_ref().unwrap();
        let cited = get_cited(evidence, &["quic_audit"]);

        let blocked = (quic.tcp == crate::network_tests::quic_audit::SideOutcome::Ok
            && quic.quic == crate::network_tests::quic_audit::SideOutcome::Silence)
            || quic.findings.iter().any(|f| f.contains("UDP/443 is blocked") || f.contains("missing UDP"));

        if blocked {
            RuleEvaluation {
                rule_name: self.name().to_string(),
                status: RuleStatus::Triggered,
                diagnosis: Some(Diagnosis {
                    issue: DiagnosisIssue::QuicBlocked,
                    severity: Severity::Medium,
                    description: "QUIC (HTTP/3) UDP traffic on port 443 is blocked or silently dropped while TCP port 443 succeeds. \
                        Clients will experience connection setup latency due to fallback to TCP.".to_string(),
                    recommendation: "Permit outbound UDP port 443 traffic on venue perimeter firewalls.".to_string(),
                    related_tests: vec!["quic-audit".to_string()],
                }),
                missing_fields: Vec::new(),
                details: "QUIC handshake timed out while TCP succeeded".to_string(),
                cited_files: cited,
            }
        } else {
            RuleEvaluation {
                rule_name: self.name().to_string(),
                status: RuleStatus::Pass,
                diagnosis: None,
                missing_fields: Vec::new(),
                details: "QUIC UDP port 443 traffic passes normally".to_string(),
                cited_files: cited,
            }
        }
    }
}

// 10. Idle-TCP Lifetime Short for POS
pub struct RuleIdleTcpLifetimeShort;

impl DiagnosisRule for RuleIdleTcpLifetimeShort {
    fn name(&self) -> &str {
        "Idle TCP Lifetime Short for POS Operations"
    }

    fn check(&self, evidence: &DiagnosisEvidence) -> Option<Diagnosis> {
        self.evaluate(evidence).diagnosis
    }

    fn evaluate(&self, evidence: &DiagnosisEvidence) -> RuleEvaluation {
        if evidence.idle_tcp.is_none() {
            return RuleEvaluation {
                rule_name: self.name().to_string(),
                status: RuleStatus::Withheld,
                diagnosis: None,
                missing_fields: vec!["idle_tcp".to_string()],
                details: "Withheld: Required idle TCP evidence missing".to_string(),
                cited_files: Vec::new(),
            };
        }

        let idle = evidence.idle_tcp.as_ref().unwrap();
        let cited = get_cited(evidence, &["idle_tcp"]);

        let short_lifetime = idle.longest_idle_survived_secs.map_or(false, |s| s < 300)
            || idle.steps.iter().any(|st| st.idle_secs <= 300 && !st.success);

        if short_lifetime {
            let survived = idle.longest_idle_survived_secs.unwrap_or(0);
            RuleEvaluation {
                rule_name: self.name().to_string(),
                status: RuleStatus::Triggered,
                diagnosis: Some(Diagnosis {
                    issue: DiagnosisIssue::IdleTcpLifetimeShort,
                    severity: Severity::High,
                    description: format!(
                        "Idle TCP session lifetime ({}s) is too short for point-of-sale (POS) terminals. \
                        Stateful firewalls will purge idle connections, causing transaction timeouts during rush periods.",
                        survived
                    ),
                    recommendation: "Increase firewall/NAT idle TCP connection timeout to >= 600s or configure TCP keepalives on POS terminals.".to_string(),
                    related_tests: vec!["idle-tcp".to_string()],
                }),
                missing_fields: Vec::new(),
                details: format!("Idle TCP survived {}s, below 300s POS threshold", survived),
                cited_files: cited,
            }
        } else {
            RuleEvaluation {
                rule_name: self.name().to_string(),
                status: RuleStatus::Pass,
                diagnosis: None,
                missing_fields: Vec::new(),
                details: "Idle TCP connection lifetime meets POS operational requirements".to_string(),
                cited_files: cited,
            }
        }
    }
}

// 11. CGNAT Port Risk
pub struct RuleCgnatPortRisk;

impl DiagnosisRule for RuleCgnatPortRisk {
    fn name(&self) -> &str {
        "Carrier-Grade NAT Port Risk"
    }

    fn check(&self, evidence: &DiagnosisEvidence) -> Option<Diagnosis> {
        self.evaluate(evidence).diagnosis
    }

    fn evaluate(&self, evidence: &DiagnosisEvidence) -> RuleEvaluation {
        if evidence.cgnat.is_none() {
            return RuleEvaluation {
                rule_name: self.name().to_string(),
                status: RuleStatus::Withheld,
                diagnosis: None,
                missing_fields: vec!["cgnat_detect".to_string()],
                details: "Withheld: Required CGNAT detection evidence missing".to_string(),
                cited_files: Vec::new(),
            };
        }

        let cgnat = evidence.cgnat.as_ref().unwrap();
        let cited = get_cited(evidence, &["cgnat_detect"]);

        let is_cgnat = cgnat.verdict.contains("CGNAT likely")
            || cgnat.reasons.iter().any(|r| r.contains("100.64.0.0/10") || r.contains("shared CGNAT"));

        if is_cgnat {
            RuleEvaluation {
                rule_name: self.name().to_string(),
                status: RuleStatus::Triggered,
                diagnosis: Some(Diagnosis {
                    issue: DiagnosisIssue::CgnatPortRisk,
                    severity: Severity::Medium,
                    description: format!(
                        "Carrier-Grade NAT (RFC 6598 100.64.0.0/10) detected on WAN link: {}. \
                        Subscriber port block exhaustion may cause connectivity drops under peak attendee load.",
                        cgnat.reasons.join("; ")
                    ),
                    recommendation: "Request dedicated public IP allocations from WAN ISP or enable IPv6 dual-stack for client devices.".to_string(),
                    related_tests: vec!["cgnat-detect".to_string()],
                }),
                missing_fields: Vec::new(),
                details: cgnat.reasons.join("; "),
                cited_files: cited,
            }
        } else {
            RuleEvaluation {
                rule_name: self.name().to_string(),
                status: RuleStatus::Pass,
                diagnosis: None,
                missing_fields: Vec::new(),
                details: "Publicly routed WAN IPv4 address; no CGNAT port restriction risk".to_string(),
                cited_files: cited,
            }
        }
    }
}

// 12. Counter CRC Without Flap
pub struct RuleCounterCrcWithoutFlap;

impl DiagnosisRule for RuleCounterCrcWithoutFlap {
    fn name(&self) -> &str {
        "Physical Layer CRC Errors Without Link Flap"
    }

    fn check(&self, evidence: &DiagnosisEvidence) -> Option<Diagnosis> {
        self.evaluate(evidence).diagnosis
    }

    fn evaluate(&self, evidence: &DiagnosisEvidence) -> RuleEvaluation {
        let mut missing = Vec::new();
        if evidence.counter_linux.is_none() {
            missing.push("counter_linux".to_string());
        }
        if evidence.flap_detect_flaps.is_none() {
            missing.push("flap_detect".to_string());
        }

        if !missing.is_empty() {
            return RuleEvaluation {
                rule_name: self.name().to_string(),
                status: RuleStatus::Withheld,
                diagnosis: None,
                missing_fields: missing,
                details: "Withheld: Required Linux counter and flap detection evidence missing".to_string(),
                cited_files: Vec::new(),
            };
        }

        let cl = evidence.counter_linux.as_ref().unwrap();
        let flaps = evidence.flap_detect_flaps.unwrap();
        let cited = get_cited(evidence, &["counter_linux", "flap_detect"]);

        let crc_without_flap = flaps == 0 && (
            cl.verdicts.iter().any(|v| v.verdict == crate::network_tests::counter_linux::FaultVerdictKind::CrcFcsErrorsNoLinkFlap)
                || cl.dev_deltas.values().any(|m| m.get("rx_errs").map_or(false, |&(v, _)| v > 0) || m.get("rx_frame").map_or(false, |&(v, _)| v > 0))
        );

        if crc_without_flap {
            RuleEvaluation {
                rule_name: self.name().to_string(),
                status: RuleStatus::Triggered,
                diagnosis: Some(Diagnosis {
                    issue: DiagnosisIssue::CounterCrcWithoutFlap,
                    severity: Severity::High,
                    description: "Physical interface CRC/FCS frame errors accumulating without carrier link flaps. \
                        This indicates physical cable pair damage, bend radius violation, or dirty optical transceivers.".to_string(),
                    recommendation: "Perform TDR cable testing or inspect and clean optical fiber patch cords.".to_string(),
                    related_tests: vec!["counter-linux".to_string(), "flap-detect".to_string()],
                }),
                missing_fields: Vec::new(),
                details: "CRC errors incremented without link carrier flaps".to_string(),
                cited_files: cited,
            }
        } else {
            RuleEvaluation {
                rule_name: self.name().to_string(),
                status: RuleStatus::Pass,
                diagnosis: None,
                missing_fields: Vec::new(),
                details: "No silent CRC/FCS error accumulation observed".to_string(),
                cited_files: cited,
            }
        }
    }
}

// 13. Coordinated Omission Masked Tail
pub struct RuleCoordinatedOmissionTail;

impl DiagnosisRule for RuleCoordinatedOmissionTail {
    fn name(&self) -> &str {
        "Coordinated-Omission-Masked Latency Tail"
    }

    fn check(&self, evidence: &DiagnosisEvidence) -> Option<Diagnosis> {
        self.evaluate(evidence).diagnosis
    }

    fn evaluate(&self, evidence: &DiagnosisEvidence) -> RuleEvaluation {
        if evidence.soak.is_none() {
            return RuleEvaluation {
                rule_name: self.name().to_string(),
                status: RuleStatus::Withheld,
                diagnosis: None,
                missing_fields: vec!["soak".to_string()],
                details: "Withheld: Required soak test evidence missing".to_string(),
                cited_files: Vec::new(),
            };
        }

        let soak = evidence.soak.as_ref().unwrap();
        let cited = get_cited(evidence, &["soak"]);

        let has_masked_tail = soak.findings.iter().any(|f| f.contains("coordinated omission") || f.contains("tail") || f.contains("stall"))
            || soak.circuit_breaker_triggered
            || (soak.rtt_p99_ms.is_available() && soak.rtt_p50_ms.is_available()
                && soak.rtt_p99_ms.value.unwrap() > 3.0 * soak.rtt_p50_ms.value.unwrap()
                && soak.rtt_p99_ms.value.unwrap() > 100.0);

        if has_masked_tail {
            RuleEvaluation {
                rule_name: self.name().to_string(),
                status: RuleStatus::Triggered,
                diagnosis: Some(Diagnosis {
                    issue: DiagnosisIssue::CoordinatedOmissionTail,
                    severity: Severity::Medium,
                    description: "Coordinated-omission-masked latency tail detected: request pauses during network stalls \
                        caused severe tail latency degradation hidden by standard closed-loop ping tools.".to_string(),
                    recommendation: "Review switch buffer allocation and active queue management (AQM/ECN) settings.".to_string(),
                    related_tests: vec!["soak".to_string()],
                }),
                missing_fields: Vec::new(),
                details: "Latency tail exceeds normal distribution threshold".to_string(),
                cited_files: cited,
            }
        } else {
            RuleEvaluation {
                rule_name: self.name().to_string(),
                status: RuleStatus::Pass,
                diagnosis: None,
                missing_fields: Vec::new(),
                details: "Latency distribution exhibits healthy tail characteristics".to_string(),
                cited_files: cited,
            }
        }
    }
}

pub fn all_venue_rules() -> Vec<Box<dyn DiagnosisRule>> {
    vec![
        Box::new(RuleMissingIgmpQuerierAvTraffic),
        Box::new(RuleDuplicateIpProxyArp),
        Box::new(RuleRogueRaDhcp),
        Box::new(RuleStpTcnStorm),
        Box::new(RulePtpDomainMismatch),
        Box::new(RuleEcmpBucketLoss),
        Box::new(RuleTlsInterception),
        Box::new(RuleDnsBlackHole),
        Box::new(RuleQuicBlocked),
        Box::new(RuleIdleTcpLifetimeShort),
        Box::new(RuleCgnatPortRisk),
        Box::new(RuleCounterCrcWithoutFlap),
        Box::new(RuleCoordinatedOmissionTail),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use crate::network_tests::igmp_health::{IgmpHealthStatus, IgmpHealthVerdict};
    use crate::network_tests::av_stream::{AvStreamReport, St2110PacingResult};
    use crate::network_tests::arp_watch::{ArpFinding, ArpVerdictStatus, ArpWatchVerdict};
    use crate::network_tests::ipv6_fhs::{Ipv6FhsFinding, Ipv6FhsStatus, Ipv6FhsVerdict};
    use crate::network_tests::dhcp_sanity::{DhcpSanityStatus, DhcpSanityVerdict, ObservedDhcpServer};
    use crate::network_tests::l2_listener::{L2ListenerStatus, L2ListenerVerdict};
    use crate::network_tests::ptp_health::{AccuracyClaim, PtpReport, PtpVerdict};
    use crate::network_tests::ecmp_trace::EcmpTraceReport;
    use crate::network_tests::tls_audit::{HelloOutcome, IssuerStatus, TlsAuditReport};
    use crate::network_tests::probe_bounds::Verdict;
    use crate::network_tests::dns_audit::{DnsAuditReport, NameCompare};
    use crate::network_tests::quic_audit::{QuicAuditReport, SideOutcome};
    use crate::network_tests::idle_tcp::{IdleLadderStep, IdleTcpReport};
    use crate::network_tests::cgnat_detect::CgnatReport;
    use crate::network_tests::counter_linux::{CounterVerdict, FaultVerdictKind, LinuxCounterReport};
    use crate::network_tests::soak::{SoakProbeKind, SoakReport};
    use crate::stats::gate::GatedMetric;

    #[test]
    fn test_rule_missing_igmp_querier_av_traffic() {
        let rule = RuleMissingIgmpQuerierAvTraffic;

        // 1. Withheld case (missing evidence)
        let ev_empty = DiagnosisEvidence::default();
        let eval_withheld = rule.evaluate(&ev_empty);
        assert_eq!(eval_withheld.status, RuleStatus::Withheld);
        assert_eq!(eval_withheld.missing_fields, vec!["igmp_health", "av_stream"]);

        // 2. Positive case (defect present: active AV + missing querier)
        let ev_pos = DiagnosisEvidence {
            igmp_health: Some(IgmpHealthVerdict {
                status: IgmpHealthStatus::QuerierAbsent,
                capture_duration_secs: 10.0,
                min_required_window_secs: 5.0,
                querier_present: false,
                queriers: Vec::new(),
                igmp_query_count: 0,
                igmp_report_count: 10,
                findings: Vec::new(),
                withheld_reason: None,
            }),
            av_stream: Some(AvStreamReport {
                packets_total: 500,
                rtp_packets: 500,
                duration_secs: 10.0,
                streams_observed: vec![1],
                streams: Vec::new(),
                st2110_pacing: St2110PacingResult::Withheld { reason: "test".to_string() },
                verdicts: Vec::new(),
                status: "ok".to_string(),
                notes: Vec::new(),
            }),
            ..Default::default()
        };
        let eval_pos = rule.evaluate(&ev_pos);
        assert_eq!(eval_pos.status, RuleStatus::Triggered);
        assert!(eval_pos.diagnosis.is_some());
        assert_eq!(eval_pos.diagnosis.unwrap().issue, DiagnosisIssue::MissingIgmpQuerier);

        // 3. Negative case (querier present, no defect)
        let ev_neg = DiagnosisEvidence {
            igmp_health: Some(IgmpHealthVerdict {
                status: IgmpHealthStatus::Pass,
                capture_duration_secs: 10.0,
                min_required_window_secs: 5.0,
                querier_present: true,
                queriers: Vec::new(),
                igmp_query_count: 5,
                igmp_report_count: 10,
                findings: Vec::new(),
                withheld_reason: None,
            }),
            av_stream: Some(AvStreamReport {
                packets_total: 500,
                rtp_packets: 500,
                duration_secs: 10.0,
                streams_observed: vec![1],
                streams: Vec::new(),
                st2110_pacing: St2110PacingResult::Withheld { reason: "test".to_string() },
                verdicts: Vec::new(),
                status: "ok".to_string(),
                notes: Vec::new(),
            }),
            ..Default::default()
        };
        let eval_neg = rule.evaluate(&ev_neg);
        assert_eq!(eval_neg.status, RuleStatus::Pass);
        assert!(eval_neg.diagnosis.is_none());
    }

    #[test]
    fn test_rule_duplicate_ip_proxy_arp() {
        let rule = RuleDuplicateIpProxyArp;

        // 1. Withheld
        let eval_withheld = rule.evaluate(&DiagnosisEvidence::default());
        assert_eq!(eval_withheld.status, RuleStatus::Withheld);
        assert_eq!(eval_withheld.missing_fields, vec!["arp_watch"]);

        // 2. Positive
        let mut ip_map = BTreeMap::new();
        ip_map.insert("192.168.1.1".to_string(), vec!["02:00:00:00:00:01".to_string(), "02:00:00:00:00:02".to_string()]);
        let ev_pos = DiagnosisEvidence {
            arp_watch: Some(ArpWatchVerdict {
                status: ArpVerdictStatus::Pass,
                capture_duration_secs: 10.0,
                min_observation_secs: 5.0,
                arp_packet_count: 20,
                unique_ips_seen: 1,
                unique_macs_seen: 2,
                ip_to_macs: ip_map,
                findings: vec![ArpFinding {
                    rule: "DuplicateIP".to_string(),
                    description: "Duplicate IP detected".to_string(),
                    ip: Some("192.168.1.1".to_string()),
                    macs: vec!["02:00:00:00:00:01".to_string(), "02:00:00:00:00:02".to_string()],
                }],
                withheld_reason: None,
            }),
            ..Default::default()
        };
        let eval_pos = rule.evaluate(&ev_pos);
        assert_eq!(eval_pos.status, RuleStatus::Triggered);
        assert_eq!(eval_pos.diagnosis.unwrap().issue, DiagnosisIssue::DuplicateIpProxyArp);

        // 3. Negative
        let mut clean_map = BTreeMap::new();
        clean_map.insert("192.168.1.1".to_string(), vec!["02:00:00:00:00:01".to_string()]);
        let ev_neg = DiagnosisEvidence {
            arp_watch: Some(ArpWatchVerdict {
                status: ArpVerdictStatus::Pass,
                capture_duration_secs: 10.0,
                min_observation_secs: 5.0,
                arp_packet_count: 20,
                unique_ips_seen: 1,
                unique_macs_seen: 1,
                ip_to_macs: clean_map,
                findings: Vec::new(),
                withheld_reason: None,
            }),
            ..Default::default()
        };
        let eval_neg = rule.evaluate(&ev_neg);
        assert_eq!(eval_neg.status, RuleStatus::Pass);
    }

    #[test]
    fn test_rule_rogue_ra_dhcp() {
        let rule = RuleRogueRaDhcp;

        // 1. Withheld
        let eval_withheld = rule.evaluate(&DiagnosisEvidence::default());
        assert_eq!(eval_withheld.status, RuleStatus::Withheld);
        assert_eq!(eval_withheld.missing_fields, vec!["ipv6_fhs", "dhcp_sanity"]);

        // 2. Positive
        let ev_pos = DiagnosisEvidence {
            ipv6_fhs: Some(Ipv6FhsVerdict {
                status: Ipv6FhsStatus::Pass,
                capture_duration_secs: 10.0,
                min_observation_secs: 5.0,
                ra_count: 5,
                advertised_routers: Vec::new(),
                findings: vec![Ipv6FhsFinding {
                    rule: "RogueRA".to_string(),
                    description: "Rogue RA detected".to_string(),
                    router: "fe80::bad".to_string(),
                    details: BTreeMap::new(),
                }],
                withheld_reason: None,
            }),
            dhcp_sanity: Some(DhcpSanityVerdict {
                status: DhcpSanityStatus::Pass,
                capture_duration_secs: 10.0,
                min_observation_secs: 5.0,
                total_dhcp_packets: 10,
                servers: Vec::new(),
                findings: Vec::new(),
                withheld_reason: None,
            }),
            ..Default::default()
        };
        let eval_pos = rule.evaluate(&ev_pos);
        assert_eq!(eval_pos.status, RuleStatus::Triggered);
        assert_eq!(eval_pos.diagnosis.unwrap().issue, DiagnosisIssue::RogueRaDhcp);

        // 3. Negative
        let ev_neg = DiagnosisEvidence {
            ipv6_fhs: Some(Ipv6FhsVerdict {
                status: Ipv6FhsStatus::Pass,
                capture_duration_secs: 10.0,
                min_observation_secs: 5.0,
                ra_count: 5,
                advertised_routers: Vec::new(),
                findings: Vec::new(),
                withheld_reason: None,
            }),
            dhcp_sanity: Some(DhcpSanityVerdict {
                status: DhcpSanityStatus::Pass,
                capture_duration_secs: 10.0,
                min_observation_secs: 5.0,
                total_dhcp_packets: 10,
                servers: vec![ObservedDhcpServer {
                    server_identifier: "192.168.1.1".to_string(),
                    source_ip: "192.168.1.1".to_string(),
                    offers_count: 1,
                    acks_count: 1,
                    offered_routes: Vec::new(),
                    dns_servers: Vec::new(),
                    routers: Vec::new(),
                }],
                findings: Vec::new(),
                withheld_reason: None,
            }),
            ..Default::default()
        };
        let eval_neg = rule.evaluate(&ev_neg);
        assert_eq!(eval_neg.status, RuleStatus::Pass);
    }

    #[test]
    fn test_rule_stp_tcn_storm() {
        let rule = RuleStpTcnStorm;

        // 1. Withheld
        assert_eq!(rule.evaluate(&DiagnosisEvidence::default()).status, RuleStatus::Withheld);

        // 2. Positive
        let ev_pos = DiagnosisEvidence {
            l2_listener: Some(L2ListenerVerdict {
                status: L2ListenerStatus::Pass,
                capture_duration_secs: 10.0,
                min_observation_secs: 5.0,
                lldp_count: 0,
                cdp_count: 0,
                stp_bpdu_count: 20,
                stp_tcn_count: 15,
                tcn_rate_per_sec: 1.5,
                discovered_switches: Vec::new(),
                findings: Vec::new(),
                withheld_reason: None,
            }),
            ..Default::default()
        };
        assert_eq!(rule.evaluate(&ev_pos).status, RuleStatus::Triggered);

        // 3. Negative
        let ev_neg = DiagnosisEvidence {
            l2_listener: Some(L2ListenerVerdict {
                status: L2ListenerStatus::Pass,
                capture_duration_secs: 10.0,
                min_observation_secs: 5.0,
                lldp_count: 0,
                cdp_count: 0,
                stp_bpdu_count: 20,
                stp_tcn_count: 0,
                tcn_rate_per_sec: 0.0,
                discovered_switches: Vec::new(),
                findings: Vec::new(),
                withheld_reason: None,
            }),
            ..Default::default()
        };
        assert_eq!(rule.evaluate(&ev_neg).status, RuleStatus::Pass);
    }

    #[test]
    fn test_rule_ptp_domain_mismatch() {
        let rule = RulePtpDomainMismatch;

        // 1. Withheld
        assert_eq!(rule.evaluate(&DiagnosisEvidence::default()).status, RuleStatus::Withheld);

        // 2. Positive
        let ev_pos = DiagnosisEvidence {
            ptp_health: Some(PtpReport {
                packets_total: 100,
                ptp_packets: 100,
                announce_count: 10,
                sync_count: 50,
                follow_up_count: 40,
                duration_secs: 10.0,
                domains_observed: vec![0, 127],
                grandmasters: Vec::new(),
                mean_correction_ns: None,
                max_correction_ns: None,
                sync_intervals: None,
                announce_intervals: None,
                verdicts: vec![PtpVerdict {
                    verdict_type: "DomainMismatch".to_string(),
                    severity: "warning".to_string(),
                    description: "Domain mismatch detected".to_string(),
                }],
                accuracy_claim: AccuracyClaim {
                    claim_made: false,
                    sub_microsecond_supported: false,
                    status: "ok".to_string(),
                    reason: "ok".to_string(),
                },
                status: "ok".to_string(),
                notes: Vec::new(),
            }),
            ..Default::default()
        };
        assert_eq!(rule.evaluate(&ev_pos).status, RuleStatus::Triggered);

        // 3. Negative
        let ev_neg = DiagnosisEvidence {
            ptp_health: Some(PtpReport {
                packets_total: 100,
                ptp_packets: 100,
                announce_count: 10,
                sync_count: 50,
                follow_up_count: 40,
                duration_secs: 10.0,
                domains_observed: vec![0],
                grandmasters: Vec::new(),
                mean_correction_ns: None,
                max_correction_ns: None,
                sync_intervals: None,
                announce_intervals: None,
                verdicts: Vec::new(),
                accuracy_claim: AccuracyClaim {
                    claim_made: false,
                    sub_microsecond_supported: false,
                    status: "ok".to_string(),
                    reason: "ok".to_string(),
                },
                status: "ok".to_string(),
                notes: Vec::new(),
            }),
            ..Default::default()
        };
        assert_eq!(rule.evaluate(&ev_neg).status, RuleStatus::Pass);
    }

    #[test]
    fn test_rule_ecmp_bucket_loss() {
        let rule = RuleEcmpBucketLoss;

        // 1. Withheld
        assert_eq!(rule.evaluate(&DiagnosisEvidence::default()).status, RuleStatus::Withheld);

        // 2. Positive
        let ev_pos = DiagnosisEvidence {
            ecmp_trace: Some(EcmpTraceReport {
                verdict: None,
                status: "completed".to_string(),
                refusal_reason: None,
                target: "1.1.1.1".to_string(),
                probes_sent: 16,
                buckets_probed: 8,
                divergent_hops: vec![3],
                faulty_buckets: vec![2, 5],
                hop_analysis: Vec::new(),
                bucket_summaries: Vec::new(),
                findings: vec!["Bucket 2 experienced 100% loss".to_string()],
            }),
            ..Default::default()
        };
        assert_eq!(rule.evaluate(&ev_pos).status, RuleStatus::Triggered);

        // 3. Negative
        let ev_neg = DiagnosisEvidence {
            ecmp_trace: Some(EcmpTraceReport {
                verdict: None,
                status: "completed".to_string(),
                refusal_reason: None,
                target: "1.1.1.1".to_string(),
                probes_sent: 16,
                buckets_probed: 8,
                divergent_hops: Vec::new(),
                faulty_buckets: Vec::new(),
                hop_analysis: Vec::new(),
                bucket_summaries: Vec::new(),
                findings: Vec::new(),
            }),
            ..Default::default()
        };
        assert_eq!(rule.evaluate(&ev_neg).status, RuleStatus::Pass);
    }

    #[test]
    fn test_rule_tls_interception() {
        let rule = RuleTlsInterception;

        // 1. Withheld
        assert_eq!(rule.evaluate(&DiagnosisEvidence::default()).status, RuleStatus::Withheld);

        // 2. Positive
        let ev_pos = DiagnosisEvidence {
            tls_audit: Some(TlsAuditReport {
                command: "tls-audit".to_string(),
                verdict: Verdict::Finding,
                findings: vec!["Private issuer observed".to_string()],
                reason: "private issuer".to_string(),
                strict: HelloOutcome::ServerHello,
                compatibility: HelloOutcome::ServerHello,
                issuer: IssuerStatus {
                    status: "private issuer".to_string(),
                    reason: "corporate proxy CA".to_string(),
                    spki_sha256: None,
                    issuer_dn: Some("CN=CorpProxy".to_string()),
                },
                sni: "example.com".to_string(),
                supplied_target: Some("1.1.1.1".to_string()),
                probed: "1.1.1.1:443".to_string(),
                requested_timeout_ms: 2000,
                applied_timeout_ms: 2000,
                requested_max_attempts: 2,
                applied_max_attempts: 2,
                attempts_used_strict: 1,
                attempts_used_compatibility: 1,
            }),
            ..Default::default()
        };
        assert_eq!(rule.evaluate(&ev_pos).status, RuleStatus::Triggered);

        // 3. Negative
        let ev_neg = DiagnosisEvidence {
            tls_audit: Some(TlsAuditReport {
                command: "tls-audit".to_string(),
                verdict: Verdict::Pass,
                findings: Vec::new(),
                reason: "authentic public CA".to_string(),
                strict: HelloOutcome::ServerHello,
                compatibility: HelloOutcome::ServerHello,
                issuer: IssuerStatus {
                    status: "public issuer".to_string(),
                    reason: "public trust root verified".to_string(),
                    spki_sha256: None,
                    issuer_dn: Some("CN=DigiCert".to_string()),
                },
                sni: "example.com".to_string(),
                supplied_target: Some("1.1.1.1".to_string()),
                probed: "1.1.1.1:443".to_string(),
                requested_timeout_ms: 2000,
                applied_timeout_ms: 2000,
                requested_max_attempts: 2,
                applied_max_attempts: 2,
                attempts_used_strict: 1,
                attempts_used_compatibility: 1,
            }),
            ..Default::default()
        };
        assert_eq!(rule.evaluate(&ev_neg).status, RuleStatus::Pass);
    }

    #[test]
    fn test_rule_dns_black_hole() {
        let rule = RuleDnsBlackHole;

        // 1. Withheld
        assert_eq!(rule.evaluate(&DiagnosisEvidence::default()).status, RuleStatus::Withheld);

        // 2. Positive
        let ev_pos = DiagnosisEvidence {
            dns_audit: Some(DnsAuditReport {
                command: "dns-audit".to_string(),
                verdict: Verdict::Finding,
                findings: vec!["nxdomain hijack".to_string()],
                reason: "NXDOMAIN query redirected to captive landing page".to_string(),
                edns: Vec::new(),
                split_horizon: NameCompare {
                    name: "test".to_string(),
                    venue_rcode: "NOERROR".to_string(),
                    public_rcode: "NOERROR".to_string(),
                    venue_answers: vec!["10.0.0.1".to_string()],
                    public_answers: vec!["10.0.0.1".to_string()],
                    venue_outcome: "ok".to_string(),
                    public_outcome: "ok".to_string(),
                },
                nxdomain: NameCompare {
                    name: "nx.test".to_string(),
                    venue_rcode: "NOERROR".to_string(),
                    public_rcode: "NXDOMAIN".to_string(),
                    venue_answers: vec!["192.168.1.1".to_string()],
                    public_answers: Vec::new(),
                    venue_outcome: "ok".to_string(),
                    public_outcome: "ok".to_string(),
                },
                supplied_name: Some("test.com".to_string()),
                venue_resolver: "192.168.1.1".to_string(),
                public_resolver: "1.1.1.1".to_string(),
                requested_timeout_ms: 2000,
                applied_timeout_ms: 2000,
                requested_max_attempts: 2,
                applied_max_attempts: 2,
            }),
            ..Default::default()
        };
        assert_eq!(rule.evaluate(&ev_pos).status, RuleStatus::Triggered);

        // 3. Negative
        let ev_neg = DiagnosisEvidence {
            dns_audit: Some(DnsAuditReport {
                command: "dns-audit".to_string(),
                verdict: Verdict::Pass,
                findings: Vec::new(),
                reason: "clean resolution".to_string(),
                edns: Vec::new(),
                split_horizon: NameCompare {
                    name: "test".to_string(),
                    venue_rcode: "NOERROR".to_string(),
                    public_rcode: "NOERROR".to_string(),
                    venue_answers: vec!["93.184.216.34".to_string()],
                    public_answers: vec!["93.184.216.34".to_string()],
                    venue_outcome: "ok".to_string(),
                    public_outcome: "ok".to_string(),
                },
                nxdomain: NameCompare {
                    name: "nx.test".to_string(),
                    venue_rcode: "NXDOMAIN".to_string(),
                    public_rcode: "NXDOMAIN".to_string(),
                    venue_answers: Vec::new(),
                    public_answers: Vec::new(),
                    venue_outcome: "ok".to_string(),
                    public_outcome: "ok".to_string(),
                },
                supplied_name: Some("test.com".to_string()),
                venue_resolver: "192.168.1.1".to_string(),
                public_resolver: "1.1.1.1".to_string(),
                requested_timeout_ms: 2000,
                applied_timeout_ms: 2000,
                requested_max_attempts: 2,
                applied_max_attempts: 2,
            }),
            ..Default::default()
        };
        assert_eq!(rule.evaluate(&ev_neg).status, RuleStatus::Pass);
    }

    #[test]
    fn test_rule_quic_blocked() {
        let rule = RuleQuicBlocked;

        // 1. Withheld
        assert_eq!(rule.evaluate(&DiagnosisEvidence::default()).status, RuleStatus::Withheld);

        // 2. Positive
        let ev_pos = DiagnosisEvidence {
            quic_audit: Some(QuicAuditReport {
                command: "quic-audit".to_string(),
                verdict: Verdict::Finding,
                findings: vec!["UDP/443 is blocked".to_string()],
                reason: "QUIC timed out while TCP succeeded".to_string(),
                tcp: SideOutcome::Ok,
                quic: SideOutcome::Silence,
                tcp_handshake_ms: Some(25),
                quic_handshake_ms: None,
                handshake_delta_p50_ms: GatedMetric::withheld("quic failed"),
                supplied_target: Some("1.1.1.1".to_string()),
                probed: "1.1.1.1".to_string(),
                requested_timeout_ms: 2000,
                applied_timeout_ms: 2000,
                requested_max_attempts: 2,
                applied_max_attempts: 2,
                quic_attempts_used: 2,
            }),
            ..Default::default()
        };
        assert_eq!(rule.evaluate(&ev_pos).status, RuleStatus::Triggered);

        // 3. Negative
        let ev_neg = DiagnosisEvidence {
            quic_audit: Some(QuicAuditReport {
                command: "quic-audit".to_string(),
                verdict: Verdict::Pass,
                findings: Vec::new(),
                reason: "both ok".to_string(),
                tcp: SideOutcome::Ok,
                quic: SideOutcome::Ok,
                tcp_handshake_ms: Some(25),
                quic_handshake_ms: Some(28),
                handshake_delta_p50_ms: GatedMetric::available(3.0),
                supplied_target: Some("1.1.1.1".to_string()),
                probed: "1.1.1.1".to_string(),
                requested_timeout_ms: 2000,
                applied_timeout_ms: 2000,
                requested_max_attempts: 2,
                applied_max_attempts: 2,
                quic_attempts_used: 1,
            }),
            ..Default::default()
        };
        assert_eq!(rule.evaluate(&ev_neg).status, RuleStatus::Pass);
    }

    #[test]
    fn test_rule_idle_tcp_lifetime_short() {
        let rule = RuleIdleTcpLifetimeShort;

        // 1. Withheld
        assert_eq!(rule.evaluate(&DiagnosisEvidence::default()).status, RuleStatus::Withheld);

        // 2. Positive
        let ev_pos = DiagnosisEvidence {
            idle_tcp: Some(IdleTcpReport {
                status: "completed".to_string(),
                verdict: "Pass".to_string(),
                target: "127.0.0.1".to_string(),
                authorized: true,
                authorization_statement: Some("authorized".to_string()),
                longest_idle_survived_secs: Some(120),
                ladder_secs: vec![60, 120, 300],
                sessions_per_step: 3,
                steps: vec![
                    IdleLadderStep { idle_secs: 60, sessions_attempted: 3, sessions_survived: 3, sessions_dropped: 0, success: true, error_detail: None },
                    IdleLadderStep { idle_secs: 120, sessions_attempted: 3, sessions_survived: 3, sessions_dropped: 0, success: true, error_detail: None },
                    IdleLadderStep { idle_secs: 300, sessions_attempted: 3, sessions_survived: 0, sessions_dropped: 3, success: false, error_detail: Some("timeout".to_string()) },
                ],
                reason: None,
            }),
            ..Default::default()
        };
        assert_eq!(rule.evaluate(&ev_pos).status, RuleStatus::Triggered);

        // 3. Negative
        let ev_neg = DiagnosisEvidence {
            idle_tcp: Some(IdleTcpReport {
                status: "completed".to_string(),
                verdict: "Pass".to_string(),
                target: "127.0.0.1".to_string(),
                authorized: true,
                authorization_statement: Some("authorized".to_string()),
                longest_idle_survived_secs: Some(600),
                ladder_secs: vec![60, 300, 600],
                sessions_per_step: 3,
                steps: vec![
                    IdleLadderStep { idle_secs: 60, sessions_attempted: 3, sessions_survived: 3, sessions_dropped: 0, success: true, error_detail: None },
                    IdleLadderStep { idle_secs: 300, sessions_attempted: 3, sessions_survived: 3, sessions_dropped: 0, success: true, error_detail: None },
                    IdleLadderStep { idle_secs: 600, sessions_attempted: 3, sessions_survived: 3, sessions_dropped: 0, success: true, error_detail: None },
                ],
                reason: None,
            }),
            ..Default::default()
        };
        assert_eq!(rule.evaluate(&ev_neg).status, RuleStatus::Pass);
    }

    #[test]
    fn test_rule_cgnat_port_risk() {
        let rule = RuleCgnatPortRisk;

        // 1. Withheld
        assert_eq!(rule.evaluate(&DiagnosisEvidence::default()).status, RuleStatus::Withheld);

        // 2. Positive
        let ev_pos = DiagnosisEvidence {
            cgnat: Some(CgnatReport {
                status: "completed".to_string(),
                verdict: "CGNAT likely".to_string(),
                gateway_audit: None,
                wan_audit: None,
                stun_audit: None,
                reasons: vec!["Gateway IP 100.64.0.1 is in RFC 6598 shared CGNAT space (100.64.0.0/10)".to_string()],
            }),
            ..Default::default()
        };
        assert_eq!(rule.evaluate(&ev_pos).status, RuleStatus::Triggered);

        // 3. Negative
        let ev_neg = DiagnosisEvidence {
            cgnat: Some(CgnatReport {
                status: "completed".to_string(),
                verdict: "not detected".to_string(),
                gateway_audit: None,
                wan_audit: None,
                stun_audit: None,
                reasons: vec!["Directly routed public address".to_string()],
            }),
            ..Default::default()
        };
        assert_eq!(rule.evaluate(&ev_neg).status, RuleStatus::Pass);
    }

    #[test]
    fn test_rule_counter_crc_without_flap() {
        let rule = RuleCounterCrcWithoutFlap;

        // 1. Withheld
        assert_eq!(rule.evaluate(&DiagnosisEvidence::default()).status, RuleStatus::Withheld);

        // 2. Positive
        let ev_pos = DiagnosisEvidence {
            counter_linux: Some(LinuxCounterReport {
                interface: Some("eth0".to_string()),
                elapsed_secs: 10.0,
                base_delta: None,
                dev_deltas: BTreeMap::new(),
                snmp_deltas: BTreeMap::new(),
                netstat_deltas: BTreeMap::new(),
                ethtool_deltas: BTreeMap::new(),
                verdicts: vec![CounterVerdict {
                    verdict: FaultVerdictKind::CrcFcsErrorsNoLinkFlap,
                    description: "CRC/FCS errors observed without link flaps".to_string(),
                    evidence: Vec::new(),
                }],
            }),
            flap_detect_flaps: Some(0),
            ..Default::default()
        };
        assert_eq!(rule.evaluate(&ev_pos).status, RuleStatus::Triggered);

        // 3. Negative
        let ev_neg = DiagnosisEvidence {
            counter_linux: Some(LinuxCounterReport {
                interface: Some("eth0".to_string()),
                elapsed_secs: 10.0,
                base_delta: None,
                dev_deltas: BTreeMap::new(),
                snmp_deltas: BTreeMap::new(),
                netstat_deltas: BTreeMap::new(),
                ethtool_deltas: BTreeMap::new(),
                verdicts: vec![CounterVerdict {
                    verdict: FaultVerdictKind::ZeroDropsAttested,
                    description: "Zero drops and errors attested".to_string(),
                    evidence: Vec::new(),
                }],
            }),
            flap_detect_flaps: Some(0),
            ..Default::default()
        };
        assert_eq!(rule.evaluate(&ev_neg).status, RuleStatus::Pass);
    }

    #[test]
    fn test_rule_coordinated_omission_tail() {
        let rule = RuleCoordinatedOmissionTail;

        // 1. Withheld
        assert_eq!(rule.evaluate(&DiagnosisEvidence::default()).status, RuleStatus::Withheld);

        // 2. Positive
        let ev_pos = DiagnosisEvidence {
            soak: Some(SoakReport {
                status: "completed".to_string(),
                refusal_reason: None,
                target: "127.0.0.1".to_string(),
                probe: SoakProbeKind::Icmp,
                total_slots_scheduled: 100,
                completed_probes: 100,
                successful_probes: 98,
                lost_probes: 2,
                loss_rate: 0.02,
                circuit_breaker_triggered: false,
                circuit_breaker_reason: None,
                rtt_p50_ms: GatedMetric::available(10.0),
                rtt_p90_ms: GatedMetric::available(25.0),
                rtt_p99_ms: GatedMetric::available(120.0),
                mean_latency_ci_ms: GatedMetric::withheld("test"),
                change_points: Vec::new(),
                findings: vec!["coordinated omission masked tail detected".to_string()],
            }),
            ..Default::default()
        };
        assert_eq!(rule.evaluate(&ev_pos).status, RuleStatus::Triggered);

        // 3. Negative
        let ev_neg = DiagnosisEvidence {
            soak: Some(SoakReport {
                status: "completed".to_string(),
                refusal_reason: None,
                target: "127.0.0.1".to_string(),
                probe: SoakProbeKind::Icmp,
                total_slots_scheduled: 100,
                completed_probes: 100,
                successful_probes: 100,
                lost_probes: 0,
                loss_rate: 0.0,
                circuit_breaker_triggered: false,
                circuit_breaker_reason: None,
                rtt_p50_ms: GatedMetric::available(10.0),
                rtt_p90_ms: GatedMetric::available(12.0),
                rtt_p99_ms: GatedMetric::available(15.0),
                mean_latency_ci_ms: GatedMetric::withheld("test"),
                change_points: Vec::new(),
                findings: Vec::new(),
            }),
            ..Default::default()
        };
        assert_eq!(rule.evaluate(&ev_neg).status, RuleStatus::Pass);
    }
}
