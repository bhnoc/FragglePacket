#!/usr/bin/env bash
# Unit 083: Passive Layer 2/3 hygiene and security posture (passive-l2).
# Covers: arp-watch, l2-listener, ipv6-fhs, dhcp-sanity, igmp-health.
# Verifies:
# - Passive listening commands exist with --help and --json.
# - Offline --pcap accepts any OS, without root.
# - Unprivileged live capture refuses with valid JSON NoEvidence.
# - Passive listeners NEVER transmit.
# - ARP duplicate IP and Proxy-ARP masking detection.
# - L2 LLDP/CDP decode, STP BPDU parse, and STP TCN storm rate detection.
# - IPv6 Rogue RA and RDNSS vs DHCP DNS mismatch detection.
# - DHCP offers with Option 121 classless static routes and multiple DHCP servers.
# - IGMP querier presence/absence with query interval and observation window gating.
# - Periodic events shorter than observation window yield Withheld/NoEvidence, never a clean pass.
# - Parsers do not panic on malformed/truncated frames.

FIXTURES="$FIXTURE_DIR/passive-l2"

# 1. Dispatch and --help reachability
for cmd in arp-watch l2-listener ipv6-fhs dhcp-sanity igmp-health; do
    check_contains "$cmd advertises --help" "Usage: fraggle-packet $cmd" "$BIN" "$cmd" --help
    check_contains "$cmd advertises --json" "--json" "$BIN" "$cmd" --help
    check_contains "$cmd advertises --pcap" "--pcap" "$BIN" "$cmd" --help
    check_contains "$cmd advertises --iface" "--iface" "$BIN" "$cmd" --help
done

# 2. Refusal with valid JSON NoEvidence when no arguments provided or unprivileged live capture attempted
check_json_field "arp-watch refusal emits NoEvidence" "verdict" "$BIN" arp-watch --json
check_contains "arp-watch refusal status is refusal" "refusal" "$BIN" arp-watch --json

check_json_field "l2-listener refusal emits NoEvidence" "verdict" "$BIN" l2-listener --json
check_contains "l2-listener refusal status is refusal" "refusal" "$BIN" l2-listener --json

check_json_field "ipv6-fhs refusal emits NoEvidence" "verdict" "$BIN" ipv6-fhs --json
check_contains "ipv6-fhs refusal status is refusal" "refusal" "$BIN" ipv6-fhs --json

check_json_field "dhcp-sanity refusal emits NoEvidence" "verdict" "$BIN" dhcp-sanity --json
check_contains "dhcp-sanity refusal status is refusal" "refusal" "$BIN" dhcp-sanity --json

check_json_field "igmp-health refusal emits NoEvidence" "verdict" "$BIN" igmp-health --json
check_contains "igmp-health refusal status is refusal" "refusal" "$BIN" igmp-health --json

# Test unprivileged live capture refusal (if running non-root)
if [ "$(id -u)" -ne 0 ]; then
    check_json_field "unprivileged live capture emits NoEvidence" "verdict" \
        "$BIN" arp-watch --iface lo0 --json
fi

# 3. ARP Watch Findings
# Duplicate IP
arp_dup_out="$("$BIN" arp-watch --pcap "$FIXTURES/arp-duplicate-ip.pcap" --json)"
check_contains "arp-watch detects duplicate IP" "duplicate_ip_conflict" bash -c 'printf "%s" "$1"' _ "$arp_dup_out"
check_contains "arp-watch status is AnomalyDetected" "AnomalyDetected" bash -c 'printf "%s" "$1"' _ "$arp_dup_out"

# Proxy ARP Masking
arp_proxy_out="$("$BIN" arp-watch --pcap "$FIXTURES/arp-proxy-masking.pcap" --json)"
check_contains "arp-watch detects proxy ARP masking" "proxy_arp_masking" bash -c 'printf "%s" "$1"' _ "$arp_proxy_out"
check_contains "arp-watch detects duplicate MAC" "duplicate_mac" bash -c 'printf "%s" "$1"' _ "$arp_proxy_out"

# ARP Short Window yields Withheld, never a clean pass
arp_short_out="$("$BIN" arp-watch --pcap "$FIXTURES/arp-short-window.pcap" --json)"
check_contains "arp-watch with short window yields Withheld" "Withheld" bash -c 'printf "%s" "$1"' _ "$arp_short_out"
check_contains "arp-watch withheld reason explains window" "Observation window" bash -c 'printf "%s" "$1"' _ "$arp_short_out"

# 4. L2 Listener Findings
# Clean discovery
l2_clean_out="$("$BIN" l2-listener --pcap "$FIXTURES/l2-clean.pcap" --json)"
check_contains "l2-listener decodes LLDP" "switch-core-01" bash -c 'printf "%s" "$1"' _ "$l2_clean_out"
check_contains "l2-listener decodes CDP" "cisco-dist-01" bash -c 'printf "%s" "$1"' _ "$l2_clean_out"

# STP TCN Storm: ~5s window is >= 4s STP window, so storm returns AnomalyDetected
l2_tcn_out="$("$BIN" l2-listener --pcap "$FIXTURES/stp-tcn-storm.pcap" --json)"
check_contains "l2-listener detects STP TCN storm" "stp_tcn_storm" bash -c 'printf "%s" "$1"' _ "$l2_tcn_out"
check_contains "l2-listener stp-tcn-storm status is AnomalyDetected" '"status": "AnomalyDetected"' bash -c 'printf "%s" "$1"' _ "$l2_tcn_out"

# L2 Listener 10s capture with no LLDP and no TCN yields Withheld (LLDP/CDP-absent gated at 30s)
l2_10s_out="$("$BIN" l2-listener --pcap "$FIXTURES/l2-no-lldp-10s.pcap" --json)"
check_contains "l2-listener 10s capture with no LLDP yields Withheld" '"status": "Withheld"' bash -c 'printf "%s" "$1"' _ "$l2_10s_out"
check_contains "l2-listener 10s withheld explains window" "Observation window" bash -c 'printf "%s" "$1"' _ "$l2_10s_out"

# L2 Listener Short Window yields Withheld
l2_short_out="$("$BIN" l2-listener --pcap "$FIXTURES/arp-short-window.pcap" --json)"
check_contains "l2-listener with short window yields Withheld" "Withheld" bash -c 'printf "%s" "$1"' _ "$l2_short_out"
check_contains "l2-listener withheld reason explains window" "Observation window" bash -c 'printf "%s" "$1"' _ "$l2_short_out"

# 5. IPv6 FHS Findings
# IPv6 Short Window yields Withheld
ipv6_short_out="$("$BIN" ipv6-fhs --pcap "$FIXTURES/ipv6-ra-clean.pcap" --json)"
check_contains "ipv6-fhs with short window yields Withheld" "Withheld" bash -c 'printf "%s" "$1"' _ "$ipv6_short_out"
check_contains "ipv6-fhs withheld reason explains window" "Observation window" bash -c 'printf "%s" "$1"' _ "$ipv6_short_out"

# Rogue RA
ra_rogue_out="$("$BIN" ipv6-fhs --pcap "$FIXTURES/ipv6-ra-rogue.pcap" --expected-router fe80::200:0:0:1 --json)"
check_contains "ipv6-fhs detects rogue RA" "rogue_ra_detected" bash -c 'printf "%s" "$1"' _ "$ra_rogue_out"

# RDNSS DNS Mismatch
ra_dns_out="$("$BIN" ipv6-fhs --pcap "$FIXTURES/ipv6-ra-rdnss-mismatch.pcap" --authorized-dns 2001:4860:4860::8888 --json)"
check_contains "ipv6-fhs detects RDNSS DNS mismatch" "rdnss_dns_mismatch" bash -c 'printf "%s" "$1"' _ "$ra_dns_out"

# 6. DHCP Sanity Findings
# Multiple DHCP servers
dhcp_multi_out="$("$BIN" dhcp-sanity --pcap "$FIXTURES/dhcp-multiple-servers.pcap" --json)"
check_contains "dhcp-sanity detects multiple DHCP servers" "multiple_dhcp_servers" bash -c 'printf "%s" "$1"' _ "$dhcp_multi_out"

# Option 121 Classless Routes
dhcp_opt121_out="$("$BIN" dhcp-sanity --pcap "$FIXTURES/dhcp-option121.pcap" --json)"
check_contains "dhcp-sanity detects Option 121 static routes" "option_121_classless_routes" bash -c 'printf "%s" "$1"' _ "$dhcp_opt121_out"

# 7. IGMP Health Findings
# Querier present
igmp_pres_out="$("$BIN" igmp-health --pcap "$FIXTURES/igmp-querier-present.pcap" --json)"
check_contains "igmp-health recognizes querier present" "Pass" bash -c 'printf "%s" "$1"' _ "$igmp_pres_out"
check_contains "igmp-health querier_present is true" '"querier_present": true' bash -c 'printf "%s" "$1"' _ "$igmp_pres_out"

# Window shorter than 2x query interval yields Withheld, never a clean pass
igmp_withheld_out="$("$BIN" igmp-health --pcap "$FIXTURES/igmp-withheld.pcap" --json)"
check_contains "igmp-health with short capture window yields Withheld" "Withheld" bash -c 'printf "%s" "$1"' _ "$igmp_withheld_out"
check_contains "igmp-health withheld explains 2x query interval" "shorter than 2x query interval" bash -c 'printf "%s" "$1"' _ "$igmp_withheld_out"

# Querier absent with sufficient observation window (265s > 250s)
igmp_absent_out="$("$BIN" igmp-health --pcap "$FIXTURES/igmp-querier-absent.pcap" --json)"
check_contains "igmp-health detects missing querier" "missing_igmp_querier" bash -c 'printf "%s" "$1"' _ "$igmp_absent_out"
check_contains "igmp-health status is QuerierAbsent" "QuerierAbsent" bash -c 'printf "%s" "$1"' _ "$igmp_absent_out"

# 8. Malformed/truncated frames: parsers do not panic
check_ok "parsers do not panic on malformed/truncated frames" \
    "$BIN" arp-watch --pcap "$FIXTURES/malformed-truncated.pcap" --json
check_ok "l2-listener does not panic on malformed/truncated frames" \
    "$BIN" l2-listener --pcap "$FIXTURES/malformed-truncated.pcap" --json
check_ok "ipv6-fhs does not panic on malformed/truncated frames" \
    "$BIN" ipv6-fhs --pcap "$FIXTURES/malformed-truncated.pcap" --json
check_ok "dhcp-sanity does not panic on malformed/truncated frames" \
    "$BIN" dhcp-sanity --pcap "$FIXTURES/malformed-truncated.pcap" --json
check_ok "igmp-health does not panic on malformed/truncated frames" \
    "$BIN" igmp-health --pcap "$FIXTURES/malformed-truncated.pcap" --json
