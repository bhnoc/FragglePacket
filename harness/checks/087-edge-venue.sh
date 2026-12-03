#!/usr/bin/env bash
# 087-edge-venue.sh
# Venue edge services, CGNAT classification, RFC 8910/8908 capport audit,
# BGP edge RPKI ROA ingest, BACnet/IP discovery, and PCI segmentation audit.
#
# Asserts:
#   1. Unit tests pass covering idle-tcp, cgnat-detect, capport-audit, bgp-edge,
#      bacnet-audit, and pci-segmentation.
#   2. CLI --help advertises all expected flags for all 6 subcommands.
#   3. Refusals: missing authorization or missing mandatory targets produce valid
#      JSON with "status": "refusal", "verdict": "NoEvidence", naming missing parameter.
#   4. idle-tcp executes against loopback mock with time ladder and verifies longest idle survived.
#   5. cgnat-detect classifies 100.64.0.0/10 and RFC 1918 chains, and runs STUN mapping behavior check.
#   6. capport-audit decodes DHCP option 114, DHCPv6 option 103, and IPv6 RA option 37.
#   7. capport-audit reports missing signalling finding when DHCP/RA lacks capport options.
#   8. capport-audit validates RFC 8908 Captive Portal JSON API fields.
#   9. bgp-edge ingests routes and ROAs, validating origins, detecting mismatches, and withholding stale data.
#  10. bacnet-audit parses BACnet/IP I-Am responses on UDP 47808 and handles truncated frames safely.
#  11. pci-segmentation probes allow/deny rules, detecting violations and NEVER claiming proof from silence.

cargo_test_edge_venue() {
    cargo test --release --lib network_tests::idle_tcp:: --manifest-path "$REPO_ROOT/Cargo.toml" "$@" && \
    cargo test --release --lib network_tests::cgnat_detect:: --manifest-path "$REPO_ROOT/Cargo.toml" "$@" && \
    cargo test --release --lib network_tests::capport_audit:: --manifest-path "$REPO_ROOT/Cargo.toml" "$@" && \
    cargo test --release --lib network_tests::bgp_edge:: --manifest-path "$REPO_ROOT/Cargo.toml" "$@" && \
    cargo test --release --lib network_tests::bacnet_audit:: --manifest-path "$REPO_ROOT/Cargo.toml" "$@" && \
    cargo test --release --lib network_tests::pci_segmentation:: --manifest-path "$REPO_ROOT/Cargo.toml" "$@"
}

check_ok "cargo test covers edge-venue network tests" cargo_test_edge_venue

# --- CLI --help checks ---
check_contains "idle-tcp advertises --target in --help" "--target" "$BIN" idle-tcp --help
check_contains "idle-tcp advertises --authorize-idle in --help" "--authorize-idle" "$BIN" idle-tcp --help
check_contains "idle-tcp advertises --ladder-secs in --help" "--ladder-secs" "$BIN" idle-tcp --help
check_contains "idle-tcp advertises --mock-loopback in --help" "--mock-loopback" "$BIN" idle-tcp --help
check_contains "idle-tcp advertises --json in --help" "--json" "$BIN" idle-tcp --help

check_contains "cgnat-detect advertises --gateway in --help" "--gateway" "$BIN" cgnat-detect --help
check_contains "cgnat-detect advertises --wan-ip in --help" "--wan-ip" "$BIN" cgnat-detect --help
check_contains "cgnat-detect advertises --stun-server in --help" "--stun-server" "$BIN" cgnat-detect --help
check_contains "cgnat-detect advertises --mock-loopback in --help" "--mock-loopback" "$BIN" cgnat-detect --help
check_contains "cgnat-detect advertises --json in --help" "--json" "$BIN" cgnat-detect --help

check_contains "capport-audit advertises --pcap in --help" "--pcap" "$BIN" capport-audit --help
check_contains "capport-audit advertises --api-fixture in --help" "--api-fixture" "$BIN" capport-audit --help
check_contains "capport-audit advertises --api-url in --help" "--api-url" "$BIN" capport-audit --help
check_contains "capport-audit advertises --json in --help" "--json" "$BIN" capport-audit --help

check_contains "bgp-edge advertises --routes in --help" "--routes" "$BIN" bgp-edge --help
check_contains "bgp-edge advertises --roas in --help" "--roas" "$BIN" bgp-edge --help
check_contains "bgp-edge advertises --as-of in --help" "--as-of" "$BIN" bgp-edge --help
check_contains "bgp-edge advertises --max-age-secs in --help" "--max-age-secs" "$BIN" bgp-edge --help
check_contains "bgp-edge advertises --json in --help" "--json" "$BIN" bgp-edge --help

check_contains "bacnet-audit advertises --pcap in --help" "--pcap" "$BIN" bacnet-audit --help
check_contains "bacnet-audit advertises --authorize-broadcast in --help" "--authorize-broadcast" "$BIN" bacnet-audit --help
check_contains "bacnet-audit advertises --broadcast-addr in --help" "--broadcast-addr" "$BIN" bacnet-audit --help
check_contains "bacnet-audit advertises --json in --help" "--json" "$BIN" bacnet-audit --help

check_contains "pci-segmentation advertises --manifest in --help" "--manifest" "$BIN" pci-segmentation --help
check_contains "pci-segmentation advertises --authorize-active in --help" "--authorize-active" "$BIN" pci-segmentation --help
check_contains "pci-segmentation advertises --mock-loopback in --help" "--mock-loopback" "$BIN" pci-segmentation --help
check_contains "pci-segmentation advertises --json in --help" "--json" "$BIN" pci-segmentation --help

# --- Refusals and NoEvidence handling ---
check_fails "idle-tcp without --authorize-idle exits non-zero" "$BIN" idle-tcp --target 127.0.0.1
check_contains "idle-tcp without authorization emits JSON refusal" '"status": "refusal"' "$BIN" idle-tcp --target 127.0.0.1 --json
check_contains "idle-tcp refusal verdict is NoEvidence" '"verdict": "NoEvidence"' "$BIN" idle-tcp --target 127.0.0.1 --json
check_contains "idle-tcp refusal names missing authorization" "requires --authorize-idle" "$BIN" idle-tcp --target 127.0.0.1 --json

check_fails "idle-tcp without --target exits non-zero" "$BIN" idle-tcp --authorize-idle "window"
check_contains "idle-tcp missing target names missing target" "missing required --target" "$BIN" idle-tcp --authorize-idle "window" --json

check_contains "cgnat-detect with no inputs emits NoEvidence" '"verdict": "NoEvidence"' "$BIN" cgnat-detect --json

check_fails "capport-audit with no inputs exits non-zero" "$BIN" capport-audit
check_contains "capport-audit with no inputs emits JSON refusal" '"status": "refusal"' "$BIN" capport-audit --json

check_fails "bgp-edge without files exits non-zero" "$BIN" bgp-edge
check_contains "bgp-edge without files emits JSON refusal" '"status": "refusal"' "$BIN" bgp-edge --json

check_fails "bacnet-audit live without --authorize-broadcast exits non-zero" "$BIN" bacnet-audit
check_contains "bacnet-audit live without authorization emits JSON refusal" '"status": "refusal"' "$BIN" bacnet-audit --json
check_contains "bacnet-audit live refusal verdict is NoEvidence" '"verdict": "NoEvidence"' "$BIN" bacnet-audit --json
check_contains "bacnet-audit refusal names missing authorization" "requires --authorize-broadcast" "$BIN" bacnet-audit --json

check_fails "pci-segmentation without --authorize-active exits non-zero" "$BIN" pci-segmentation
check_contains "pci-segmentation without authorization emits JSON refusal" '"status": "refusal"' "$BIN" pci-segmentation --json
check_contains "pci-segmentation refusal verdict is NoEvidence" '"verdict": "NoEvidence"' "$BIN" pci-segmentation --json
check_contains "pci-segmentation refusal names missing authorization" "requires --authorize-active" "$BIN" pci-segmentation --json

check_fails "pci-segmentation without --manifest exits non-zero" "$BIN" pci-segmentation --authorize-active "window"
check_contains "pci-segmentation missing manifest names missing manifest" "missing required --manifest" "$BIN" pci-segmentation --authorize-active "window" --json

# --- Functional tests against fixtures and loopback mocks ---
FIXTURES="$REPO_ROOT/harness/fixtures/edge-venue"

# 1. idle-tcp loopback mock
idle_out="$("$BIN" idle-tcp --mock-loopback --authorize-idle "approved window" --ladder-secs "0,1" --json 2>/dev/null)"
check_contains "idle-tcp loopback mock status completed" '"status": "completed"' echo "$idle_out"
check_contains "idle-tcp loopback mock verdict Pass" '"verdict": "Pass"' echo "$idle_out"
check_contains "idle-tcp records longest idle survived" '"longest_idle_survived_secs": 1' echo "$idle_out"

# 2. cgnat-detect address classification and mock STUN
cgnat_gw_out="$("$BIN" cgnat-detect --gateway 100.64.1.1 --json 2>/dev/null)"
check_contains "cgnat-detect detects 100.64.0.0/10 as CGNAT likely" '"verdict": "CGNAT likely"' echo "$cgnat_gw_out"

cgnat_clean_out="$("$BIN" cgnat-detect --wan-ip 198.51.100.1 --json 2>/dev/null)"
check_contains "cgnat-detect detects public WAN as not detected" '"verdict": "not detected"' echo "$cgnat_clean_out"

cgnat_mock_out="$("$BIN" cgnat-detect --mock-loopback --json 2>/dev/null)"
check_contains "cgnat-detect mock loopback detects CGNAT likely" '"verdict": "CGNAT likely"' echo "$cgnat_mock_out"

# 3. capport-audit fixtures and API validation
cap_clean_out="$("$BIN" capport-audit --pcap "$FIXTURES/capport_clean.pcap" --json 2>/dev/null)"
check_contains "capport-audit clean pcap status completed" '"status": "completed"' echo "$cap_clean_out"
check_contains "capport-audit clean pcap verdict Pass" '"verdict": "Pass"' echo "$cap_clean_out"
check_contains "capport-audit discovers DHCPv4 Option 114" "Dhcpv4Option114" echo "$cap_clean_out"
check_contains "capport-audit discovers DHCPv6 Option 103" "Dhcpv6Option103" echo "$cap_clean_out"
check_contains "capport-audit discovers IPv6 RA Option 37" "Ipv6RaOption37" echo "$cap_clean_out"

cap_nosig_out="$("$BIN" capport-audit --pcap "$FIXTURES/capport_missing_signalling.pcap" --json 2>/dev/null)"
check_contains "capport-audit detects MissingSignalling" '"verdict": "MissingSignalling"' echo "$cap_nosig_out"
check_contains "capport-audit reports missing signalling finding" "MissingCaptivePortalSignalling" echo "$cap_nosig_out"

cap_api_clean="$("$BIN" capport-audit --api-fixture "$FIXTURES/capport_api_valid.json" --json 2>/dev/null)"
check_contains "capport-audit valid API fixture verdict Pass" '"verdict": "Pass"' echo "$cap_api_clean"
check_contains "capport-audit validates captive field" '"captive": true' echo "$cap_api_clean"

cap_api_inv="$("$BIN" capport-audit --api-fixture "$FIXTURES/capport_api_invalid.json" --json 2>/dev/null)"
check_contains "capport-audit invalid API fixture verdict ApiInvalid" '"verdict": "ApiInvalid"' echo "$cap_api_inv"
check_contains "capport-audit reports missing captive field error" "missing required field 'captive'" echo "$cap_api_inv"

cap_trunc_out="$("$BIN" capport-audit --pcap "$FIXTURES/capport_truncated.pcap" --json 2>/dev/null)"
check_contains "capport-audit handles truncated pcap safely" '"status": "completed"' echo "$cap_trunc_out"

# 4. bgp-edge route and ROA validation
bgp_valid_out="$("$BIN" bgp-edge --routes "$FIXTURES/bgp_routes_valid.json" --roas "$FIXTURES/bgp_roas.json" --as-of 1733220050 --json 2>/dev/null)"
check_contains "bgp-edge valid route verdict Pass" '"verdict": "Pass"' echo "$bgp_valid_out"
check_contains "bgp-edge records 1 valid route" '"valid_count": 1' echo "$bgp_valid_out"

bgp_stale_out="$("$BIN" bgp-edge --routes "$FIXTURES/bgp_routes_stale.json" --roas "$FIXTURES/bgp_roas.json" --as-of 1733220050 --max-age-secs 3600 --json 2>/dev/null)"
check_contains "bgp-edge detects StaleDataWithheld" '"verdict": "StaleDataWithheld"' echo "$bgp_stale_out"
check_contains "bgp-edge records withheld count" '"withheld_count": 1' echo "$bgp_stale_out"
check_contains "bgp-edge reports stale finding" "StaleDataWithheld" echo "$bgp_stale_out"

bgp_mismatch_out="$("$BIN" bgp-edge --routes "$FIXTURES/bgp_routes_mismatch.json" --roas "$FIXTURES/bgp_roas.json" --as-of 1733220050 --json 2>/dev/null)"
check_contains "bgp-edge detects RoaInvalid on origin mismatch" '"verdict": "RoaInvalid"' echo "$bgp_mismatch_out"
check_contains "bgp-edge records invalid count" '"invalid_count": 1' echo "$bgp_mismatch_out"
check_contains "bgp-edge reports OriginAsMismatch reason" "OriginAsMismatch" echo "$bgp_mismatch_out"

# 5. bacnet-audit PCAP parse mode
bacnet_clean_out="$("$BIN" bacnet-audit --pcap "$FIXTURES/bacnet_clean.pcap" --json 2>/dev/null)"
check_contains "bacnet-audit clean pcap verdict DevicesDiscovered" '"verdict": "DevicesDiscovered"' echo "$bacnet_clean_out"
check_contains "bacnet-audit decodes device instance 2001" '"device_instance": 2001' echo "$bacnet_clean_out"
check_contains "bacnet-audit decodes vendor ID 42" '"vendor_id": 42' echo "$bacnet_clean_out"

bacnet_trunc_out="$("$BIN" bacnet-audit --pcap "$FIXTURES/bacnet_truncated.pcap" --json 2>/dev/null)"
check_contains "bacnet-audit handles truncated pcap safely" '"verdict": "NoDevicesFound"' echo "$bacnet_trunc_out"

# 6. pci-segmentation loopback mock and silence is NoEvidence
pci_mock_out="$("$BIN" pci-segmentation --mock-loopback --authorize-active "approved window" --json 2>/dev/null)"
check_contains "pci-segmentation mock loopback verdict Pass" '"verdict": "Pass"' echo "$pci_mock_out"
check_contains "pci-segmentation verifies allow rule" '"verified_allowed": 1' echo "$pci_mock_out"
check_contains "pci-segmentation verifies deny rule" '"verified_denied": 1' echo "$pci_mock_out"

pci_silence_out="$("$BIN" pci-segmentation --manifest "$FIXTURES/pci_manifest_silence.json" --authorize-active "approved window" --timeout-ms 200 --json 2>/dev/null)"
check_contains "pci-segmentation silence yields NoEvidence verdict" '"verdict": "NoEvidence"' echo "$pci_silence_out"
check_contains "pci-segmentation records silent_no_evidence count" '"silent_no_evidence": 1' echo "$pci_silence_out"
check_contains "pci-segmentation findings explain silence is not proof" "SilenceIsNoEvidence" echo "$pci_silence_out"
