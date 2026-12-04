#!/usr/bin/env bash
# Unit 082: State-in-point device telemetry ingest and drift validation.
# Locks: schema validation for fragglepacket-telemetry-v1; JSON-path error locations;
# deterministic fault rules (duplex, FCS without flap, STP TCN storm, MAC flap,
# PoE exhaustion, DHCP scope exhaustion, MAC table capacity, ghost clients,
# firmware skew, clock drift, syslog mnemonics); intent-vs-observed drift (VLAN, MTU,
# admin state); rule withholding on absent fields; freshness gating against stale data.

check_ok "cargo test covers telemetry ingest and drift logic" \
    cargo test --release --lib network_tests::telemetry_ --manifest-path "$REPO_ROOT/Cargo.toml"

check_contains "ingest advertises --class and --file" "--class" "$BIN" ingest --help
check_contains "ingest advertises --dir" "--dir" "$BIN" ingest --help
check_contains "ingest advertises --json" "--json" "$BIN" ingest --help
check_contains "drift advertises --intent and --observed" "--intent" "$BIN" drift --help
check_contains "drift advertises --json" "--json" "$BIN" drift --help

FIXTURES="$FIXTURE_DIR/ingest-drift"

# --- 1. Schema Validation & JSON-Path Errors ---
malformed_out="$("$BIN" ingest --file "$FIXTURES/malformed.json" 2>&1)"
check_contains "malformed file reports schema_version error path" "$.schema_version" bash -c 'printf "%s" "$1"' _ "$malformed_out"
check_contains "malformed file reports device_class error path" "$.device_class" bash -c 'printf "%s" "$1"' _ "$malformed_out"
check_contains "malformed file reports records error path" "$.records" bash -c 'printf "%s" "$1"' _ "$malformed_out"

# --- 2. Freshness Gating ---
stale_out="$("$BIN" ingest --file "$FIXTURES/stale.json" 2>&1)"
check_contains "stale telemetry is surfaced as STALE" "STALE" bash -c 'printf "%s" "$1"' _ "$stale_out"
check_contains "findings from stale telemetry are withheld" "WITHHELD" bash -c 'printf "%s" "$1"' _ "$stale_out"
check_contains "staleness note mentions freshness rule" "freshness rule" bash -c 'printf "%s" "$1"' _ "$stale_out"

# --- 3. Telemetry Ingest Device Classes & Rules ---
# Switch port: duplex mismatch and FCS without flap
switch_out="$("$BIN" ingest --max-age-secs 3153600000 --file "$FIXTURES/switch_port.json" 2>&1)"
check_contains "detects duplex mismatch from late collisions" "Late collisions detected" bash -c 'printf "%s" "$1"' _ "$switch_out"
check_contains "detects FCS errors without link flap" "fcs_errors_without_flap" bash -c 'printf "%s" "$1"' _ "$switch_out"

# AP radio: firmware version skew
ap_out="$("$BIN" ingest --max-age-secs 3153600000 --file "$FIXTURES/ap_radio.json" 2>&1)"
check_contains "detects firmware version skew" "firmware_version_skew" bash -c 'printf "%s" "$1"' _ "$ap_out"

# Client table: ghost clients
client_out="$("$BIN" ingest --max-age-secs 3153600000 --file "$FIXTURES/client_table.json" 2>&1)"
check_contains "detects ghost clients" "ghost_clients" bash -c 'printf "%s" "$1"' _ "$client_out"

# DHCP scope: scope exhaustion
dhcp_out="$("$BIN" ingest --max-age-secs 3153600000 --file "$FIXTURES/dhcp_scope.json" 2>&1)"
check_contains "detects DHCP scope exhaustion" "dhcp_scope_exhaustion" bash -c 'printf "%s" "$1"' _ "$dhcp_out"

# PoE budget: power denied events and budget exhaustion
poe_out="$("$BIN" ingest --max-age-secs 3153600000 --file "$FIXTURES/poe_budget.json" 2>&1)"
check_contains "detects PoE budget exhaustion and deny events" "poe_budget_exhaustion" bash -c 'printf "%s" "$1"' _ "$poe_out"

# STP state: TCN storm
stp_out="$("$BIN" ingest --max-age-secs 3153600000 --file "$FIXTURES/stp_state.json" 2>&1)"
check_contains "detects STP topology change storm" "stp_topology_change_storm" bash -c 'printf "%s" "$1"' _ "$stp_out"

# MAC table: MAC flap and table capacity
mac_out="$("$BIN" ingest --max-age-secs 3153600000 --file "$FIXTURES/mac_table.json" 2>&1)"
check_contains "detects MAC flap" "mac_flap" bash -c 'printf "%s" "$1"' _ "$mac_out"
check_contains "detects MAC table capacity limit" "mac_table_capacity" bash -c 'printf "%s" "$1"' _ "$mac_out"

# Device system: clock drift
clock_out="$("$BIN" ingest --max-age-secs 3153600000 --file "$FIXTURES/device_system.json" 2>&1)"
check_contains "detects device clock offset and ntp unsynced" "device_clock_offset" bash -c 'printf "%s" "$1"' _ "$clock_out"

# Syslog events: mnemonic matcher
syslog_out="$("$BIN" ingest --max-age-secs 3153600000 --file "$FIXTURES/syslog_events.json" 2>&1)"
check_contains "syslog matches err-disable" "syslog_err-disable" bash -c 'printf "%s" "$1"' _ "$syslog_out"
check_contains "syslog matches mac-flap" "syslog_mac-flap" bash -c 'printf "%s" "$1"' _ "$syslog_out"
check_contains "syslog matches poe-deny" "syslog_poe-deny" bash -c 'printf "%s" "$1"' _ "$syslog_out"

# --- 4. Intent vs Observed Drift ---
drift_out="$("$BIN" drift --max-age-secs 3153600000 --intent "$FIXTURES/intent.json" --observed "$FIXTURES/observed_drift.json" 2>&1)"
check_contains "detects access VLAN drift" "access_vlan_drift" bash -c 'printf "%s" "$1"' _ "$drift_out"
check_contains "detects MTU drift" "mtu_drift" bash -c 'printf "%s" "$1"' _ "$drift_out"
check_contains "detects trunk allowed VLANs drift" "trunk_allowed_vlans_drift" bash -c 'printf "%s" "$1"' _ "$drift_out"
check_contains "detects rogue active port admin state drift" "port_admin_state_drift" bash -c 'printf "%s" "$1"' _ "$drift_out"
check_contains "withholds drift rule when required fields absent" "WITHHELD" bash -c 'printf "%s" "$1"' _ "$drift_out"

# --- 5. JSON Output Format ---
check_json_field "ingest json carries files_scanned" "files_scanned" \
    "$BIN" ingest --max-age-secs 3153600000 --file "$FIXTURES/switch_port.json" --json
check_json_field "ingest json carries findings array" "file_results.0.findings.0.rule" \
    "$BIN" ingest --max-age-secs 3153600000 --file "$FIXTURES/switch_port.json" --json
check_json_field "drift json carries total_drift_findings" "total_drift_findings" \
    "$BIN" drift --max-age-secs 3153600000 --intent "$FIXTURES/intent.json" --observed "$FIXTURES/observed_drift.json" --json
check_json_field "drift json carries results" "results.0.findings.0.rule" \
    "$BIN" drift --max-age-secs 3153600000 --intent "$FIXTURES/intent.json" --observed "$FIXTURES/observed_drift.json" --json
