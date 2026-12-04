#!/usr/bin/env bash
# Check 096: Infrastructure Operations (infra-signatures, infra-ztp, infra-correlate, infra-collect)
# Offline validation using fixtures; does not call the live adapter or network.

set -uo pipefail

# Helper to extract JSON from command output (skips version banner)
parse_json() {
    sed -n '/^{/,$p' | python3 -c "$1" 2>/dev/null
}

# --- 1. Four subcommands exist and answer --help ---
for cmd in infra-signatures infra-ztp infra-correlate infra-collect; do
    check_ok "$cmd answers --help" "$BIN" "$cmd" --help
done

# --- 2. Refusal on missing inputs produces valid JSON with verdict NoEvidence ---
check_contains "infra-signatures refuses missing input with valid JSON NoEvidence" '"verdict": "NoEvidence"' \
    "$BIN" infra-signatures --json

check_contains "infra-ztp refuses missing input with valid JSON NoEvidence" '"verdict": "NoEvidence"' \
    "$BIN" infra-ztp --json

check_contains "infra-correlate refuses missing input with valid JSON NoEvidence" '"verdict": "NoEvidence"' \
    "$BIN" infra-correlate --json

check_contains "infra-collect refuses missing auth with valid JSON NoEvidence" '"verdict": "NoEvidence"' \
    "$BIN" infra-collect --json

# --- 3. infra-collect safety gates: authorization, allowlist, no credential flags ---
check_lacks "infra-collect has no --password credential flag" "--password" \
    "$BIN" infra-collect --help

check_lacks "infra-collect has no --secret credential flag" "--secret" \
    "$BIN" infra-collect --help

check_lacks "infra-collect has no --private-key credential flag" "--private-key" \
    "$BIN" infra-collect --help

W="$WORK_DIR/infra-collect-test"
rm -rf "$W"
mkdir -p "$W"

collect_out="$("$BIN" infra-collect --authorize-read-infra "QA authorized audit" \
    --from-adapter-json "$FIXTURE_DIR/infra-ops/adapter_sample.json" \
    --out-dir "$W" --json)"

# Assert no credentials reach stdout
check_lacks "infra-collect stdout scrubs password" "supersecretpass" echo "$collect_out"
check_lacks "infra-collect stdout scrubs Bearer" "eyJhbGci" echo "$collect_out"
check_lacks "infra-collect stdout scrubs CVAAS_KEY" "cv_prod_key_12345" echo "$collect_out"
check_lacks "infra-collect stdout scrubs hash" '$6$rounds=5000' echo "$collect_out"

# Assert no credentials reach generated files
check_lacks "syslog_events.json scrubs password" "supersecretpass" cat "$W/syslog_events.json"
check_lacks "syslog_events.json scrubs Bearer" "eyJhbGci" cat "$W/syslog_events.json"
check_lacks "syslog_events.json scrubs CVAAS_KEY" "cv_prod_key_12345" cat "$W/syslog_events.json"
check_lacks "syslog_events.json scrubs hash" '$6$rounds=5000' cat "$W/syslog_events.json"

# Check schema conformance and wireless withholding in collect report
check_contains "infra-collect generated telemetry-v1 syslog_events" "fragglepacket-telemetry-v1" cat "$W/syslog_events.json"
check_contains "infra-collect generated telemetry-v1 switch_port" "fragglepacket-telemetry-v1" cat "$W/switch_port.json"
check_contains "infra-collect explicitly withholds wireless CV-CUE" "Wireless (CV-CUE) is out of scope" echo "$collect_out"

# --- 4. infra-ztp state machine: NO STREAM not healthy, missing fact withholds ---
ztp_json="$("$BIN" infra-ztp --fixture "$FIXTURE_DIR/infra-ops/ztp_fixture.json" --json)"

# Verify NO STREAM is never healthy
nostream_healthy="$(echo "$ztp_json" | parse_json "import sys,json; d=json.load(sys.stdin); print(next(x['healthy'] for x in d['devices'] if x['device_id']=='sw-prod-02'))")"
if [ "$nostream_healthy" = "False" ]; then
    pass "infra-ztp NO STREAM state never reads as healthy"
else
    fail "infra-ztp NO STREAM state never reads as healthy" "expected False, got $nostream_healthy"
fi

# Verify missing fact withholds with named reason
missing_reason="$(echo "$ztp_json" | parse_json "import sys,json; d=json.load(sys.stdin); print(next(x.get('withheld_reason') or '' for x in d['devices'] if x['device_id']=='sw-ztp-missing'))")"
if [ "$missing_reason" = "missing fact: stub_config_seen" ]; then
    pass "infra-ztp missing fact withholds state with named reason"
else
    fail "infra-ztp missing fact withholds state with named reason" "got '$missing_reason'"
fi

# --- 5. infra-correlate: wording rule, withholding, and source disagreement ---
corr_json="$("$BIN" infra-correlate --fixture "$FIXTURE_DIR/infra-ops/correlation_fixture.json" --json)"

# Mechanism names rollback: wording says caused
check_contains "infra-correlate mechanism log line says caused" "caused" \
    echo "$corr_json" | parse_json "import sys,json; d=json.load(sys.stdin); print([x['wording'] for x in d['events_in_window'] if 'commit-timer' in x['raw_text']][0])"

# Non-mechanism log line: wording says coincides with, NEVER caused
non_mech_wording="$(echo "$corr_json" | parse_json "import sys,json; d=json.load(sys.stdin); print([x['wording'] for x in d['events_in_window'] if 'Ethernet1' in x['raw_text']][0])")"
if grep -qF "coincides with" <<<"$non_mech_wording" && ! grep -qF "caused" <<<"$non_mech_wording"; then
    pass "infra-correlate non-mechanism event says coincides with and never caused"
else
    fail "infra-correlate non-mechanism event says coincides with and never caused" "wording: $non_mech_wording"
fi

# Evidence older than window is withheld
check_contains "infra-correlate withholds evidence older than test window" "is older than test window start" \
    echo "$corr_json"

# Evidence with unknown UTC offset is withheld
check_contains "infra-correlate withholds evidence with unknown UTC offset" "unknown UTC offset" \
    echo "$corr_json"

# Disagreement >2s produces finding, not a winner
check_contains "infra-correlate source disagreement >2s produces finding" "Source disagreement:" \
    echo "$corr_json"
check_contains "infra-correlate source disagreement picks no winner" "neither source declared winner" \
    echo "$corr_json"

# --- 6. infra-signatures: classification, unclassified counts, mass events ---
sig_json="$("$BIN" infra-signatures --fixture "$FIXTURE_DIR/infra-ops/eos_sample.log" --json)"

# Verify classified vs unclassified counts
check_contains "infra-signatures counts unclassified lines" '"unclassified_lines": 2' echo "$sig_json"

# Verify mass event detection (3 devices within <= 5s)
check_contains "infra-signatures detects mass events" '"device_count": 3' echo "$sig_json"
check_contains "infra-signatures mass event observation says coincides" "coincides across 3 distinct devices" echo "$sig_json"
check_lacks "infra-signatures never claims cause for mass events" "caused" echo "$sig_json"

rm -rf "$W"
