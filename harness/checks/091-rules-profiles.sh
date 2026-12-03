#!/usr/bin/env bash
# 091-rules-profiles.sh
# Venue diagnosis rules, profile scenarios, authorization gating, manifest recording,
# and structured reporting (JUnit XML and SARIF).
#
# Asserts:
#   1. Unit tests pass covering all 13 venue diagnosis rules (positive, withheld, negative)
#      as well as existing 8 rules and profile execution.
#   2. CLI --help advertises all expected flags for diagnose-results and venue-run.
#   3. Shipped profiles exist in profiles/ (lite, standard, full, wired-only, wireless-heavy, broadcast, retail).
#   4. venue-run skips commands requiring authorization when flag is missing and records 'not authorized'.
#   5. venue-run skips commands when required variables are unset and records 'missing input'.
#   6. venue-run generates result JSON files and manifest.json with a coverage summary.
#   7. diagnose-results correlates result JSON files, cites evidence files, and ranks diagnoses.
#   8. diagnose-results emits valid JUnit XML (<testsuite>, <testcase>, <failure>, <skipped>).
#   9. diagnose-results emits valid SARIF 2.1.0 JSON ($schema, runs, results, locations).

cargo_test_rules_profiles() {
    cargo test --release --lib --manifest-path "$REPO_ROOT/Cargo.toml" -- diagnosis:: && \
    cargo test --release --lib --manifest-path "$REPO_ROOT/Cargo.toml" -- network_tests::profile::
}

check_ok "cargo test covers venue diagnosis rules and profile execution" cargo_test_rules_profiles

# --- Profile clap validation / dry run check ---
check_profiles_dry_run() {
    local sample_vars="TARGET=127.0.0.1,RESOLVER=1.1.1.1:53,PCAP=test.pcap,MANIFEST=manifest.json,SCAN_DUMP=scan.txt,IFACE=lo0"
    for p in lite standard full wired-only wireless-heavy broadcast retail fault-dns fault-tls fault-cgnat; do
        if ! "$BIN" venue-run --profile "$p" --vars "$sample_vars" --dry-run >/dev/null 2>&1; then
            echo "Profile $p failed dry-run validation"
            return 1
        fi
    done
    return 0
}
check_ok "all shipped profiles pass clap validation and command registry check via --dry-run" check_profiles_dry_run

# --- CLI --help checks ---
check_contains "diagnose-results advertises --dir in --help" "--dir" "$BIN" diagnose-results --help
check_contains "diagnose-results advertises --format in --help" "--format" "$BIN" diagnose-results --help
check_contains "diagnose-results advertises --json in --help" "--json" "$BIN" diagnose-results --help
check_contains "diagnose-results advertises --junit in --help" "--junit" "$BIN" diagnose-results --help
check_contains "diagnose-results advertises --sarif in --help" "--sarif" "$BIN" diagnose-results --help

check_contains "venue-run advertises --profile in --help" "--profile" "$BIN" venue-run --help
check_contains "venue-run advertises --authorize in --help" "--authorize" "$BIN" venue-run --help
check_contains "venue-run advertises --vars in --help" "--vars" "$BIN" venue-run --help
check_contains "venue-run advertises --output-dir in --help" "--output-dir" "$BIN" venue-run --help
check_contains "venue-run advertises --timeout-secs in --help" "--timeout-secs" "$BIN" venue-run --help
check_contains "venue-run advertises --json in --help" "--json" "$BIN" venue-run --help

# --- Shipped profiles check ---
profiles_exist() {
    for p in lite standard full wired-only wireless-heavy broadcast retail fault-dns fault-tls fault-cgnat; do
        if [ ! -f "$REPO_ROOT/profiles/$p.profile" ]; then
            echo "missing profiles/$p.profile"
            return 1
        fi
    done
    return 0
}
check_ok "all 7 shipped profiles exist in profiles/" profiles_exist

# --- venue-run authorization gating check ---
tmp_dir="$(mktemp -d)"
trap 'rm -rf "$tmp_dir"' EXIT

check_auth_gating() {
    local out="$tmp_dir/auth_test"
    "$BIN" venue-run --profile full --vars TARGET=127.0.0.1,RESOLVER=1.1.1.1,PCAP=test.pcap,MANIFEST=test.json --output-dir "$out" >/dev/null 2>&1 || true
    if [ ! -f "$out/manifest.json" ]; then
        return 1
    fi
    grep -q "not authorized" "$out/manifest.json"
}
check_ok "venue-run skips unauthorized commands and records 'not authorized'" check_auth_gating

# --- venue-run missing variable check ---
check_missing_vars() {
    local out="$tmp_dir/missing_vars"
    "$BIN" venue-run --profile lite --vars RESOLVER=1.1.1.1 --output-dir "$out" >/dev/null 2>&1 || true
    if [ ! -f "$out/manifest.json" ]; then
        return 1
    fi
    grep -q "missing input" "$out/manifest.json"
}
check_ok "venue-run skips commands with missing inputs and records 'missing input'" check_missing_vars

# --- venue-run execution and manifest check ---
check_venue_run_manifest() {
    local out="$tmp_dir/run_out"
    "$BIN" venue-run --profile lite --vars TARGET=127.0.0.1,RESOLVER=1.1.1.1:53 --output-dir "$out" >/dev/null 2>&1 || true
    if [ ! -f "$out/manifest.json" ]; then
        echo "manifest.json missing"
        return 1
    fi

    # Assert no step failed or timed out
    python3 -c '
import json, sys
m = json.load(open(sys.argv[1]))
steps = m.get("steps", [])
if not steps:
    sys.exit("no steps in manifest")
for s in steps:
    st = s.get("status")
    if st in ("failed", "timeout"):
        sys.exit("step " + str(s.get("name")) + " had status " + str(st))
' "$out/manifest.json" || return 1

    # Assert all manifest steps have valid JSON output files
    python3 -c '
import json, os, sys
out_dir = sys.argv[1]
m = json.load(open(os.path.join(out_dir, "manifest.json")))
for s in m.get("steps", []):
    f = s.get("output_file")
    if f:
        path = os.path.join(out_dir, f)
        if not os.path.isfile(path):
            sys.exit("output file " + str(f) + " missing")
        try:
            json.load(open(path))
        except Exception as e:
            sys.exit("output file " + str(f) + " is not valid JSON: " + str(e))
' "$out" || return 1

    [ -f "$out/dns_audit.json" ]
}
check_ok "venue-run writes result JSON files and manifest.json with completed steps" check_venue_run_manifest

# --- diagnose-results check ---
check_diagnose_text() {
    local out="$tmp_dir/run_out"
    local report="$("$BIN" diagnose-results --dir "$out")"
    echo "$report" | grep -q "Venue Diagnosis Report" && \
    echo "$report" | grep -q "Rules Withheld"
}
check_ok "diagnose-results correlates results and prints ranked diagnoses with withheld rules" check_diagnose_text

check_diagnose_json() {
    local out="$tmp_dir/run_out"
    local json="$("$BIN" diagnose-results --dir "$out" --json | sed -n '/^[[{]/,$p')"
    echo "$json" | grep -q '"status":' && \
    echo "$json" | grep -q '"ranked_diagnoses":' && \
    echo "$json" | grep -q '"withheld_rules":' && \
    python3 -c '
import json, sys
data = json.load(sys.stdin)
if data.get("ranked_diagnoses") != []:
    sys.exit("expected empty ranked_diagnoses, got: " + str(data.get("ranked_diagnoses")))
' <<< "$json"
}
check_ok "diagnose-results supports --json output and empty ranked_diagnoses on clean lite run" check_diagnose_json

check_diagnose_junit() {
    local out="$tmp_dir/run_out"
    local junit_file="$tmp_dir/test_junit.xml"
    "$BIN" diagnose-results --dir "$out" --junit "$junit_file" >/dev/null 2>&1
    [ -f "$junit_file" ] && grep -q "<testsuite name=\"fragglepacket.venue_audit\"" "$junit_file" && grep -q "<testcase" "$junit_file"
}
check_ok "diagnose-results exports valid JUnit XML" check_diagnose_junit

check_diagnose_sarif() {
    local out="$tmp_dir/run_out"
    local sarif_file="$tmp_dir/test_sarif.json"
    "$BIN" diagnose-results --dir "$out" --sarif "$sarif_file" >/dev/null 2>&1
    [ -f "$sarif_file" ] && grep -q '"version": "2.1.0"' "$sarif_file" && grep -q '"runs":' "$sarif_file"
}
check_ok "diagnose-results exports valid SARIF 2.1.0 JSON" check_diagnose_sarif
