#!/usr/bin/env bash
# 093-cable-wire.sh
# Ethernet physical layer cable diagnostics via Time Domain Reflectometry (`cable-tdr`).
#
# Asserts:
#   1. Unit tests pass covering pure parsing, status classification, distance extraction,
#      pinched-pair link cross-checks, unsupported driver handling, and panic resistance.
#   2. CLI --help advertises all expected flags and states DISRUPTIVE link drop warning.
#   3. Refuses without --authorize-disruptive by default with valid JSON NoEvidence.
#   4. Clean fixture reports PASS with 4 healthy pairs.
#   5. Pinched cable fixture (Grimlin 6) reports FAIL, open circuit fault distances,
#      and cross-checks negotiated 100 Mbps against max advertised 1000 Mbps.
#   6. Short and impedance mismatch fixture reports pair faults with distance.
#   7. Numeric pair fixture (Turris / LPC format) normalizes pairs into Pair A-D.
#   8. Unsupported driver/PHY output reports NoEvidence (not Pass).
#   9. Malformed input never panics and returns valid JSON NoEvidence refusal.

cargo_test_cable_wire() {
    cargo test --release --lib --manifest-path "$REPO_ROOT/Cargo.toml" -- network_tests::cable_tdr::
}
check_ok "cargo test covers cable-tdr unit tests" cargo_test_cable_wire

# --- CLI --help and disruptive warning ---
check_contains "cable-tdr advertises --interface in --help" "--interface" "$BIN" cable-tdr --help
check_contains "cable-tdr advertises --authorize-disruptive in --help" "--authorize-disruptive" "$BIN" cable-tdr --help
check_contains "cable-tdr advertises --fixture in --help" "--fixture" "$BIN" cable-tdr --help
check_contains "cable-tdr advertises --from-fixture in --help" "--from-fixture" "$BIN" cable-tdr --help
check_contains "cable-tdr advertises --ethtool-fixture in --help" "--ethtool-fixture" "$BIN" cable-tdr --help
check_contains "cable-tdr advertises --json in --help" "--json" "$BIN" cable-tdr --help
check_contains "cable-tdr warns that test drops link in --help" "drops link" "$BIN" cable-tdr --help

# --- Refusal without --authorize-disruptive ---
check_fails "cable-tdr refuses without --authorize-disruptive" "$BIN" cable-tdr --interface eth0
check_contains "refusal message explains authorization requirement" "--authorize-disruptive" "$BIN" cable-tdr --interface eth0
check_contains "refusal in JSON mode emits valid NoEvidence verdict" '"verdict": "NoEvidence"' "$BIN" cable-tdr --interface eth0 --json
check_contains "refusal in JSON mode has status refusal" '"status": "refusal"' "$BIN" cable-tdr --interface eth0 --json

# --- Fixture: Clean 4-pair cable ---
fix_dir="$FIXTURE_DIR/cable-wire"
check_ok "clean cable test fixture succeeds" \
    "$BIN" cable-tdr --fixture "$fix_dir/cable_test_clean.txt" --ethtool-fixture "$fix_dir/ethtool_gigabit_link.txt"
check_contains "clean cable reports PASS verdict" "PASS" \
    "$BIN" cable-tdr --fixture "$fix_dir/cable_test_clean.txt" --ethtool-fixture "$fix_dir/ethtool_gigabit_link.txt"
check_contains "clean cable in JSON mode emits Pass" '"verdict": "Pass"' \
    "$BIN" cable-tdr --fixture "$fix_dir/cable_test_clean.txt" --ethtool-fixture "$fix_dir/ethtool_gigabit_link.txt" --json

# --- Fixture: Pinched pair (Grimlin 6: Cat6 damaged, Pairs C & D open, link drops 1000->100) ---
check_ok "pinched pair fixture runs" \
    "$BIN" cable-tdr --fixture "$fix_dir/cable_test_pinched_open.txt" --ethtool-fixture "$fix_dir/ethtool_downgraded_100m.txt"
check_contains "pinched pair fixture reports FAIL verdict" "FAIL" \
    "$BIN" cable-tdr --fixture "$fix_dir/cable_test_pinched_open.txt" --ethtool-fixture "$fix_dir/ethtool_downgraded_100m.txt"
check_contains "pinched pair reports Open Circuit on Pair C" "Pair C: Open Circuit" \
    "$BIN" cable-tdr --fixture "$fix_dir/cable_test_pinched_open.txt" --ethtool-fixture "$fix_dir/ethtool_downgraded_100m.txt"
check_contains "pinched pair reports fault distance" "14.50m / 1450cm" \
    "$BIN" cable-tdr --fixture "$fix_dir/cable_test_pinched_open.txt" --ethtool-fixture "$fix_dir/ethtool_downgraded_100m.txt"
check_contains "pinched pair raises Pinched Cable Pair finding" "Pinched Cable Pair" \
    "$BIN" cable-tdr --fixture "$fix_dir/cable_test_pinched_open.txt" --ethtool-fixture "$fix_dir/ethtool_downgraded_100m.txt"
check_contains "pinched pair explains negotiated 100 below max advertised 1000" "negotiated 100 Mbps below maximum advertised 1000 Mbps" \
    "$BIN" cable-tdr --fixture "$fix_dir/cable_test_pinched_open.txt" --ethtool-fixture "$fix_dir/ethtool_downgraded_100m.txt"

# --- Fixture: Short and Impedance Mismatch ---
check_contains "short circuit detected on Pair B" "Pair B: Short" \
    "$BIN" cable-tdr --fixture "$fix_dir/cable_test_short.txt"
check_contains "impedance mismatch detected on Pair C" "Pair C: Impedance Mismatch" \
    "$BIN" cable-tdr --fixture "$fix_dir/cable_test_short.txt"
check_contains "impedance mismatch distance reported" "5.30m / 530cm" \
    "$BIN" cable-tdr --fixture "$fix_dir/cable_test_short.txt"

# --- Fixture: Numeric pair format normalization ---
check_contains "numeric pairs normalized to Pair A" "Pair A: OK" \
    "$BIN" cable-tdr --fixture "$fix_dir/cable_test_numeric_pairs.txt"
check_contains "numeric pairs normalized to Pair C open" "Pair C: Open Circuit" \
    "$BIN" cable-tdr --fixture "$fix_dir/cable_test_numeric_pairs.txt"

# --- Fixture: Unsupported driver / PHY is NoEvidence (not Pass) ---
check_contains "unsupported driver reports NO EVIDENCE" "NO EVIDENCE" \
    "$BIN" cable-tdr --fixture "$fix_dir/cable_test_unsupported.txt"
check_contains "unsupported driver JSON reports NoEvidence" '"verdict": "NoEvidence"' \
    "$BIN" cable-tdr --fixture "$fix_dir/cable_test_unsupported.txt" --json
check_contains "unsupported driver explains Operation not supported" "Operation not supported" \
    "$BIN" cable-tdr --fixture "$fix_dir/cable_test_unsupported.txt" --json

# --- Fixture: Malformed garbage never panics ---
check_contains "malformed fixture reports NoEvidence" '"verdict": "NoEvidence"' \
    "$BIN" cable-tdr --fixture "$fix_dir/cable_test_malformed.txt" --json

# --- Registry parity check ---
check_contains "cable-tdr is registered with LinuxForLiveSampling" \
    'Cmd { name: "cable-tdr", bucket: Bucket::Infrastructure, required_inputs: &[], emits_json: true, platform: Platform::LinuxForLiveSampling, needs_privilege: true' \
    grep 'name: "cable-tdr"' "$REPO_ROOT/src/ui_bridge/registry.rs"
