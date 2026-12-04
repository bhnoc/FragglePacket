#!/usr/bin/env bash
# 092-impair-harness.sh
# Synthetic network impairment fixtures, pure-Rust loopback shim, netns plan generation,
# and detector self-validation.

cargo_test_impair_harness() {
    cargo test --release --lib --manifest-path "$REPO_ROOT/Cargo.toml" -- impair_harness
}

check_ok "cargo test covers impair_harness logic, shim proxy, and netns plan generation" cargo_test_impair_harness

# 1. CLI help advertisement
check_contains "impair-harness advertises --scenario" "--scenario" "$BIN" impair-harness --help
check_contains "impair-harness advertises --backend" "--backend" "$BIN" impair-harness --help
check_contains "impair-harness advertises --quick" "--quick" "$BIN" impair-harness --help
check_contains "impair-harness advertises --seed" "--seed" "$BIN" impair-harness --help
check_contains "impair-harness advertises --repeats" "--repeats" "$BIN" impair-harness --help
check_contains "impair-harness advertises --authorize-root" "--authorize-root" "$BIN" impair-harness --help
check_contains "impair-harness advertises --list" "--list" "$BIN" impair-harness --help
check_contains "impair-harness advertises --json" "--json" "$BIN" impair-harness --help

# 2. Scenario listing
list_out="$("$BIN" impair-harness list)"
check_contains "impair-harness list includes loss" "loss" echo "$list_out"
check_contains "impair-harness list includes bursty_loss" "bursty_loss" echo "$list_out"
check_contains "impair-harness list includes delay_jitter" "delay_jitter" echo "$list_out"
check_contains "impair-harness list includes reorder" "reorder" echo "$list_out"
check_contains "impair-harness list includes duplicate" "duplicate" echo "$list_out"
check_contains "impair-harness list includes rate_limit" "rate_limit" echo "$list_out"
check_contains "impair-harness list includes mtu_blackhole" "mtu_blackhole" echo "$list_out"
check_contains "impair-harness list includes flap_detect" "flap_detect" echo "$list_out"
check_contains "impair-harness list includes insufficient_samples" "insufficient_samples" echo "$list_out"

# 3. Full suite execution in quick mode
run_out="$("$BIN" impair-harness run --quick)"
check_contains "quick run reports PASS for loss" "PASS       loss" echo "$run_out"
check_contains "quick run reports PASS for bursty_loss" "PASS       bursty_loss" echo "$run_out"
check_contains "quick run reports PASS for delay_jitter" "PASS       delay_jitter" echo "$run_out"
check_contains "quick run reports PASS for reorder" "PASS       reorder" echo "$run_out"
check_contains "quick run reports PASS for duplicate" "PASS       duplicate" echo "$run_out"
check_contains "quick run reports PASS for rate_limit" "PASS       rate_limit" echo "$run_out"
check_contains "quick run reports PASS for mtu_blackhole" "PASS       mtu_blackhole" echo "$run_out"
check_contains "quick run reports PASS for flap_detect" "PASS       flap_detect" echo "$run_out"
check_contains "quick run reports WITHHELD for insufficient samples" "WITHHELD   insufficient_samples" echo "$run_out"
check_contains "quick run reports Overall: Pass" "Overall: Pass" echo "$run_out"
check_contains "quick run has zero failures" "0 failed" echo "$run_out"

# 4. JSON output verification
json_out="$("$BIN" impair-harness run --quick --json)"
check_contains "json output contains overall_status pass" '"overall_status": "pass"' echo "$json_out"
check_contains "json output contains 0 failed" '"failed_count": 0' echo "$json_out"
check_contains "json output contains 1 withheld" '"withheld_count": 1' echo "$json_out"
check_contains "json output contains burst_analysis detector" "burst_analysis::analyze" echo "$json_out"
check_contains "json output contains flap_detect detector" "stats::flap_detect" echo "$json_out"
check_contains "json output contains pmtu detector" "pmtu_evidence" echo "$json_out"

# 5. Individual scenario targeting
check_ok "individual scenario run: loss" "$BIN" impair-harness run --scenario loss --quick
check_ok "individual scenario run: bursty_loss" "$BIN" impair-harness run --scenario bursty_loss --quick
check_ok "individual scenario run: delay_jitter" "$BIN" impair-harness run --scenario delay_jitter --quick
check_ok "individual scenario run: reorder" "$BIN" impair-harness run --scenario reorder --quick
check_ok "individual scenario run: duplicate" "$BIN" impair-harness run --scenario duplicate --quick
check_ok "individual scenario run: rate_limit" "$BIN" impair-harness run --scenario rate_limit --quick
check_ok "individual scenario run: mtu_blackhole" "$BIN" impair-harness run --scenario mtu_blackhole --quick
check_ok "individual scenario run: flap_detect" "$BIN" impair-harness run --scenario flap_detect --quick

withheld_out="$("$BIN" impair-harness run --scenario insufficient_samples --quick --json)"
check_contains "insufficient samples scenario verdict is withheld" '"verdict_class": "withheld"' echo "$withheld_out"
check_contains "insufficient samples status is withheld" '"status": "withheld"' echo "$withheld_out"

# 6. Netns dry-run plan generation
plan_out="$("$BIN" impair-harness plan --backend netns)"
check_contains "netns plan includes ip netns add" "ip netns add fp-probe" echo "$plan_out"
check_contains "netns plan includes tc qdisc netem" "tc qdisc add dev veth-probe root netem" echo "$plan_out"
check_contains "netns plan marks execution UNVERIFIED" "UNVERIFIED" echo "$plan_out"

plan_json="$("$BIN" impair-harness plan --backend netns --json)"
check_contains "netns plan json contains probe_netns" '"probe_netns": "fp-probe"' echo "$plan_json"
check_contains "netns plan json contains target_netns" '"target_netns": "fp-target"' echo "$plan_json"
check_contains "netns plan json contains shell_script" '"shell_script"' echo "$plan_json"

# 7. Netns execution refusal on non-Linux / missing authorization
netns_run="$("$BIN" impair-harness run --backend netns --json)"
check_contains "netns execution refused" '"overall_status": "withheld"' echo "$netns_run"
check_contains "netns refusal provides clear reason" '"refusal_reason"' echo "$netns_run"

# 8. Determinism test
run_seed_a="$("$BIN" impair-harness run --scenario loss --seed 12345 --quick --json)"
run_seed_b="$("$BIN" impair-harness run --scenario loss --seed 12345 --quick --json)"
check_ok "seeded runs are strictly deterministic" [ "$run_seed_a" = "$run_seed_b" ]

# 9. Mutation checks (broken detectors fail their scenarios)
check_ok "broken tail-drop detector turns rate_limit scenario red" cargo test --release --lib --manifest-path "$REPO_ROOT/Cargo.toml" -- test_broken_tail_drop_detector_turns_rate_limit_scenario_red
check_ok "broken PMTU decision turns mtu_blackhole scenario red" cargo test --release --lib --manifest-path "$REPO_ROOT/Cargo.toml" -- test_broken_pmtu_decision_turns_mtu_blackhole_scenario_red

