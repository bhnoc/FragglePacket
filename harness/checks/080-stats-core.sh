#!/usr/bin/env bash
# Unit: stats-core (statistical foundations, sample size gate, coordinated omission,
# bootstrap CI, CUSUM, PELT, Mann-Whitney U, and flap-detect subcommand).
#
# Fully offline and fixture-driven.

fixtures="$REPO_ROOT/harness/fixtures/stats-core"

# --- 1. CLI help and option advertising ---
check_ok "flap-detect answers --help" "$BIN" flap-detect --help
check_contains "flap-detect advertises --method" "--method" "$BIN" flap-detect --help
check_contains "flap-detect advertises --min-samples" "--min-samples" "$BIN" flap-detect --help
check_contains "flap-detect advertises --seed" "--seed" "$BIN" flap-detect --help
check_contains "flap-detect advertises --unit" "--unit" "$BIN" flap-detect --help
check_contains "flap-detect advertises --json" "--json" "$BIN" flap-detect --help

# --- 2. Unit tests covering library modules ---
check_ok "cargo test covers stats library module" \
    cargo test --release --lib stats --manifest-path "$REPO_ROOT/Cargo.toml"

check_ok "cargo test proves percentile is withheld below sample gate threshold" \
    bash -c "cd '$REPO_ROOT' && cargo test --release --lib stats::gate::tests::test_gate_withholds_below_threshold 2>&1 | grep -q '1 passed'"

check_ok "cargo test proves bootstrap CI is deterministic with seed" \
    bash -c "cd '$REPO_ROOT' && cargo test --release --lib stats::bootstrap::tests::test_bootstrap_deterministic_with_seed 2>&1 | grep -q '1 passed'"

check_ok "cargo test proves coordinated omission reproduction and correction" \
    bash -c "cd '$REPO_ROOT' && cargo test --release --lib stats::schedule::tests::test_coordinated_omission_reproduction 2>&1 | grep -q '1 passed'"

check_ok "cargo test proves online CUSUM detects step increase" \
    bash -c "cd '$REPO_ROOT' && cargo test --release --lib stats::cusum::tests::test_cusum_detects_step_increase 2>&1 | grep -q '1 passed'"

check_ok "cargo test proves offline PELT detects link flap" \
    bash -c "cd '$REPO_ROOT' && cargo test --release --lib stats::pelt::tests::test_pelt_detects_flap 2>&1 | grep -q '1 passed'"

check_ok "cargo test proves Mann-Whitney U withholds when sample is too small" \
    bash -c "cd '$REPO_ROOT' && cargo test --release --lib stats::mann_whitney::tests::test_mann_whitney_withholds_when_too_small 2>&1 | grep -q '1 passed'"

# --- 3. Fixture-driven CLI runs ---
check_ok "fixture below_gate.txt exists" test -f "$fixtures/below_gate.txt"
check_ok "fixture step_change.json exists" test -f "$fixtures/step_change.json"
check_ok "fixture flap_series.txt exists" test -f "$fixtures/flap_series.txt"

# Subcommand refusal on small samples
refusal_json="$("$BIN" flap-detect --file "$fixtures/below_gate.txt" --json 2>/dev/null | sed -n '/^{/,$p')"
check_ok "flap-detect outputs JSON for undersized series" test -n "$refusal_json"
check_contains "refusal JSON contains status refused" '"status": "refused"' bash -c 'printf "%s" "$1"' _ "$refusal_json"
check_contains "refusal JSON states insufficient sample count" 'insufficient sample count' bash -c 'printf "%s" "$1"' _ "$refusal_json"

# Subcommand changepoint detection from JSON file
step_json="$("$BIN" flap-detect --file "$fixtures/step_change.json" --json 2>/dev/null | sed -n '/^{/,$p')"
check_contains "step change reports status ok" '"status": "ok"' bash -c 'printf "%s" "$1"' _ "$step_json"
check_contains "step change reports changepoint at index 30" '"index": 30' bash -c 'printf "%s" "$1"' _ "$step_json"

# Subcommand flap detection from text file
flap_json="$("$BIN" flap-detect --file "$fixtures/flap_series.txt" --json 2>/dev/null | sed -n '/^{/,$p')"
check_contains "flap series detects both transitions (index 30)" '"index": 30' bash -c 'printf "%s" "$1"' _ "$flap_json"
check_contains "flap series detects both transitions (index 60)" '"index": 60' bash -c 'printf "%s" "$1"' _ "$flap_json"

# Subcommand stdin pipe support
stdin_refusal="$(cat "$fixtures/below_gate.txt" | "$BIN" flap-detect --json 2>/dev/null | sed -n '/^{/,$p')"
check_contains "flap-detect handles input piped through stdin" '"status": "refused"' bash -c 'printf "%s" "$1"' _ "$stdin_refusal"
