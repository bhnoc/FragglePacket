#!/usr/bin/env bash
# Unit: path-timing (Check 085: ecmp-trace, stamp, soak)
#
# Fully offline and fixture/loopback testable on any OS without root:
# 1. ecmp-trace: Paris-style source-port flow sweeping, per-hop divergence,
#    hash-bucket loss detection, mock-topology offline testing.
# 2. stamp: RFC 8762 STAMP 44-byte unauthenticated sender and reflector over UDP,
#    loopback reflection, and clock-guard attested one-way delay gating.
# 3. soak: Bounded open-loop prober schedule (src/stats), atomic checkpointing,
#    continuous JSONL logging, crash-safe resume, circuit breaker abort, and
#    end-of-run statistical change-point analysis.
# 4. Bounding enforcement across all three commands: refusing without explicit
#    --max-probes/--max-packets/--duration-secs.

fixtures="$REPO_ROOT/harness/fixtures/path-timing"
work="$REPO_ROOT/temp/harness/path-timing"
mkdir -p "$work"

# --- 1. CLI help and option advertising ---
section "085: CLI options advertising"
check_ok "ecmp-trace answers --help" "$BIN" ecmp-trace --help
check_contains "ecmp-trace advertises --mock-topology" "--mock-topology" "$BIN" ecmp-trace --help
check_contains "ecmp-trace advertises --buckets" "--buckets" "$BIN" ecmp-trace --help
check_contains "ecmp-trace advertises --max-probes" "--max-probes" "$BIN" ecmp-trace --help
check_contains "ecmp-trace advertises --duration-secs" "--duration-secs" "$BIN" ecmp-trace --help
check_contains "ecmp-trace advertises --flavor" "--flavor" "$BIN" ecmp-trace --help
check_contains "ecmp-trace advertises --json" "--json" "$BIN" ecmp-trace --help

check_ok "stamp answers --help" "$BIN" stamp --help
check_contains "stamp advertises --role" "--role" "$BIN" stamp --help
check_contains "stamp advertises --target" "--target" "$BIN" stamp --help
check_contains "stamp advertises --listen" "--listen" "$BIN" stamp --help
check_contains "stamp advertises --max-probes" "--max-probes" "$BIN" stamp --help
check_contains "stamp advertises --max-packets" "--max-packets" "$BIN" stamp --help
check_contains "stamp advertises --clock-guard-json" "--clock-guard-json" "$BIN" stamp --help
check_contains "stamp advertises --json" "--json" "$BIN" stamp --help

check_ok "soak answers --help" "$BIN" soak --help
check_contains "soak advertises --probe" "--probe" "$BIN" soak --help
check_contains "soak advertises --rate" "--rate" "$BIN" soak --help
check_contains "soak advertises --max-probes" "--max-probes" "$BIN" soak --help
check_contains "soak advertises --duration-secs" "--duration-secs" "$BIN" soak --help
check_contains "soak advertises --checkpoint" "--checkpoint" "$BIN" soak --help
check_contains "soak advertises --sample-log" "--sample-log" "$BIN" soak --help
check_contains "soak advertises --resume" "--resume" "$BIN" soak --help
check_contains "soak advertises --circuit-breaker-consecutive" "--circuit-breaker-consecutive" "$BIN" soak --help
check_contains "soak advertises --circuit-breaker-loss-pct" "--circuit-breaker-loss-pct" "$BIN" soak --help
check_contains "soak advertises --test-mode" "--test-mode" "$BIN" soak --help
check_contains "soak advertises --json" "--json" "$BIN" soak --help

# --- 2. Unit tests ---
section "085: Unit tests in library modules"
check_ok "cargo test covers ecmp_trace module" \
    cargo test --release --lib ecmp_trace --manifest-path "$REPO_ROOT/Cargo.toml"

check_ok "cargo test covers stamp module" \
    cargo test --release --lib stamp --manifest-path "$REPO_ROOT/Cargo.toml"

check_ok "cargo test covers soak module" \
    cargo test --release --lib soak --manifest-path "$REPO_ROOT/Cargo.toml"

# --- 3. Bounding enforcement and refusal without explicit bounds ---
section "085: Bounding enforcement"
ecmp_nobounds="$("$BIN" ecmp-trace --target 198.51.100.1 --json 2>/dev/null | sed -n '/^[[{]/,$p')"
check_contains "ecmp-trace refuses without bounds" '"status": "refused"' bash -c 'printf "%s" "$1"' _ "$ecmp_nobounds"
check_contains "ecmp-trace refusal names bounding requirement" 'bounding required' bash -c 'printf "%s" "$1"' _ "$ecmp_nobounds"

stamp_sender_nobounds="$("$BIN" stamp --role sender --target 127.0.0.1:862 --json 2>/dev/null | sed -n '/^[[{]/,$p')"
check_contains "stamp sender refuses without bounds" '"status": "refused"' bash -c 'printf "%s" "$1"' _ "$stamp_sender_nobounds"
check_contains "stamp sender refusal names bounding requirement" 'bounding required' bash -c 'printf "%s" "$1"' _ "$stamp_sender_nobounds"

stamp_reflector_nobounds="$("$BIN" stamp --role reflector --listen 127.0.0.1:18621 --json 2>/dev/null | sed -n '/^[[{]/,$p')"
check_contains "stamp reflector refuses without bounds" '"status": "refused"' bash -c 'printf "%s" "$1"' _ "$stamp_reflector_nobounds"

soak_nobounds="$("$BIN" soak --target 127.0.0.1:8080 --json 2>/dev/null | sed -n '/^[[{]/,$p')"
check_contains "soak refuses without bounds" '"status": "refused"' bash -c 'printf "%s" "$1"' _ "$soak_nobounds"
check_contains "soak refusal names bounding requirement" 'bounding required' bash -c 'printf "%s" "$1"' _ "$soak_nobounds"

# --- 4. ECMP trace with mock topology ---
section "085: ECMP trace with mock topology"
check_ok "mock topology fixture exists" test -f "$fixtures/mock_topology.json"

ecmp_mock_out="$("$BIN" ecmp-trace --mock-topology "$fixtures/mock_topology.json" --buckets 2 --max-probes 20 --json 2>/dev/null | sed -n '/^[[{]/,$p')"
check_contains "ecmp-trace mock status ok" '"status": "ok"' bash -c 'printf "%s" "$1"' _ "$ecmp_mock_out"
check_contains "ecmp-trace detects divergent hop 1" '"divergent_hops": [' bash -c 'printf "%s" "$1"' _ "$ecmp_mock_out"
check_contains "ecmp-trace reports faulty bucket 1" '"faulty_buckets": [' bash -c 'printf "%s" "$1"' _ "$ecmp_mock_out"
check_contains "ecmp-trace reports bimodal polarization finding" 'Bimodal ECMP polarization fault' bash -c 'printf "%s" "$1"' _ "$ecmp_mock_out"

# Live mode without root cleanly refuses
ecmp_live_refusal="$("$BIN" ecmp-trace --target 1.1.1.1 --max-probes 5 --json 2>/dev/null | sed -n '/^[[{]/,$p')"
check_contains "ecmp-trace unprivileged live trace refuses cleanly" '"status": "refused"' bash -c 'printf "%s" "$1"' _ "$ecmp_live_refusal"
check_contains "ecmp-trace unprivileged refusal names root/privilege" 'privilege required' bash -c 'printf "%s" "$1"' _ "$ecmp_live_refusal"
check_contains "ecmp-trace unprivileged live trace emits NoEvidence verdict" '"verdict": "NoEvidence"' bash -c 'printf "%s" "$1"' _ "$ecmp_live_refusal"

# --- 5. STAMP loopback and clock-guard gating ---
section "085: STAMP loopback and clock-guard gating"
check_ok "clock_guard_valid.json exists" test -f "$fixtures/clock_guard_valid.json"
check_ok "clock_guard_exceeded.json exists" test -f "$fixtures/clock_guard_exceeded.json"

# Start background reflector on loopback port 19862
reflector_port=19862
"$BIN" stamp --role reflector --listen "127.0.0.1:$reflector_port" --max-packets 5 &
reflector_pid=$!
sleep 0.1

# Sender query with VALID clock guard
stamp_valid_out="$("$BIN" stamp --role sender --target "127.0.0.1:$reflector_port" --max-probes 5 --clock-guard-json "$fixtures/clock_guard_valid.json" --json 2>/dev/null | sed -n '/^[[{]/,$p')"
check_contains "stamp sender status ok with valid clock guard" '"status": "ok"' bash -c 'printf "%s" "$1"' _ "$stamp_valid_out"
check_contains "stamp sender attests clock sync" '"clock_sync_attested": true' bash -c 'printf "%s" "$1"' _ "$stamp_valid_out"
check_contains "stamp sender reports forward delay" '"forward_delay_p50_ms"' bash -c 'printf "%s" "$1"' _ "$stamp_valid_out"

kill "$reflector_pid" 2>/dev/null || true

# Sender query WITHOUT clock guard: one-way figures MUST be withheld
reflector_port2=19863
"$BIN" stamp --role reflector --listen "127.0.0.1:$reflector_port2" --max-packets 5 &
reflector_pid2=$!
sleep 0.1

stamp_noguard_out="$("$BIN" stamp --role sender --target "127.0.0.1:$reflector_port2" --max-probes 5 --json 2>/dev/null | sed -n '/^[[{]/,$p')"
check_contains "stamp sender status ok without clock guard" '"status": "ok"' bash -c 'printf "%s" "$1"' _ "$stamp_noguard_out"
check_contains "stamp sender does not attest clock sync without guard" '"clock_sync_attested": false' bash -c 'printf "%s" "$1"' _ "$stamp_noguard_out"
check_contains "stamp sender withholds one-way figures with reason" '"one_way_withheld_reason"' bash -c 'printf "%s" "$1"' _ "$stamp_noguard_out"
check_lacks "stamp sender without guard lacks forward delay value" '"forward_delay_p50_ms"' bash -c 'printf "%s" "$1"' _ "$stamp_noguard_out"

kill "$reflector_pid2" 2>/dev/null || true

# --- 6. Soak testing, atomic checkpointing, resume, and circuit breaker ---
section "085: Soak test, checkpointing, resume, and circuit breaker"
soak_cp="$work/soak_cp.json"
soak_log="$work/soak_log.jsonl"
rm -f "$soak_cp" "$soak_log"

# Step A: Run first 10 probes with simulated kill
soak_part1="$("$BIN" soak --test-mode --max-probes 20 --stop-after 10 --checkpoint "$soak_cp" --sample-log "$soak_log" --json 2>/dev/null | sed -n '/^[[{]/,$p')"
check_contains "soak initial run completed 10 probes" '"completed_probes": 10' bash -c 'printf "%s" "$1"' _ "$soak_part1"
check_ok "soak created checkpoint file" test -f "$soak_cp"
check_ok "soak created JSONL sample log" test -f "$soak_log"

# Step B: Resume from checkpoint up to 20
soak_resumed="$("$BIN" soak --test-mode --max-probes 20 --resume --checkpoint "$soak_cp" --sample-log "$soak_log" --json 2>/dev/null | sed -n '/^[[{]/,$p')"
check_contains "soak resumed run completed 20 probes" '"completed_probes": 20' bash -c 'printf "%s" "$1"' _ "$soak_resumed"
check_contains "soak resumed status ok" '"status": "ok"' bash -c 'printf "%s" "$1"' _ "$soak_resumed"

# Step C: Compare with fresh run of 20
soak_cp_fresh="$work/soak_cp_fresh.json"
soak_fresh="$("$BIN" soak --test-mode --max-probes 20 --checkpoint "$soak_cp_fresh" --json 2>/dev/null | sed -n '/^[[{]/,$p')"

# Compare totals between resumed run and fresh run
resumed_completed="$(printf "%s" "$soak_resumed" | python3 -c 'import sys, json; print(json.load(sys.stdin)["completed_probes"])')"
fresh_completed="$(printf "%s" "$soak_fresh" | python3 -c 'import sys, json; print(json.load(sys.stdin)["completed_probes"])')"
resumed_lost="$(printf "%s" "$soak_resumed" | python3 -c 'import sys, json; print(json.load(sys.stdin)["lost_probes"])')"
fresh_lost="$(printf "%s" "$soak_fresh" | python3 -c 'import sys, json; print(json.load(sys.stdin)["lost_probes"])')"

check_ok "resume totals match fresh continuous run (completed)" test "$resumed_completed" -eq "$fresh_completed"
check_ok "resume totals match fresh continuous run (lost)" test "$resumed_lost" -eq "$fresh_lost"

# Step D: Circuit breaker abort
soak_cb="$("$BIN" soak --test-mode --max-probes 50 --circuit-breaker-consecutive 1 --json 2>/dev/null | sed -n '/^[[{]/,$p')"
check_contains "soak circuit breaker triggered" '"circuit_breaker_triggered": true' bash -c 'printf "%s" "$1"' _ "$soak_cb"
check_contains "soak circuit breaker reason present" '"circuit_breaker_reason"' bash -c 'printf "%s" "$1"' _ "$soak_cb"
