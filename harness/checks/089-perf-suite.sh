#!/usr/bin/env bash
# Unit: perf-suite (Check 089: rfc2544, rfc6349, responsiveness, ndt7, rr, dscp-sweep, microburst, perf-responder)
#
# Fully offline and loopback-testable on any OS without root:
# 1. Subcommands rfc2544, rfc6349, responsiveness, ndt7, rr, dscp-sweep, microburst exist with --help and --json.
# 2. Each runs offline against embedded loopback responder; none touches the internet without explicit operator target.
# 3. Bounding enforcement across all commands: refusing with verdict NoEvidence without explicit bounds.
# 4. rfc2544: adaptive zero-loss search, userspace packet-rate caveat, bootstrap CI and latency sample gating.
# 5. rfc6349: computes BDP, TCP efficiency, buffer delay, and TTR only when bottleneck and path RTT are measured, else withheld.
# 6. responsiveness: reports RPM only when loaded-latency measurement meets sample gate, else withheld; draft unverified.
# 7. ndt7: RFC 6455 WebSocket client, offline loopback download/upload, refuses without operator --server.
# 8. rr: transactional request-response latency benchmark (TCP and UDP), TPS, latency percentiles.
# 9. dscp-sweep: marking survival verification, withholds per-class metrics when receiver cannot read DSCP back (NoEvidence).
# 10. microburst: back-to-back packet trains, head/mid/tail loss analysis, tail-drop threshold identification.

section "089: CLI options and --help advertising"
for cmd in rfc2544 rfc6349 responsiveness ndt7 rr dscp-sweep microburst perf-responder; do
    check_ok "$cmd answers --help" "$BIN" "$cmd" --help
    check_contains "$cmd advertises --json" "--json" "$BIN" "$cmd" --help
done

check_contains "rfc2544 advertises --target" "--target" "$BIN" rfc2544 --help
check_contains "rfc2544 advertises --max-trials" "--max-trials" "$BIN" rfc2544 --help
check_contains "rfc2544 advertises --trial-secs" "--trial-secs" "$BIN" rfc2544 --help
check_contains "rfc2544 advertises --frame-sizes" "--frame-sizes" "$BIN" rfc2544 --help
check_contains "rfc2544 advertises --serve" "--serve" "$BIN" rfc2544 --help

check_contains "rfc6349 advertises --target" "--target" "$BIN" rfc6349 --help
check_contains "rfc6349 advertises --duration-secs" "--duration-secs" "$BIN" rfc6349 --help
check_contains "rfc6349 advertises --bottleneck-mbps" "--bottleneck-mbps" "$BIN" rfc6349 --help
check_contains "rfc6349 advertises --serve" "--serve" "$BIN" rfc6349 --help

check_contains "responsiveness advertises --target" "--target" "$BIN" responsiveness --help
check_contains "responsiveness advertises --duration-secs" "--duration-secs" "$BIN" responsiveness --help
check_contains "responsiveness advertises --max-probes" "--max-probes" "$BIN" responsiveness --help
check_contains "responsiveness advertises --serve" "--serve" "$BIN" responsiveness --help

check_contains "ndt7 advertises --server" "--server" "$BIN" ndt7 --help
check_contains "ndt7 advertises --duration-secs" "--duration-secs" "$BIN" ndt7 --help
check_contains "ndt7 advertises --serve" "--serve" "$BIN" ndt7 --help

check_contains "rr advertises --target" "--target" "$BIN" rr --help
check_contains "rr advertises --proto" "--proto" "$BIN" rr --help
check_contains "rr advertises --max-transactions" "--max-transactions" "$BIN" rr --help
check_contains "rr advertises --serve" "--serve" "$BIN" rr --help

check_contains "dscp-sweep advertises --target" "--target" "$BIN" dscp-sweep --help
check_contains "dscp-sweep advertises --probes-per-class" "--probes-per-class" "$BIN" dscp-sweep --help
check_contains "dscp-sweep advertises --simulate-no-read-back" "--simulate-no-read-back" "$BIN" dscp-sweep --help
check_contains "dscp-sweep advertises --serve" "--serve" "$BIN" dscp-sweep --help

check_contains "microburst advertises --target" "--target" "$BIN" microburst --help
check_contains "microburst advertises --trains-per-size" "--trains-per-size" "$BIN" microburst --help
check_contains "microburst advertises --burst-sizes" "--burst-sizes" "$BIN" microburst --help
check_contains "microburst advertises --serve" "--serve" "$BIN" microburst --help

section "089: Unit tests in library modules"
check_ok "cargo test covers perf_responder" \
    cargo test --release --lib network_tests::perf_responder --manifest-path "$REPO_ROOT/Cargo.toml"
check_ok "cargo test covers rfc2544" \
    cargo test --release --lib network_tests::rfc2544 --manifest-path "$REPO_ROOT/Cargo.toml"
check_ok "cargo test covers rfc6349" \
    cargo test --release --lib network_tests::rfc6349 --manifest-path "$REPO_ROOT/Cargo.toml"
check_ok "cargo test covers responsiveness" \
    cargo test --release --lib network_tests::responsiveness --manifest-path "$REPO_ROOT/Cargo.toml"
check_ok "cargo test covers ndt7" \
    cargo test --release --lib network_tests::ndt7 --manifest-path "$REPO_ROOT/Cargo.toml"
check_ok "cargo test covers rr" \
    cargo test --release --lib network_tests::rr --manifest-path "$REPO_ROOT/Cargo.toml"
check_ok "cargo test covers dscp_sweep" \
    cargo test --release --lib network_tests::dscp_sweep --manifest-path "$REPO_ROOT/Cargo.toml"
check_ok "cargo test covers microburst" \
    cargo test --release --lib network_tests::microburst --manifest-path "$REPO_ROOT/Cargo.toml"

section "089: Bounding enforcement and clean refusal"
rfc2544_nobounds="$("$BIN" rfc2544 --max-trials 0 --trial-secs 0 --json 2>/dev/null | sed -n '/^[[{]/,$p')"
check_contains "rfc2544 refuses without bounds" '"status": "refused"' bash -c 'printf "%s" "$1"' _ "$rfc2544_nobounds"
check_contains "rfc2544 refusal emits NoEvidence" '"verdict": "NoEvidence"' bash -c 'printf "%s" "$1"' _ "$rfc2544_nobounds"

rfc6349_nobounds="$("$BIN" rfc6349 --json 2>/dev/null | sed -n '/^[[{]/,$p')"
check_contains "rfc6349 refuses without bounds" '"status": "refused"' bash -c 'printf "%s" "$1"' _ "$rfc6349_nobounds"
check_contains "rfc6349 refusal names bounding requirement" 'bounding required' bash -c 'printf "%s" "$1"' _ "$rfc6349_nobounds"

resp_nobounds="$("$BIN" responsiveness --json 2>/dev/null | sed -n '/^[[{]/,$p')"
check_contains "responsiveness refuses without bounds" '"status": "refused"' bash -c 'printf "%s" "$1"' _ "$resp_nobounds"
check_contains "responsiveness refusal names bounding requirement" 'bounding required' bash -c 'printf "%s" "$1"' _ "$resp_nobounds"

ndt7_noserver="$("$BIN" ndt7 --duration-secs 2 --json 2>/dev/null | sed -n '/^[[{]/,$p')"
check_contains "ndt7 refuses without server" '"status": "refused"' bash -c 'printf "%s" "$1"' _ "$ndt7_noserver"
check_contains "ndt7 refusal names server requirement" 'server required' bash -c 'printf "%s" "$1"' _ "$ndt7_noserver"

rr_nobounds="$("$BIN" rr --json 2>/dev/null | sed -n '/^[[{]/,$p')"
check_contains "rr refuses without bounds" '"status": "refused"' bash -c 'printf "%s" "$1"' _ "$rr_nobounds"
check_contains "rr refusal names bounding requirement" 'bounding required' bash -c 'printf "%s" "$1"' _ "$rr_nobounds"

dscp_nobounds="$("$BIN" dscp-sweep --probes-per-class 0 --json 2>/dev/null | sed -n '/^[[{]/,$p')"
check_contains "dscp-sweep refuses without bounds" '"status": "refused"' bash -c 'printf "%s" "$1"' _ "$dscp_nobounds"

microburst_nobounds="$("$BIN" microburst --trains-per-size 0 --json 2>/dev/null | sed -n '/^[[{]/,$p')"
check_contains "microburst refuses without bounds" '"status": "refused"' bash -c 'printf "%s" "$1"' _ "$microburst_nobounds"

perf_responder_nobounds="$("$BIN" perf-responder --json 2>/dev/null | sed -n '/^[[{]/,$p')"
check_contains "perf-responder refuses without bounds" '"status": "refused"' bash -c 'printf "%s" "$1"' _ "$perf_responder_nobounds"

section "089: Offline loopback execution"
rfc2544_out="$("$BIN" rfc2544 --target loopback --frame-sizes 64,1518 --max-trials 2 --trial-secs 0.1 --json 2>/dev/null | sed -n '/^[[{]/,$p')"
check_contains "rfc2544 loopback status ok" '"status": "ok"' bash -c 'printf "%s" "$1"' _ "$rfc2544_out"
check_contains "rfc2544 reports userspace caveat" 'Userspace UDP socket transmission cannot achieve hardware line-rate' bash -c 'printf "%s" "$1"' _ "$rfc2544_out"
check_contains "rfc2544 tests 64 byte frame" '"frame_size": 64' bash -c 'printf "%s" "$1"' _ "$rfc2544_out"
check_contains "rfc2544 tests 1518 byte frame" '"frame_size": 1518' bash -c 'printf "%s" "$1"' _ "$rfc2544_out"

rfc6349_unmeasured="$("$BIN" rfc6349 --target loopback --duration-secs 1 --json 2>/dev/null | sed -n '/^[[{]/,$p')"
check_ok "rfc6349 unmeasured bottleneck withholds BDP with null value and reason" \
    python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["bdp_bytes"]["value"] is None and d["bdp_bytes"]["reason"] is not None' <<<"$rfc6349_unmeasured"
check_ok "rfc6349 unmeasured bottleneck withholds buffer delay with null value and reason" \
    python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["buffer_delay_pct"]["value"] is None and d["buffer_delay_pct"]["reason"] is not None' <<<"$rfc6349_unmeasured"
check_ok "rfc6349 unmeasured bottleneck withholds TTR with null value and reason" \
    python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["transfer_time_ratio"]["value"] is None and d["transfer_time_ratio"]["reason"] is not None' <<<"$rfc6349_unmeasured"
check_ok "rfc6349 unmeasured bottleneck withholds TCP efficiency with null value and reason" \
    python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["tcp_efficiency_pct"]["value"] is None and d["tcp_efficiency_pct"]["reason"] is not None' <<<"$rfc6349_unmeasured"

rfc6349_measured="$("$BIN" rfc6349 --target loopback --duration-secs 1 --bottleneck-mbps 100 --json 2>/dev/null | sed -n '/^[[{]/,$p')"
check_ok "rfc6349 measured bottleneck computes numeric BDP with sample count and CI" \
    python3 -c 'import json,sys; d=json.load(sys.stdin); assert isinstance(d["bdp_bytes"]["value"], int) and d["bdp_bytes"]["value"] > 0; assert d["bdp_bytes"]["reason"] is None; assert d["bdp_samples_count"] > 0; assert d["bdp_ci_bytes"] is not None' <<<"$rfc6349_measured"
check_ok "rfc6349 measured bottleneck loaded RTT is real measurement not fixed 1.15 multiplier" \
    python3 -c 'import json,sys; d=json.load(sys.stdin); base=d["baseline_rtt_ms"]["value"]; loaded=d["loaded_rtt_ms"]["value"]; assert abs(loaded - base * 1.15) > 1e-6; assert d["loaded_samples_count"] > 0; assert d["loaded_rtt_ci_ms"] is not None' <<<"$rfc6349_measured"
check_contains "rfc6349 reports TCP efficiency field" '"tcp_efficiency_pct": {' bash -c 'printf "%s" "$1"' _ "$rfc6349_measured"

resp_out="$("$BIN" responsiveness --target loopback --duration-secs 1 --max-probes 25 --probe-interval-ms 10 --json 2>/dev/null | sed -n '/^[[{]/,$p')"
check_contains "responsiveness status ok" '"status": "ok"' bash -c 'printf "%s" "$1"' _ "$resp_out"
check_contains "responsiveness marks draft UNVERIFIED" 'UNVERIFIED' bash -c 'printf "%s" "$1"' _ "$resp_out"
check_contains "responsiveness reports RPM field" '"rpm": {' bash -c 'printf "%s" "$1"' _ "$resp_out"

ndt7_out="$("$BIN" ndt7 --server loopback --duration-secs 1 --json 2>/dev/null | sed -n '/^[[{]/,$p')"
check_contains "ndt7 loopback status ok" '"status": "ok"' bash -c 'printf "%s" "$1"' _ "$ndt7_out"
check_contains "ndt7 marks protocol UNVERIFIED" 'UNVERIFIED' bash -c 'printf "%s" "$1"' _ "$ndt7_out"
check_contains "ndt7 reports download goodput" '"download_mbps": {' bash -c 'printf "%s" "$1"' _ "$ndt7_out"
check_contains "ndt7 reports upload goodput" '"upload_mbps": {' bash -c 'printf "%s" "$1"' _ "$ndt7_out"

rr_tcp_out="$("$BIN" rr --target loopback --proto tcp --max-transactions 20 --json 2>/dev/null | sed -n '/^[[{]/,$p')"
check_contains "rr tcp status ok" '"status": "ok"' bash -c 'printf "%s" "$1"' _ "$rr_tcp_out"
check_contains "rr reports transactions_per_sec" '"transactions_per_sec": {' bash -c 'printf "%s" "$1"' _ "$rr_tcp_out"
check_contains "rr reports latency percentiles" '"latency_p50_ms": {' bash -c 'printf "%s" "$1"' _ "$rr_tcp_out"

rr_udp_out="$("$BIN" rr --target loopback --proto udp --max-transactions 20 --json 2>/dev/null | sed -n '/^[[{]/,$p')"
check_contains "rr udp status ok" '"status": "ok"' bash -c 'printf "%s" "$1"' _ "$rr_udp_out"

dscp_survival_out="$("$BIN" dscp-sweep --target loopback --probes-per-class 5 --json 2>/dev/null | sed -n '/^[[{]/,$p')"
check_contains "dscp-sweep status ok" '"status": "ok"' bash -c 'printf "%s" "$1"' _ "$dscp_survival_out"
check_contains "dscp-sweep confirms read-back" '"receiver_read_back_confirmed": true' bash -c 'printf "%s" "$1"' _ "$dscp_survival_out"

dscp_withheld_out="$("$BIN" dscp-sweep --target loopback --simulate-no-read-back --probes-per-class 5 --json 2>/dev/null | sed -n '/^[[{]/,$p')"
check_contains "dscp-sweep without read-back emits NoEvidence" '"verdict": "NoEvidence"' bash -c 'printf "%s" "$1"' _ "$dscp_withheld_out"
check_contains "dscp-sweep without read-back withholds marking survival" 'marking survival unverified' bash -c 'printf "%s" "$1"' _ "$dscp_withheld_out"
check_ok "dscp-sweep NoEvidence when header unreadable withholds per-class metrics" \
    python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["verdict"] == "NoEvidence"; assert not d["receiver_read_back_confirmed"]; assert all(r["loss_pct"]["value"] is None and r["loss_pct"]["reason"] is not None for r in d["results"])' <<<"$dscp_withheld_out"

microburst_out="$("$BIN" microburst --target loopback --burst-sizes 5,10 --trains-per-size 2 --json 2>/dev/null | sed -n '/^[[{]/,$p')"
check_contains "microburst status ok" '"status": "ok"' bash -c 'printf "%s" "$1"' _ "$microburst_out"
check_contains "microburst reports tail drop status" '"tail_drop_detected":' bash -c 'printf "%s" "$1"' _ "$microburst_out"
check_contains "microburst reports evaluations" '"evaluations": [' bash -c 'printf "%s" "$1"' _ "$microburst_out"

perf_resp_out="$("$BIN" perf-responder --duration-secs 1 --json 2>/dev/null | sed -n '/^[[{]/,$p')"
check_contains "perf-responder status ok" '"status": "ok"' bash -c 'printf "%s" "$1"' _ "$perf_resp_out"
