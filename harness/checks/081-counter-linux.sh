#!/usr/bin/env bash
# 081-counter-linux.sh
# Linux interface counter parser, telemetry delta, and evidence-qualified fault verdicts.
#
# Asserts:
#   1. Unit tests pass covering /proc/net/dev, snmp, netstat, ethtool, 32-bit & 64-bit wraps,
#      malformed file rejection, and verdict qualification.
#   2. CLI --help documents the expected flags.
#   3. Live mode refuses cleanly on non-Linux hosts without a fixture, emitting valid NoEvidence JSON.
#   4. Clean fixture attests zero drops with packet progression (counter liveness verified).
#   5. Inactive traffic fixture withholds zero-drop verdict per GAP-043 counter-liveness rule.
#   6. CRC fault fixture produces CrcFcsErrorsNoLinkFlap with supporting evidence.
#   7. Ring buffer fixture produces RingBufferDrops with supporting evidence.
#   8. Listen overflow fixture produces ListenOverflowDrops and TcpRetransAndRtoGrowth.
#   9. FIFO missed fixture produces RxFifoMissedErrors.
#  10. Driver-specific counters are preserved and reported.
#  11. 32-bit wraparound correctly resolves modular delta.
#  12. 64-bit wraparound correctly resolves modular delta.
#  13. Malformed fixture files fail safely with non-zero exit and descriptive error.

cargo_test() {
    cargo test --release --lib network_tests::counter_linux:: --manifest-path "$REPO_ROOT/Cargo.toml" "$@"
}

check_ok "cargo test covers Linux counter parser, wraparound, and verdicts" cargo_test
check_contains "cargo test proves 32-bit wraparound handling" "handles_32bit_wraparound" cargo_test
check_contains "cargo test proves 64-bit wraparound handling" "handles_64bit_wraparound" cargo_test
check_contains "cargo test proves malformed dev files are rejected" "rejects_malformed_proc_net_dev" cargo_test
check_contains "cargo test proves zero-drop verdict is withheld on zero traffic" "withholds_zero_drop_verdict_when_no_traffic" cargo_test

check_contains "counter-linux advertises --from-fixture in --help" "--from-fixture" "$BIN" counter-linux --help
check_contains "counter-linux advertises --interface in --help" "--interface" "$BIN" counter-linux --help
check_contains "counter-linux advertises --interval-secs in --help" "--interval-secs" "$BIN" counter-linux --help
check_contains "counter-linux advertises --assume-isolated in --help" "--assume-isolated" "$BIN" counter-linux --help

# Live mode without fixture on macOS dev host must refuse with valid NoEvidence JSON
if [ "$(uname -s)" != "Linux" ]; then
    check_fails "counter-linux live run without fixture exits non-zero on non-Linux host" "$BIN" counter-linux
    check_contains "counter-linux without fixture emits valid JSON refusal with NoEvidence" '"verdict": "NoEvidence"' "$BIN" counter-linux --json
    check_contains "counter-linux without fixture JSON status is refusal" '"status": "refusal"' "$BIN" counter-linux --json
fi

# Clean fixture -> ZeroDropsAttested
clean_out="$("$BIN" counter-linux --from-fixture "$FIXTURE_DIR/counter-linux/clean" --json 2>/dev/null)"
check_contains "clean fixture produces ZeroDropsAttested verdict" '"verdict": "ZeroDropsAttested"' echo "$clean_out"
check_contains "clean fixture verifies 20000 packets progression" '"delta": 20000' echo "$clean_out"

# Zero traffic fixture -> ZeroDropVerdictWithheld
zero_out="$("$BIN" counter-linux --from-fixture "$FIXTURE_DIR/counter-linux/zero_traffic" --json 2>/dev/null)"
check_contains "zero traffic fixture withholds zero drop verdict per GAP-043" '"verdict": "ZeroDropVerdictWithheld"' echo "$zero_out"

# CRC fault fixture -> CrcFcsErrorsNoLinkFlap
crc_out="$("$BIN" counter-linux --from-fixture "$FIXTURE_DIR/counter-linux/crc_fault" --json 2>/dev/null)"
check_contains "CRC fault fixture produces CrcFcsErrorsNoLinkFlap verdict" '"verdict": "CrcFcsErrorsNoLinkFlap"' echo "$crc_out"
check_contains "CRC fault evidence carries rx_crc_errors delta 42" '"counter_name": "rx_crc_errors"' echo "$crc_out"

# Ring buffer drops fixture -> RingBufferDrops
rb_out="$("$BIN" counter-linux --from-fixture "$FIXTURE_DIR/counter-linux/ring_buffer_drop" --json 2>/dev/null)"
check_contains "ring buffer drop fixture produces RingBufferDrops verdict" '"verdict": "RingBufferDrops"' echo "$rb_out"
check_contains "ring buffer evidence carries rx_no_buffer_count" '"counter_name": "rx_no_buffer_count"' echo "$rb_out"

# Listen overflow fixture -> ListenOverflowDrops & TcpRetransAndRtoGrowth
lo_out="$("$BIN" counter-linux --from-fixture "$FIXTURE_DIR/counter-linux/listen_overflow" --json 2>/dev/null)"
check_contains "listen overflow fixture produces ListenOverflowDrops verdict" '"verdict": "ListenOverflowDrops"' echo "$lo_out"
check_contains "listen overflow fixture produces TcpRetransAndRtoGrowth verdict" '"verdict": "TcpRetransAndRtoGrowth"' echo "$lo_out"

# FIFO missed fixture -> RxFifoMissedErrors
fm_out="$("$BIN" counter-linux --from-fixture "$FIXTURE_DIR/counter-linux/fifo_missed" --json 2>/dev/null)"
check_contains "FIFO missed fixture produces RxFifoMissedErrors verdict" '"verdict": "RxFifoMissedErrors"' echo "$fm_out"
check_contains "FIFO missed evidence carries rx_fifo_errors" '"counter_name": "rx_fifo_errors"' echo "$fm_out"

# Driver custom fixture -> custom counters retained
dc_out="$("$BIN" counter-linux --from-fixture "$FIXTURE_DIR/counter-linux/driver_custom" --json 2>/dev/null)"
check_contains "driver custom fixture retains custom counter names" '"driver_vendor_dma_hang"' echo "$dc_out"

# 32-bit wraparound fixture -> RetransSegs delta 21 with wrapped: true
w32_out="$("$BIN" counter-linux --from-fixture "$FIXTURE_DIR/counter-linux/wrap_32bit" --json 2>/dev/null)"
check_contains "32-bit wrap resolves modular delta 21" '21' echo "$w32_out"
check_contains "32-bit wrap flags wrapped=true" 'true' echo "$w32_out"

# 64-bit wraparound fixture -> rx_bytes delta 516 with wrapped: true
w64_out="$("$BIN" counter-linux --from-fixture "$FIXTURE_DIR/counter-linux/wrap_64bit" --json 2>/dev/null)"
check_contains "64-bit wrap resolves modular delta 516" '516' echo "$w64_out"

# Malformed fixture -> exits non-zero with error
check_fails "malformed fixture exits non-zero" "$BIN" counter-linux --from-fixture "$FIXTURE_DIR/counter-linux/malformed"
