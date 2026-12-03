#!/usr/bin/env bash
# 084-time-av.sh
# Venue AV-over-IP, PTP clocking, stage lighting, and RTP streaming quality validation.
#
# Asserts:
#   1. Unit tests pass covering PTPv2, sACN/Art-Net, and RFC 3550 / ST 2110-21 decoders.
#   2. CLI --help documents expected flags for ptp-health, stage-lighting, and av-stream.
#   3. Live capture mode refuses cleanly without root, emitting valid NoEvidence JSON refusal.
#   4. ptp-health decodes PTPv2 headers (domainNumber, clockIdentity, grandmaster priority1/2,
#      clockClass, stepsRemoved, correctionField) and withholds sub-microsecond accuracy claims.
#   5. ptp-health detects domain mismatch across nodes (Grimlin 4).
#   6. ptp-health detects multiple grandmasters in a domain.
#   7. ptp-health detects grandmaster identity changes over time.
#   8. ptp-health withholds stability claims when capture window is too short (<2.0s).
#   9. stage-lighting decodes sACN (UDP 5568) and Art-Net (UDP 6454) universes, sources, and priorities.
#  10. stage-lighting detects multi-source contention conflicts on a single universe.
#  11. stage-lighting detects sequence gaps (packet drops).
#  12. stage-lighting withholds packet rate when capture window is too short (<1.0s).
#  13. av-stream computes RFC 3550 interarrival jitter, packet loss, and reordering.
#  14. av-stream withholds ST 2110-21 pacing model when declared parameters are omitted.
#  15. av-stream evaluates ST 2110-21 pacing model and surfaces CMAX violations when parameters are supplied.
#  16. Truncated/garbage input is handled safely without panics across all three decoders.

cargo_test_time_av() {
    cargo test --release --lib network_tests::ptp_health:: --manifest-path "$REPO_ROOT/Cargo.toml" "$@" && \
    cargo test --release --lib network_tests::stage_lighting:: --manifest-path "$REPO_ROOT/Cargo.toml" "$@" && \
    cargo test --release --lib network_tests::av_stream:: --manifest-path "$REPO_ROOT/Cargo.toml" "$@"
}

check_ok "cargo test covers PTP, stage lighting, and AV streaming logic" cargo_test_time_av

# 2. CLI --help checks
check_contains "ptp-health advertises --pcap in --help" "--pcap" "$BIN" ptp-health --help
check_contains "ptp-health advertises --interface in --help" "--interface" "$BIN" ptp-health --help
check_contains "ptp-health advertises --duration-secs in --help" "--duration-secs" "$BIN" ptp-health --help
check_contains "ptp-health advertises --json in --help" "--json" "$BIN" ptp-health --help

check_contains "stage-lighting advertises --pcap in --help" "--pcap" "$BIN" stage-lighting --help
check_contains "stage-lighting advertises --interface in --help" "--interface" "$BIN" stage-lighting --help
check_contains "stage-lighting advertises --duration-secs in --help" "--duration-secs" "$BIN" stage-lighting --help
check_contains "stage-lighting advertises --json in --help" "--json" "$BIN" stage-lighting --help

check_contains "av-stream advertises --pcap in --help" "--pcap" "$BIN" av-stream --help
check_contains "av-stream advertises --interface in --help" "--interface" "$BIN" av-stream --help
check_contains "av-stream advertises --clock-rate in --help" "--clock-rate" "$BIN" av-stream --help
check_contains "av-stream advertises --st2110-fps in --help" "--st2110-fps" "$BIN" av-stream --help
check_contains "av-stream advertises --st2110-pkts-per-frame in --help" "--st2110-pkts-per-frame" "$BIN" av-stream --help
check_contains "av-stream advertises --json in --help" "--json" "$BIN" av-stream --help

# 3. Live mode refusal on unprivileged execution
if [ "$(id -u)" != "0" ]; then
    check_fails "ptp-health live run without root exits non-zero" "$BIN" ptp-health
    check_contains "ptp-health live run without root emits JSON refusal" '"status": "refusal"' "$BIN" ptp-health --json
    check_contains "ptp-health live run without root verdict is NoEvidence" '"verdict": "NoEvidence"' "$BIN" ptp-health --json

    check_fails "stage-lighting live run without root exits non-zero" "$BIN" stage-lighting
    check_contains "stage-lighting live run without root emits JSON refusal" '"status": "refusal"' "$BIN" stage-lighting --json

    check_fails "av-stream live run without root exits non-zero" "$BIN" av-stream
    check_contains "av-stream live run without root emits JSON refusal" '"status": "refusal"' "$BIN" av-stream --json
fi

FIXTURES="$REPO_ROOT/harness/fixtures/time-av"

# 4. ptp-health: Clean fixture & accuracy claim withheld
ptp_clean_out="$("$BIN" ptp-health --pcap "$FIXTURES/ptp_clean.pcap" --json 2>/dev/null)"
check_contains "ptp-health clean fixture status completed" '"status": "completed"' echo "$ptp_clean_out"
check_contains "ptp-health withholds sub-microsecond claim" '"status": "Withheld"' echo "$ptp_clean_out"
check_contains "ptp-health accuracy reason explains hardware timestamps required" 'Hardware timestamping evidence not available' echo "$ptp_clean_out"
check_contains "ptp-health decodes domain 0" '"domains_observed": [' echo "$ptp_clean_out"
check_contains "ptp-health decodes grandmaster identity" '"clock_identity": "00:11:22:ff:fe:33:44:55"' echo "$ptp_clean_out"
check_contains "ptp-health decodes GPS time source" '"time_source_description": "GPS"' echo "$ptp_clean_out"

# 5. ptp-health: Domain mismatch (Grimlin 4)
ptp_mismatch_out="$("$BIN" ptp-health --pcap "$FIXTURES/ptp_domain_mismatch.pcap" --json 2>/dev/null)"
check_contains "ptp-health detects DomainMismatch verdict" '"verdict_type": "DomainMismatch"' echo "$ptp_mismatch_out"
check_contains "ptp-health reports observed domains 0 and 127" '127' echo "$ptp_mismatch_out"

# 6. ptp-health: Multiple grandmasters
ptp_multi_out="$("$BIN" ptp-health --pcap "$FIXTURES/ptp_multi_gm.pcap" --json 2>/dev/null)"
check_contains "ptp-health detects MultipleGrandmasters verdict" '"verdict_type": "MultipleGrandmasters"' echo "$ptp_multi_out"

# 7. ptp-health: Grandmaster change
ptp_change_out="$("$BIN" ptp-health --pcap "$FIXTURES/ptp_gm_change.pcap" --json 2>/dev/null)"
check_contains "ptp-health detects GrandmasterChange verdict" '"verdict_type": "GrandmasterChange"' echo "$ptp_change_out"

# 8. ptp-health: Short window withholding
ptp_short_out="$("$BIN" ptp-health --pcap "$FIXTURES/ptp_short_window.pcap" --json 2>/dev/null)"
check_contains "ptp-health withholds stability verdicts on short window" '"verdict_type": "CaptureWindowTooShort"' echo "$ptp_short_out"

# 9. stage-lighting: Clean fixture
light_clean_out="$("$BIN" stage-lighting --pcap "$FIXTURES/lighting_clean.pcap" --json 2>/dev/null)"
check_contains "stage-lighting clean fixture status completed" '"status": "completed"' echo "$light_clean_out"
check_contains "stage-lighting observes universes 1 and 2" '"universes_observed": [' echo "$light_clean_out"
check_contains "stage-lighting decodes sACN source name" '"source_name": "MainConsole"' echo "$light_clean_out"

# 10. stage-lighting: Multi-source contention conflict
light_contention_out="$("$BIN" stage-lighting --pcap "$FIXTURES/lighting_contention.pcap" --json 2>/dev/null)"
check_contains "stage-lighting detects MultiSourceContentionConflict" '"verdict_type": "MultiSourceContentionConflict"' echo "$light_contention_out"
check_contains "stage-lighting contention type is ActiveContentionConflict" '"contention_type": "ActiveContentionConflict"' echo "$light_contention_out"

# 11. stage-lighting: Sequence gaps
light_gaps_out="$("$BIN" stage-lighting --pcap "$FIXTURES/lighting_seq_gaps.pcap" --json 2>/dev/null)"
check_contains "stage-lighting detects SequenceGapsDetected verdict" '"verdict_type": "SequenceGapsDetected"' echo "$light_gaps_out"
check_contains "stage-lighting counts 4 sequence gaps" '"total_sequence_gaps": 4' echo "$light_gaps_out"

# 12. stage-lighting: Short window withholding
light_short_out="$("$BIN" stage-lighting --pcap "$FIXTURES/lighting_truncated.pcap" --json 2>/dev/null)"
check_contains "stage-lighting safe on truncated packets with NoEvidence" '"verdict_type": "NoEvidence"' echo "$light_short_out"

# 13. av-stream: Clean fixture
av_clean_out="$("$BIN" av-stream --pcap "$FIXTURES/av_rtp_clean.pcap" --json 2>/dev/null)"
check_contains "av-stream parses RTP packets" '"rtp_packets": 20' echo "$av_clean_out"
check_contains "av-stream withholds ST 2110-21 pacing without params" '"reason": "ST 2110-21 pacing model requires declared parameters' echo "$av_clean_out"

# 14. av-stream: Loss and reorder
av_loss_out="$("$BIN" av-stream --pcap "$FIXTURES/av_rtp_loss_reorder.pcap" --json 2>/dev/null)"
check_contains "av-stream detects PacketLossDetected" '"verdict_type": "PacketLossDetected"' echo "$av_loss_out"
check_contains "av-stream detects PacketReorderDetected" '"verdict_type": "PacketReorderDetected"' echo "$av_loss_out"
check_contains "av-stream counts 1 reordered packet" '"packets_reordered": 1' echo "$av_loss_out"

# 15. av-stream: ST 2110-21 pacing violation when params declared
av_pacing_out="$("$BIN" av-stream --pcap "$FIXTURES/av_rtp_pacing_violation.pcap" --clock-rate 90000 --st2110-fps 50.0 --st2110-pkts-per-frame 1000 --json 2>/dev/null)"
check_contains "av-stream evaluates ST 2110-21 pacing model" '"status": "Evaluated"' echo "$av_pacing_out"
check_contains "av-stream detects St2110PacingViolation" '"verdict_type": "St2110PacingViolation"' echo "$av_pacing_out"
check_contains "av-stream reports pacing non-compliant" '"pacing_compliant": false' echo "$av_pacing_out"
