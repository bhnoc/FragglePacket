#!/usr/bin/env bash
# 088-wifi-linux.sh
# Linux nl80211 station/survey/scan telemetry, scan airtime analysis, and passive 802.11 monitor decoder.
#
# Asserts:
#   1. Unit tests pass covering nl80211 parsing, BSS load, beacon tax, radiotap/802.11 frames, WIDS, and privacy redaction.
#   2. CLI --help documents the expected flags for wifi-nl80211, wifi-airtime, and wifi-passive.
#   3. Live mode without fixture on macOS dev host refuses cleanly with valid NoEvidence JSON.
#   4. wifi-nl80211 ingests station dump, survey dump, and scan dump fixtures on any OS with retries, signal, and busy ratios.
#   5. BSSID/SSID privacy redaction uses salted labels by default and reveals raw IDs with --show-ids.
#   6. Missing fields are reported as None with named withheld reasons.
#   7. wifi-airtime analyzes beacon tax and identifies high beacon tax channels.
#   8. wifi-airtime detects Channel Switch Announcements (CSA) and active channel evacuation.
#   9. wifi-passive verifies clean capture passes when meeting observation windows.
#  10. wifi-passive detects deauth/disassoc frame floods.
#  11. wifi-passive detects evil twin SSIDs originating from unexpected BSSIDs.
#  12. wifi-passive detects high data frame retry ratios (>20%).
#  13. wifi-passive detects radiotap FCS failure flags.
#  14. Malformed/garbage inputs handle safely without panicking.

cargo_test() {
    cargo test --release --lib network_tests::wifi_ --manifest-path "$REPO_ROOT/Cargo.toml" "$@"
}

check_ok "cargo test covers wifi-nl80211, wifi-airtime, and wifi-passive unit tests" cargo_test
check_contains "cargo test proves station dump retries parsing" "test_station_dump_parsing_and_retries" cargo_test
check_contains "cargo test proves survey dump busy ratio parsing" "test_survey_dump_parsing_and_busy_ratio" cargo_test
check_contains "cargo test proves scan dump BSS load and RNR parsing" "test_scan_dump_parsing_bss_load_rnr_csa" cargo_test
check_contains "cargo test proves beacon tax high detection" "test_beacon_tax_high_detection" cargo_test
check_contains "cargo test proves deauth flood detection" "test_deauth_flood_detection" cargo_test
check_contains "cargo test proves evil twin detection" "test_evil_twin_detection" cargo_test
check_contains "cargo test proves retry ratio detection" "test_retry_ratio_detection" cargo_test
check_contains "cargo test proves FCS failure detection" "test_fcs_failure_detection" cargo_test

# CLI Help checks
check_contains "wifi-nl80211 advertises --station-dump in --help" "--station-dump" "$BIN" wifi-nl80211 --help
check_contains "wifi-nl80211 advertises --survey-dump in --help" "--survey-dump" "$BIN" wifi-nl80211 --help
check_contains "wifi-nl80211 advertises --from-fixture in --help" "--from-fixture" "$BIN" wifi-nl80211 --help
check_contains "wifi-nl80211 advertises --show-ids in --help" "--show-ids" "$BIN" wifi-nl80211 --help

check_contains "wifi-airtime advertises --scan-file in --help" "--scan-file" "$BIN" wifi-airtime --help
check_contains "wifi-airtime advertises --from-fixture in --help" "--from-fixture" "$BIN" wifi-airtime --help
check_contains "wifi-airtime advertises --show-ids in --help" "--show-ids" "$BIN" wifi-airtime --help

check_contains "wifi-passive advertises --pcap in --help" "--pcap" "$BIN" wifi-passive --help
check_contains "wifi-passive advertises --expected-bssids in --help" "--expected-bssids" "$BIN" wifi-passive --help
check_contains "wifi-passive advertises --show-ids in --help" "--show-ids" "$BIN" wifi-passive --help

# Non-Linux live refusal assertions
if [ "$(uname -s)" != "Linux" ]; then
    check_fails "wifi-nl80211 live run without fixture exits non-zero on non-Linux host" "$BIN" wifi-nl80211
    check_contains "wifi-nl80211 live refusal emits valid JSON with NoEvidence" '"verdict": "NoEvidence"' "$BIN" wifi-nl80211 --json
    check_contains "wifi-nl80211 live refusal status is refusal" '"status": "refusal"' "$BIN" wifi-nl80211 --json

    check_fails "wifi-passive live run without pcap exits non-zero on non-Linux host" "$BIN" wifi-passive
    check_contains "wifi-passive live refusal emits valid JSON with NoEvidence" '"verdict": "NoEvidence"' "$BIN" wifi-passive --json
    check_contains "wifi-passive live refusal status is refusal" '"status": "refusal"' "$BIN" wifi-passive --json
fi

WIFI_FIX="$FIXTURE_DIR/wifi-linux"

# wifi-nl80211 fixture ingest
nl_out="$("$BIN" wifi-nl80211 --from-fixture "$WIFI_FIX" --json 2>/dev/null)"
check_contains "wifi-nl80211 fixture reports tx retries (142)" '"tx_retries": 142' echo "$nl_out"
check_contains "wifi-nl80211 fixture reports tx failed (3)" '"tx_failed": 3' echo "$nl_out"
check_contains "wifi-nl80211 fixture reports signal (-58 dBm)" '"signal_dbm": -58' echo "$nl_out"
check_contains "wifi-nl80211 fixture reports channel busy ratio (0.25)" '"channel_busy_ratio": 0.25' echo "$nl_out"
check_contains "wifi-nl80211 fixture reports BSS station count (42)" '"station_count": 42' echo "$nl_out"
check_contains "wifi-nl80211 fixture reports BSS channel utilization raw (180)" '"channel_utilization_raw": 180' echo "$nl_out"
check_contains "wifi-nl80211 fixture reports 6 GHz RNR presence" '"rnr_6ghz_present": true' echo "$nl_out"
check_contains "wifi-nl80211 fixture reports CSA presence" '"csa_present": true' echo "$nl_out"

# Privacy redaction assertion
check_contains "wifi-nl80211 redacts BSSID by default with ap- label" '"station_mac": "ap-' echo "$nl_out"
check_lacks "wifi-nl80211 default hides raw MAC 02:00:00:00:01:01" '"station_mac": "02:00:00:00:01:01"' echo "$nl_out"

nl_raw="$("$BIN" wifi-nl80211 --from-fixture "$WIFI_FIX" --show-ids --json 2>/dev/null)"
check_contains "wifi-nl80211 with --show-ids reveals raw MAC" '"station_mac": "02:00:00:00:01:01"' echo "$nl_raw"

# wifi-airtime scan analysis
air_tax="$("$BIN" wifi-airtime --scan-file "$WIFI_FIX/airtime_beacon_tax.txt" --json 2>/dev/null)"
check_contains "wifi-airtime detects BeaconTaxHigh on beacon tax fixture" '"verdict": "BeaconTaxHigh"' echo "$air_tax"
check_contains "wifi-airtime calculates beacon tax percentage" '"beacon_tax_pct":' echo "$air_tax"

air_csa="$("$BIN" wifi-airtime --scan-file "$WIFI_FIX/airtime_csa.txt" --json 2>/dev/null)"
check_contains "wifi-airtime detects CsaEvacuationInProgress on CSA fixture" '"verdict": "CsaEvacuationInProgress"' echo "$air_csa"

# wifi-passive offline pcap analysis
clean_pcap="$("$BIN" wifi-passive --pcap "$WIFI_FIX/passive_clean.pcap" --expected-bssids 02:00:00:00:01:01 --json 2>/dev/null)"
check_contains "wifi-passive clean pcap produces Pass verdict" '"verdict": "Pass"' echo "$clean_pcap"
check_contains "wifi-passive clean pcap verifies deauth rule Pass" '"deauth_rule_status": "Pass"' echo "$clean_pcap"
check_contains "wifi-passive clean pcap verifies retry rule Pass" '"retry_rule_status": "Pass"' echo "$clean_pcap"
check_contains "wifi-passive clean pcap verifies evil twin rule Pass" '"evil_twin_rule_status": "Pass"' echo "$clean_pcap"

deauth_pcap="$("$BIN" wifi-passive --pcap "$WIFI_FIX/passive_deauth_flood.pcap" --json 2>/dev/null)"
check_contains "wifi-passive detects DeauthDisassocFloodDetected" '"verdict": "DeauthDisassocFloodDetected"' echo "$deauth_pcap"

evil_pcap="$("$BIN" wifi-passive --pcap "$WIFI_FIX/passive_evil_twin.pcap" --expected-bssids 02:00:00:00:01:01 --json 2>/dev/null)"
check_contains "wifi-passive detects EvilTwinDetected" '"verdict": "EvilTwinDetected"' echo "$evil_pcap"

retry_pcap="$("$BIN" wifi-passive --pcap "$WIFI_FIX/passive_high_retry.pcap" --json 2>/dev/null)"
check_contains "wifi-passive detects HighRetryRatioDetected" '"verdict": "HighRetryRatioDetected"' echo "$retry_pcap"

fcs_pcap="$("$BIN" wifi-passive --pcap "$WIFI_FIX/passive_bad_fcs.pcap" --json 2>/dev/null)"
check_contains "wifi-passive detects FcsFailuresDetected" '"verdict": "FcsFailuresDetected"' echo "$fcs_pcap"

# Malformed input garbage tests
check_ok "wifi-passive survives malformed pcap without panicking" "$BIN" wifi-passive --pcap "$WIFI_FIX/malformed.pcap" --json
