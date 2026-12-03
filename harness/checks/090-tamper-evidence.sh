#!/usr/bin/env bash
# 090-tamper-evidence.sh
# Tamper-evident evidence bundles, baseline diff with sample gating, and venue scorecards.

cargo_test_tamper_evidence() {
    cargo test --release --lib network_tests::result_reader:: --manifest-path "$REPO_ROOT/Cargo.toml" && \
    cargo test --release --lib network_tests::evidence_bundle:: --manifest-path "$REPO_ROOT/Cargo.toml" && \
    cargo test --release --lib network_tests::evidence_verify:: --manifest-path "$REPO_ROOT/Cargo.toml" && \
    cargo test --release --lib network_tests::baseline_diff:: --manifest-path "$REPO_ROOT/Cargo.toml" && \
    cargo test --release --lib network_tests::venue_scorecard:: --manifest-path "$REPO_ROOT/Cargo.toml"
}

check_ok "cargo test covers tamper evidence, baseline diff, and scorecard logic" cargo_test_tamper_evidence

# 1. CLI help advertisement
check_contains "evidence-bundle advertises --file" "--file" "$BIN" evidence-bundle --help
check_contains "evidence-bundle advertises --out-dir" "--out-dir" "$BIN" evidence-bundle --help
check_contains "evidence-bundle advertises --key" "--key" "$BIN" evidence-bundle --help
check_contains "evidence-bundle advertises --detached-sig" "--detached-sig" "$BIN" evidence-bundle --help
check_contains "evidence-bundle advertises --json" "--json" "$BIN" evidence-bundle --help

check_contains "evidence-verify advertises --bundle" "--bundle" "$BIN" evidence-verify --help
check_contains "evidence-verify advertises --pubkey" "--pubkey" "$BIN" evidence-verify --help
check_contains "evidence-verify advertises --json" "--json" "$BIN" evidence-verify --help

check_contains "baseline-diff advertises --baseline" "--baseline" "$BIN" baseline-diff --help
check_contains "baseline-diff advertises --candidate" "--candidate" "$BIN" baseline-diff --help
check_contains "baseline-diff advertises --min-samples" "--min-samples" "$BIN" baseline-diff --help
check_contains "baseline-diff advertises --confidence-level" "--confidence-level" "$BIN" baseline-diff --help
check_contains "baseline-diff advertises --html" "--html" "$BIN" baseline-diff --help
check_contains "baseline-diff advertises --junit" "--junit" "$BIN" baseline-diff --help
check_contains "baseline-diff advertises --json" "--json" "$BIN" baseline-diff --help

check_contains "venue-scorecard advertises --input" "--input" "$BIN" venue-scorecard --help
check_contains "venue-scorecard advertises --weights" "--weights" "$BIN" venue-scorecard --help
check_contains "venue-scorecard advertises --min-coverage" "--min-coverage" "$BIN" venue-scorecard --help
check_contains "venue-scorecard advertises --html" "--html" "$BIN" venue-scorecard --help
check_contains "venue-scorecard advertises --junit" "--junit" "$BIN" venue-scorecard --help
check_contains "venue-scorecard advertises --json" "--json" "$BIN" venue-scorecard --help

# 2. Refusal on missing inputs
check_fails "evidence-bundle without files refuses" "$BIN" evidence-bundle --json
check_contains "evidence-bundle refusal is JSON" '"verdict": "Refusal"' "$BIN" evidence-bundle --json

check_fails "evidence-verify without target refuses" "$BIN" evidence-verify --json
check_contains "evidence-verify refusal is JSON" '"verdict": "Refusal"' "$BIN" evidence-verify --json

check_fails "baseline-diff without inputs refuses" "$BIN" baseline-diff --json
check_contains "baseline-diff refusal is JSON" '"verdict": "Refusal"' "$BIN" baseline-diff --json

check_fails "venue-scorecard without inputs refuses" "$BIN" venue-scorecard --json
check_contains "venue-scorecard refusal is JSON" '"verdict": "Refusal"' "$BIN" venue-scorecard --json

# 3. Evidence bundle creation and verification
TEST_DIR="$(mktemp -d)"
trap 'rm -rf "$TEST_DIR"' EXIT

BUNDLE_DIR="$TEST_DIR/test-bundle"
FX_DIR="$REPO_ROOT/harness/fixtures/tamper-evidence"

bundle_out="$("$BIN" evidence-bundle \
    --file "$FX_DIR/clock_guard_pass.json" \
    --file "$FX_DIR/sample_capture.pcap" \
    --out-dir "$BUNDLE_DIR" \
    --json 2>/dev/null)"

check_contains "evidence-bundle produces Pass verdict" '"verdict": "Pass"' echo "$bundle_out"
check_contains "evidence-bundle marks bundle unsigned by default" '"signature_status": "unsigned"' echo "$bundle_out"
check_contains "manifest includes integrity warning notice" "proves integrity only against accidental change" echo "$bundle_out"

# Verification of clean bundle passes with exit 0
verify_clean="$("$BIN" evidence-verify --bundle "$BUNDLE_DIR" --json 2>/dev/null)"
check_ok "evidence-verify passes on clean bundle" "$BIN" evidence-verify --bundle "$BUNDLE_DIR"
check_contains "evidence-verify clean verdict is Pass" '"verdict": "Pass"' echo "$verify_clean"
check_contains "evidence-verify confirms no tamper detected" '"tamper_detected": false' echo "$verify_clean"
check_contains "evidence-verify labels unsigned bundle" '"signature_status": "unsigned"' echo "$verify_clean"

# 4. Tamper test: mutate a byte in one bundled file
MUTATED_BUNDLE="$TEST_DIR/mutated-bundle"
cp -r "$BUNDLE_DIR" "$MUTATED_BUNDLE"
# Flip first byte of clock_guard_pass.json
python3 -c "p = '$MUTATED_BUNDLE/clock_guard_pass.json'; b = bytearray(open(p, 'rb').read()); b[0] ^= 0x20; open(p, 'wb').write(b)"

check_fails "evidence-verify fails when byte is mutated" "$BIN" evidence-verify --bundle "$MUTATED_BUNDLE"
verify_mutated="$("$BIN" evidence-verify --bundle "$MUTATED_BUNDLE" --json 2>/dev/null || true)"
check_contains "mutated verify reports Finding" '"verdict": "Finding"' echo "$verify_mutated"
check_contains "mutated verify detects tamper" '"tamper_detected": true' echo "$verify_mutated"
check_contains "mutated verify names changed file" "clock_guard_pass.json" echo "$verify_mutated"

# 5. Tamper test: missing file
MISSING_BUNDLE="$TEST_DIR/missing-bundle"
cp -r "$BUNDLE_DIR" "$MISSING_BUNDLE"
rm -f "$MISSING_BUNDLE/sample_capture.pcap"

check_fails "evidence-verify fails when file is deleted" "$BIN" evidence-verify --bundle "$MISSING_BUNDLE"
verify_missing="$("$BIN" evidence-verify --bundle "$MISSING_BUNDLE" --json 2>/dev/null || true)"
check_contains "missing file verify reports Finding" '"verdict": "Finding"' echo "$verify_missing"
check_contains "missing file verify names missing file" "sample_capture.pcap" echo "$verify_missing"

# 6. Tamper test: extra unmanifested file
EXTRA_BUNDLE="$TEST_DIR/extra-bundle"
cp -r "$BUNDLE_DIR" "$EXTRA_BUNDLE"
echo "sneaky injection" > "$EXTRA_BUNDLE/unmanifested.txt"

check_fails "evidence-verify fails when extra file present" "$BIN" evidence-verify --bundle "$EXTRA_BUNDLE"
verify_extra="$("$BIN" evidence-verify --bundle "$EXTRA_BUNDLE" --json 2>/dev/null || true)"
check_contains "extra file verify reports Finding" '"verdict": "Finding"' echo "$verify_extra"
check_contains "extra file verify names unmanifested file" "unmanifested.txt" echo "$verify_extra"

# 7. Baseline diff test
BASE_DIR="$TEST_DIR/baseline"
CAND_DIR="$TEST_DIR/candidate"
mkdir -p "$BASE_DIR" "$CAND_DIR"

cp "$FX_DIR/clock_guard_pass.json" "$BASE_DIR/"
cp "$FX_DIR/bufferbloat_pass.json" "$BASE_DIR/"
cp "$FX_DIR/soak_pass.json" "$BASE_DIR/"

cp "$FX_DIR/candidate_clock_guard_shifted.json" "$CAND_DIR/clock_guard_pass.json"
cp "$FX_DIR/candidate_bufferbloat_equal.json" "$CAND_DIR/bufferbloat_pass.json"
cp "$FX_DIR/candidate_withheld_samples.json" "$CAND_DIR/soak_pass.json"
cp "$FX_DIR/tls_audit_finding.json" "$CAND_DIR/" # Only in candidate

DIFF_HTML="$TEST_DIR/diff.html"
DIFF_XML="$TEST_DIR/diff.xml"

diff_out="$("$BIN" baseline-diff \
    --baseline "$BASE_DIR" \
    --candidate "$CAND_DIR" \
    --min-samples 5 \
    --html "$DIFF_HTML" \
    --junit "$DIFF_XML" \
    --json 2>/dev/null)"

check_contains "baseline-diff reports shift on non-overlapping interval" "DifferenceDetected" echo "$diff_out"
check_contains "baseline-diff reports no difference on overlapping interval" "NoDifference" echo "$diff_out"
check_contains "baseline-diff withholds metric below min-samples" "Withheld" echo "$diff_out"
check_contains "baseline-diff reports candidate-only command" "tls-audit" echo "$diff_out"

check_ok "baseline-diff writes HTML report" test -s "$DIFF_HTML"
check_lacks "baseline-diff HTML contains no external network assets" "http://" cat "$DIFF_HTML"
check_lacks "baseline-diff HTML contains no https external assets" "https://" cat "$DIFF_HTML"
check_ok "baseline-diff writes JUnit XML report" test -s "$DIFF_XML"
check_contains "baseline-diff XML has testsuites header" "<testsuites" cat "$DIFF_XML"

# 8. Venue scorecard test: partial evidence -> WITHHELD overall grade
SCORE_PARTIAL_DIR="$TEST_DIR/scorecard-partial"
mkdir -p "$SCORE_PARTIAL_DIR"
cp "$FX_DIR/clock_guard_pass.json" "$SCORE_PARTIAL_DIR/" # Time/AV only (1/8 = 12.5% < 70%)

score_partial="$("$BIN" venue-scorecard --input "$SCORE_PARTIAL_DIR" --json 2>/dev/null)"
check_contains "partial scorecard withholds overall grade" '"overall_grade": "WITHHELD"' echo "$score_partial"
check_contains "partial scorecard category without evidence is UNGRADED" "UNGRADED" echo "$score_partial"
check_contains "partial scorecard cites GAP-073 coverage rule" "GAP-073" echo "$score_partial"

# 9. Venue scorecard test: sufficient coverage (6/8 = 75% >= 70%) -> Overall grade assigned
SCORE_FULL_DIR="$TEST_DIR/scorecard-full"
mkdir -p "$SCORE_FULL_DIR"
cp "$FX_DIR/arp_watch_pass.json" "$SCORE_FULL_DIR/"       # L2 Hygiene
cp "$FX_DIR/wifi_airtime_pass.json" "$SCORE_FULL_DIR/"    # Wireless
cp "$FX_DIR/bgp_edge_pass.json" "$SCORE_FULL_DIR/"        # WAN Edge
cp "$FX_DIR/clock_guard_pass.json" "$SCORE_FULL_DIR/"     # Time/AV
cp "$FX_DIR/bufferbloat_pass.json" "$SCORE_FULL_DIR/"     # Performance
cp "$FX_DIR/soak_pass.json" "$SCORE_FULL_DIR/"            # Stability

SCORE_HTML="$TEST_DIR/scorecard.html"
SCORE_XML="$TEST_DIR/scorecard.xml"

score_full="$("$BIN" venue-scorecard \
    --input "$SCORE_FULL_DIR" \
    --min-coverage 0.70 \
    --html "$SCORE_HTML" \
    --junit "$SCORE_XML" \
    --json 2>/dev/null)"

check_contains "sufficient scorecard assigns letter grade" '"overall_grade": "A"' echo "$score_full"
check_contains "scorecard overall score is present" '"overall_score": 100.0' echo "$score_full"
check_ok "venue-scorecard writes HTML report" test -s "$SCORE_HTML"
check_lacks "venue-scorecard HTML contains no external network assets" "http://" cat "$SCORE_HTML"
check_lacks "venue-scorecard HTML contains no https external assets" "https://" cat "$SCORE_HTML"
check_ok "venue-scorecard writes JUnit XML report" test -s "$SCORE_XML"

# 10. Venue scorecard test: custom weights override
score_weighted="$("$BIN" venue-scorecard \
    --input "$SCORE_FULL_DIR" \
    --weights '{"Time/AV": 50.0, "Performance": 50.0}' \
    --json 2>/dev/null)"
check_contains "scorecard respects custom weights" '"weight": 50.0' echo "$score_weighted"
