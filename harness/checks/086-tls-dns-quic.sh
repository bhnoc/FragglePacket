#!/usr/bin/env bash
# 086-tls-dns-quic.sh
# Offline TLS ossification, DNS large-answer/hijack, QUIC-versus-TCP, and NTS checks.
# Live targets are operator-supplied. This file uses --mock only.

cargo_test_tls_dns_quic() {
    cargo test --release --lib network_tests::tls_audit:: --manifest-path "$REPO_ROOT/Cargo.toml" && \
    cargo test --release --lib network_tests::dns_audit:: --manifest-path "$REPO_ROOT/Cargo.toml" && \
    cargo test --release --lib network_tests::quic_audit:: --manifest-path "$REPO_ROOT/Cargo.toml" && \
    cargo test --release --lib network_tests::nts_check:: --manifest-path "$REPO_ROOT/Cargo.toml" && \
    cargo test --release --lib network_tests::probe_bounds:: --manifest-path "$REPO_ROOT/Cargo.toml"
}

check_ok "cargo test covers tls, dns, quic, and nts audit logic" cargo_test_tls_dns_quic

check_contains "tls-audit advertises --target" "--target" "$BIN" tls-audit --help
check_contains "tls-audit advertises --mock" "--mock" "$BIN" tls-audit --help
check_contains "tls-audit advertises --trust-roots" "--trust-roots" "$BIN" tls-audit --help
check_contains "tls-audit advertises --json" "--json" "$BIN" tls-audit --help
check_contains "dns-audit advertises --venue-resolver" "--venue-resolver" "$BIN" dns-audit --help
check_contains "dns-audit advertises --edns-sizes" "--edns-sizes" "$BIN" dns-audit --help
check_contains "quic-audit advertises --quic-port" "--quic-port" "$BIN" quic-audit --help
check_contains "nts-check advertises --ke-port" "--ke-port" "$BIN" nts-check --help

check_fails "tls-audit without a target refuses" "$BIN" tls-audit --json
check_contains "tls-audit refusal names NoEvidence or Refusal" '"verdict": "Refusal"' "$BIN" tls-audit --json
check_contains "tls-audit refusal names the missing target" "--target" "$BIN" tls-audit --json

check_fails "dns-audit without resolvers refuses" "$BIN" dns-audit --json
check_contains "dns-audit refusal is JSON" '"verdict": "Refusal"' "$BIN" dns-audit --json

check_fails "quic-audit without a target refuses" "$BIN" quic-audit --json
check_fails "nts-check without a target refuses" "$BIN" nts-check --json

oss="$("$BIN" tls-audit --mock --mock-scenario ossify --json --timeout-ms 400 --max-attempts 1 2>/dev/null)"
check_contains "tls-audit ossify is a finding" '"verdict": "Finding"' echo "$oss"
check_contains "tls-audit ossify names Ossification" "Ossification" echo "$oss"
check_contains "tls-audit ossify does not call a missing root private" "refusing to call the issuer private" echo "$oss"

silent="$("$BIN" tls-audit --mock --mock-scenario silent --json --timeout-ms 200 --max-attempts 1 2>/dev/null)"
check_contains "tls-audit silence is NoEvidence" '"verdict": "NoEvidence"' echo "$silent"
check_lacks "tls-audit silence is not Pass" '"verdict": "Pass"' echo "$silent"

priv="$("$BIN" tls-audit --mock --mock-scenario private-issuer --json --timeout-ms 500 --max-attempts 1 2>/dev/null)"
check_contains "tls-audit private issuer is a finding" "PrivateIssuer" echo "$priv"

pub="$("$BIN" tls-audit --mock --mock-scenario public-issuer --json --timeout-ms 500 --max-attempts 1 2>/dev/null)"
check_contains "tls-audit public issuer can pass" '"verdict": "Pass"' echo "$pub"

dns="$("$BIN" dns-audit --mock --mock-scenario faults --json --timeout-ms 400 --max-attempts 1 --edns-sizes 512,1232 --nxdomain-name nx-harness.invalid 2>/dev/null)"
check_contains "dns-audit faults is a finding" '"verdict": "Finding"' echo "$dns"
check_contains "dns-audit reports TC fallback" '"tcp_fallback": "ok"' echo "$dns"
check_contains "dns-audit reports split horizon" "SplitHorizon" echo "$dns"
check_contains "dns-audit reports NXDOMAIN hijack" "NxdomainHijack" echo "$dns"

hole="$("$BIN" dns-audit --mock --mock-scenario blackhole --json --timeout-ms 200 --max-attempts 1 --edns-sizes 512 --nxdomain-name nx-hole.invalid 2>/dev/null)"
check_contains "dns-audit UDP silence is a black hole" "UdpBlackHole" echo "$hole"
check_lacks "dns-audit UDP silence is not Pass" '"verdict": "Pass"' echo "$hole"

quic="$("$BIN" quic-audit --mock --mock-scenario ok --json --timeout-ms 1500 --max-attempts 1 2>/dev/null)"
check_contains "quic-audit mock handshake can pass" '"verdict": "Pass"' echo "$quic"
check_contains "quic-audit withholds a one-sample percentile" '"value": null' echo "$quic"

udp="$("$BIN" quic-audit --mock --mock-scenario udp-missing --json --timeout-ms 400 --max-attempts 1 2>/dev/null)"
check_contains "quic-audit missing UDP is a finding" "UdpMissing" echo "$udp"
check_lacks "quic-audit missing UDP is not Pass" '"verdict": "Pass"' echo "$udp"

nts="$("$BIN" nts-check --mock --mock-scenario ok --json --timeout-ms 1500 --max-attempts 1 2>/dev/null)"
check_contains "nts-check mock can pass" '"verdict": "Pass"' echo "$nts"
check_contains "nts-check records that the clock was not modified" '"clock_modified": false' echo "$nts"
check_contains "nts-check saw the NTP extension" '"ntp_extension_seen": true' echo "$nts"

down="$("$BIN" nts-check --mock --mock-scenario ke-down --json --timeout-ms 300 --max-attempts 1 2>/dev/null)"
check_contains "nts-check KE failure is Unavailable" '"verdict": "Unavailable"' echo "$down"
check_lacks "nts-check KE failure is not Pass" '"verdict": "Pass"' echo "$down"

check_lacks "nts source does not name a clock-set syscall" "settimeofday" grep -n settimeofday "$REPO_ROOT/src/network_tests/nts_check.rs" "$REPO_ROOT/src/cli/commands/nts_check.rs" || true
