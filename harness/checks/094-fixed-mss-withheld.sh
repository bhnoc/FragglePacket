#!/usr/bin/env bash
# A TCP MSS/MTU figure must come from the kernel (getsockopt TCP_MAXSEG) or be withheld.
# Three legacy tests used to publish a fixed 1460 as if it were measured, so an unreadable
# socket looked like "standard MTU, no tunnel overhead". That is a confident wrong answer.

SRC="$REPO_ROOT/src/network_tests"

# No source line may publish a literal 1460 as a tcp_mss/negotiated_mss/estimated_mtu metric
# or return it as a fallback from a MAXSEG reader.
if grep -nE 'add_metric\("(tcp_mss|negotiated_mss|estimated_mtu)",\s*1(460|500)' "$SRC"/*.rs >/dev/null 2>&1; then
    fail "no test publishes a fixed MSS/MTU as a measurement" "$(grep -nE 'add_metric\("(tcp_mss|negotiated_mss|estimated_mtu)",\s*1(460|500)' "$SRC"/*.rs | head -3)"
else
    pass "no test publishes a fixed MSS/MTU as a measurement"
fi

if grep -nE '^\s*1460\s*$' "$SRC/tcp_options_echo.rs" "$SRC/tunnel_mss.rs" >/dev/null 2>&1; then
    fail "MAXSEG readers have no hard-coded 1460 fallback" "$(grep -nE '^\s*1460\s*$' "$SRC/tcp_options_echo.rs" "$SRC/tunnel_mss.rs" | head -3)"
else
    pass "MAXSEG readers have no hard-coded 1460 fallback"
fi

check_ok "cargo test covers the checked MAXSEG reader and withheld paths" \
    cargo test --release --lib tcp_maxseg --manifest-path "$REPO_ROOT/Cargo.toml"

# The silence-is-not-proof rule for segmentation must not depend on the host network
# (TEST-NET-1 is answered by some gateways and CI runners).
if grep -n '192\.0\.2\.1' "$SRC/pci_segmentation.rs" >/dev/null 2>&1; then
    fail "pci-segmentation tests do not depend on a TEST-NET address answering or not" "$(grep -n '192\.0\.2\.1' "$SRC/pci_segmentation.rs" | head -2)"
else
    pass "pci-segmentation tests do not depend on a TEST-NET address answering or not"
fi
