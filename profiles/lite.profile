# Profile: lite
# Description: Lightweight unprivileged venue baseline (Preflight, First-Hop, Clock, DNS, TLS)

# step: preflight_check
command: preflight
args: --target $TARGET
timeout: 10

# step: firsthop_check
command: firsthop
args: --target $TARGET
timeout: 10

# step: clock_guard
command: clock-guard
args: --server $TARGET
timeout: 10

# step: dns_audit
command: dns-audit
args: --venue-resolver $RESOLVER --name example.com --mock
timeout: 15

# step: tls_audit
command: tls-audit
args: --target $TARGET --mock
timeout: 15
