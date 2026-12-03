# Profile: lite
# Description: Lightweight unprivileged venue baseline (Preflight, First-Hop, Clock, DNS, TLS)

# step: preflight_check
command: preflight
args: --endpoint $TARGET --no-defaults --protocol http1 --timeout-ms 250
timeout: 10

# step: firsthop_check
command: first-hop
args: --gateway $TARGET
timeout: 10

# step: clock_guard
command: clock-guard
args: --ntp-server $TARGET
timeout: 10

# step: dns_audit
command: dns-audit
args: --venue-resolver $RESOLVER --name example.com --mock --mock-scenario clean
timeout: 15

# step: tls_audit
command: tls-audit
args: --target $TARGET --mock --mock-scenario both-ok
timeout: 15
