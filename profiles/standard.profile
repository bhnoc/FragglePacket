# Profile: standard
# Description: Standard venue pre-event validation (Addressing, Core Services, WAN, Multipath)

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

# step: quic_audit
command: quic-audit
args: --target $TARGET --mock
timeout: 15

# step: cgnat_detect
command: cgnat-detect
args: --gateway $TARGET --mock-loopback --mock-scenario clean
timeout: 15

# step: dhcp_sanity
command: dhcp-sanity
args: --pcap $PCAP
timeout: 15

# step: arp_watch
command: arp-watch
args: --pcap $PCAP
timeout: 15
