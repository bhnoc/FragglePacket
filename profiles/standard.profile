# Profile: standard
# Description: Standard venue pre-event validation (Addressing, Core Services, WAN, Multipath)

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

# step: quic_audit
command: quic-audit
args: --target $TARGET --mock
timeout: 15

# step: cgnat_detect
command: cgnat-detect
args: --gateway $TARGET --mock-loopback
timeout: 15

# step: dhcp_sanity
command: dhcp-sanity
args: --pcap $PCAP
timeout: 15

# step: arp_watch
command: arp-watch
args: --pcap $PCAP
timeout: 15
