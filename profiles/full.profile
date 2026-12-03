# Profile: full
# Description: Comprehensive audit executing baseline, media, security, segmentation, and load checks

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

# step: l2_listener
command: l2-listener
args: --pcap $PCAP
timeout: 15

# step: ipv6_fhs
command: ipv6-fhs
args: --pcap $PCAP
timeout: 15

# step: igmp_health
command: igmp-health
args: --pcap $PCAP
timeout: 15

# step: ptp_health
command: ptp-health
args: --pcap $PCAP
timeout: 15

# step: av_stream
command: av-stream
args: --pcap $PCAP
timeout: 15

# step: stage_lighting
command: stage-lighting
args: --pcap $PCAP
timeout: 15

# step: ecmp_trace
command: ecmp-trace
args: --target $TARGET
timeout: 20

# step: pci_segmentation
command: pci-segmentation
args: --manifest $MANIFEST --mock-loopback
auth: active-probe
timeout: 20

# step: bacnet_audit
command: bacnet-audit
args: --pcap $PCAP
auth: broadcast
timeout: 20

# step: idle_tcp
command: idle-tcp
args: --target $TARGET --ladder-secs 10,20,30 --mock-loopback
auth: disruptive
timeout: 45
