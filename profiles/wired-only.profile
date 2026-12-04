# Profile: wired-only
# Description: Wired infrastructure validation (L2 Protocols, First-Hop Security, Multicast, PTP, ECMP)

# step: l2_listener
command: l2-listener
args: --pcap $PCAP
timeout: 15

# step: arp_watch
command: arp-watch
args: --pcap $PCAP
timeout: 15

# step: dhcp_sanity
command: dhcp-sanity
args: --pcap $PCAP
timeout: 15

# step: ipv6_fhs
command: ipv6-fhs
args: --pcap $PCAP
timeout: 15

# step: firsthop_check
command: first-hop
args: --gateway $TARGET
timeout: 10

# step: igmp_health
command: igmp-health
args: --pcap $PCAP
timeout: 15

# step: ptp_health
command: ptp-health
args: --pcap $PCAP
timeout: 15

# step: ecmp_trace
command: ecmp-trace
args: --target $TARGET
timeout: 20
