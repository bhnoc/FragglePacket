# Profile: broadcast
# Description: Live event production and broadcast media QA (SMPTE ST 2110, Dante/AES67, PTP, sACN/Art-Net)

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

# step: clock_guard
command: clock-guard
args: --ntp-server $TARGET
timeout: 10

# step: media_quality
command: media-quality
args: --interface $IFACE --target $TARGET
timeout: 15
