# Profile: wireless-heavy
# Description: High-density wireless audit (Airtime contention, Beacon tax, Roaming, Captive Portal)

# step: wifi_airtime
command: wifi-airtime
args: --scan-file $SCAN_DUMP
timeout: 15

# step: wifi_passive
command: wifi-passive
args: --pcap $PCAP
timeout: 15

# step: rf_survey
command: rf-survey
args: --sample-count 5
timeout: 15

# step: roaming_check
command: roaming
args: --wait-secs 1
timeout: 15

# step: capport_audit
command: capport-audit
args: --pcap $PCAP
timeout: 15

# step: dns_audit
command: dns-audit
args: --venue-resolver $RESOLVER --name example.com --mock --mock-scenario clean
timeout: 15

# step: tls_audit
command: tls-audit
args: --target $TARGET --mock --mock-scenario both-ok
timeout: 15
