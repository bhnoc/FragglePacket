# Profile: retail
# Description: Point-of-Sale, ticketing turnstiles, building automation, and PCI compliance verification

# step: idle_tcp
command: idle-tcp
args: --target $TARGET --ladder-secs 10,20,30 --mock-loopback
auth: disruptive
timeout: 45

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

# step: cgnat_detect
command: cgnat-detect
args: --gateway $TARGET --mock-loopback --mock-scenario clean
timeout: 15

# step: capport_audit
command: capport-audit
args: --pcap $PCAP
timeout: 15
