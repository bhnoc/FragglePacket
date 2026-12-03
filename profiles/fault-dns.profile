# Profile: fault-dns
# Description: Fault profile for positive testing of DNS Black Hole / Split-Horizon detection

# step: dns_audit_fault
command: dns-audit
args: --venue-resolver $RESOLVER --name example.com --mock --mock-scenario faults
timeout: 15
