# Venue Profiles and Automated Run Scenarios

FragglePacket provides declarative venue profiles that sequence network diagnostic commands with explicit operator authorization gating, variable substitution, per-step bounded execution, and unified manifest generation.

---

## 1. Authorization Classes

To prevent accidental transmission or disruption during active events, commands requiring elevated privileges or disruptive operations enforce explicit authorization. Profile steps do not hardcode authorization flags; the `venue-run` runner inspects the required authorization class and injects the corresponding flag only when the operator explicitly passes `--authorize <class>`.

| Authorization Class | Description | Subcommands Governed | Injected Refusal Flag |
| :--- | :--- | :--- | :--- |
| `active-probe` | Active boundary probing and session-rate stress | `pci-segmentation`, `nat-capacity` | `--authorize-active "venue-run authorized"` / `--authorized "..."` |
| `broadcast` | Local segment broadcast frame transmission | `bacnet-audit` | `--authorize-broadcast "venue-run authorized"` |
| `disruptive` | Prolonged idle connection holds or lease state changes | `idle-tcp`, `dhcp-lifecycle`, `resilience` | `--authorize-idle "venue-run authorized"` / `--authorized "..."` |
| `root` | Raw packet capture or kernel sockets without PCAP ingest | `l2-listener`, `arp-watch`, `wifi-passive` | Root / `CAP_NET_RAW` check |

Steps requiring authorization that was not passed are skipped and recorded as `not authorized` in both console output and the execution manifest. They are never skipped silently.

---

## 2. Variable Substitution

Profiles declare required inputs using `$VARIABLE` or `{{VARIABLE}}` syntax in command arguments. The operator supplies concrete bindings via `--vars KEY=VALUE` (comma-separated or repeated).

Common variables include:
- `$TARGET`: Target hostname, gateway, or IP address.
- `$RESOLVER`: DNS resolver IP to query.
- `$IFACE`: Local network interface name (e.g. `en0`, `eth0`).
- `$PCAP`: Path to a packet capture fixture file for offline analysis.
- `$MANIFEST`: Path to network segmentation reachability manifest.
- `$SCAN_DUMP`: Path to wireless survey or scan dump text.

If a step references a variable that the operator has not supplied, the runner skips that step and records `missing input: $VARIABLE`.

---

## 3. Shipped Venue Profiles

Profiles reside in the `profiles/` directory:

### `lite` (`profiles/lite.profile`)
Fast, unprivileged sanity check for venue arrivals and quick triage:
- `preflight`: Basic gateway and DNS/HTTPS reachability
- `firsthop`: Gateway RTT and ICMP/TCP fallback check
- `clock-guard`: NTP and system clock synchronization audit
- `dns-audit`: DNS query latency and split-horizon check
- `tls-audit`: TLS 1.3 ClientHello ossification and certificate check

### `standard` (`profiles/standard.profile`)
Pre-event venue baseline covering Layer 2, addressing, core services, and WAN:
- Includes all `lite` probes
- `quic-audit`: QUIC UDP port 443 reachability check
- `cgnat-detect`: Carrier-Grade NAT (RFC 6598 100.64.0.0/10) classification
- `dhcp-sanity`: DHCPv4 offer sanity, Option 121 routes, and rogue server audit
- `arp-watch`: ARP watcher for duplicate IP/MAC conflicts and proxy ARP

### `full` (`profiles/full.profile`)
Complete venue audit executing baseline, media, security, segmentation, and load checks:
- All baseline tests
- `l2-listener`: LLDP/CDP discovery and STP BPDU/TCN rate auditing
- `ipv6-fhs`: IPv6 Router Advertisement and RDNSS DNS audit
- `igmp-health`: IGMP querier presence and query interval verification
- `ptp-health`: IEEE 1588 PTPv2 grandmaster and domain alignment
- `av-stream`: RTP stream jitter and SMPTE ST 2110-21 pacing
- `stage-lighting`: sACN E1.31 and Art-Net universe contention
- `ecmp-trace`: Multipath flow-hash traceroute and bucket loss
- `pci-segmentation`: Payment card boundary isolation (`active-probe`)
- `bacnet-audit`: Facility automation controller discovery (`broadcast`)
- `idle-tcp`: Stateful firewall idle connection timeout (`disruptive`)

### `wired-only` (`profiles/wired-only.profile`)
Wired infrastructure validation:
- `l2-listener`, `arp-watch`, `dhcp-sanity`, `ipv6-fhs`
- `firsthop`, `igmp-health`, `ptp-health`, `ecmp-trace`

### `wireless-heavy` (`profiles/wireless-heavy.profile`)
High-density RF survey and client access validation:
- `wifi-airtime`: Beacon bloat tax and airtime contention analysis
- `wifi-passive`: Monitor-mode frame analysis (deauth, evil twin, retries)
- `rf-survey`: Wi-Fi channel survey and utilization change-points
- `roaming`: Fast BSS transition and handoff timing
- `capport-audit`: RFC 8910 DHCP/RA captive portal signalling and RFC 8908 JSON API

### `broadcast` (`profiles/broadcast.profile`)
Live event media production and AV-over-IP quality assurance:
- `igmp-health`: Querier detection to prevent 260-second multicast cutoffs
- `ptp-health`: Domain alignment and grandmaster clock stability
- `av-stream`: RTP packet loss, jitter, and ST 2110 buffer pacing
- `stage-lighting`: sACN and Art-Net universe priority tracking
- `clock-guard`: Precision NTP timing and drift verification

### `retail` (`profiles/retail.profile`)
Point-of-Sale (POS), ticketing turnstiles, and facility compliance:
- `idle-tcp`: Validates connection lifetime >= 300s to avoid transaction drops
- `pci-segmentation`: Validates POS VLAN isolation from guest and facility networks
- `bacnet-audit`: Ensures BMS equipment is partitioned away from public access
- `cgnat-detect`: Detects CGNAT port limits that impact attendee ticketing apps
- `capport-audit`: Audits captive portal onboarding workflows

---

## 4. Running Profiles with `venue-run`

Run the `standard` profile against a local gateway:
```bash
fraggle-packet venue-run \
  --profile standard \
  --vars TARGET=192.168.1.1,RESOLVER=1.1.1.1,PCAP=capture.pcap \
  --output-dir ./results
```

Run the `retail` profile with explicit authorization:
```bash
fraggle-packet venue-run \
  --profile retail \
  --authorize disruptive,active-probe,broadcast \
  --vars TARGET=192.168.1.1,MANIFEST=pci.json,PCAP=bms.pcap \
  --output-dir ./retail-results
```

---

## 5. Correlating Evidence with `diagnose-results`

`diagnose-results` ingests the JSON output directory produced by `venue-run`, constructs the evidence matrix, evaluates all 21 diagnosis rules (8 core rules + 13 venue rules), and outputs ranked diagnoses with cited evidence files.

### Terminal Summary
```bash
fraggle-packet diagnose-results --dir ./results
```

### JSON Output
```bash
fraggle-packet diagnose-results --dir ./results --json
```

### CI/CD Reports (JUnit XML & SARIF 2.1.0)
```bash
# Export JUnit XML for Jenkins / GitLab CI
fraggle-packet diagnose-results --dir ./results --junit ./junit.xml

# Export SARIF 2.1.0 for GitHub Code Scanning
fraggle-packet diagnose-results --dir ./results --sarif ./results.sarif
```
