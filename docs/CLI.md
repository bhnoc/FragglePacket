# fraggle-packet CLI Reference

Enumeration matches the clap derive in `main.rs`. Global flags appear on the root `Args` struct and apply whenever a legacy ICMP/TCP subcommand consumes them. Running the binary with no subcommand launches the TUI.

## Global flags

| Flag | Default | Purpose |
| --- | --- | --- |
| `-t, --target <IP>` | none | Legacy quick-test target |
| `--min <N>` | 576 | Starting minimum MTU for binary search |
| `--max <N>` | 1500 | Starting maximum MTU (set 9000 for jumbo) |
| `-T, --timeout-ms <N>` | 2000 | Per-probe timeout in milliseconds |
| `-r, --retries <N>` | 2 | Retries per probe |

## Complete subcommand index

All 127 subcommands, generated from `fraggle-packet --help` and each
subcommand's own `--help`, so this table cannot drift from the binary. The
`### ` sections below cover the legacy MTU commands in flag-level detail; the
GAP-numbered commands carry their full contract in `--help` and in the
module doc comment named by the GAP.

Regenerate after adding a subcommand:

```
fraggle-packet --help    # authoritative list
fraggle-packet <cmd> --help
```

| Subcommand | Usage | Purpose |
| --- | --- | --- |
| `admission-fanout` | `admission-fanout [OPTIONS] --target <TARGET>...` | Barrier-synchronized public-listener admission fanout: never reports a listener that never admitted as zero throughput (GAP-045) |
| `ap-compat-matrix` | `ap-compat-matrix [OPTIONS]` | AP-generation/radio-mode/client-capability compatibility matrix; refuses a verdict until required comparison cells are present (GAP-037) |
| `ap-identity` | `ap-identity [OPTIONS]` | Stable, privacy-safe salted AP/radio identity derived from BSSID without storing or displaying it (GAP-024) |
| `auth-portal` | `auth-portal [OPTIONS]` | Authentication/captive-portal/policy-assignment workflow: separately timed phases, portal detection without login automation (GAP-049) |
| `bufferbloat` | `bufferbloat [OPTIONS]` | Idle/upload-loaded/download-loaded/simultaneous latency via networkQuality (GAP-002) |
| `burst-analysis` | `burst-analysis [OPTIONS] --interface <INTERFACE> --target <TARGET>` | Bounded burst-loss/reordering/duplication/jitter probe with queue-delay correlation (GAP-066) |
| `capacity-knee` | `capacity-knee [OPTIONS] --interface <INTERFACE>` | Capacity/latency-knee discovery: distinguishes a capacity plateau from directional unfairness and withholds an established claim without cross-method reproduction (GAP-070) |
| `capture` | `capture [OPTIONS] --interface <INTERFACE>` | Bounded packet capture with duration/size caps and safe privilege handoff (GAP-007) |
| `circuit-compare` | `circuit-compare [OPTIONS] --manifest <MANIFEST>` | Compare WAN A-only, B-only, and dual-active phases from an operator manifest; never changes routing (GAP-029) |
| `clock-guard` | `clock-guard [OPTIONS]` | Synchronized clock verification: NTP offset with uncertainty, gated against a configured skew threshold, before permitting a one-way delay claim (GAP-064) |
| `counter-deltas` | `counter-deltas [OPTIONS]` | Normalized, qualified per-phase interface-counter deltas (GAP-031) |
| `counter-liveness` | `counter-liveness [OPTIONS]` | Bracket a known packet stimulus to prove a counter is live, and refuse a zero-drop verdict without corroboration (GAP-043) |
| `dependency-health` | `dependency-health [OPTIONS]` | Infrastructure dependency health bundle: DNS/NTP/cert/OCSP/controller checks distinguishing blocked-by-policy from unhealthy (GAP-059) |
| `dhcp-lifecycle` | `dhcp-lifecycle [OPTIONS] --interface <INTERFACE>` | DHCP address-lifecycle and pool-capacity test: safe existing-lease read by default, authorization-gated fresh-lease test (GAP-048) |
| `diagnose` [↓](#diagnose) | `diagnose [OPTIONS] <TARGET>` | Full diagnostic against a hostname (DNS, TCP, HTTP, ICMP comparison) |
| `dns-secure` [↓](#dns-secure) | `dns-secure [OPTIONS] <TARGET>` | DoH/DoT vs plain DNS comparison |
| `dns-steering` | `dns-steering [OPTIONS] --resolver <RESOLVERS> <NAME>` | Compare A/AAAA/HTTPS/SVCB answers across resolvers to detect steering divergence (GAP-014) |
| `dsl-demo` [↓](#dsl-demo) | `dsl-demo [OPTIONS]` | Print a hexdump of a packet described by our DSL (demo helper) |
| `ecmp-nat` | `ecmp-nat [OPTIONS]` | Multi-uplink ECMP/LAG hash and NAT-affinity diagnostic via fixed-5-tuple port sweeps (GAP-028) |
| `ecn-aqm` | `ecn-aqm [OPTIONS]` | ECN/AQM capability and CE-mark counting with classic-ECN-vs-L4S distinction (GAP-023) |
| `endpoints` | `endpoints [OPTIONS]` | Known iperf3 endpoints and the ports recorded as failing, so a known-bad endpoint is never retried or scored as zero throughput |
| `first-hop` | `first-hop [OPTIONS]` | First-hop gateway isolation with non-ICMP fallback when echo is suppressed (GAP-022) |
| `fleet-orchestrator` | `fleet-orchestrator [OPTIONS]` | Distributed wireless-probe fleet orchestrator: management/test-node separation, redacted labels, bounded fanout (GAP-038) |
| `flow-dscp-matrix` | `flow-dscp-matrix [OPTIONS] --interface <INTERFACE> --target <TARGET>` | Constant-aggregate flow-count sweep with DSCP marking-survival qualification (GAP-034) |
| `fuzz` [↓](#fuzz) | `fuzz [OPTIONS] <TARGET>` | Packet fuzzing for security testing |
| `gateway-bracket` | `gateway-bracket [OPTIONS]` | Pair idle/upload/download/simultaneous load phases with a first-hop gateway RTT/loss bracket (GAP-044) |
| `https` [↓](#https) | `https [OPTIONS] <TARGET>` | Test HTTPS connectivity with stage-by-stage analysis (MTU blackhole detection) |
| `independent-rates` | `independent-rates [OPTIONS]` | Independently rate-controlled, time-aligned simultaneous upload/download sweep (GAP-032) |
| `iperf-analyze` | `iperf-analyze [OPTIONS]` | Version/direction-aware iperf3 JSON parsing and explicit-allowlist endpoint capability discovery (GAP-039/GAP-036) |
| `ipv6-validate` | `ipv6-validate [OPTIONS] --interface <INTERFACE>` | Decomposed IPv6/NAT64/DNS64 validation with separate IPv4 and IPv6 verdicts, plus Happy Eyeballs timing (GAP-056/GAP-015) |
| `kitchen-sink` [↓](#kitchen-sink) | `kitchen-sink [OPTIONS]` | Run all tests against common targets and give final verdict |
| `listener-lease` | `listener-lease [OPTIONS] --allow <ALLOW>... --use-listener <USE_LISTENER>` | Authorized-only listener leasing with per-transport capacity/duration qualification and endpoint loss-floor declaration (GAP-040) |
| `load-guard` | `load-guard [OPTIONS]` | Run a budget-guarded, radio-monitored load phase (GAP-027/GAP-047) |
| `media-quality` | `media-quality [OPTIONS] --interface <INTERFACE> --target <TARGET>` | Synthetic RTP/WebRTC media-quality probe: setup/ICE, burst-derived concealment/freeze risk, MOS-style estimate (GAP-052) |
| `mss-evidence` | `mss-evidence [OPTIONS]` | SYN/SYN-ACK MSS evidence (local/peer/middlebox) and multi-destination MSS clustering vs route MTU (GAP-010/GAP-026) |
| `multi` [↓](#multi) | `multi [OPTIONS] <TARGETS>` | Test multiple targets and compare path MTUs |
| `multicast-isolation` | `multicast-isolation [OPTIONS]` | Discovery/multicast/peer-isolation policy diagnostic: declared expected-reachable/expected-blocked verdicts, name-free responder tallies (GAP-057) |
| `multiclient-fairness` | `multiclient-fairness [OPTIONS]` | Coordinated multi-client capacity/fairness: refuses a cross-client verdict until both role descriptors exist and their phase windows overlap (GAP-051/GAP-072) |
| `nat-capacity` | `nat-capacity [OPTIONS] --target <TARGET>` | Firewall/NAT/session-state capacity matrix: authorization-gated disruptive probing, safe-by-default idle-mapping observation (GAP-054) |
| `pcap-report` | `pcap-report [OPTIONS] <FILES>...` | Analyze a PCAP/pcapng capture: vantage point, capture health, qualified MTU/loss verdicts (GAP-019) |
| `phy-normalized` | `phy-normalized [OPTIONS] --measurements-file <MEASUREMENTS_FILE>` | PHY-normalized fleet comparison: offered load as a fraction of each client's own PHY capacity (GAP-042) |
| `platform-matrix` | `platform-matrix [OPTIONS]` | Privacy-safe cross-platform/power-save capability matrix with confound-aware attribution (GAP-063) |
| `policy-manifest` | `policy-manifest [OPTIONS] --manifest-file <MANIFEST_FILE>` | Expected-policy and service-reachability manifest: probes only allowlisted targets and flags drift from declared allow/deny policy (GAP-065) |
| `preflight` | `preflight [OPTIONS]` | Preflight ALPN/Alt-Svc + real handshake capability across endpoints (GAP-025) |
| `printer-raw` [↓](#printer-raw) | `printer-raw [OPTIONS] <TARGET>` | Raw JetDirect port 9100 PJL + bulk size sweep |
| `privilege-status` | `privilege-status [OPTIONS]` | Privileged-operation inventory and failure classification: preserve the error, name the exact command, offer an unprivileged path (GAP-016) |
| `probe` [↓](#probe) | `probe [OPTIONS] --iface <IFACE> <TARGET>` | Active MTU probe using the native DSL + send-and-capture engine |
| `probe-preflight` | `probe-preflight [OPTIONS]` | Remote probe health/dependency preflight: quarantines broken binaries, timeouts, and changed SSH host keys with no auto-accept path (GAP-041) |
| `probe-rate` | `probe-rate [OPTIONS] --gateway <GATEWAY> --remote <REMOTE>` | Detect ICMP rate-limiting/batching artifacts by comparing normal vs elevated probe cadence (GAP-021) |
| `process-model` | `process-model [OPTIONS]` | Process-model equivalence and receive-path artifact guard: withholds a directional-collapse verdict unless it reproduces across native-bidir and paired-process methods (GAP-069) |
| `protocol-compare` | `protocol-compare [OPTIONS] <HOST>` | Controlled H1/H2/H3 comparison with directional vs simultaneous isolation (GAP-003/GAP-004) |
| `provider-path` | `provider-path [OPTIONS] <TARGET>` | Provider/geography/path-stability comparison with non-response distinguished from loss (GAP-061) |
| `quic` [↓](#quic) | `quic [OPTIONS] <TARGET>` | QUIC/UDP PMTUD probe |
| `quick` [↓](#quick) | `quick [OPTIONS] <TARGET>` | Quick ICMP-only MTU test |
| `radio-diagnostic` | `radio-diagnostic [OPTIONS]` | Wi-Fi radio/retry diagnostic with safe elevation and explicit platform-limitation reporting (GAP-011) |
| `reference-endpoint` | `reference-endpoint [OPTIONS]` | Reference-endpoint calibration and client-result acceptance: the endpoint can invalidate a client's measurement (GAP-053) |
| `replay` [↓](#replay) | `replay [OPTIONS] <PCAP>` | Replay a PCAP file onto the wire (requires root) |
| `report` [↓](#report) | `report [OPTIONS] <TARGET>` | Render a unified README_FIRST-style diagnosis of a target |
| `resilience` | `resilience [OPTIONS] --run <RUN>` | Controlled resilience/failover validation: observes and labels an operator-performed component change, never initiates one (GAP-062) |
| `rf-survey` | `rf-survey [OPTIONS]` | Bounded time-series RF survey with platform-limited metric qualification and change-point correlation (GAP-055) |
| `roaming` | `roaming [OPTIONS]` | Controlled roaming/session-continuity test: privacy-safe AP transitions, handoff duration, and VLAN/public-identity continuity (GAP-050) |
| `scenario` [↓](#scenario) | `scenario [OPTIONS] <FILE>` | Run a declarative scenario from a file or stdin |
| `second-network` | `second-network [OPTIONS]` | Second-network control workflow: save/compare a connection fingerprint and test bundle across a network switch (GAP-013) |
| `serve` [↓](#serve) | `serve [OPTIONS]` | Expose a Prometheus metrics scrape endpoint |
| `site-ab` | `site-ab [OPTIONS] --affected-host <AFFECTED_HOST> --control-host <CONTROL_HOST>` | Affected-site vs known-good-control A/B workflow: forced protocol, IP pinning, repeated samples, redirect-aware verdict (GAP-012) |
| `size-rate-matrix` | `size-rate-matrix [OPTIONS] --interface <INTERFACE> --target <TARGET>` | Datagram-size/packet-rate pressure matrix distinguishing packet-rate ceilings from byte-rate policing (GAP-033) |
| `ssh-path` [↓](#ssh-path) | `ssh-path [OPTIONS] <TARGET>` | SSH banner + optional authenticated echo data-path test |
| `stun-turn` | `stun-turn [OPTIONS]` | Repeated STUN binding requests with validation/RTT, mapped-address change detection, and TURN allocation checks (GAP-005) |
| `tcp` [↓](#tcp) | `tcp [OPTIONS] <TARGET>` | TCP-based MTU discovery (no ICMP required) |
| `tcp-options` [↓](#tcp-options) | `tcp-options [OPTIONS] <TARGET>` | Query actual negotiated TCP MSS and detect middlebox rewriting |
| `tcp-vs-udp` | `tcp-vs-udp [OPTIONS]` | Controlled TCP-versus-UDP throughput/loss comparison against a user-supplied endpoint (GAP-006) |
| `test` [↓](#test) | `test [OPTIONS] <TARGET>` | Run test framework tests (DNS, HTTPS, TCP, RTT, Loss) |
| `throughput-tuner` | `throughput-tuner [OPTIONS] --host <HOST> --port <PORT>` | Version-aware maximum-throughput tuner: randomized trials, duration validation, synthetic-max vs representative-application split (GAP-046) |
| `tui` [↓](#tui) | `tui` | Launch interactive TUI |
| `upload-sweep` [↓](#upload-sweep) | `upload-sweep [OPTIONS] <TARGET>` | HTTP(S) upload size sweep (detects data-stall blackholes) |
| `vpn` [↓](#vpn) | `vpn [OPTIONS] <VPN_TYPE>` | Calculate safe MTU for VPN/SASE/Zero-Trust usage |
| `vpn-matrix` | `vpn-matrix [OPTIONS] --target <TARGET>` | VPN/encapsulation compatibility matrix: credential-free protocol reachability and real effective MTU/MSS measurement (GAP-060) |
| `wired-control` | `wired-control [OPTIONS]` | Matched wired-versus-Wi-Fi fault-domain control: withholds WLAN attribution when the two paths' public egress identities differ (GAP-030) |
| `wired-edge` | `wired-edge [OPTIONS] --bracket <BRACKET>` | Wired edge/AP-uplink/LLDP/PoE health bundle: read-only ingest, refuses a conclusion without telemetry (GAP-058) |
| `flap-detect` | `flap-detect [OPTIONS]` | Statistical flap detection and changepoint segmentation (CUSUM and PELT) over metric series |
| `counter-linux` | `counter-linux [OPTIONS]` | Linux interface counter telemetry (/proc/net/dev, snmp, netstat, ethtool) with wraparound handling and evidence-qualified fault verdicts |
| `ingest` | `ingest [OPTIONS]` | Ingest and validate operator-supplied JSON telemetry and run fault-detection rules |
| `drift` | `drift [OPTIONS]` | Reconcile intended-state configuration with observed switch telemetry to detect configuration drift |
| `arp-watch` | `arp-watch [OPTIONS]` | Passive ARP watcher: detect duplicate IP/MAC conflicts and Proxy-ARP masking |
| `l2-listener` | `l2-listener [OPTIONS]` | Passive L2 listener: decode LLDP/CDP and audit STP BPDU and TCN rates |
| `ipv6-fhs` | `ipv6-fhs [OPTIONS]` | Passive IPv6 First-Hop Security: audit Router Advertisements and RDNSS DNS |
| `dhcp-sanity` | `dhcp-sanity [OPTIONS]` | Passive DHCPv4 sanity checker: audit DHCP offers, Option 121 routes, and rogue servers |
| `igmp-health` | `igmp-health [OPTIONS]` | Passive IGMP health auditor: verify IGMP querier presence and query intervals |
| `ptp-health` | `ptp-health [OPTIONS]` | IEEE 1588 PTPv2 clock health: decodes Announce/Sync/Follow_Up, checks domain alignment and grandmaster stability |
| `stage-lighting` | `stage-lighting [OPTIONS]` | Stage lighting protocol health: decodes sACN E1.31 and Art-Net universes, sources, priorities, and contention |
| `av-stream` | `av-stream [OPTIONS]` | Audio/video stream quality: computes RFC 3550 RTP jitter/loss/reorder and SMPTE ST 2110-21 pacing |
| `ecmp-trace` | `ecmp-trace [OPTIONS]` | ECMP flow-hash path traceroute across source ports with divergence and loss detection |
| `stamp` | `stamp [OPTIONS]` | RFC 8762 STAMP sender and reflector over UDP with clock-sync gated one-way delay |
| `soak` | `soak [OPTIONS]` | Bounded open-loop soak test with atomic checkpointing, JSONL logging, and circuit breaker |
| `tls-audit` | `tls-audit [OPTIONS]` | TLS 1.3 strict versus compatibility ClientHello audit and private-issuer check |
| `dns-audit` | `dns-audit [OPTIONS]` | DNS large-answer, TC bit, TCP/53 fallback, split-horizon, and NXDOMAIN-hijack audit |
| `quic-audit` | `quic-audit [OPTIONS]` | QUIC Initial versus TCP/443 TLS handshake timing |
| `nts-check` | `nts-check [OPTIONS]` | NTS-KE on TCP 4460 then an NTP extension check. Does not change the system clock |
| `idle-tcp` | `idle-tcp [OPTIONS]` | Idle TCP session lifetime measurement against an operator-named reflector |
| `cgnat-detect` | `cgnat-detect [OPTIONS]` | Carrier-Grade NAT (RFC 6598) and RFC 1918 chain detection via STUN mapping |
| `capport-audit` | `capport-audit [OPTIONS]` | RFC 8910 DHCP/RA captive portal signalling and RFC 8908 JSON API audit |
| `bgp-edge` | `bgp-edge [OPTIONS]` | Ingest and validate BGP edge routing announcements against RPKI ROAs |
| `bacnet-audit` | `bacnet-audit [OPTIONS]` | BACnet/IP building automation audit and Who-Is device discovery on UDP 47808 |
| `pci-segmentation` | `pci-segmentation [OPTIONS]` | PCI-DSS boundary and network segmentation verification from reachability manifest |
| `wifi-nl80211` | `wifi-nl80211 [OPTIONS]` | Linux nl80211 station, survey, and scan telemetry inspection |
| `wifi-airtime` | `wifi-airtime [OPTIONS]` | Wi-Fi airtime and scan analysis: beacon tax, BSS Load, co-channel overlap, 6 GHz RNR |
| `wifi-passive` | `wifi-passive [OPTIONS]` | Passive 802.11 monitor-mode frame analysis: deauth flood, evil twin, retry, FCS |
| `perf-responder` | `perf-responder [OPTIONS]` | Embedded performance responder for active test suites |
| `rfc2544` | `rfc2544 [OPTIONS]` | RFC 2544 throughput, latency, loss, and back-to-back benchmark |
| `rfc6349` | `rfc6349 [OPTIONS]` | RFC 6349 TCP throughput, BDP, efficiency, and buffer delay benchmark |
| `responsiveness` | `responsiveness [OPTIONS]` | Working-latency and Roundtrips Per Minute (RPM) benchmark |
| `ndt7` | `ndt7 [OPTIONS]` | M-Lab ndt7 WebSocket-based active WAN speed test client |
| `rr` | `rr [OPTIONS]` | Request/Response (RR) transactional latency benchmark |
| `dscp-sweep` | `dscp-sweep [OPTIONS]` | DiffServ DSCP priority degradation and marking survival sweep |
| `microburst` | `microburst [OPTIONS]` | Microburst queue overflow and tail-drop threshold analysis |
| `evidence-bundle` | `evidence-bundle [OPTIONS] [PATHS]...` | Create a tamper-evident evidence bundle with SHA-256 manifest and optional signature |
| `evidence-verify` | `evidence-verify [OPTIONS] [BUNDLE_PATH]` | Re-hash an evidence bundle and detect tampered, missing, or unmanifested files |
| `baseline-diff` | `baseline-diff [OPTIONS]` | Compare pre-event baseline vs during-event results per metric with sample gating |
| `venue-scorecard` | `venue-scorecard [OPTIONS] [FILES_OR_DIR]...` | Compute weighted A-F venue audit scorecard with evidence-withholding coverage rules |
| `diagnose-results` | `diagnose-results [OPTIONS]` | Correlate collected JSON test results against diagnosis rules and emit ranked diagnoses |
| `venue-run` | `venue-run [OPTIONS] --profile <PROFILE>` | Run a venue profile scenario with explicit authorization gating and manifest recording |
| `impair-harness` | `impair-harness [OPTIONS] [ACTION]` | Synthetic network impairment test fixture and detector self-validation |
| `cable-tdr` | `cable-tdr [OPTIONS]` | Time Domain Reflectometry (TDR) Ethernet cable diagnostics and pair fault detection via ethtool |
| `infra-signatures` | `infra-signatures [OPTIONS]` | Classify EOS and Palo Alto syslog lines against the log-signatures table and detect mass events |
| `infra-ztp` | `infra-ztp [OPTIONS]` | Port of the poll_compact ZTP state machine as a pure function over device facts and logs |
| `infra-correlate` | `infra-correlate [OPTIONS]` | Correlate switch and firewall evidence against a test window without unverified causal claims |
| `infra-collect` | `infra-collect [OPTIONS]` | Authorized bounded live infrastructure collection via read-only adapter with redaction |

## Detailed reference: legacy MTU commands

### tui

Launches the ratatui interface. Same as running the binary with no args.

### diagnose

Full six-stage diagnostic against a hostname.

| Arg | Default | Notes |
| --- | --- | --- |
| `<TARGET>` | required | Hostname or IP |
| `-p, --port <N>` | 443 | TCP port to probe |

### https

HTTPS stage-by-stage analysis using the internal staged client.

| Arg | Default | Notes |
| --- | --- | --- |
| `<TARGET>` | required | Hostname |
| `-T, --timeout <SEC>` | 10 | Per-stage timeout seconds |
| `-d, --diagnose` | false | Run the diagnosis engine over the HTTPS result |

### multi

Compare PMTU across multiple comma-separated targets.

| Arg | Notes |
| --- | --- |
| `<TARGETS>` | Comma-separated hostnames or IPs |

### vpn

VPN and SASE overhead calculator. Pass `list` as the `vpn_type` to print all supported strings.

| Arg | Default | Notes |
| --- | --- | --- |
| `<VPN_TYPE>` | required | wireguard, openvpn-udp, ipsec, ikev2, zscaler, cloudflare, globalprotect, anyconnect, fortinet, gre, vxlan, geneve, plus `list` |
| `-b, --base-mtu <N>` | auto | Base MTU for the calculation; auto probes 8.8.8.8 |

### quick

Minimal ICMP-only MTU discovery.

| Arg | Notes |
| --- | --- |
| `<TARGET>` | IP address or hostname |

### fuzz

Runs a packet fuzzing campaign.

| Arg | Default | Notes |
| --- | --- | --- |
| `<TARGET>` | required | Hostname or IP |
| `-o, --output <PATH>` | `reports/fuzz.pcap` | PCAP output |
| `-m, --mode <MODE>` | `segment-size` | segment-size, length-mismatch, tcp-options, fragmentation, checksum |

### test

Runs the NetworkTest framework.

| Arg | Default | Notes |
| --- | --- | --- |
| `<TARGET>` | required | Hostname or IP |
| `-c, --categories <CSV>` | `all` | Comma-separated. Recognized: dns, https, tcp, rtt, loss, upload, ssh, printer, tcp_opts, quic, dns_secure, all |
| `-n, --count <N>` | 20 | Packet count for RTT and loss tests |
| `-v, --verbose` | false | Show all metrics and durations |

### tcp

TCP-only binary-search PMTU when ICMP is unavailable.

| Arg | Notes |
| --- | --- |
| `<TARGET>` | host:port |

### kitchen-sink

Parallel test sweep across targets from `targets.txt` (or built-in defaults), followed by tracepath, stats, and a verdict.

| Flag | Default | Notes |
| --- | --- | --- |
| `--max <N>` | 1500 | Max MTU to search |
| `--json` | false | Emit a JSON report to stdout |
| `--output <PATH>` | none | Write JSON report to file |

### upload-sweep

Direct invocation of `UploadSizeSweepTest`.

| Arg | Default | Notes |
| --- | --- | --- |
| `<TARGET>` | required | Hostname |
| `-p, --port <N>` | 443 | HTTPS port |

### ssh-path

Direct invocation of `SshDataPathTest`.

| Arg | Default | Notes |
| --- | --- | --- |
| `<TARGET>` | required | Hostname or IP |
| `-p, --port <N>` | 22 | SSH port |
| `-u, --user <USER>` | none | Supplying this enables the exec echo stage |

### printer-raw

Direct invocation of `Raw9100BulkTest`.

| Arg | Default | Notes |
| --- | --- | --- |
| `<TARGET>` | required | Hostname or IP |
| `-p, --port <N>` | 9100 | JetDirect port |

### tcp-options

Direct invocation of `TcpOptionsEchoTest`.

The test compares the established socket's `TCP_MAXSEG` with the MSS implied by
the active route MTU. A warning means the reduction is larger than normal TCP
option overhead; confirming an in-flight rewrite still requires a SYN/SYN-ACK
packet capture.

| Arg | Default | Notes |
| --- | --- | --- |
| `<TARGET>` | required | Hostname or IP |
| `-p, --port <N>` | 443 | Target TCP port |

### quic

Direct invocation of `QuicPmtudTest`.

| Arg | Default | Notes |
| --- | --- | --- |
| `<TARGET>` | required | Hostname or IP |
| `-p, --port <N>` | 443 | UDP port |

### dns-secure

Direct invocation of `DnsSecureCompareTest`.

| Arg | Notes |
| --- | --- |
| `<TARGET>` | Hostname to resolve |

### report

Renders a README_FIRST-style unified diagnosis by running HTTPS, upload sweep, SSH, and printer sweep tests, then feeding results into `DiagnosisEngine`.

| Arg | Notes |
| --- | --- |
| `<TARGET>` | Hostname |

### replay

Replays a PCAP file to the wire. Requires root on Linux and BSD/macOS.

| Arg | Default | Notes |
| --- | --- | --- |
| `<PCAP>` | required | Input PCAP path |
| `-i, --iface <NAME>` | none | Required on Linux |
| `--pps <N>` | none | Packets per second rate limit |
| `--loop-count <N>` | 1 | Number of iterations |
| `--rewrite-dst-ip <IPV4>` | none | Overwrite destination IP before send |
| `--rewrite-src-ip <IPV4>` | none | Overwrite source IP before send |

### probe

Active MTU probe using the DSL and send-and-capture engine. Requires root.

| Arg | Default | Notes |
| --- | --- | --- |
| `<TARGET>` | required | IPv4 address |
| `-i, --iface <NAME>` | required | Interface to send and capture on |
| `--min <N>` | 576 | Min probe size |
| `--max <N>` | 1500 | Max probe size |

### scenario

Executes a declarative scenario from a file or stdin. See [SCENARIOS.md](SCENARIOS.md).

| Arg | Notes |
| --- | --- |
| `<FILE>` | Path to scenario, or `-` for stdin |

### serve

Runs the Prometheus metrics HTTP endpoint. See [METRICS.md](METRICS.md).

| Flag | Default | Notes |
| --- | --- | --- |
| `-b, --bind <ADDR>` | `127.0.0.1:9464` | Bind address for the exporter |
| `-t, --target <HOST>` | none | Optional target to seed gauges by running an upload sweep once at startup |

### dsl-demo

Prints a summary and hexdump of a DSL-described packet without touching the wire.

| Flag | Default | Notes |
| --- | --- | --- |
| `-d, --dst <IPV4>` | 1.1.1.1 | Destination IPv4 |
| `-p, --port <N>` | 443 | Destination port |
| `--size <N>` | 32 | Payload bytes, filled with `X` |

### counter-linux

Linux interface counter telemetry (/proc/net/dev, snmp, netstat, ethtool) with wraparound handling and evidence-qualified fault verdicts.

| Flag | Default | Notes |
| --- | --- | --- |
| `--interface <INTERFACE>` | None | Interface to snapshot (e.g. eth0); also `--iface` |
| `--interval-secs <INTERVAL_SECS>` | 1 | Sampling interval in seconds for live mode |
| `--from-fixture <FROM_FIXTURE>` | None | Directory containing fixture before/ and after/ subdirectories |
| `--assume-isolated` | false | Treat interface as dedicated link |
| `--json` | false | Output report as JSON |

### ptp-health

IEEE 1588 PTPv2 clock health: decodes Announce/Sync/Follow_Up, checks domain alignment and grandmaster stability.

| Flag | Default | Notes |
| --- | --- | --- |
| `--pcap <PCAP>` | None | PCAP or pcapng capture file to analyze (works on any OS without root) |
| `-i, --interface <INTERFACE>` | None | Network interface for live capture (requires root/CAP_NET_RAW) |
| `--duration-secs <DURATION_SECS>` | 10 | Live capture duration in seconds |
| `--json` | false | Output report as JSON |

### stage-lighting

Stage lighting protocol health: decodes sACN E1.31 and Art-Net universes, sources, priorities, and contention.

| Flag | Default | Notes |
| --- | --- | --- |
| `--pcap <PCAP>` | None | PCAP or pcapng capture file to analyze (works on any OS without root) |
| `-i, --interface <INTERFACE>` | None | Network interface for live capture (requires root/CAP_NET_RAW) |
| `--duration-secs <DURATION_SECS>` | 10 | Live capture duration in seconds |
| `--json` | false | Output report as JSON |

### av-stream

Audio/video stream quality: computes RFC 3550 RTP jitter/loss/reorder and SMPTE ST 2110-21 pacing.

| Flag | Default | Notes |
| --- | --- | --- |
| `--pcap <PCAP>` | None | PCAP or pcapng capture file to analyze (works on any OS without root) |
| `-i, --interface <INTERFACE>` | None | Network interface for live capture (requires root/CAP_NET_RAW) |
| `--duration-secs <DURATION_SECS>` | 10 | Live capture duration in seconds |
| `--clock-rate <CLOCK_RATE>` | 48000 | RTP timestamp clock rate in Hz |
| `--st2110-fps <ST2110_FPS>` | None | Declared SMPTE ST 2110-21 frame rate in fps |
| `--st2110-pkts-per-frame <ST2110_PKTS_PER_FRAME>` | None | Declared SMPTE ST 2110-21 packets per frame |
| `--st2110-type <ST2110_TYPE>` | narrow | Declared SMPTE ST 2110-21 sender type |
| `--json` | false | Output report as JSON |

### wifi-nl80211

Linux nl80211 station, survey, and scan telemetry inspection.

| Flag | Default | Notes |
| --- | --- | --- |
| `--interface <INTERFACE>` | wlan0 | Wireless interface to query on Linux |
| `--station-dump <STATION_DUMP>` | None | Text file containing station dump |
| `--survey-dump <SURVEY_DUMP>` | None | Text file containing survey dump |
| `--scan-dump <SCAN_DUMP>` | None | Text file containing scan dump |
| `--from-fixture <FROM_FIXTURE>` | None | Directory containing station_dump.txt, survey_dump.txt, scan_dump.txt |
| `--show-ids` | false | Show raw MAC and SSID identifiers instead of salted labels |
| `--json` | false | Output report as JSON |

### wifi-airtime

Wi-Fi airtime and scan analysis: beacon tax, BSS Load, co-channel overlap, 6 GHz RNR.

| Flag | Default | Notes |
| --- | --- | --- |
| `--scan-file <SCAN_FILE>` | None | Text file containing scan dump |
| `--from-fixture <FROM_FIXTURE>` | None | Directory containing scan_dump.txt or scan.txt |
| `--show-ids` | false | Show raw MAC and SSID identifiers instead of salted labels |
| `--json` | false | Output report as JSON |

### wifi-passive

Passive 802.11 monitor-mode frame analysis: deauth flood, evil twin, retry, FCS.

| Flag | Default | Notes |
| --- | --- | --- |
| `--pcap <PCAP>` | None | Monitor mode pcap capture file with radiotap headers |
| `--interface <INTERFACE>` | None | Live monitor interface (Linux-only, root-only) |
| `--expected-bssids <EXPECTED_BSSIDS>` | None | Expected legitimate BSSIDs list or file for evil-twin detection |
| `--duration-secs <DURATION_SECS>` | None | Capture or analysis duration limit in seconds |
| `--show-ids` | false | Show raw MAC and SSID identifiers instead of salted labels |
| `--json` | false | Output report as JSON |

### evidence-bundle

Create a tamper-evident evidence bundle with SHA-256 manifest and optional signature.

| Flag | Default | Notes |
| --- | --- | --- |
| `-f, --file <FILE>` | None | Result JSON or PCAP capture file to include (can be specified multiple times) |
| `-o, --out-dir <OUT_DIR>` | `evidence-bundle` | Destination bundle directory |
| `--key <KEY>` | None | Optional path to Ed25519 private key file for minisign or ssh-keygen signing |
| `--detached-sig <DETACHED_SIG>` | None | Optional path to external detached signature file to include as manifest.json.sig |
| `--pubkey <PUBKEY>` | None | Optional path to public key file to verify supplied detached signature |
| `--json` | false | Emit result as JSON |

### evidence-verify

Re-hash an evidence bundle and detect tampered, missing, or unmanifested files.

| Flag | Default | Notes |
| --- | --- | --- |
| `-b, --bundle <BUNDLE>` | None | Path to bundle directory or manifest.json to verify |
| `--pubkey <PUBKEY>` | None | Optional path to public key file for signature verification (minisign or ssh-keygen) |
| `--json` | false | Emit result as JSON |

### baseline-diff

Compare pre-event baseline vs during-event results per metric with sample gating.

| Flag | Default | Notes |
| --- | --- | --- |
| `-b, --baseline <BASELINE>` | None | Baseline result JSON file or directory (pre-event or venue A) |
| `-c, --candidate <CANDIDATE>` | None | Candidate result JSON file or directory (during-event or venue B) |
| `--min-samples <MIN_SAMPLES>` | 5 | Minimum sample count required per metric before evaluating differences |
| `--confidence-level <CONFIDENCE_LEVEL>` | 0.95 | Confidence level for intervals |
| `--samples-key <SAMPLES_KEY>` | None | Optional key or path to raw samples array in result JSON |
| `--html <HTML>` | None | Write standalone HTML diff report to file (zero external assets) |
| `--junit <JUNIT>` | None | Write JUnit XML report to file |
| `--json` | false | Emit result as JSON |

### venue-scorecard

Compute weighted A-F venue audit scorecard with evidence-withholding coverage rules.

| Flag | Default | Notes |
| --- | --- | --- |
| `-i, --input <INPUT>` | None | Result JSON file or directory containing result JSON files (can be repeated) |
| `--weights <WEIGHTS>` | None | Path to custom weights JSON file or JSON string (e.g. '{"Wireless": 20.0}') |
| `--min-coverage <MIN_COVERAGE>` | 0.70 | Minimum category coverage required to assign an overall grade (0.0 - 1.0) |
| `--html <HTML>` | None | Write standalone HTML audit report to file (zero external assets) |
| `--junit <JUNIT>` | None | Write JUnit XML report to file |
| `--json` | false | Emit result as JSON |

### diagnose-results

Correlate collected JSON test results against diagnosis rules and emit ranked diagnoses.

| Flag | Default | Notes |
| --- | --- | --- |
| `-d, --dir <DIR>` | `.` | Directory containing result JSON files to correlate |
| `-f, --format <FORMAT>` | `text` | Output format (text, json, junit, sarif) |
| `--json` | false | Emit JSON output directly |
| `--junit <JUNIT>` | None | Write JUnit XML report to specified file |
| `--sarif <SARIF>` | None | Write SARIF 2.1.0 report to specified file |

### venue-run

Run a venue profile scenario with explicit authorization gating and manifest recording.

| Flag | Default | Notes |
| --- | --- | --- |
| `-p, --profile <PROFILE>` | None | Venue profile name (lite, standard, full, wired-only, wireless-heavy, broadcast, retail) or path |
| `-a, --authorize <AUTHORIZE>` | None | Explicitly authorized action classes: active-probe, broadcast, disruptive, root |
| `-v, --vars <VARS>` | None | Variable bindings in KEY=VALUE format |
| `-o, --output-dir <OUTPUT_DIR>` | `results` | Output directory where result JSON files and manifest.json will be saved |
| `-T, --timeout-secs <TIMEOUT_SECS>` | `30` | Default timeout per step in seconds |
| `--json` | false | Output JSON manifest to stdout |

### impair-harness

Synthetic network impairment test fixture and detector self-validation.

| Flag | Default | Notes |
| --- | --- | --- |
| `--scenario <SCENARIO>` | `all` | Scenario to run (`loss`, `bursty_loss`, `delay_jitter`, `reorder`, `duplicate`, `rate_limit`, `mtu_blackhole`, `flap_detect`, `insufficient_samples`, or `all`) |
| `--backend <BACKEND>` | `rust` | Backend to use: `rust` (in-process loopback proxy) or `netns` (Linux netns/veth/tc-netem) |
| `--quick` | false | Short/quick mode with reduced sample counts for fast CI verification |
| `--seed <SEED>` | `42` | PRNG seed for deterministic impairment generation |
| `--repeats <REPEATS>` | `20` | Number of seeded repeats for CI coverage validation |
| `--authorize-root` | false | Authorize root execution (refuses execution without this flag) |
| `--list` | false | List all known scenarios |
| `--json` | false | Output results in JSON format |

### cable-tdr

Time Domain Reflectometry (TDR) Ethernet cable diagnostics and pair fault detection via ethtool. DISRUPTIVE: drops link during test.

| Flag | Default | Notes |
| --- | --- | --- |
| `-i, --interface <INTERFACE>` | None | Network interface to test (e.g. eth0). Required for live testing |
| `--authorize-disruptive <AUTHORIZE_DISRUPTIVE>` | None | Explicit operator authorization statement. cable-tdr drops the link during testing and requires this flag for live execution |
| `--fixture <FIXTURE>` | None | Offline fixture containing `ethtool --cable-test` output |
| `--from-fixture <FROM_FIXTURE>` | None | Directory containing fixture files (`cable_test.txt` and optional `ethtool.txt`) |
| `--ethtool-fixture <ETHTOOL_FIXTURE>` | None | Offline fixture containing `ethtool <iface>` link configuration output for speed/duplex cross-check |
| `-T, --timeout-secs <TIMEOUT_SECS>` | `15` | Timeout in seconds for ethtool command execution |
| `--all-pairs` | false | Audit all cable pairs (for profile compatibility) |
| `--json` | false | Emit JSON output directly |

### infra-signatures

Classify EOS and Palo Alto syslog lines against the log-signatures table and detect mass events.

| Flag | Default | Notes |
| --- | --- | --- |
| `--log-file <LOG_FILE>` | None | Path to syslog file (one line per entry, optional epoch-ns prefix 'ns\tline') |
| `--fixture [<FIXTURE>]` | None | Offline fixture (sample EOS/Palo syslog lines) |
| `--window-secs <WINDOW_SECS>` | 5 | Mass event detection window in seconds (>=3 distinct devices with same signature class) |
| `--json` | false | Output JSON format |

### infra-ztp

Port of the poll_compact ZTP state machine as a pure function over device facts and logs.

| Flag | Default | Notes |
| --- | --- | --- |
| `--fixture [<FIXTURE>]` | None | Offline JSON fixture containing device facts and parsed log lines |
| `--json` | false | Output JSON format |

### infra-correlate

Correlate switch and firewall evidence against a test window without unverified causal claims.

| Flag | Default | Notes |
| --- | --- | --- |
| `--start <START>` | None | Test window start time in UTC RFC3339 |
| `--end <END>` | None | Test window end time in UTC RFC3339 |
| `--switch-logs <SWITCH_LOGS>` | None | Switch syslog evidence file |
| `--firewall-rows <FIREWALL_ROWS>` | None | Firewall event rows file |
| `--fixture [<FIXTURE>]` | None | Combined evidence fixture JSON file |
| `--json` | false | Output JSON format |

### infra-collect

Authorized bounded live infrastructure collection via read-only adapter with redaction.

| Flag | Default | Notes |
| --- | --- | --- |
| `--authorize-read-infra <AUTHORIZE_READ_INFRA>` | None | Operator authorization statement. Refuses without this flag |
| `--out-dir <OUT_DIR>` | None | Directory to write telemetry-v1 JSON files (under temp/ or custom path) |
| `--from-adapter-json <FROM_ADAPTER_JSON>` | None | Offline replay from captured adapter JSON output |
| `--timeout-secs <TIMEOUT_SECS>` | 120 | Maximum execution time in seconds for adapter queries before killing child |
| `--max-devices <MAX_DEVICES>` | 50 | Maximum number of devices to collect |
| `--json` | false | Output JSON format |




