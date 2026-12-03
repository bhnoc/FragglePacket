# Venue Scorecard Specification

FragglePacket evaluates venue network readiness using automated evidence from test subcommands. It aggregates findings into weighted letter grades (A through F).

## Design Principles

1. **No Silent Passes**: An untested or missing probe is missing evidence, never a pass.
2. **Unsupported Figure Withholding (GAP-073)**: When category coverage is below the required threshold (default 70%), the overall venue grade is withheld rather than computed from partial samples.
3. **Evidence-Gated Categories**: If all probes in a category yielded `NoEvidence`, `Withheld`, or `Error`, the category remains `UNGRADED`. It is never given a default passing score.
4. **Transparent Weighting**: Operators can supply custom category weights through `--weights JSON`.

---

## Category Mapping and Default Weights

| Category | Default Weight | Target Subcommands | Scope & Purpose |
| :--- | :---: | :--- | :--- |
| **L2 Hygiene** | 15% | `arp-watch`, `l2-listener`, `multicast-isolation`, `dhcp-sanity`, `bacnet-audit`, `pci-segmentation` | Layer 2 broadcast/multicast isolation, rogue DHCP detection, ARP spoofing, STP stability, and segmentation boundaries. |
| **Wireless** | 15% | `wifi-airtime`, `wifi-passive`, `wifi-nl80211`, `radio-diagnostic`, `rf-survey`, `roaming`, `ap-compat-matrix`, `ap-identity` | 802.11 RF utilization, beacon tax, 6 GHz discovery, roaming latency, retry ratios, and frame errors. |
| **WAN Edge** | 15% | `bgp-edge`, `cgnat-detect`, `capport-audit`, `circuit-compare`, `site-ab`, `provider-path`, `vpn-matrix`, `vpn` | BGP ROA validation, CGNAT traversal, captive portal RFC 8908 API, multi-WAN path diversity, and VPN MTU/MSS clamping. |
| **Time/AV** | 10% | `ptp-health`, `stage-lighting`, `av-stream`, `nts-check`, `clock-guard` | IEEE 1588 PTP grandmaster stability, SMPTE ST 2110 / RTP jitter, sACN/Art-Net lighting contention, and NTS authenticated time. |
| **Name/TLS** | 15% | `tls-audit`, `dns-audit`, `dns-steering`, `dns-secure`, `preflight`, `ipv6-fhs`, `ipv6-validate`, `auth-portal` | TLS 1.3 ossification, DNS large-answer TC bit fallback, DoH/DoT steering, IPv6 RDNSS RA security, and captive portal detection. |
| **Performance** | 15% | `bufferbloat`, `capacity-knee`, `independent-rates`, `iperf-analyze`, `throughput-tuner`, `load-guard`, `size-rate-matrix`, `flow-dscp-matrix`, `protocol-compare`, `gateway-bracket` | Bufferbloat responsiveness under load (RPM), throughput capacity plateaus, rate policing, and DSCP remarking. |
| **Stability** | 10% | `soak`, `flap-detect`, `resilience`, `counter-deltas`, `counter-liveness`, `probe-rate`, `burst-analysis` | Change-point flap detection (CUSUM/PELT), long-duration soak test, burst packet loss, and interface counter drop tracking. |
| **Infrastructure State** | 5% | `drift`, `ingest`, `wired-edge`, `counter-linux`, `dependency-health`, `probe-preflight`, `fleet-orchestrator`, `reference-endpoint` | Switch/AP telemetry reconciliation, configuration intent drift, PoE power budget, and infrastructure dependency health. |

---

## Grading Scale

Category scores are calculated as the percentage of evaluated probes that passed without findings:

$$\text{Category Score} = \frac{\text{Passed Probes}}{\text{Passed Probes} + \text{Findings}} \times 100\%$$

| Score Range | Grade | Definition |
| :---: | :---: | :--- |
| 90.0% – 100.0% | **A** | Production ready; zero critical defects and minimal non-disruptive findings. |
| 80.0% – 89.9%  | **B** | Healthy with minor non-blocking findings. |
| 70.0% – 79.9%  | **C** | Degraded performance or configuration gaps detected. |
| 60.0% – 69.9%  | **D** | Significant impairments affecting reliability. |
| 0.0% – 59.9%   | **F** | Critical failures or unmitigated security/performance risks. |
| *No Evidence*   | **UNGRADED** | Category lacks substantiated evidence. Probes were skipped or timed out. |

---

## Overriding Category Weights

Operators can customize weighting for specialized venue environments (e.g. broadcast production vs. stadium guest Wi-Fi) by passing a JSON object or file via `--weights`:

```bash
fraggle-packet venue-scorecard --input results/ --weights '{"Time/AV": 35.0, "Performance": 30.0, "L2 Hygiene": 20.0}'
```

---

## Result JSON Raw Samples Convention

To support rigorous non-parametric hypothesis testing (Mann-Whitney U) and bootstrap confidence intervals (`src/stats`), subcommands supply raw sample observations in result JSON using the following conventions:

1. **Metric-specific sample arrays**: An array named `<metric>_samples` (e.g. `"offset_ms_samples": [...]`) or nested under the metric object as `"samples": [...]` (e.g. `"offset": { "offset_ms": 1.25, "samples": [...] }`).
2. **Top-level sample array**: A top-level array named `"samples": [...]`.
3. **Operator-specified key**: `--samples-key <KEY>` passed to `baseline-diff` to extract samples from arbitrary custom fields.

If a metric provides only aggregate summaries (a single point value without raw sample arrays), `baseline-diff` returns verdict `Withheld` with reason `"no raw samples"`. It never manufactures or invents artificial intervals from aggregate point estimates.

---

## Evidence Bundle Detached Signature Scheme

Evidence bundles created with `evidence-bundle` include a `manifest.json` file documenting the SHA-256 hashes of all bundled artifacts.

1. **Signature Declarations**:
   - `"unsigned"`: Default status when no cryptographic key or detached signature is provided.
   - `"signed"`: Manifest was signed by an external tool (`minisign` or `ssh-keygen`) or verified against a supplied public key.
   - `"signed-by-detached-file"`: Detached signature declaration verifying that the attached signature covers the final bytes of `manifest.json`.
   - `"unverified-signature"`: A detached signature was attached, but has not yet been cryptographically verified against the final written manifest bytes.
2. **Signing and Verification Scheme**:
   - `evidence-bundle --key <PRIVATE_KEY> [--pubkey <PUBKEY>]`: signs `manifest.json` using Ed25519 (`minisign -S -s <key> -m <manifest> -x <sig>` or `ssh-keygen -Y sign -f <key> -n fraggle-evidence <manifest>`). If `--pubkey` is supplied, `evidence-bundle` immediately invokes the timed verifier against the written manifest bytes. The bundle receives signature status `"signed"` only if verification succeeds; otherwise `evidence-bundle` sets `"unverified-signature"` and exits non-zero. If no public key is supplied at bundle creation, the status remains `"unverified-signature"` (signature present, not cryptographically checked).
   - `ssh-keygen` signatures use namespace `fraggle-evidence` and identity `operator`. When verifying with `evidence-verify --pubkey <PUBKEY>`, FragglePacket dynamically constructs a temporary allowed-signers file containing `operator <pubkey>` and verifies with `ssh-keygen -Y verify -f <tmp_allowed> -I operator -n fraggle-evidence -s <sig>`. The temporary file is securely removed immediately after verification.
3. **Timing and Bounds**: All external signing and verification invocations enforce a hard 5-second kill timeout with null standard input (`/dev/null`) to prevent interactive prompts or deadlocks.
4. **Verification**: `evidence-verify` verifies the signature directly against the final bytes of `manifest.json`. Any byte mismatch or altered signature causes verification to fail and exit non-zero with `tamper_detected: true`.
