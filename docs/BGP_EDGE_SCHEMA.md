# BGP Edge and RPKI ROA Input Schema

This document specifies the JSON input format for the `bgp-edge` subcommand.
`bgp-edge` is an ingest-only validation tool. It does not establish live BGP peering sessions or query external REST APIs at runtime. It evaluates operator-supplied route observations and RPKI Route Origin Authorization (ROA) tables to detect routing leaks, invalid origins, and stale observations.

---

## 1. Routes Feed Schema (`--routes <path>`)

The routes feed contains prefixes observed at the venue's edge routers, RIPE RIS collectors (e.g. `rrc00`), RouteViews dumps, or converted MRT RIB table entries.

```json
{
  "observed_at": 1733220000,
  "collector": "route-views2",
  "routes": [
    {
      "prefix": "198.51.100.0/24",
      "origin_as": 65001,
      "observed_at": 1733220000,
      "as_path": [701, 1299, 65001]
    }
  ]
}
```

### Fields

- `observed_at` (optional integer): Top-level Unix epoch timestamp (seconds) when the collector feed was gathered.
- `collector` (optional string): Name of the BGP collector or router instance (e.g. `rrc00`, `edge-gw01`).
- `routes` (required array of objects):
  - `prefix` (required string): IPv4 or IPv6 CIDR string (e.g. `198.51.100.0/24`, `2001:db8::/32`).
  - `origin_as` (required integer): The origin Autonomous System Number (ASN) advertising the prefix.
  - `observed_at` (required integer): Unix epoch timestamp (seconds) when this individual route entry was recorded.
  - `as_path` (optional array of integers): AS-PATH sequence leading to the origin AS.

---

## 2. ROA Export Schema (`--roas <path>`)

The ROA export contains Route Origin Authorizations exported from an RPKI validator (such as Routinator, StayRTR, or OctoRPKI).

```json
{
  "exported_at": 1733220000,
  "roas": [
    {
      "prefix": "198.51.100.0/24",
      "max_length": 24,
      "asn": 65001
    }
  ]
}
```

### Fields

- `exported_at` (optional integer): Unix epoch timestamp (seconds) of the RPKI cache dump.
- `roas` (required array of objects):
  - `prefix` (required string): IPv4 or IPv6 CIDR prefix authorized by the address holder.
  - `max_length` (required integer): The maximum prefix length that the AS is authorized to advertise (must be $\ge$ the prefix length and $\le 32$ for IPv4 or $\le 128$ for IPv6).
  - `asn` (required integer): The Autonomous System Number authorized to originate the prefix.

---

## 3. Validation and Staleness Rules (RFC 6483)

For each announced route `(prefix, origin_as, observed_at)`:

1. **Staleness Check:** If `as_of - observed_at > max_age_secs`, the route validity is reported as `Withheld` with reason `StaleDataWithheld`. Stale observations are never trusted as fresh routing claims.
2. **Covering ROAs:** The engine searches for all ROA entries whose prefix covers the announced route prefix.
3. **NotFound:** If no covering ROA exists in the ROA table, the route outcome is `NotFound`.
4. **Valid:** If at least one covering ROA matches the `origin_as` and the announced prefix length is $\le$ `max_length`, the route outcome is `Valid`.
5. **Invalid:**
   - If covering ROAs exist for the prefix, but none match the `origin_as`, the route outcome is `Invalid` with reason `OriginAsMismatch`.
   - If covering ROAs match the `origin_as`, but the announced prefix length exceeds `max_length`, the outcome is `Invalid` with reason `MaxLengthExceeded`.
6. **Operator Origin Verification:** If `--expect-origin-as <asn>` is specified, any route originated by a different ASN is flagged as an `OriginMismatch` warning.
