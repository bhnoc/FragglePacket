# infra-ops adapter

`adapter.py` is a fixed, read-only allowlist of operations over the `blackhat-infra-ops` helpers
(`cv.py` for CloudVision, `xq.py` for XSIAM). FragglePacket runs it as a subprocess:

    python3 src/infra_ops/adapter.py <op> [args...]      # prints ONE JSON object on stdout

| op | args | returns |
|---|---|---|
| `inventory` | none | `{"op","rows":[{device_id,hostname,system_mac,model,eos_version,streaming}]}` |
| `logs` | `<device_id> <start_epoch_s> <end_epoch_s>` | `{"op","device_id","rows":[{ts_ns,line}]}` |
| `link` | `<device_id> <interface>` | `{"op","device_id","interface","state":{link,oper}}` |
| `dom` | `<device_id> <interface>` | `{"op","device_id","interface","dom":{rxPower,txPower,temperature,txBias}\|null}` |
| `palo_ha` | `[hours]` | `{"op","rows":[...]}` |

Any failure is `{"error": "..."}` and exit code 0. The Rust side must treat `error` as NoEvidence.
Credentials never pass through Rust: `cv.py` reads 1Password (`op`) or `CVAAS_URL`/`CVAAS_KEY`; `xq.py` uses the
`cortex` CLI web session. Rust never takes a key flag and never prints the subprocess environment.
`BHOPS_SCRIPTS` overrides the helper directory. Tests must never call the adapter live; they use fixtures.
