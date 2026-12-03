# time-av fix report

## Changes

Added `#[cfg(target_os = "linux")] use std::time::{Duration, Instant};` to the `ptp_health`, `stage_lighting`, and `av_stream` CLI modules. These imports match the Linux-only live-capture blocks. The macOS build excludes the imports.

I searched the unit's other `cfg(target_os = "linux")` blocks. I found no other missing names from Linux-only imports. `is_root` remains imported outside the blocks because all three commands call it before platform dispatch. The other Linux blocks use their existing imports or fully qualified names. The file and reference list is in `evidence-linux-cfg-survey.txt`.

## Commands and output tails

`cargo build --release` on macOS:

```text
warning: `fraggle-packet` (bin "fraggle-packet") generated 51 warnings (run `cargo fix --bin "fraggle-packet" -p fraggle-packet` to apply 19 suggestions)
warning: unused dependency `rcgen`
warning: `fraggle-packet` (manifest) generated 1 warning
Finished `release` profile [optimized] target(s) in 8.79s
warning: the following packages contain code that will be rejected by a future version of Rust: block v0.1.6, quinn v0.11.9, quinn-udp v0.5.14
note: to see what the problems were, use the option `--future-incompat-report`, or run `cargo report future-incompatibilities --id 1`
```

The captured build output had no `unused import`, `ptp_health.rs`, `stage_lighting.rs`, or `av_stream.rs` warning lines.

`cargo test --release --lib`:

```text
test network_tests::https::tests::test_https_stages_google ... ok
test load_guard::guard::tests::phase_that_undershoots_target_is_invalid_with_no_ratio ... ok
test load_guard::guard::tests::phase_that_overruns_duration_is_invalid_with_no_ratio ... ok

test result: ok. 723 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 6.04s
```

`FP_SKIP_TEST_PREFLIGHT=1 ./harness/acid.sh 084`:

```text
PASS av-stream evaluates ST 2110-21 pacing model
PASS av-stream detects St2110PacingViolation
PASS av-stream reports pacing non-compliant

acid GREEN  49 checks passed
```

The harness covers all three commands' live refusal responses and their fixture analyses.

`cargo check --target x86_64-unknown-linux-gnu --bin fraggle-packet` before and after the change:

```text
error: failed to run custom build command for Linux GTK/ATK sys dependencies
warning: pkg-config has not been configured to support cross-compilation.
Install a sysroot for the target platform and configure it via
PKG_CONFIG_SYSROOT_DIR and PKG_CONFIG_PATH, or install a
cross-compiling wrapper for pkg-config.
```

The Linux check stopped at the `atk-sys` dependency before Rust compiled the target. The pre-change command therefore did not reproduce the reported name-resolution error, and the post-change command cannot prove Linux compilation here. The maintainer must verify the Linux build in a suitable container. The full captured command tails are in the `evidence-*.txt` files.

## Limits

No Linux sysroot or GTK/ATK cross-compilation setup was available. The Linux live-capture paths remain unverified at compile time in this environment.
