# Cable-Wire Test Fixtures

Test fixtures for `cable-tdr` Time Domain Reflectometry (TDR) diagnostics.

## Fixture Inventory

1. `cable_test_clean.txt`
   - Real-format ethtool cable-test output for 4 healthy pairs (Pairs A-D code OK).
   - Source: Linux kernel documentation (`docs.kernel.org/networking/diagnostic/twisted_pair_layer1_diagnostics.html`).

2. `cable_test_pinched_open.txt`
   - Real-format ethtool cable-test output reproducing Grimlin 6: Cat6 cable pinched under heavy gear, breaking Pairs C and D with open circuits at 14.50m while Pairs A and B remain OK.
   - Source: Documented Linux kernel netlink cable-test format and Turris forum ethtool outputs.

3. `cable_test_short.txt`
   - Cable test output displaying a short circuit on Pair B at 2.10m and impedance mismatch on Pair C at 5.30m.
   - Source: Linux LPC Ethernet Cable Diagnostics Netlink Ethtool API documentation.

4. `cable_test_numeric_pairs.txt`
   - Numeric pair formatting (`Pair: 0, result: ...`) from early ethtool cable-test driver implementations.
   - Source: Linux Plumbers Conference 2019 cable-test paper.

5. `cable_test_unsupported.txt`
   - Standard netlink error when interface driver or PHY does not support cable testing (`Operation not supported`).
   - Source: Standard Linux ethtool netlink error output.

6. `cable_test_malformed.txt`
   - Unstructured text and gibberish used to verify parser robustness and panic resistance.

7. `ethtool_gigabit_link.txt`
   - Standard `ethtool <iface>` output showing 1000Mb/s negotiated speed and 1000baseT advertised mode.

8. `ethtool_downgraded_100m.txt`
   - Standard `ethtool <iface>` output showing link downshifted to 100Mb/s despite 1000baseT advertised support, matching Grimlin 6 pinched pair condition.

## UNVERIFIED Items

- Live execution on specific physical PHYs without root privilege: UNVERIFIED on macOS development host (requires Linux kernel 5.8+ with supported PHY driver and root / CAP_NET_ADMIN).
