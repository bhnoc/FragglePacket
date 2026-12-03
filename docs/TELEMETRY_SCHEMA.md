# FragglePacket Telemetry Schema Specification (`fragglepacket-telemetry-v1`)

## Overview

FragglePacket evaluates venue network infrastructure using offline, point-in-time telemetry exports.
It operates under strict operational design rules:
1. **Read-Only:** No code path writes configuration back to switches, controllers, or access points.
2. **Credential-Free:** No device credentials, community strings, or secrets are accepted or required.
3. **No Daemons / No Databases:** Runs as an offline analysis CLI that evaluates JSON exports and exits.
4. **Deterministic Substantiation:** Every field in telemetry records is optional (`Option<T>`). If a required field is missing, rules **WITHHOLD** conclusions and name the missing fields, rather than guessing default values.
5. **Freshness Gating:** Observed data older than a configurable maximum age is marked stale and withheld per the freshness rule.

---

## Envelope Specification

Every telemetry file must supply a top-level JSON object conforming to `fragglepacket-telemetry-v1`:

```json
{
  "schema_version": "fragglepacket-telemetry-v1",
  "generated_at": "2026-12-03T12:00:00Z",
  "source_tool": "operator_export",
  "device_id": "sw-access-01.venue.corp",
  "device_class": "switch_port",
  "records": []
}
```

### Envelope Fields

| Key | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `schema_version` | string | Yes | Must equal `fragglepacket-telemetry-v1`. |
| `generated_at` | string | Yes | ISO 8601 / RFC 3339 UTC timestamp or unix epoch seconds. |
| `source_tool` | string | No | Tool generating the export (e.g. `operator_export`, `oxidized`, `pyats`). |
| `device_id` | string | No | Hostname or unique identifier of the target device. |
| `device_class` | string | Yes | One of the 10 supported device classes. |
| `records` | array | Yes | Array of typed telemetry records for the device class. |

---

## Device Classes & Record Structures

### 1. `switch_port`
Physical Ethernet and trunk switch port operational counters and configuration.

| Field | Type | Description |
| :--- | :--- | :--- |
| `port_id` | string | Port identifier (e.g. `GigabitEthernet1/0/1`). |
| `admin_status` | string | Administrative state: `up` or `down`. |
| `oper_status` | string | Operational state: `up` or `down`. |
| `speed_mbps` | integer | Negotiated port speed in Mbps (e.g. `1000`). |
| `duplex` | string | Duplex mode: `full`, `half`, or `auto`. |
| `negotiation_mode` | string | Autonegotiation mode (e.g. `auto`, `force`). |
| `access_vlan` | integer | Configured access VLAN ID. |
| `trunk_allowed_vlans` | array[int] | List of VLAN IDs permitted across trunk. |
| `mtu` | integer | Configured Maximum Transmission Unit (e.g. `1500`, `9000`). |
| `in_octets` | integer | Total received bytes. |
| `out_octets` | integer | Total transmitted bytes. |
| `in_errors` | integer | Total ingress packet errors. |
| `out_errors` | integer | Total egress packet errors. |
| `in_discards` | integer | Total inbound packets discarded due to buffer limits. |
| `out_discards` | integer | Total outbound packets discarded due to queue drops. |
| `fcs_errors` | integer | Frame Check Sequence (CRC) checksum error count. |
| `late_collisions` | integer | Collisions occurring after 64 bytes (duplex mismatch indicator). |
| `alignment_errors` | integer | Frame alignment error count. |
| `last_link_flap_seconds_ago` | integer | Seconds since the last link state transition. |

### 2. `ap_radio`
Access point Wi-Fi radio metrics, channel health, and firmware versions.

| Field | Type | Description |
| :--- | :--- | :--- |
| `ap_id` | string | Unique AP identifier or hostname. |
| `radio_id` | string | Radio interface identifier (e.g. `radio0`). |
| `band` | string | Frequency band (`2.4ghz`, `5ghz`, `6ghz`). |
| `channel` | integer | Primary operating RF channel. |
| `channel_width_mhz` | integer | Channel bandwidth in MHz (`20`, `40`, `80`, `160`). |
| `tx_power_dbm` | integer | Transmit power in dBm. |
| `channel_utilization_percent`| float | Measured RF channel utilization percentage [0-100]. |
| `rx_noise_floor_dbm` | integer | Receiver noise floor in dBm. |
| `associated_client_count` | integer | Active client association count on this radio. |
| `cpu_utilization_percent` | float | AP CPU utilization percentage [0-100]. |
| `memory_free_bytes` | integer | Unallocated system memory in bytes. |
| `firmware_version` | string | Firmware/operating system release string. |

### 3. `client_table`
Associated client station statistics from controller or AP client table.

| Field | Type | Description |
| :--- | :--- | :--- |
| `client_mac` | string | Client hardware MAC address. |
| `ap_id` | string | Currently associated AP identifier. |
| `ssid` | string | Associated Service Set Identifier. |
| `vlan` | integer | Assigned client VLAN ID. |
| `ip_address` | string | Assigned IPv4 or IPv6 address. |
| `rssi_dbm` | integer | Received signal strength indicator in dBm. |
| `snr_db` | integer | Signal-to-noise ratio in dB. |
| `connected_seconds` | integer | Session duration in seconds. |
| `rx_packets` | integer | Packets received from client. |
| `tx_packets` | integer | Packets transmitted to client. |
| `auth_state` | string | Authentication state (`associated`, `authenticated`). |
| `is_ghost_candidate` | boolean | Pre-classified ghost client flag. |

### 4. `dhcp_scope`
DHCP server pool utilization and address lease state.

| Field | Type | Description |
| :--- | :--- | :--- |
| `scope_name` | string | Identifier of the DHCP scope or pool. |
| `subnet` | string | IPv4 CIDR subnet prefix. |
| `total_ips` | integer | Total allocatable IP addresses in scope. |
| `active_leases` | integer | Currently assigned leases. |
| `reserved_ips` | integer | Excluded or static IP reservations. |
| `free_ips` | integer | Available unassigned addresses. |
| `exhaustion_percentage` | float | Pool utilization percentage [0-100]. |
| `lease_time_seconds` | integer | Configured lease lifetime in seconds. |

### 5. `poe_budget`
Power-over-Ethernet chassis supply and consumption accounting.

| Field | Type | Description |
| :--- | :--- | :--- |
| `chassis_id` | string | Switch chassis or power supply unit identifier. |
| `power_supply_watts` | float | Total PoE power capacity in Watts. |
| `allocated_power_watts`| float | Total power budgeted/reserved across ports in Watts. |
| `consumed_power_watts` | float | Real-time measured draw in Watts. |
| `remaining_power_watts`| float | Unused power supply margin in Watts. |
| `power_denied_events_count`| integer | Number of ports denied inline power due to exhaustion. |
| `ports_over_threshold` | array[str] | Ports exceeding per-port power thresholds. |

### 6. `stp_state`
Spanning Tree Protocol (STP / RSTP / MSTP) topology and convergence state.

| Field | Type | Description |
| :--- | :--- | :--- |
| `vlan_id` | integer | VLAN or STP instance identifier. |
| `instance_type` | string | Spanning tree variant (`pvst`, `rapid-pvst`, `mst`). |
| `root_bridge_mac` | string | MAC address of the active root bridge. |
| `root_priority` | integer | Priority of the active root bridge. |
| `local_bridge_mac` | string | MAC address of this switch. |
| `root_path_cost` | integer | Computed path cost to the root bridge. |
| `root_port` | string | Local uplink port leading to the root bridge. |
| `topology_change_count` | integer | Total count of Topology Change Notifications (TCNs). |
| `time_since_last_tcn_seconds` | integer | Seconds elapsed since the most recent TCN. |

### 7. `mac_table`
Layer 2 Bridge forwarding table entries and hardware capacity.

| Field | Type | Description |
| :--- | :--- | :--- |
| `mac_address` | string | MAC address in the forwarding database. |
| `vlan_id` | integer | VLAN ID for the MAC entry. |
| `current_port` | string | Port where MAC is currently learned. |
| `previous_port` | string | Port where MAC was previously learned. |
| `flap_count_last_300s` | integer | Number of port migrations in the trailing 300 seconds. |
| `aging_time_seconds` | integer | Dynamic MAC address aging timer. |
| `total_table_entries` | integer | Current count of entries in the hardware CAM table. |
| `table_capacity` | integer | Maximum hardware CAM table entry limit. |

### 8. `arp_nd_table`
Layer 3 IPv4 ARP and IPv6 Neighbor Discovery bindings.

| Field | Type | Description |
| :--- | :--- | :--- |
| `ip_address` | string | Resolved IPv4 or IPv6 address. |
| `protocol` | string | Protocol type (`ipv4` or `ipv6`). |
| `mac_address` | string | Hardware MAC address bound to the IP. |
| `interface` | string | Interface or SVI carrying the binding. |
| `state` | string | Binding reachability state (`reachable`, `stale`). |
| `is_duplicate_ip` | boolean | Flag indicating multiple MACs claiming this IP. |
| `observed_macs_for_ip` | array[str] | List of distinct MACs observed for this IP. |

### 9. `syslog_events`
Critical switch and controller log events.

| Field | Type | Description |
| :--- | :--- | :--- |
| `timestamp` | string | Event generation timestamp. |
| `facility` | string | Syslog facility code (e.g. `PM`, `ILPOWER`, `SW_MATM`). |
| `severity` | integer | Syslog severity level (0-7). |
| `mnemonic` | string | Event mnemonic code (e.g. `ERR_DISABLE`, `MACFLAP_NOTIF`). |
| `raw_message` | string | Full unparsed log line. |
| `parsed_cause` | string | Specific fault cause (e.g. `bpduguard`, `inline-power`). |
| `affected_interface` | string | Associated interface name. |

### 10. `device_system`
Core switch chassis CPU, memory, uptime, and NTP synchronization.

| Field | Type | Description |
| :--- | :--- | :--- |
| `hostname` | string | Device system hostname or FQDN. |
| `uptime_seconds` | integer | System uptime in seconds. |
| `cpu_utilization_percent` | float | Chassis control plane CPU utilization [0-100]. |
| `memory_free_bytes` | integer | Free available RAM in bytes. |
| `clock_offset_seconds` | float | Offset between hardware clock and NTP reference in seconds. |
| `ntp_synchronized` | boolean | True if clock is disciplined by NTP peers. |

---

## Per-Field Fault Mapping Matrix

| Fault Name | Telemetry Class | Fields Used | Trigger Signature | Severity | Operational Impact |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Duplex Mismatch** | `switch_port` | `duplex`, `late_collisions` | `late_collisions > 0` OR `duplex == "half"` | Critical / Warning | TCP throughput collapses above 10 Mbps while ICMP pings succeed; asymmetric packet drop. |
| **Silent FCS Corruption** | `switch_port` | `fcs_errors`, `last_link_flap_seconds_ago` | `fcs_errors > 0` AND `last_link_flap_seconds_ago >= 86400` | Critical | Damaged fiber/copper drops frames silently without link transitions; ping passes. |
| **STP TCN Storm** | `stp_state` | `topology_change_count`, `time_since_last_tcn_seconds` | `time_since_last_tcn_seconds <= 30` OR `topology_change_count > 100` | Critical | MAC address aging timer flushes to 15s; switch floods unicast traffic across all ports. |
| **STP Root Displacement** | `stp_state` | `root_bridge_mac` | `root_bridge_mac != expected_root_mac` | Critical | Rogue switch or priority error displaces core root bridge, steering traffic onto suboptimal paths. |
| **MAC Flap** | `mac_table` | `flap_count_last_300s`, `current_port`, `previous_port` | `flap_count_last_300s > 3` | Critical | Physical Layer 2 forwarding loop or duplicate MAC thrashing the forwarding database. |
| **MAC Table Full** | `mac_table` | `total_table_entries`, `table_capacity` | `total_table_entries >= table_capacity` | Critical | Switch CAM table full; switch degrades to hub behavior, flooding all unknown unicast frames. |
| **PoE Budget Exhaustion** | `poe_budget` | `consumed_power_watts`, `power_supply_watts`, `power_denied_events_count` | `consumed / power_supply >= 0.90` OR `power_denied_events_count > 0` | Critical / Warning | Switch power supply overloaded; APs reset during crowd surges or cameras lose night vision. |
| **DHCP Scope Exhaustion** | `dhcp_scope` | `exhaustion_percentage`, `free_ips` | `free_ips == 0` OR `exhaustion_percentage >= 98.0` | Critical | Connecting clients fail to receive an IP lease; Wi-Fi shows connected without internet. |
| **Ghost Clients** | `client_table`| `rx_packets`, `tx_packets`, `connected_seconds` | `rx_packets == 0` AND `tx_packets > 100` AND `connected_seconds > 600` | Warning | Roamed-away clients waste AP airtime retries at low data rates. |
| **AP Firmware Skew** | `ap_radio` | `ap_id`, `firmware_version` | Distinct `firmware_version` values across AP fleet > 1 | Warning | APs run mismatched code from controller, causing roaming drops or missing features. |
| **Device Clock Drift** | `device_system`| `clock_offset_seconds`, `ntp_synchronized` | `abs(clock_offset_seconds) > 1.0` OR `ntp_synchronized == false` | Critical | 802.1X/RADIUS certificate validation fails; Kerberos token expiration; log desynchronization. |
| **Syslog Err-Disable** | `syslog_events`| `raw_message`, `mnemonic` | Pattern match `%PM-4-ERR_DISABLE`, `bpduguard`, `inline-power` | Critical | Port shutdown due to hardware or loop protection. |
| **Syslog Storm Control** | `syslog_events`| `raw_message`, `mnemonic` | Pattern match `%STORM_CONTROL`, `STORM_CONTROL_ABOVE_THRESHOLD` | Critical | Broadcast/multicast filter active; packet loss on interface. |
| **Syslog DHCP Violation** | `syslog_events`| `raw_message`, `mnemonic` | Pattern match `%DHCP_SNOOPING`, `NON_TRUST_PORT`, `MATCH_MAC_FAIL` | Critical | Rogue DHCP server on edge access port or MAC spoofing. |

---

## Intended vs Observed Drift Verification

FragglePacket compares operator-exported intent JSON (from NetBox, Nautobot, or configuration repositories) against observed `switch_port` telemetry:

| Drift Check | Intended Field | Observed Field | Verdict Condition | Impact |
| :--- | :--- | :--- | :--- | :--- |
| **Access VLAN Drift** | `access_vlan` (or `untagged_vlan`) | `access_vlan` | `intent != observed` | Traffic assigned to incorrect VLAN (e.g. POS on Guest network). |
| **Trunk VLAN Drift** | `trunk_allowed_vlans` (or `tagged_vlans`) | `trunk_allowed_vlans` | Symmetric set difference non-empty | Missing allowed VLANs block AP management or client uplink traffic. |
| **MTU Drift** | `mtu` | `mtu` | `intent != observed` | Packets larger than intermediate MTU drop when DF=1 (PMTUD black hole). |
| **Port Admin State Drift** | `enabled` (or `admin_status`) | `admin_status` / `oper_status` | `intent == false` AND `observed == up` | Rogue active port: unauthorized device plugged into decommissioned port. |

### Rule Withholding Discipline

When required fields for any rule are missing from either the intent or observed telemetry, FragglePacket emits a **WITHHELD** finding specifying exactly which fields were missing.
No default values (such as assuming 1500 byte MTU or full duplex) are fabricated.
