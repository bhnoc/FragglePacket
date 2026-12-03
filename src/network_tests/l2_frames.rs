use etherparse::{Ethernet2Header, LaxSlicedPacket, LinkSlice, NetSlice, SlicedPacket};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawL2Frame {
    pub timestamp_offset: Duration,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedL2Frame {
    pub timestamp_offset: Duration,
    pub src_mac: [u8; 6],
    pub dst_mac: [u8; 6],
    pub vlan_id: Option<u16>,
    pub ether_type: u16,
    pub payload: L2Payload,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum L2Payload {
    Arp(ArpPacket),
    Lldp(LldpPacket),
    Cdp(CdpPacket),
    Stp(StpBpdu),
    Ipv4(Ipv4Frame),
    Ipv6(Ipv6Frame),
    Raw(Vec<u8>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArpPacket {
    pub hardware_type: u16,
    pub protocol_type: u16,
    pub op_code: u16, // 1 = Request, 2 = Reply
    pub sender_mac: [u8; 6],
    pub sender_ip: Ipv4Addr,
    pub target_mac: [u8; 6],
    pub target_ip: Ipv4Addr,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LldpPacket {
    pub chassis_id: Option<String>,
    pub port_id: Option<String>,
    pub ttl_secs: Option<u16>,
    pub system_name: Option<String>,
    pub system_description: Option<String>,
    pub port_description: Option<String>,
    pub mgmt_addresses: Vec<String>,
    pub tlvs: Vec<(u16, Vec<u8>)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CdpPacket {
    pub version: u8,
    pub ttl_secs: u8,
    pub device_id: Option<String>,
    pub port_id: Option<String>,
    pub software_version: Option<String>,
    pub platform: Option<String>,
    pub native_vlan: Option<u16>,
    pub duplex: Option<String>,
    pub addresses: Vec<String>,
    pub tlvs: Vec<(u16, Vec<u8>)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StpBpdu {
    pub protocol_id: u16,
    pub version: u8,
    pub bpdu_type: u8, // 0x00 = Config, 0x80 = TCN, 0x02 = RSTP/MSTP
    pub flags: u8,
    pub is_tcn: bool,
    pub root_id: Option<[u8; 8]>,
    pub root_path_cost: Option<u32>,
    pub bridge_id: Option<[u8; 8]>,
    pub port_id: Option<u16>,
    pub message_age: Option<u16>,
    pub max_age: Option<u16>,
    pub hello_time: Option<u16>,
    pub forward_delay: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ipv4Frame {
    pub src_ip: Ipv4Addr,
    pub dst_ip: Ipv4Addr,
    pub protocol: u8,
    pub l4_payload: L4Ipv4Payload,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum L4Ipv4Payload {
    Dhcp(Dhcpv4Packet),
    Igmp(IgmpPacket),
    Other(Vec<u8>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ipv6Frame {
    pub src_ip: Ipv6Addr,
    pub dst_ip: Ipv6Addr,
    pub next_header: u8,
    pub l4_payload: L4Ipv6Payload,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum L4Ipv6Payload {
    Icmpv6Ra(Icmpv6RouterAdvertisement),
    Other(Vec<u8>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dhcpv4Packet {
    pub op: u8, // 1 = BOOTREQUEST, 2 = BOOTREPLY
    pub htype: u8,
    pub hlen: u8,
    pub hops: u8,
    pub xid: u32,
    pub secs: u16,
    pub flags: u16,
    pub ciaddr: Ipv4Addr,
    pub yiaddr: Ipv4Addr,
    pub siaddr: Ipv4Addr,
    pub giaddr: Ipv4Addr,
    pub chaddr: [u8; 16],
    pub message_type: Option<u8>, // Option 53
    pub server_identifier: Option<Ipv4Addr>, // Option 54
    pub lease_time_secs: Option<u32>, // Option 51
    pub routers: Vec<Ipv4Addr>, // Option 3
    pub dns_servers: Vec<Ipv4Addr>, // Option 6
    pub classless_static_routes: Vec<ClasslessStaticRoute>, // Option 121
    pub options: Vec<(u8, Vec<u8>)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClasslessStaticRoute {
    pub prefix_len: u8,
    pub destination_prefix: Ipv4Addr,
    pub router: Ipv4Addr,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IgmpPacket {
    pub igmp_type: u8, // 0x11 = Query, 0x12 = v1 Report, 0x16 = v2 Report, 0x17 = v2 Leave, 0x22 = v3 Report
    pub max_resp_time: u8, // in tenths of a second for v2 Query
    pub checksum: u16,
    pub group_address: Ipv4Addr,
    // IGMPv3 Query fields if payload >= 12
    pub is_v3_query: bool,
    pub qrv: u8,
    pub qqic: u8, // Querier's Query Interval Code
    pub query_interval_secs: Option<u32>,
    // Reports
    pub is_report: bool,
    pub is_query: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Icmpv6RouterAdvertisement {
    pub cur_hop_limit: u8,
    pub flags: u8, // Managed, Other, etc.
    pub router_lifetime_secs: u16,
    pub reachable_time_ms: u32,
    pub retrans_timer_ms: u32,
    pub rdnss_servers: Vec<Ipv6Addr>, // Option 25
    pub prefixes: Vec<Icmpv6PrefixInfo>, // Option 3
    pub options: Vec<(u8, Vec<u8>)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Icmpv6PrefixInfo {
    pub prefix_len: u8,
    pub flags: u8,
    pub valid_lifetime_secs: u32,
    pub preferred_lifetime_secs: u32,
    pub prefix: Ipv6Addr,
}

// Byte parser implementations
impl ParsedL2Frame {
    pub fn parse(bytes: &[u8], timestamp_offset: Duration) -> Option<Self> {
        if bytes.len() < 14 {
            return None;
        }

        let mut dst_mac = [0u8; 6];
        let mut src_mac = [0u8; 6];
        dst_mac.copy_from_slice(&bytes[0..6]);
        src_mac.copy_from_slice(&bytes[6..12]);

        let mut offset = 12;
        let mut vlan_id = None;
        let mut ethertype = u16::from_be_bytes([bytes[offset], bytes[offset + 1]]);
        offset += 2;

        // 802.1Q tag check (0x8100 or 0x88A8)
        if (ethertype == 0x8100 || ethertype == 0x88A8) && bytes.len() >= offset + 4 {
            let tci = u16::from_be_bytes([bytes[offset], bytes[offset + 1]]);
            vlan_id = Some(tci & 0x0FFF);
            ethertype = u16::from_be_bytes([bytes[offset + 2], bytes[offset + 3]]);
            offset += 4;
        }

        let payload_bytes = if offset <= bytes.len() {
            &bytes[offset..]
        } else {
            &[]
        };

        // Determine L2 payload based on ethertype or LLC/SNAP (for STP, CDP)
        // Note: Length field if ethertype <= 1500 (LLC encapsulation)
        let payload = if ethertype == 0x0806 {
            // ARP
            ArpPacket::parse(payload_bytes).map(L2Payload::Arp).unwrap_or_else(|| L2Payload::Raw(payload_bytes.to_vec()))
        } else if ethertype == 0x88CC {
            // LLDP
            LldpPacket::parse(payload_bytes).map(L2Payload::Lldp).unwrap_or_else(|| L2Payload::Raw(payload_bytes.to_vec()))
        } else if ethertype == 0x0800 {
            // IPv4
            Ipv4Frame::parse(payload_bytes).map(L2Payload::Ipv4).unwrap_or_else(|| L2Payload::Raw(payload_bytes.to_vec()))
        } else if ethertype == 0x86DD {
            // IPv6
            Ipv6Frame::parse(payload_bytes).map(L2Payload::Ipv6).unwrap_or_else(|| L2Payload::Raw(payload_bytes.to_vec()))
        } else if ethertype <= 1500 || dst_mac == [0x01, 0x80, 0xC2, 0x00, 0x00, 0x00] || dst_mac == [0x01, 0x00, 0x0C, 0xCC, 0xCC, 0xCC] {
            // LLC frame (could be STP BPDU, or Cisco CDP)
            if let Some(stp) = StpBpdu::parse(payload_bytes) {
                L2Payload::Stp(stp)
            } else if let Some(cdp) = CdpPacket::parse(payload_bytes) {
                L2Payload::Cdp(cdp)
            } else {
                L2Payload::Raw(payload_bytes.to_vec())
            }
        } else {
            L2Payload::Raw(payload_bytes.to_vec())
        };

        Some(ParsedL2Frame {
            timestamp_offset,
            src_mac,
            dst_mac,
            vlan_id,
            ether_type: ethertype,
            payload,
        })
    }
}

impl ArpPacket {
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 28 {
            return None;
        }
        let hardware_type = u16::from_be_bytes([bytes[0], bytes[1]]);
        let protocol_type = u16::from_be_bytes([bytes[2], bytes[3]]);
        let hlen = bytes[4];
        let plen = bytes[5];
        let op_code = u16::from_be_bytes([bytes[6], bytes[7]]);

        if hlen != 6 || plen != 4 {
            return None;
        }

        let mut sender_mac = [0u8; 6];
        sender_mac.copy_from_slice(&bytes[8..14]);
        let sender_ip = Ipv4Addr::new(bytes[14], bytes[15], bytes[16], bytes[17]);

        let mut target_mac = [0u8; 6];
        target_mac.copy_from_slice(&bytes[18..24]);
        let target_ip = Ipv4Addr::new(bytes[24], bytes[25], bytes[26], bytes[27]);

        Some(ArpPacket {
            hardware_type,
            protocol_type,
            op_code,
            sender_mac,
            sender_ip,
            target_mac,
            target_ip,
        })
    }
}

impl LldpPacket {
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let mut chassis_id = None;
        let mut port_id = None;
        let mut ttl_secs = None;
        let mut system_name = None;
        let mut system_description = None;
        let mut port_description = None;
        let mut mgmt_addresses = Vec::new();
        let mut tlvs = Vec::new();

        let mut offset = 0;
        while offset + 2 <= bytes.len() {
            let hdr = u16::from_be_bytes([bytes[offset], bytes[offset + 1]]);
            let tlv_type = hdr >> 9;
            let tlv_len = (hdr & 0x01FF) as usize;
            offset += 2;

            if offset + tlv_len > bytes.len() {
                break;
            }

            let val = &bytes[offset..offset + tlv_len];
            offset += tlv_len;

            tlvs.push((tlv_type, val.to_vec()));

            match tlv_type {
                0 => break, // End of LLDPDU
                1 => {
                    // Chassis ID (subtype at byte 0)
                    if val.len() > 1 {
                        chassis_id = Some(format_tlv_string_or_hex(val[0], &val[1..]));
                    }
                }
                2 => {
                    // Port ID (subtype at byte 0)
                    if val.len() > 1 {
                        port_id = Some(format_tlv_string_or_hex(val[0], &val[1..]));
                    }
                }
                3 => {
                    // TTL
                    if val.len() >= 2 {
                        ttl_secs = Some(u16::from_be_bytes([val[0], val[1]]));
                    }
                }
                4 => {
                    port_description = Some(String::from_utf8_lossy(val).trim().to_string());
                }
                5 => {
                    system_name = Some(String::from_utf8_lossy(val).trim().to_string());
                }
                6 => {
                    system_description = Some(String::from_utf8_lossy(val).trim().to_string());
                }
                8 => {
                    // Management address
                    if val.len() >= 2 {
                        let addr_len = val[0] as usize;
                        if addr_len > 1 && val.len() >= 1 + addr_len {
                            let subtype = val[1];
                            let addr_bytes = &val[2..1 + addr_len];
                            if subtype == 1 && addr_bytes.len() == 4 {
                                // IPv4
                                mgmt_addresses.push(Ipv4Addr::new(addr_bytes[0], addr_bytes[1], addr_bytes[2], addr_bytes[3]).to_string());
                            } else if subtype == 2 && addr_bytes.len() == 16 {
                                // IPv6
                                let mut arr = [0u8; 16];
                                arr.copy_from_slice(addr_bytes);
                                mgmt_addresses.push(Ipv6Addr::from(arr).to_string());
                            }
                        }
                    }
                }
                _ => {}
            }
        }

        if chassis_id.is_some() || port_id.is_some() || ttl_secs.is_some() {
            Some(LldpPacket {
                chassis_id,
                port_id,
                ttl_secs,
                system_name,
                system_description,
                port_description,
                mgmt_addresses,
                tlvs,
            })
        } else {
            None
        }
    }
}

fn format_tlv_string_or_hex(subtype: u8, val: &[u8]) -> String {
    if subtype == 4 && val.len() == 6 {
        // MAC address subtype
        format!("{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}", val[0], val[1], val[2], val[3], val[4], val[5])
    } else {
        // Try printable string, else hex
        if val.iter().all(|&b| b.is_ascii_graphic() || b == b' ') {
            String::from_utf8_lossy(val).to_string()
        } else {
            val.iter().map(|b| format!("{:02x}", b)).collect::<Vec<_>>().join("")
        }
    }
}

impl CdpPacket {
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        // Strip LLC/SNAP if present: e.g. AA AA 03 00 00 0C 20 00
        let data = if bytes.len() >= 8 && bytes[0..3] == [0xAA, 0xAA, 0x03] && bytes[3..8] == [0x00, 0x00, 0x0C, 0x20, 0x00] {
            &bytes[8..]
        } else {
            bytes
        };

        if data.len() < 4 {
            return None;
        }

        let version = data[0];
        let ttl_secs = data[1];
        // checksum is data[2..4]

        let mut device_id = None;
        let mut port_id = None;
        let mut software_version = None;
        let mut platform = None;
        let mut native_vlan = None;
        let mut duplex = None;
        let mut addresses = Vec::new();
        let mut tlvs = Vec::new();

        let mut offset = 4;
        while offset + 4 <= data.len() {
            let tlv_type = u16::from_be_bytes([data[offset], data[offset + 1]]);
            let tlv_len = u16::from_be_bytes([data[offset + 2], data[offset + 3]]) as usize;
            if tlv_len < 4 || offset + tlv_len > data.len() {
                break;
            }

            let val = &data[offset + 4..offset + tlv_len];
            offset += tlv_len;

            tlvs.push((tlv_type, val.to_vec()));

            match tlv_type {
                0x0001 => {
                    device_id = Some(String::from_utf8_lossy(val).trim().to_string());
                }
                0x0002 => {
                    // Addresses TLV
                    if val.len() >= 4 {
                        let num_addrs = u32::from_be_bytes([val[0], val[1], val[2], val[3]]);
                        let mut addr_offset = 4;
                        for _ in 0..num_addrs {
                            if addr_offset + 5 > val.len() {
                                break;
                            }
                            let proto_type = val[addr_offset];
                            let proto_len = val[addr_offset + 1] as usize;
                            addr_offset += 2 + proto_len;
                            if addr_offset + 2 > val.len() {
                                break;
                            }
                            let addr_len = u16::from_be_bytes([val[addr_offset], val[addr_offset + 1]]) as usize;
                            addr_offset += 2;
                            if addr_offset + addr_len > val.len() {
                                break;
                            }
                            let addr_data = &val[addr_offset..addr_offset + addr_len];
                            addr_offset += addr_len;
                            if proto_type == 1 && addr_len == 4 {
                                // IPv4
                                addresses.push(Ipv4Addr::new(addr_data[0], addr_data[1], addr_data[2], addr_data[3]).to_string());
                            }
                        }
                    }
                }
                0x0003 => {
                    port_id = Some(String::from_utf8_lossy(val).trim().to_string());
                }
                0x0005 => {
                    software_version = Some(String::from_utf8_lossy(val).trim().to_string());
                }
                0x0006 => {
                    platform = Some(String::from_utf8_lossy(val).trim().to_string());
                }
                0x000a => {
                    if val.len() >= 2 {
                        native_vlan = Some(u16::from_be_bytes([val[0], val[1]]));
                    }
                }
                0x000b => {
                    if !val.is_empty() {
                        duplex = Some(if val[0] == 1 { "Full".to_string() } else { "Half".to_string() });
                    }
                }
                _ => {}
            }
        }

        if device_id.is_some() || port_id.is_some() || !tlvs.is_empty() {
            Some(CdpPacket {
                version,
                ttl_secs,
                device_id,
                port_id,
                software_version,
                platform,
                native_vlan,
                duplex,
                addresses,
                tlvs,
            })
        } else {
            None
        }
    }
}

impl StpBpdu {
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        // Strip LLC if present: 42 42 03 (STP SAP)
        let data = if bytes.len() >= 3 && bytes[0..3] == [0x42, 0x42, 0x03] {
            &bytes[3..]
        } else {
            bytes
        };

        if data.len() < 4 {
            return None;
        }

        let protocol_id = u16::from_be_bytes([data[0], data[1]]);
        let version = data[2];
        let bpdu_type = data[3];

        if protocol_id != 0 {
            return None;
        }

        let is_tcn = bpdu_type == 0x80;

        if is_tcn {
            return Some(StpBpdu {
                protocol_id,
                version,
                bpdu_type,
                flags: 0,
                is_tcn: true,
                root_id: None,
                root_path_cost: None,
                bridge_id: None,
                port_id: None,
                message_age: None,
                max_age: None,
                hello_time: None,
                forward_delay: None,
            });
        }

        if data.len() < 35 {
            return None;
        }

        let flags = data[4];
        let has_tcn_flag = (flags & 0x01) != 0; // Topology Change flag

        let mut root_id = [0u8; 8];
        root_id.copy_from_slice(&data[5..13]);
        let root_path_cost = u32::from_be_bytes([data[13], data[14], data[15], data[16]]);

        let mut bridge_id = [0u8; 8];
        bridge_id.copy_from_slice(&data[17..25]);
        let port_id = u16::from_be_bytes([data[25], data[26]]);
        let message_age = u16::from_be_bytes([data[27], data[28]]);
        let max_age = u16::from_be_bytes([data[29], data[30]]);
        let hello_time = u16::from_be_bytes([data[31], data[32]]);
        let forward_delay = u16::from_be_bytes([data[33], data[34]]);

        Some(StpBpdu {
            protocol_id,
            version,
            bpdu_type,
            flags,
            is_tcn: has_tcn_flag,
            root_id: Some(root_id),
            root_path_cost: Some(root_path_cost),
            bridge_id: Some(bridge_id),
            port_id: Some(port_id),
            message_age: Some(message_age),
            max_age: Some(max_age),
            hello_time: Some(hello_time),
            forward_delay: Some(forward_delay),
        })
    }
}

impl Ipv4Frame {
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 20 {
            return None;
        }
        let ver_ihl = bytes[0];
        let ihl = (ver_ihl & 0x0F) as usize * 4;
        if bytes.len() < ihl || ihl < 20 {
            return None;
        }

        let protocol = bytes[9];
        let src_ip = Ipv4Addr::new(bytes[12], bytes[13], bytes[14], bytes[15]);
        let dst_ip = Ipv4Addr::new(bytes[16], bytes[17], bytes[18], bytes[19]);

        let payload_bytes = &bytes[ihl..];

        let l4_payload = if protocol == 2 {
            // IGMP
            IgmpPacket::parse(payload_bytes).map(L4Ipv4Payload::Igmp).unwrap_or_else(|| L4Ipv4Payload::Other(payload_bytes.to_vec()))
        } else if protocol == 17 && payload_bytes.len() >= 8 {
            // UDP - check ports 67/68 for DHCP
            let src_port = u16::from_be_bytes([payload_bytes[0], payload_bytes[1]]);
            let dst_port = u16::from_be_bytes([payload_bytes[2], payload_bytes[3]]);
            if (src_port == 67 || src_port == 68) && (dst_port == 67 || dst_port == 68) {
                let udp_payload = &payload_bytes[8..];
                Dhcpv4Packet::parse(udp_payload).map(L4Ipv4Payload::Dhcp).unwrap_or_else(|| L4Ipv4Payload::Other(payload_bytes.to_vec()))
            } else {
                L4Ipv4Payload::Other(payload_bytes.to_vec())
            }
        } else {
            L4Ipv4Payload::Other(payload_bytes.to_vec())
        };

        Some(Ipv4Frame {
            src_ip,
            dst_ip,
            protocol,
            l4_payload,
        })
    }
}

impl Dhcpv4Packet {
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 240 {
            return None;
        }
        let op = bytes[0];
        let htype = bytes[1];
        let hlen = bytes[2];
        let hops = bytes[3];
        let xid = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        let secs = u16::from_be_bytes([bytes[8], bytes[9]]);
        let flags = u16::from_be_bytes([bytes[10], bytes[11]]);
        let ciaddr = Ipv4Addr::new(bytes[12], bytes[13], bytes[14], bytes[15]);
        let yiaddr = Ipv4Addr::new(bytes[16], bytes[17], bytes[18], bytes[19]);
        let siaddr = Ipv4Addr::new(bytes[20], bytes[21], bytes[22], bytes[23]);
        let giaddr = Ipv4Addr::new(bytes[24], bytes[25], bytes[26], bytes[27]);

        let mut chaddr = [0u8; 16];
        chaddr.copy_from_slice(&bytes[28..44]);

        // Check magic cookie: 99, 130, 83, 99
        if bytes[236..240] != [99, 130, 83, 99] {
            return None;
        }

        let mut message_type = None;
        let mut server_identifier = None;
        let mut lease_time_secs = None;
        let mut routers = Vec::new();
        let mut dns_servers = Vec::new();
        let mut classless_static_routes = Vec::new();
        let mut options = Vec::new();

        let mut offset = 240;
        while offset < bytes.len() {
            let tag = bytes[offset];
            if tag == 255 {
                break; // End option
            }
            if tag == 0 {
                offset += 1; // Pad
                continue;
            }
            if offset + 1 >= bytes.len() {
                break;
            }
            let len = bytes[offset + 1] as usize;
            offset += 2;
            if offset + len > bytes.len() {
                break;
            }
            let opt_val = &bytes[offset..offset + len];
            offset += len;

            options.push((tag, opt_val.to_vec()));

            match tag {
                53 => {
                    if len == 1 {
                        message_type = Some(opt_val[0]);
                    }
                }
                54 => {
                    if len == 4 {
                        server_identifier = Some(Ipv4Addr::new(opt_val[0], opt_val[1], opt_val[2], opt_val[3]));
                    }
                }
                51 => {
                    if len == 4 {
                        lease_time_secs = Some(u32::from_be_bytes([opt_val[0], opt_val[1], opt_val[2], opt_val[3]]));
                    }
                }
                3 => {
                    // Routers
                    for chunk in opt_val.chunks_exact(4) {
                        routers.push(Ipv4Addr::new(chunk[0], chunk[1], chunk[2], chunk[3]));
                    }
                }
                6 => {
                    // DNS
                    for chunk in opt_val.chunks_exact(4) {
                        dns_servers.push(Ipv4Addr::new(chunk[0], chunk[1], chunk[2], chunk[3]));
                    }
                }
                121 => {
                    // Classless static routes (RFC 3442)
                    let mut r_off = 0;
                    while r_off < opt_val.len() {
                        let width = opt_val[r_off];
                        r_off += 1;
                        if width > 32 {
                            break;
                        }
                        let octets = ((width + 7) / 8) as usize;
                        if r_off + octets + 4 > opt_val.len() {
                            break;
                        }
                        let mut dst = [0u8; 4];
                        for i in 0..octets {
                            dst[i] = opt_val[r_off + i];
                        }
                        r_off += octets;
                        let router = Ipv4Addr::new(
                            opt_val[r_off],
                            opt_val[r_off + 1],
                            opt_val[r_off + 2],
                            opt_val[r_off + 3],
                        );
                        r_off += 4;
                        classless_static_routes.push(ClasslessStaticRoute {
                            prefix_len: width,
                            destination_prefix: Ipv4Addr::from(dst),
                            router,
                        });
                    }
                }
                _ => {}
            }
        }

        Some(Dhcpv4Packet {
            op,
            htype,
            hlen,
            hops,
            xid,
            secs,
            flags,
            ciaddr,
            yiaddr,
            siaddr,
            giaddr,
            chaddr,
            message_type,
            server_identifier,
            lease_time_secs,
            routers,
            dns_servers,
            classless_static_routes,
            options,
        })
    }
}

impl IgmpPacket {
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 8 {
            return None;
        }
        let igmp_type = bytes[0];
        let max_resp_time = bytes[1];
        let checksum = u16::from_be_bytes([bytes[2], bytes[3]]);
        let group_address = Ipv4Addr::new(bytes[4], bytes[5], bytes[6], bytes[7]);

        let is_query = igmp_type == 0x11;
        let is_report = igmp_type == 0x12 || igmp_type == 0x16 || igmp_type == 0x22;

        let mut is_v3_query = false;
        let mut qrv = 0;
        let mut qqic = 0;
        let mut query_interval_secs = None;

        if is_query {
            if bytes.len() >= 12 {
                is_v3_query = true;
                let s_qrv = bytes[8];
                qrv = s_qrv & 0x07;
                qqic = bytes[9];
                // Decode QQIC into seconds:
                // If QQIC < 128: value is QQIC
                // If QQIC >= 128: (mant | 0x10) << (exp + 3) where exp = high 3 bits, mant = low 4 bits
                let interval = if qqic < 128 {
                    qqic as u32
                } else {
                    let mant = (qqic & 0x0F) as u32;
                    let exp = ((qqic >> 4) & 0x07) as u32;
                    (mant | 0x10) << (exp + 3)
                };
                query_interval_secs = Some(interval);
            } else {
                // v2/v1 query: interval is not present in query packet, defaults to 125s
                query_interval_secs = None;
            }
        }

        Some(IgmpPacket {
            igmp_type,
            max_resp_time,
            checksum,
            group_address,
            is_v3_query,
            qrv,
            qqic,
            query_interval_secs,
            is_report,
            is_query,
        })
    }
}

impl Ipv6Frame {
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 40 {
            return None;
        }
        let next_header = bytes[6];
        let mut src_bytes = [0u8; 16];
        let mut dst_bytes = [0u8; 16];
        src_bytes.copy_from_slice(&bytes[8..24]);
        dst_bytes.copy_from_slice(&bytes[24..40]);
        let src_ip = Ipv6Addr::from(src_bytes);
        let dst_ip = Ipv6Addr::from(dst_bytes);

        let mut current_header = next_header;
        let mut offset = 40;

        // Skip extension headers until ICMPv6 (58) or end
        while offset < bytes.len() {
            if current_header == 58 {
                // ICMPv6
                let icmp_bytes = &bytes[offset..];
                let l4_payload = if icmp_bytes.len() >= 4 && icmp_bytes[0] == 134 {
                    // Type 134 = Router Advertisement
                    Icmpv6RouterAdvertisement::parse(icmp_bytes)
                        .map(L4Ipv6Payload::Icmpv6Ra)
                        .unwrap_or_else(|| L4Ipv6Payload::Other(icmp_bytes.to_vec()))
                } else {
                    L4Ipv6Payload::Other(icmp_bytes.to_vec())
                };
                return Some(Ipv6Frame {
                    src_ip,
                    dst_ip,
                    next_header,
                    l4_payload,
                });
            } else if [0, 43, 60, 51].contains(&current_header) {
                // Hop-by-Hop (0), Routing (43), Destination (60), AH (51)
                if offset + 2 > bytes.len() {
                    break;
                }
                current_header = bytes[offset];
                let ext_len = (bytes[offset + 1] as usize + 1) * 8;
                if offset + ext_len > bytes.len() {
                    break;
                }
                offset += ext_len;
            } else if current_header == 44 {
                // Fragment header: fixed 8 bytes
                if offset + 8 > bytes.len() {
                    break;
                }
                current_header = bytes[offset];
                offset += 8;
            } else {
                break;
            }
        }

        let l4_payload = if offset <= bytes.len() {
            L4Ipv6Payload::Other(bytes[offset..].to_vec())
        } else {
            L4Ipv6Payload::Other(Vec::new())
        };

        Some(Ipv6Frame {
            src_ip,
            dst_ip,
            next_header,
            l4_payload,
        })
    }
}

impl Icmpv6RouterAdvertisement {
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        // Minimum RA header is 16 bytes (type 1, code 1, checksum 2, hop limit 1, flags 1, lifetime 2, reachable 4, retrans 4)
        if bytes.len() < 16 || bytes[0] != 134 {
            return None;
        }

        let cur_hop_limit = bytes[4];
        let flags = bytes[5];
        let router_lifetime_secs = u16::from_be_bytes([bytes[6], bytes[7]]);
        let reachable_time_ms = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let retrans_timer_ms = u32::from_be_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);

        let mut rdnss_servers = Vec::new();
        let mut prefixes = Vec::new();
        let mut options = Vec::new();

        let mut offset = 16;
        while offset + 2 <= bytes.len() {
            let opt_type = bytes[offset];
            let opt_len = (bytes[offset + 1] as usize) * 8; // in units of 8 octets
            if opt_len == 0 || offset + opt_len > bytes.len() {
                break;
            }

            let opt_data = &bytes[offset + 2..offset + opt_len];
            options.push((opt_type, bytes[offset..offset + opt_len].to_vec()));
            offset += opt_len;

            match opt_type {
                3 => {
                    // Prefix Information Option (PIO) - length must be 32 (4 * 8)
                    if opt_data.len() >= 30 {
                        let prefix_len = opt_data[0];
                        let p_flags = opt_data[1];
                        let valid_lifetime_secs = u32::from_be_bytes([opt_data[2], opt_data[3], opt_data[4], opt_data[5]]);
                        let preferred_lifetime_secs = u32::from_be_bytes([opt_data[6], opt_data[7], opt_data[8], opt_data[9]]);
                        let mut p_bytes = [0u8; 16];
                        p_bytes.copy_from_slice(&opt_data[14..30]);
                        prefixes.push(Icmpv6PrefixInfo {
                            prefix_len,
                            flags: p_flags,
                            valid_lifetime_secs,
                            preferred_lifetime_secs,
                            prefix: Ipv6Addr::from(p_bytes),
                        });
                    }
                }
                25 => {
                    // RDNSS Option (RFC 8106)
                    // opt_data starts after type & len: [reserved(2), lifetime(4), addresses(16 each)...]
                    if opt_data.len() >= 6 {
                        let mut addr_off = 6;
                        while addr_off + 16 <= opt_data.len() {
                            let mut a_bytes = [0u8; 16];
                            a_bytes.copy_from_slice(&opt_data[addr_off..addr_off + 16]);
                            rdnss_servers.push(Ipv6Addr::from(a_bytes));
                            addr_off += 16;
                        }
                    }
                }
                _ => {}
            }
        }

        Some(Icmpv6RouterAdvertisement {
            cur_hop_limit,
            flags,
            router_lifetime_secs,
            reachable_time_ms,
            retrans_timer_ms,
            rdnss_servers,
            prefixes,
            options,
        })
    }
}

/// Helper to read frames from a PCAP/pcapng file or stream
pub fn read_pcap_frames<P: AsRef<std::path::Path>>(path: P) -> Result<Vec<RawL2Frame>, String> {
    use pcap_file::pcap::PcapReader;
    use pcap_file::pcapng::PcapNgReader;
    use std::fs::File;
    use std::io::{BufReader, Read};

    let file = File::open(path.as_ref()).map_err(|e| format!("cannot open pcap: {e}"))?;
    let mut reader = BufReader::with_capacity(1 << 20, file);

    let mut magic = [0u8; 4];
    reader.read_exact(&mut magic).map_err(|e| format!("pcap header read error: {e}"))?;
    let mut chained = std::io::Read::chain(std::io::Cursor::new(magic), reader);

    let is_pcapng = magic == [0x0A, 0x0D, 0x0D, 0x0A];
    let is_pcap_be = magic == [0xA1, 0xB2, 0xC3, 0xD4] || magic == [0xA1, 0xB2, 0x3C, 0x4D];
    let is_pcap_le = magic == [0xD4, 0xC3, 0xB2, 0xA1] || magic == [0x4D, 0x3C, 0xB2, 0xA1];

    let mut frames = Vec::new();
    let mut first_ts: Option<Duration> = None;

    if is_pcapng {
        let mut pcapng = PcapNgReader::new(chained).map_err(|e| format!("pcapng reader: {e}"))?;
        while let Some(block) = pcapng.next_block() {
            let block = block.map_err(|e| format!("pcapng block: {e}"))?;
            if let Some(epb) = block.as_enhanced_packet() {
                let ts = epb.timestamp;
                let rel = match first_ts {
                    None => {
                        first_ts = Some(ts);
                        Duration::ZERO
                    }
                    Some(f) => ts.saturating_sub(f),
                };
                frames.push(RawL2Frame {
                    timestamp_offset: rel,
                    bytes: epb.data.to_vec(),
                });
            } else if let Some(spb) = block.as_simple_packet() {
                frames.push(RawL2Frame {
                    timestamp_offset: Duration::ZERO,
                    bytes: spb.data.to_vec(),
                });
            }
        }
    } else if is_pcap_be || is_pcap_le {
        let mut pcap = PcapReader::new(chained).map_err(|e| format!("pcap reader: {e}"))?;
        while let Some(pkt) = pcap.next_packet() {
            let pkt = pkt.map_err(|e| format!("pcap packet: {e}"))?;
            let ts = pkt.timestamp;
            let rel = match first_ts {
                None => {
                    first_ts = Some(ts);
                    Duration::ZERO
                }
                Some(f) => ts.saturating_sub(f),
            };
            frames.push(RawL2Frame {
                timestamp_offset: rel,
                bytes: pkt.data.to_vec(),
            });
        }
    } else {
        return Err("unrecognized capture format (not pcap or pcapng)".to_string());
    }

    Ok(frames)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_fuzz_random_bytes_does_not_panic() {
        // Fuzz-style test with arbitrary byte slices
        let mut seed: u64 = 0xdeadbeef12345678;
        for _ in 0..1000 {
            // simple LCG
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            let len = (seed % 256) as usize;
            let mut buf = vec![0u8; len];
            for b in &mut buf {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                *b = (seed >> 32) as u8;
            }

            let _ = ParsedL2Frame::parse(&buf, Duration::ZERO);
            let _ = ArpPacket::parse(&buf);
            let _ = LldpPacket::parse(&buf);
            let _ = CdpPacket::parse(&buf);
            let _ = StpBpdu::parse(&buf);
            let _ = Ipv4Frame::parse(&buf);
            let _ = Dhcpv4Packet::parse(&buf);
            let _ = IgmpPacket::parse(&buf);
            let _ = Ipv6Frame::parse(&buf);
            let _ = Icmpv6RouterAdvertisement::parse(&buf);
        }
    }
}
