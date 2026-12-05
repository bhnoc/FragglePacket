use socket2::{Domain, Protocol, Socket, Type};
use std::mem::MaybeUninit;
use std::net::{IpAddr, SocketAddr};
#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::{Duration, Instant};

pub const ICMP_ECHO_REQUEST: u8 = 8;
pub const ICMP_HEADER_SIZE: usize = 8;
pub const IP_HEADER_SIZE: usize = 20;

pub fn binary_search_mtu_icmp(target: IpAddr, min: usize, max: usize, timeout_ms: u64, retries: usize) -> usize {
    let mut low = min;
    let mut high = max;
    let mut best = min;

    while low <= high {
        let mid = (low + high) / 2;
        let payload = mid.saturating_sub(IP_HEADER_SIZE + ICMP_HEADER_SIZE);

        if probe_icmp(target, payload, timeout_ms, retries) {
            best = mid;
            low = mid + 1;
        } else {
            if mid == 0 {
                break;
            }
            high = mid - 1;
        }
    }

    best
}

pub fn probe_icmp(target: IpAddr, payload_len: usize, timeout_ms: u64, retries: usize) -> bool {
    for _ in 0..=retries {
        if send_icmp_probe(target, payload_len, timeout_ms).unwrap_or(false) {
            return true;
        }
    }
    false
}

/// Opens an ICMP socket. A raw socket needs root; when the OS refuses it, an unprivileged ICMP
/// datagram socket (macOS, and Linux with `net.ipv4.ping_group_range`) is used instead.
/// The bool is true for the datagram variant.
pub fn open_icmp_socket() -> std::io::Result<(Socket, bool)> {
    match Socket::new(Domain::IPV4, Type::from(libc::SOCK_RAW), Some(Protocol::ICMPV4)) {
        Ok(s) => Ok((s, false)),
        Err(e) if matches!(e.raw_os_error(), Some(libc::EPERM) | Some(libc::EACCES)) => {
            Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::ICMPV4)).map(|s| (s, true))
        }
        Err(e) => Err(e),
    }
}

/// Ok(()) when this process can send ICMP echo at all. Callers must treat Err as "could not
/// probe", never as packet loss.
pub fn icmp_probe_available() -> Result<(), String> {
    open_icmp_socket().map(|_| ()).map_err(|e| {
        format!("cannot open an ICMP socket (raw needs root, datagram ICMP unavailable): {e}")
    })
}

/// True when `buf` is an echo reply for this probe. Datagram ICMP sockets may rewrite the
/// identifier (Linux), so they match on the sequence number; raw sockets match id and sequence.
/// macOS hands back the IP header on both socket kinds; Linux datagram sockets do not.
pub fn is_matching_echo_reply(buf: &[u8], id: u16, seq: u16, datagram: bool) -> bool {
    let icmp = if buf.first().map(|b| b >> 4) == Some(4) {
        let ihl = ((buf[0] & 0x0F) * 4) as usize;
        match buf.get(ihl..) {
            Some(r) => r,
            None => return false,
        }
    } else {
        buf
    };
    if icmp.len() < ICMP_HEADER_SIZE || icmp[0] != 0 {
        return false;
    }
    let rid = ((icmp[4] as u16) << 8) | icmp[5] as u16;
    let rseq = ((icmp[6] as u16) << 8) | icmp[7] as u16;
    rseq == seq && (datagram || rid == id)
}

pub fn send_icmp_probe(target: IpAddr, payload_len: usize, timeout_ms: u64) -> std::io::Result<bool> {
    let (socket, datagram) = open_icmp_socket()?;

    // Set DF bit on Linux
    #[cfg(target_os = "linux")]
    {
        let val: libc::c_int = libc::IP_PMTUDISC_DO;
        unsafe {
            let ret = libc::setsockopt(
                socket.as_raw_fd(),
                libc::IPPROTO_IP,
                libc::IP_MTU_DISCOVER,
                &val as *const _ as *const libc::c_void,
                std::mem::size_of_val(&val) as libc::socklen_t,
            );
            if ret < 0 {
                return Err(std::io::Error::last_os_error());
            }
        }
    }

    socket.set_read_timeout(Some(Duration::from_millis(timeout_ms)))?;

    // Build ICMP packet
    let mut packet = vec![0u8; ICMP_HEADER_SIZE + payload_len];
    packet[0] = ICMP_ECHO_REQUEST;
    packet[1] = 0;

    static SEQ: AtomicU16 = AtomicU16::new(0);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let id: u16 = std::process::id() as u16;

    packet[4] = (id >> 8) as u8;
    packet[5] = id as u8;
    packet[6] = (seq >> 8) as u8;
    packet[7] = seq as u8;

    // Fill payload
    for i in 0..payload_len {
        packet[ICMP_HEADER_SIZE + i] = (i % 256) as u8;
    }

    // Checksum
    let checksum = icmp_checksum(&packet);
    packet[2] = (checksum >> 8) as u8;
    packet[3] = checksum as u8;

    let dest = SocketAddr::new(target, 0);

    if socket.send_to(&packet, &dest.into()).is_err() {
        return Ok(false);
    }

    // Wait for reply
    let mut buffer = [MaybeUninit::uninit(); 4096];
    let start = Instant::now();

    loop {
        if start.elapsed().as_millis() as u64 > timeout_ms {
            return Ok(false);
        }

        match socket.recv_from(&mut buffer) {
            Ok((size, _)) => {
                let received = unsafe {
                    std::slice::from_raw_parts(buffer[0].as_ptr() as *const u8, size)
                };
                if is_matching_echo_reply(received, id, seq, datagram) {
                    return Ok(true);
                }
            }
            Err(_) => return Ok(false),
        }
    }
}

pub fn icmp_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for chunk in data.chunks(2) {
        let word = ((chunk[0] as u32) << 8) + chunk.get(1).map(|&b| b as u32).unwrap_or(0);
        sum = sum.wrapping_add(word);
    }
    while (sum >> 16) > 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !sum as u16
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reply(ip_header: bool, id: u16, seq: u16, ty: u8) -> Vec<u8> {
        let mut v = Vec::new();
        if ip_header {
            v.extend_from_slice(&[0x45, 0, 0, 40, 0, 0, 0, 0, 64, 1, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2]);
        }
        v.extend_from_slice(&[ty, 0, 0, 0, (id >> 8) as u8, id as u8, (seq >> 8) as u8, seq as u8]);
        v.extend_from_slice(&[0u8; 8]);
        v
    }

    #[test]
    fn raw_reply_with_ip_header_matches_id_and_seq() {
        assert!(is_matching_echo_reply(&reply(true, 0x1234, 7, 0), 0x1234, 7, false));
        assert!(!is_matching_echo_reply(&reply(true, 0x9999, 7, 0), 0x1234, 7, false));
        assert!(!is_matching_echo_reply(&reply(true, 0x1234, 8, 0), 0x1234, 7, false));
    }

    #[test]
    fn datagram_reply_without_ip_header_matches_on_seq_not_rewritten_id() {
        assert!(is_matching_echo_reply(&reply(false, 0xBEEF, 7, 0), 0x1234, 7, true));
        assert!(!is_matching_echo_reply(&reply(false, 0xBEEF, 8, 0), 0x1234, 7, true));
    }

    #[test]
    fn non_echo_reply_and_short_buffers_never_match() {
        assert!(!is_matching_echo_reply(&reply(true, 1, 1, 8), 1, 1, false));
        assert!(!is_matching_echo_reply(&[0x45, 0, 0], 1, 1, false));
        assert!(!is_matching_echo_reply(&[], 1, 1, true));
    }
}
