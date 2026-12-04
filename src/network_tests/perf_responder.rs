//! Embedded performance test responder for FragglePacket active test suites.
//!
//! Provides simultaneous UDP and TCP reflection/answering for:
//! 1. RFC 2544 UDP zero-loss search & back-to-back burst reflection
//! 2. Microburst UDP train reflection with arrival timestamps
//! 3. DSCP sweep UDP reflection with codepoint read-back
//! 4. Request/Response (RR) transactional latency echo over TCP and UDP
//! 5. RFC 6349 TCP throughput load receiver and sender
//! 6. Responsiveness HTTP large-object and small-object endpoints
//! 7. ndt7 WebSocket (RFC 6455) download stream and upload sink
//!
//! Can run standalone (`perf-responder` subcommand or `--serve` flag) or as an
//! in-process loopback responder for 100% offline self-contained testing.

use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::unix::io::AsRawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::network_tests::crypto_min::sha1;

pub const DEFAULT_PERF_RESPONDER_PORT: u16 = 19860;

#[cfg(unix)]
pub fn enable_recv_tos(fd: std::os::unix::io::RawFd) -> std::io::Result<()> {
    let optval: libc::c_int = 1;
    let ret = unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_IP,
            libc::IP_RECVTOS,
            &optval as *const _ as *const libc::c_void,
            std::mem::size_of_val(&optval) as libc::socklen_t,
        )
    };
    if ret == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(unix)]
fn sockaddr_to_socket_addr(
    storage: &libc::sockaddr_storage,
    _len: libc::socklen_t,
) -> std::io::Result<SocketAddr> {
    match storage.ss_family as libc::c_int {
        libc::AF_INET => {
            let sin = unsafe { *(storage as *const _ as *const libc::sockaddr_in) };
            let ip = std::net::Ipv4Addr::from(sin.sin_addr.s_addr.to_ne_bytes());
            let port = u16::from_be(sin.sin_port);
            Ok(SocketAddr::V4(std::net::SocketAddrV4::new(ip, port)))
        }
        libc::AF_INET6 => {
            let sin6 = unsafe { *(storage as *const _ as *const libc::sockaddr_in6) };
            let ip = std::net::Ipv6Addr::from(sin6.sin6_addr.s6_addr);
            let port = u16::from_be(sin6.sin6_port);
            Ok(SocketAddr::V6(std::net::SocketAddrV6::new(ip, port, sin6.sin6_flowinfo, sin6.sin6_scope_id)))
        }
        _ => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "unsupported socket address family",
        )),
    }
}

#[cfg(unix)]
pub fn recv_udp_with_tos(
    fd: std::os::unix::io::RawFd,
    buf: &mut [u8],
) -> std::io::Result<(usize, SocketAddr, Option<u8>)> {
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr() as *mut libc::c_void,
        iov_len: buf.len(),
    };
    let mut control_buf = [0u8; 512];
    let mut src_storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_name = &mut src_storage as *mut _ as *mut libc::c_void;
    msg.msg_namelen = std::mem::size_of_val(&src_storage) as libc::socklen_t;
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control_buf.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = control_buf.len() as _;

    let n = unsafe { libc::recvmsg(fd, &mut msg, 0) };
    if n < 0 {
        return Err(std::io::Error::last_os_error());
    }

    let src_addr = sockaddr_to_socket_addr(&src_storage, msg.msg_namelen)?;

    let mut observed_dscp = None;
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            let hdr = &*cmsg;
            if hdr.cmsg_level == libc::IPPROTO_IP && (hdr.cmsg_type == libc::IP_RECVTOS || hdr.cmsg_type == libc::IP_TOS) {
                let data_ptr = libc::CMSG_DATA(cmsg);
                if !data_ptr.is_null() {
                    let tos_byte = *(data_ptr as *const u8);
                    observed_dscp = Some(tos_byte >> 2);
                    break;
                }
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }

    Ok((n as usize, src_addr, observed_dscp))
}


const B64_CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn base64_encode(input: &[u8]) -> String {
    let mut out = String::new();
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = if chunk.len() > 1 { chunk[1] } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] } else { 0 };
        out.push(B64_CHARS[(b0 >> 2) as usize] as char);
        out.push(B64_CHARS[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(B64_CHARS[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(B64_CHARS[(b2 & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PerfResponderConfig {
    pub bind_addr: String,
    pub duration_secs: Option<u64>,
    pub max_packets: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PerfResponderReport {
    pub status: String,
    pub verdict: String,
    pub bind_addr: String,
    pub duration_secs: Option<u64>,
    pub udp_packets_reflected: usize,
    pub tcp_connections_served: usize,
    pub elapsed_secs: f64,
    pub refusal_reason: Option<String>,
}

/// Spawns an in-process ephemeral loopback responder on `127.0.0.1:0`.
/// Returns (UDP socket address, TCP socket address, shutdown handle).
pub fn spawn_loopback_responder() -> (SocketAddr, SocketAddr, Arc<AtomicBool>) {
    let udp = UdpSocket::bind("127.0.0.1:0").expect("bind ephemeral UDP responder socket");
    let _ = enable_recv_tos(udp.as_raw_fd());
    let tcp = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral TCP responder socket");
    let udp_addr = udp.local_addr().expect("udp local_addr");
    let tcp_addr = tcp.local_addr().expect("tcp local_addr");

    udp.set_read_timeout(Some(Duration::from_millis(50))).ok();
    tcp.set_nonblocking(true).ok();

    let stop = Arc::new(AtomicBool::new(false));
    let stop_udp = Arc::clone(&stop);
    let stop_tcp = Arc::clone(&stop);

    // UDP worker thread
    let udp_fd = udp.as_raw_fd();
    thread::spawn(move || {
        let mut buf = [0u8; 65535];
        while !stop_udp.load(Ordering::Relaxed) {
            match recv_udp_with_tos(udp_fd, &mut buf) {
                Ok((len, src, observed_dscp)) => {
                    handle_udp_packet(&udp, &buf[..len], src, observed_dscp);
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock || e.kind() == std::io::ErrorKind::TimedOut => {}
                Err(_) => break,
            }
        }
    });

    // TCP worker thread
    thread::spawn(move || {
        while !stop_tcp.load(Ordering::Relaxed) {
            match tcp.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_nodelay(true);
                    let _ = stream.set_read_timeout(Some(Duration::from_millis(2000)));
                    let _ = stream.set_write_timeout(Some(Duration::from_millis(2000)));
                    thread::spawn(move || {
                        handle_tcp_connection(&mut stream);
                    });
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    (udp_addr, tcp_addr, stop)
}

fn current_time_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64
}

fn handle_udp_packet(socket: &UdpSocket, data: &[u8], src: SocketAddr, observed_dscp: Option<u8>) {
    if data.len() < 8 {
        return;
    }
    let rx_ns = current_time_ns();

    // 1. RFC 2544 Trial Packet: b"RFC2544\0" (8 bytes) + seq (4 bytes) + send_ts (8 bytes)
    if data.starts_with(b"RFC2544\0") && data.len() >= 20 {
        let seq = u32::from_be_bytes(data[8..12].try_into().unwrap());
        let send_ts = u64::from_be_bytes(data[12..20].try_into().unwrap());
        let mut resp = Vec::with_capacity(data.len() + 8);
        resp.extend_from_slice(b"RFC2544R");
        resp.extend_from_slice(&seq.to_be_bytes());
        resp.extend_from_slice(&send_ts.to_be_bytes());
        resp.extend_from_slice(&rx_ns.to_be_bytes());
        if data.len() > 20 {
            resp.extend_from_slice(&data[20..]);
        }
        let _ = socket.send_to(&resp, src);
        return;
    }

    // 2. Microburst Train Packet: b"BURST\0\0\0" (8 bytes) + burst_id (4 bytes) + seq (4 bytes) + send_ts (8 bytes)
    if data.starts_with(b"BURST\0\0\0") && data.len() >= 24 {
        let burst_id = u32::from_be_bytes(data[8..12].try_into().unwrap());
        let seq = u32::from_be_bytes(data[12..16].try_into().unwrap());
        let send_ts = u64::from_be_bytes(data[16..24].try_into().unwrap());
        let mut resp = Vec::with_capacity(data.len() + 8);
        resp.extend_from_slice(b"BURSTR\0\0");
        resp.extend_from_slice(&burst_id.to_be_bytes());
        resp.extend_from_slice(&seq.to_be_bytes());
        resp.extend_from_slice(&send_ts.to_be_bytes());
        resp.extend_from_slice(&rx_ns.to_be_bytes());
        if data.len() > 24 {
            resp.extend_from_slice(&data[24..]);
        }
        let _ = socket.send_to(&resp, src);
        return;
    }

    // 3. DSCP Sweep Packet: b"DSCP\0\0\0\0" (8 bytes) + dscp_val (1 byte) + seq (4 bytes) + send_ts (8 bytes)
    if data.starts_with(b"DSCP\0\0\0\0") && data.len() >= 21 {
        let _payload_dscp = data[8]; // NEVER echo payload byte as DSCP!
        let seq = u32::from_be_bytes(data[9..13].try_into().unwrap());
        let send_ts = u64::from_be_bytes(data[13..21].try_into().unwrap());
        let mut resp = Vec::with_capacity(data.len() + 8);
        resp.extend_from_slice(b"DSCPR\0\0\0");
        // Observed DSCP read from IP header (or 0xFF if unsupported/failed to read header)
        let dscp_to_echo = observed_dscp.unwrap_or(0xFF);
        resp.push(dscp_to_echo);
        resp.extend_from_slice(&seq.to_be_bytes());
        resp.extend_from_slice(&send_ts.to_be_bytes());
        resp.extend_from_slice(&rx_ns.to_be_bytes());
        if data.len() > 21 {
            resp.extend_from_slice(&data[21..]);
        }
        let _ = socket.send_to(&resp, src);
        return;
    }

    // 4. Request/Response (RR) UDP: b"RR_UDP\0\0" (8 bytes) + resp_len (4 bytes) + seq (4 bytes) + send_ts (8 bytes)
    if data.starts_with(b"RR_UDP\0\0") && data.len() >= 24 {
        let resp_len = u32::from_be_bytes(data[8..12].try_into().unwrap()) as usize;
        let seq = u32::from_be_bytes(data[12..16].try_into().unwrap());
        let send_ts = u64::from_be_bytes(data[16..24].try_into().unwrap());

        let target_len = resp_len.max(24).min(65507);
        let mut resp = vec![0u8; target_len];
        resp[0..8].copy_from_slice(b"RR_UDPR\0");
        resp[8..12].copy_from_slice(&seq.to_be_bytes());
        resp[12..20].copy_from_slice(&send_ts.to_be_bytes());
        resp[20..28].copy_from_slice(&rx_ns.to_be_bytes());
        let _ = socket.send_to(&resp, src);
        return;
    }

    // Default: echo packet back
    let _ = socket.send_to(data, src);
}

fn handle_tcp_connection(stream: &mut TcpStream) {
    let mut peek_buf = [0u8; 1024];
    let n = match stream.peek(&mut peek_buf) {
        Ok(n) if n > 0 => n,
        _ => return,
    };
    let peek_slice = &peek_buf[..n];

    // Case 1: HTTP / WebSocket / Responsiveness requests
    if peek_slice.starts_with(b"GET ") || peek_slice.starts_with(b"POST ") {
        let mut header_bytes = Vec::new();
        let mut single_byte = [0u8; 1];
        while header_bytes.len() < 8192 {
            if stream.read_exact(&mut single_byte).is_err() {
                break;
            }
            header_bytes.push(single_byte[0]);
            if header_bytes.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        let header_str = String::from_utf8_lossy(&header_bytes);

        // Subcase 1a: ndt7 WebSocket Upgrade
        if header_str.contains("Upgrade: websocket") || header_str.contains("upgrade: websocket") {
            // Find Sec-WebSocket-Key
            let mut sec_key = "";
            for line in header_str.lines() {
                if let Some(rest) = line.strip_prefix("Sec-WebSocket-Key:") {
                    sec_key = rest.trim();
                    break;
                } else if let Some(rest) = line.strip_prefix("sec-websocket-key:") {
                    sec_key = rest.trim();
                    break;
                }
            }

            let mut to_hash = sec_key.to_string();
            to_hash.push_str("258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
            let hash = sha1(to_hash.as_bytes());
            let accept = base64_encode(&hash);

            let handshake = format!(
                "HTTP/1.1 101 Switching Protocols\r\n\
                 Upgrade: websocket\r\n\
                 Connection: Upgrade\r\n\
                 Sec-WebSocket-Accept: {}\r\n\
                 Sec-WebSocket-Protocol: net.measurementlab.ndt.v7\r\n\r\n",
                accept
            );
            if stream.write_all(handshake.as_bytes()).is_err() {
                return;
            }
            let _ = stream.flush();

            // Check if download or upload path
            if header_str.contains("/ndt7/v7/download") || header_str.contains("/download") {
                // Stream binary chunks with interleaved text JSON messages
                let chunk_size = 8192;
                let payload = vec![0x55u8; chunk_size];
                let start = Instant::now();
                let mut bytes_sent: u64 = 0;

                while start.elapsed() < Duration::from_secs(5) {
                    // Send binary frame (opcode 0x02)
                    if send_ws_frame(stream, 0x02, &payload).is_err() {
                        break;
                    }
                    bytes_sent += chunk_size as u64;

                    // Send measurement text frame (opcode 0x01)
                    // Honest measurement only: send only honestly measured AppInfo; omit invented TCPInfo (MinRTT/BytesRetrans)
                    let msg = format!(
                        "{{\"AppInfo\":{{\"NumBytes\":{}}}}}",
                        bytes_sent
                    );
                    if send_ws_frame(stream, 0x01, msg.as_bytes()).is_err() {
                        break;
                    }
                    thread::sleep(Duration::from_millis(50));
                }
                // Send Close frame
                let _ = send_ws_frame(stream, 0x08, &[]);
            } else {
                // Upload path: sink incoming WebSocket frames until close or error
                let mut frame_header = [0u8; 2];
                while stream.read_exact(&mut frame_header).is_ok() {
                    let opcode = frame_header[0] & 0x0F;
                    if opcode == 0x08 {
                        // Close frame
                        let _ = send_ws_frame(stream, 0x08, &[]);
                        break;
                    }
                    let is_masked = (frame_header[1] & 0x80) != 0;
                    let mut payload_len = (frame_header[1] & 0x7F) as usize;
                    if payload_len == 126 {
                        let mut ext = [0u8; 2];
                        if stream.read_exact(&mut ext).is_err() {
                            break;
                        }
                        payload_len = u16::from_be_bytes(ext) as usize;
                    } else if payload_len == 127 {
                        let mut ext = [0u8; 8];
                        if stream.read_exact(&mut ext).is_err() {
                            break;
                        }
                        payload_len = u64::from_be_bytes(ext) as usize;
                    }
                    if is_masked {
                        let mut mask = [0u8; 4];
                        if stream.read_exact(&mut mask).is_err() {
                            break;
                        }
                    }
                    // Drain payload
                    let mut drained = 0;
                    let mut drop_buf = [0u8; 8192];
                    while drained < payload_len {
                        let to_read = (payload_len - drained).min(drop_buf.len());
                        match stream.read(&mut drop_buf[..to_read]) {
                            Ok(0) => break,
                            Ok(n) => drained += n,
                            Err(_) => break,
                        }
                    }
                }
            }
            return;
        }

        // Subcase 1b: Responsiveness endpoints
        if header_str.contains("/api/large") {
            let large_size = 4 * 1024 * 1024; // 4MB
            let resp_header = format!(
                "HTTP/1.1 200 OK\r\n\
                 Content-Type: application/octet-stream\r\n\
                 Content-Length: {}\r\n\
                 Connection: keep-alive\r\n\r\n",
                large_size
            );
            if stream.write_all(resp_header.as_bytes()).is_ok() {
                let chunk = vec![0x42u8; 65536];
                let mut written = 0;
                while written < large_size {
                    let to_write = (large_size - written).min(chunk.len());
                    if stream.write_all(&chunk[..to_write]).is_err() {
                        break;
                    }
                    written += to_write;
                }
            }
            return;
        }

        if header_str.contains("/api/small") {
            let resp = "HTTP/1.1 204 No Content\r\nConnection: keep-alive\r\n\r\n";
            let _ = stream.write_all(resp.as_bytes());
            return;
        }

        // Default HTTP 200
        let resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK";
        let _ = stream.write_all(resp.as_bytes());
        return;
    }

    // Case 2: RFC 6349 TCP Throughput
    if peek_slice.starts_with(b"RFC6349\0") {
        let mut hdr = [0u8; 12];
        if stream.read_exact(&mut hdr).is_err() {
            return;
        }
        let mode = hdr[8]; // 0 = client upload (sink), 1 = client download (source)
        let duration_secs = u16::from_be_bytes([hdr[9], hdr[10]]) as u64;

        if mode == 0 {
            // Sink: read and drain stream
            let mut drain = [0u8; 65536];
            while let Ok(n) = stream.read(&mut drain) {
                if n == 0 {
                    break;
                }
            }
        } else {
            // Source: send data for duration
            let start = Instant::now();
            let chunk = vec![0xAAu8; 65536];
            let dur = Duration::from_secs(duration_secs.max(1).min(30));
            while start.elapsed() < dur {
                if stream.write_all(&chunk).is_err() {
                    break;
                }
            }
        }
        return;
    }

    // Case 3: Request/Response (RR) TCP
    if peek_slice.starts_with(b"RR_TCP\0\0") {
        let mut magic = [0u8; 8];
        if stream.read_exact(&mut magic).is_err() {
            return;
        }

        loop {
            // Request header: resp_len (4 bytes) + req_len (4 bytes) + seq (4 bytes) + send_ts (8 bytes) = 20 bytes
            let mut req_hdr = [0u8; 20];
            if stream.read_exact(&mut req_hdr).is_err() {
                break;
            }
            let resp_len = u32::from_be_bytes(req_hdr[0..4].try_into().unwrap()) as usize;
            let req_len = u32::from_be_bytes(req_hdr[4..8].try_into().unwrap()) as usize;
            let seq = u32::from_be_bytes(req_hdr[8..12].try_into().unwrap());
            let send_ts = u64::from_be_bytes(req_hdr[12..20].try_into().unwrap());

            // Read remaining req payload if req_len > 20
            if req_len > 20 {
                let mut rem = vec![0u8; req_len - 20];
                if stream.read_exact(&mut rem).is_err() {
                    break;
                }
            }

            let rx_ns = current_time_ns();
            let target_resp = resp_len.max(32).min(1048576);
            let mut resp = vec![0u8; target_resp];
            resp[0..8].copy_from_slice(b"RR_TCPR\0");
            resp[8..12].copy_from_slice(&(target_resp as u32).to_be_bytes());
            resp[12..16].copy_from_slice(&seq.to_be_bytes());
            resp[16..24].copy_from_slice(&send_ts.to_be_bytes());
            resp[24..32].copy_from_slice(&rx_ns.to_be_bytes());

            if stream.write_all(&resp).is_err() {
                break;
            }
            let _ = stream.flush();
        }
        return;
    }

    // Default TCP echo: echo bytes back until EOF
    let mut echo_buf = [0u8; 4096];
    while let Ok(n) = stream.read(&mut echo_buf) {
        if n == 0 {
            break;
        }
        if stream.write_all(&echo_buf[..n]).is_err() {
            break;
        }
    }
}

fn send_ws_frame(stream: &mut TcpStream, opcode: u8, payload: &[u8]) -> std::io::Result<()> {
    let mut header = Vec::with_capacity(10);
    header.push(0x80 | (opcode & 0x0F)); // FIN + opcode

    let len = payload.len();
    if len <= 125 {
        header.push(len as u8); // unmasked server frame
    } else if len <= 65535 {
        header.push(126);
        header.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        header.push(127);
        header.extend_from_slice(&(len as u64).to_be_bytes());
    }

    stream.write_all(&header)?;
    stream.write_all(payload)?;
    stream.flush()?;
    Ok(())
}

/// Standalone perf-responder runner.
pub fn run_perf_responder(config: &PerfResponderConfig) -> PerfResponderReport {
    if config.duration_secs.is_none() && config.max_packets.is_none() {
        return PerfResponderReport {
            status: "refused".to_string(),
            verdict: "NoEvidence".to_string(),
            bind_addr: config.bind_addr.clone(),
            duration_secs: None,
            udp_packets_reflected: 0,
            tcp_connections_served: 0,
            elapsed_secs: 0.0,
            refusal_reason: Some("bounding required: must specify --duration-secs or --max-packets".to_string()),
        };
    }

    let udp_socket = match UdpSocket::bind(&config.bind_addr) {
        Ok(s) => s,
        Err(e) => {
            return PerfResponderReport {
                status: "refused".to_string(),
                verdict: "NoEvidence".to_string(),
                bind_addr: config.bind_addr.clone(),
                duration_secs: config.duration_secs,
                udp_packets_reflected: 0,
                tcp_connections_served: 0,
                elapsed_secs: 0.0,
                refusal_reason: Some(format!("failed to bind UDP socket on {}: {}", config.bind_addr, e)),
            };
        }
    };

    let tcp_listener = match TcpListener::bind(&config.bind_addr) {
        Ok(l) => l,
        Err(e) => {
            return PerfResponderReport {
                status: "refused".to_string(),
                verdict: "NoEvidence".to_string(),
                bind_addr: config.bind_addr.clone(),
                duration_secs: config.duration_secs,
                udp_packets_reflected: 0,
                tcp_connections_served: 0,
                elapsed_secs: 0.0,
                refusal_reason: Some(format!("failed to bind TCP listener on {}: {}", config.bind_addr, e)),
            };
        }
    };

    let _ = enable_recv_tos(udp_socket.as_raw_fd());
    let _ = udp_socket.set_read_timeout(Some(Duration::from_millis(50)));
    let _ = tcp_listener.set_nonblocking(true);

    let start = Instant::now();
    let max_dur = config.duration_secs.map(Duration::from_secs).unwrap_or(Duration::from_secs(3600));
    let mut udp_count = 0;
    let mut buf = [0u8; 65535];
    let udp_fd = udp_socket.as_raw_fd();

    // TCP is served from its own thread. A single loop that blocks on the UDP read timeout
    // delays every TCP echo by up to that timeout, which inflates any RTT measured against it.
    let tcp_stop = Arc::new(AtomicBool::new(false));
    let tcp_stop_thread = Arc::clone(&tcp_stop);
    let tcp_handle = thread::spawn(move || {
        let mut tcp_count = 0usize;
        while !tcp_stop_thread.load(Ordering::Relaxed) {
            match tcp_listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_nodelay(true);
                    let _ = stream.set_read_timeout(Some(Duration::from_millis(1000)));
                    let _ = stream.set_write_timeout(Some(Duration::from_millis(1000)));
                    thread::spawn(move || {
                        handle_tcp_connection(&mut stream);
                    });
                    tcp_count += 1;
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_micros(200));
                }
                Err(_) => break,
            }
        }
        tcp_count
    });

    while start.elapsed() < max_dur {
        if let Some(max_p) = config.max_packets {
            if udp_count >= max_p {
                break;
            }
        }

        match recv_udp_with_tos(udp_fd, &mut buf) {
            Ok((len, src, observed_dscp)) => {
                handle_udp_packet(&udp_socket, &buf[..len], src, observed_dscp);
                udp_count += 1;
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock || e.kind() == std::io::ErrorKind::TimedOut => {}
            Err(_) => break,
        }
    }

    tcp_stop.store(true, Ordering::Relaxed);
    let tcp_count = tcp_handle.join().unwrap_or(0);

    PerfResponderReport {
        status: "ok".to_string(),
        verdict: "Pass".to_string(),
        bind_addr: config.bind_addr.clone(),
        duration_secs: config.duration_secs,
        udp_packets_reflected: udp_count,
        tcp_connections_served: tcp_count,
        elapsed_secs: start.elapsed().as_secs_f64(),
        refusal_reason: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_encode_known_vectors() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"foob"), "Zm9vYg==");
        assert_eq!(base64_encode(b"fooba"), "Zm9vYmE=");
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn loopback_responder_udp_rfc2544_echo() {
        let (udp_addr, _, stop) = spawn_loopback_responder();
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        client.set_read_timeout(Some(Duration::from_millis(1000))).unwrap();

        let mut pkt = Vec::new();
        pkt.extend_from_slice(b"RFC2544\0");
        pkt.extend_from_slice(&1u32.to_be_bytes());
        pkt.extend_from_slice(&1000u64.to_be_bytes());
        pkt.extend_from_slice(&[0x42; 32]);

        client.send_to(&pkt, udp_addr).unwrap();

        let mut resp = [0u8; 1024];
        let (len, _) = client.recv_from(&mut resp).unwrap();
        assert!(resp[..len].starts_with(b"RFC2544R"));

        stop.store(true, Ordering::Relaxed);
    }

    #[test]
    fn loopback_responder_tcp_http_small() {
        let (_, tcp_addr, stop) = spawn_loopback_responder();
        let mut stream = TcpStream::connect(tcp_addr).unwrap();
        stream.set_read_timeout(Some(Duration::from_millis(1000))).unwrap();

        let req = "GET /api/small HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
        stream.write_all(req.as_bytes()).unwrap();

        let mut resp = [0u8; 128];
        let n = stream.read(&mut resp).unwrap();
        let s = String::from_utf8_lossy(&resp[..n]);
        assert!(s.contains("204 No Content"));

        stop.store(true, Ordering::Relaxed);
    }
}
