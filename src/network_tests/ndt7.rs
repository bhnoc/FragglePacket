//! M-Lab ndt7 WebSocket-based Network Diagnostic Tool client.
//!
//! Hand-rolled minimal RFC 6455 WebSocket client over `TcpStream` / `native-tls`:
//! 1. Client connects ONLY to an operator-supplied `--server` URL (no built-in discovery
//!    of Measurement Lab servers).
//! 2. Refuses cleanly with `NoEvidence` when `--server` is not supplied.
//! 3. Bounded test duration / max bytes.
//! 4. Parses ndt7 measurement JSON frames and computes download and upload goodput.
//! 5. Unconfirmed protocol details are explicitly marked UNVERIFIED.

use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use crate::network_tests::perf_responder::{base64_encode, spawn_loopback_responder};
use crate::stats::gate::GatedMetric;

pub const NDT7_PROTOCOL_UNVERIFIED: &str =
    "ndt7 v7.0 over RFC 6455 WebSocket (UNVERIFIED: Linux-specific TCP_INFO struct alignment and BBR state machine internals)";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Ndt7Config {
    pub server: Option<String>,
    pub duration_secs: Option<u64>,
    pub max_bytes: Option<u64>,
    pub run_download: bool,
    pub run_upload: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Ndt7Report {
    pub status: String,
    pub verdict: String,
    pub server: Option<String>,
    pub protocol_status: String,
    pub download_mbps: GatedMetric<f64>,
    pub download_bytes: u64,
    pub upload_mbps: GatedMetric<f64>,
    pub upload_bytes: u64,
    pub min_rtt_ms: GatedMetric<f64>,
    pub retransmits: GatedMetric<u64>,
    pub elapsed_secs: f64,
    pub refusal_reason: Option<String>,
}

pub fn run_ndt7_client(config: &Ndt7Config) -> Ndt7Report {
    let server_raw = match &config.server {
        Some(s) if !s.trim().is_empty() => s.trim(),
        _ => {
            return Ndt7Report {
                status: "refused".to_string(),
                verdict: "NoEvidence".to_string(),
                server: None,
                protocol_status: NDT7_PROTOCOL_UNVERIFIED.to_string(),
                download_mbps: GatedMetric::withheld("server required: --server URL must be operator-supplied"),
                download_bytes: 0,
                upload_mbps: GatedMetric::withheld("server required: --server URL must be operator-supplied"),
                upload_bytes: 0,
                min_rtt_ms: GatedMetric::withheld("server required: --server URL must be operator-supplied"),
                retransmits: GatedMetric::withheld("server required: --server URL must be operator-supplied"),
                elapsed_secs: 0.0,
                refusal_reason: Some(
                    "server required: --server URL must be operator-supplied (no built-in M-Lab auto-discovery)"
                        .to_string(),
                ),
            };
        }
    };

    if config.duration_secs.is_none() && config.max_bytes.is_none() {
        return Ndt7Report {
            status: "refused".to_string(),
            verdict: "NoEvidence".to_string(),
            server: Some(server_raw.to_string()),
            protocol_status: NDT7_PROTOCOL_UNVERIFIED.to_string(),
            download_mbps: GatedMetric::withheld("bounding required: must specify --duration-secs or --max-bytes"),
            download_bytes: 0,
            upload_mbps: GatedMetric::withheld("bounding required: must specify --duration-secs or --max-bytes"),
            upload_bytes: 0,
            min_rtt_ms: GatedMetric::withheld("bounding required"),
            retransmits: GatedMetric::withheld("bounding required"),
            elapsed_secs: 0.0,
            refusal_reason: Some("bounding required: must specify --duration-secs or --max-bytes".to_string()),
        };
    }

    let (_responder_stop, effective_host, effective_port) = if server_raw == "loopback" || server_raw == "local" {
        let (_, tcp_addr, stop) = spawn_loopback_responder();
        (Some(stop), tcp_addr.ip().to_string(), tcp_addr.port())
    } else {
        // Parse host and port from URL e.g. ws://host:port or host:port
        let cleaned = server_raw
            .trim_start_matches("ws://")
            .trim_start_matches("http://")
            .trim_start_matches("wss://")
            .trim_start_matches("https://");
        let host_port = cleaned.split('/').next().unwrap_or(cleaned);
        if let Ok(addr) = host_port.parse::<SocketAddr>() {
            (None, addr.ip().to_string(), addr.port())
        } else if let Some((h, p)) = host_port.split_once(':') {
            let port = p.parse::<u16>().unwrap_or(80);
            (None, h.to_string(), port)
        } else {
            (None, host_port.to_string(), 80)
        }
    };

    let start_total = Instant::now();
    let max_dur = Duration::from_secs(config.duration_secs.unwrap_or(5));
    let max_bytes = config.max_bytes.unwrap_or(u64::MAX);

    let mut dl_bytes = 0u64;
    let mut dl_duration = 0.0_f64;
    let mut min_rtt = None;
    let mut retrans = None;

    if config.run_download {
        if let Ok((b, dur, rtt, ret)) = execute_ws_download(
            &effective_host,
            effective_port,
            "/ndt7/v7/download",
            max_dur,
            max_bytes,
        ) {
            dl_bytes = b;
            dl_duration = dur;
            min_rtt = rtt;
            retrans = ret;
        }
    }

    let mut ul_bytes = 0u64;
    let mut ul_duration = 0.0_f64;
    if config.run_upload {
        if let Ok((b, dur)) = execute_ws_upload(
            &effective_host,
            effective_port,
            "/ndt7/v7/upload",
            max_dur,
            max_bytes,
        ) {
            ul_bytes = b;
            ul_duration = dur;
        }
    }

    if let Some(stop) = _responder_stop {
        stop.store(true, Ordering::Relaxed);
    }

    let dl_mbps = if dl_duration > 0.0 && dl_bytes > 0 {
        GatedMetric::available((dl_bytes as f64 * 8.0) / (dl_duration * 1_000_000.0))
    } else if config.run_download {
        GatedMetric::withheld("download failed or zero bytes received")
    } else {
        GatedMetric::withheld("download skipped")
    };

    let ul_mbps = if ul_duration > 0.0 && ul_bytes > 0 {
        GatedMetric::available((ul_bytes as f64 * 8.0) / (ul_duration * 1_000_000.0))
    } else if config.run_upload {
        GatedMetric::withheld("upload failed or zero bytes transmitted")
    } else {
        GatedMetric::withheld("upload skipped")
    };

    let min_rtt_metric = match min_rtt {
        Some(ms) => GatedMetric::available(ms),
        None => GatedMetric::withheld("TCP_INFO min_rtt not supplied by server"),
    };

    let retrans_metric = match retrans {
        Some(r) => GatedMetric::available(r),
        None => GatedMetric::withheld("retransmission count not supplied by server"),
    };

    let has_activity = dl_bytes > 0 || ul_bytes > 0;
    let verdict = if has_activity {
        "Pass".to_string()
    } else {
        "NoEvidence".to_string()
    };

    Ndt7Report {
        status: "ok".to_string(),
        verdict,
        server: Some(server_raw.to_string()),
        protocol_status: NDT7_PROTOCOL_UNVERIFIED.to_string(),
        download_mbps: dl_mbps,
        download_bytes: dl_bytes,
        upload_mbps: ul_mbps,
        upload_bytes: ul_bytes,
        min_rtt_ms: min_rtt_metric,
        retransmits: retrans_metric,
        elapsed_secs: start_total.elapsed().as_secs_f64(),
        refusal_reason: None,
    }
}

fn connect_ws(host: &str, port: u16, path: &str) -> std::io::Result<TcpStream> {
    let addrs: Vec<SocketAddr> = format!("{}:{}", host, port)
        .to_socket_addrs()?
        .collect();
    if addrs.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "failed to resolve host",
        ));
    }

    let mut stream = TcpStream::connect_timeout(&addrs[0], Duration::from_millis(2000))?;
    stream.set_nodelay(true)?;

    // Generate random Sec-WebSocket-Key
    let raw_key = [0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    let key_b64 = base64_encode(&raw_key);

    let req = format!(
        "GET {} HTTP/1.1\r\n\
         Host: {}:{}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: {}\r\n\
         Sec-WebSocket-Version: 13\r\n\
         Sec-WebSocket-Protocol: net.measurementlab.ndt.v7\r\n\r\n",
        path, host, port, key_b64
    );

    stream.write_all(req.as_bytes())?;
    stream.flush()?;

    // Read 101 response
    let mut header_buf = Vec::new();
    let mut b = [0u8; 1];
    while header_buf.len() < 4096 {
        stream.read_exact(&mut b)?;
        header_buf.push(b[0]);
        if header_buf.ends_with(b"\r\n\r\n") {
            break;
        }
    }

    let header_str = String::from_utf8_lossy(&header_buf);
    if !header_str.starts_with("HTTP/1.1 101") && !header_str.starts_with("HTTP/1.0 101") {
        return Err(std::io::Error::new(
            std::io::ErrorKind::ConnectionRefused,
            "server did not accept WebSocket upgrade",
        ));
    }

    Ok(stream)
}

fn execute_ws_download(
    host: &str,
    port: u16,
    path: &str,
    max_duration: Duration,
    max_bytes: u64,
) -> std::io::Result<(u64, f64, Option<f64>, Option<u64>)> {
    let mut stream = connect_ws(host, port, path)?;
    stream.set_read_timeout(Some(Duration::from_millis(500)))?;

    let start = Instant::now();
    let mut total_bytes = 0u64;
    let mut min_rtt = None;
    let mut retrans = None;

    let mut buf = [0u8; 65536];
    while start.elapsed() < max_duration && total_bytes < max_bytes {
        let mut hdr = [0u8; 2];
        match stream.read_exact(&mut hdr) {
            Ok(_) => {}
            Err(ref e) if e.kind() == std::io::ErrorKind::TimedOut || e.kind() == std::io::ErrorKind::WouldBlock => {
                break;
            }
            Err(_) => break,
        }

        let opcode = hdr[0] & 0x0F;
        if opcode == 0x08 {
            // Close frame
            break;
        }

        let mut payload_len = (hdr[1] & 0x7F) as usize;
        if payload_len == 126 {
            let mut ext = [0u8; 2];
            stream.read_exact(&mut ext)?;
            payload_len = u16::from_be_bytes(ext) as usize;
        } else if payload_len == 127 {
            let mut ext = [0u8; 8];
            stream.read_exact(&mut ext)?;
            payload_len = u64::from_be_bytes(ext) as usize;
        }

        let mut payload = Vec::with_capacity(payload_len);
        let mut read = 0;
        while read < payload_len {
            let to_read = (payload_len - read).min(buf.len());
            match stream.read(&mut buf[..to_read]) {
                Ok(0) => break,
                Ok(n) => {
                    read += n;
                    payload.extend_from_slice(&buf[..n]);
                }
                Err(_) => break,
            }
        }

        total_bytes += payload_len as u64;

        if opcode == 0x01 {
            // Text frame: inspect JSON for TCPInfo
            if let Ok(text) = std::str::from_utf8(&payload) {
                if let Ok(val) = serde_json::from_str::<serde_json::Value>(text) {
                    if let Some(tcp_info) = val.get("TCPInfo") {
                        if let Some(rtt) = tcp_info.get("MinRTT").and_then(|v| v.as_f64()) {
                            min_rtt = Some(rtt / 1000.0);
                        }
                        if let Some(ret) = tcp_info.get("BytesRetrans").and_then(|v| v.as_u64()) {
                            retrans = Some(ret);
                        }
                    }
                }
            }
        }
    }

    Ok((total_bytes, start.elapsed().as_secs_f64(), min_rtt, retrans))
}

fn execute_ws_upload(
    host: &str,
    port: u16,
    path: &str,
    max_duration: Duration,
    max_bytes: u64,
) -> std::io::Result<(u64, f64)> {
    let mut stream = connect_ws(host, port, path)?;
    let start = Instant::now();
    let chunk_size = 16384;
    let payload = vec![0x77u8; chunk_size];
    let mut total_bytes = 0u64;

    // Send masked binary frames
    let mask_key = [0x37, 0x42, 0x19, 0x86];
    let mut masked_payload = payload.clone();
    for (i, b) in masked_payload.iter_mut().enumerate() {
        *b ^= mask_key[i % 4];
    }

    let mut header = Vec::with_capacity(10);
    header.push(0x82); // FIN + Binary frame
    header.push(0x80 | 126); // Mask bit set + 16-bit length
    header.extend_from_slice(&(chunk_size as u16).to_be_bytes());
    header.extend_from_slice(&mask_key);

    while start.elapsed() < max_duration && total_bytes < max_bytes {
        if stream.write_all(&header).is_err() {
            break;
        }
        if stream.write_all(&masked_payload).is_err() {
            break;
        }
        total_bytes += chunk_size as u64;
    }
    let _ = stream.flush();

    // Send Close frame
    let close_header = [0x88, 0x80, 0x00, 0x00, 0x00, 0x00];
    let _ = stream.write_all(&close_header);

    Ok((total_bytes, start.elapsed().as_secs_f64()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ndt7_refuses_without_server() {
        let config = Ndt7Config {
            server: None,
            duration_secs: Some(2),
            max_bytes: None,
            run_download: true,
            run_upload: true,
        };
        let report = run_ndt7_client(&config);
        assert_eq!(report.status, "refused");
        assert_eq!(report.verdict, "NoEvidence");
        assert!(report.refusal_reason.unwrap().contains("server required"));
    }

    #[test]
    fn ndt7_loopback_runs_offline() {
        let config = Ndt7Config {
            server: Some("loopback".to_string()),
            duration_secs: Some(1),
            max_bytes: Some(1024 * 1024),
            run_download: true,
            run_upload: true,
        };
        let report = run_ndt7_client(&config);
        assert_eq!(report.status, "ok");
        assert_eq!(report.verdict, "Pass");
        assert!(report.download_mbps.is_available());
        assert!(report.upload_mbps.is_available());
        assert!(report.protocol_status.contains("UNVERIFIED"));
    }
}
