//! NTS-KE on TCP 4460, then an NTP extension check.
//!
//! The check reads replies. It does not change the system clock.
//! If TCP 4460 does not complete NTS-KE, the verdict is Unavailable, not Pass.
//! Cookie bytes stay off the report. Only a length is recorded.

use serde::{Deserialize, Serialize};
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs, UdpSocket};
use std::sync::Arc;
use std::time::Duration;

use super::probe_bounds::{self, Verdict};
use super::stamp::system_time_to_ntp;
use crate::probe::quic::SkipServerVerification;

pub const NTS_KE_PORT: u16 = 4460;
const REC_EOM: u16 = 0;
const REC_NEXT_PROTO: u16 = 1;
const REC_AEAD: u16 = 4;
const REC_COOKIE: u16 = 5;
const REC_SERVER: u16 = 6;
const REC_PORT: u16 = 7;
const NTP_UNIQUE_ID: u16 = 0x0104;
const NTP_COOKIE: u16 = 0x0204;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum)]
pub enum NtsScenario {
    Ok,
    KeDown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NtsRecord {
    pub record_type: u16,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NtsParseError {
    Truncated,
    Garbage,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NtsReport {
    pub command: String,
    pub verdict: Verdict,
    pub findings: Vec<String>,
    pub reason: String,
    pub ke_ok: bool,
    pub ke_port: u16,
    pub ntp_extension_seen: bool,
    pub ntp_outcome: String,
    pub cookie_present: bool,
    pub cookie_len: Option<usize>,
    pub clock_modified: bool,
    pub supplied_target: Option<String>,
    pub probed: String,
    pub requested_timeout_ms: u64,
    pub applied_timeout_ms: u64,
    pub requested_max_attempts: u32,
    pub applied_max_attempts: u32,
    pub attempts_used: u32,
}

#[derive(Debug, Clone)]
pub struct NtsOpts {
    pub target: Option<String>,
    pub ke_port: u16,
    pub timeout_ms: u64,
    pub max_attempts: u32,
    pub mock: bool,
    pub mock_scenario: Option<NtsScenario>,
}

pub fn parse_nts_records(buf: &[u8]) -> Result<Vec<NtsRecord>, NtsParseError> {
    if buf.is_empty() {
        return Err(NtsParseError::Truncated);
    }
    let mut i = 0;
    let mut out = Vec::new();
    while i < buf.len() {
        if buf.len() - i < 4 {
            return Err(NtsParseError::Truncated);
        }
        let record_type = u16::from_be_bytes([buf[i], buf[i + 1]]);
        let len = u16::from_be_bytes([buf[i + 2], buf[i + 3]]) as usize;
        i += 4;
        if len > 4096 {
            return Err(NtsParseError::Garbage);
        }
        if buf.len() - i < len {
            return Err(NtsParseError::Truncated);
        }
        let body = buf[i..i + len].to_vec();
        i += len;
        let end = record_type == REC_EOM;
        out.push(NtsRecord { record_type, body });
        if end {
            break;
        }
        if out.len() > 32 {
            return Err(NtsParseError::Garbage);
        }
    }
    Ok(out)
}

pub fn encode_records(records: &[NtsRecord]) -> Vec<u8> {
    let mut out = Vec::new();
    for r in records {
        out.extend_from_slice(&r.record_type.to_be_bytes());
        out.extend_from_slice(&(r.body.len() as u16).to_be_bytes());
        out.extend_from_slice(&r.body);
    }
    out
}

pub fn client_ke_records() -> Vec<NtsRecord> {
    vec![
        NtsRecord { record_type: REC_NEXT_PROTO, body: vec![0, 0] },
        NtsRecord { record_type: REC_AEAD, body: vec![0, 15] },
        NtsRecord { record_type: REC_EOM, body: Vec::new() },
    ]
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NtpView {
    pub mode: u8,
    pub extension_types: Vec<u16>,
}

pub fn build_ntp_probe(cookie: Option<&[u8]>) -> Vec<u8> {
    let mut pkt = vec![0u8; 48];
    pkt[0] = 0x23; // VN=4, mode=3 client
    let tx = system_time_to_ntp(std::time::SystemTime::now());
    pkt[40..48].copy_from_slice(&tx.to_be_bytes());
    // Unique Identifier extension. Length includes the 4-byte header.
    pkt.extend_from_slice(&NTP_UNIQUE_ID.to_be_bytes());
    pkt.extend_from_slice(&20u16.to_be_bytes());
    pkt.extend_from_slice(&[0x5a; 16]);
    if let Some(cookie) = cookie {
        let take = cookie.len().min(64);
        let mut body = cookie[..take].to_vec();
        while (4 + body.len()) % 4 != 0 {
            body.push(0);
        }
        let len = (4 + body.len()) as u16;
        pkt.extend_from_slice(&NTP_COOKIE.to_be_bytes());
        pkt.extend_from_slice(&len.to_be_bytes());
        pkt.extend_from_slice(&body);
    }
    pkt
}

pub fn parse_ntp(buf: &[u8]) -> Result<NtpView, NtsParseError> {
    if buf.len() < 48 {
        return Err(NtsParseError::Truncated);
    }
    let mode = buf[0] & 0x07;
    let mut i = 48;
    let mut extension_types = Vec::new();
    while i < buf.len() {
        if buf.len() - i < 4 {
            return Err(NtsParseError::Truncated);
        }
        let typ = u16::from_be_bytes([buf[i], buf[i + 1]]);
        let len = u16::from_be_bytes([buf[i + 2], buf[i + 3]]) as usize;
        if len < 4 || len % 4 != 0 || len > 1024 {
            return Err(NtsParseError::Garbage);
        }
        if buf.len() - i < len {
            return Err(NtsParseError::Truncated);
        }
        extension_types.push(typ);
        i += len;
        if extension_types.len() > 16 {
            return Err(NtsParseError::Garbage);
        }
    }
    Ok(NtpView { mode, extension_types })
}

fn ensure_crypto() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

fn cert_material() -> Result<(Arc<rustls::ServerConfig>, Vec<u8>), String> {
    ensure_crypto();
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).map_err(|e| e.to_string())?;
    let cert = rustls::pki_types::CertificateDer::from(certified.cert.der().to_vec());
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
        certified.key_pair.serialize_der(),
    ));
    let config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .map_err(|e| e.to_string())?;
    Ok((Arc::new(config), certified.cert.der().to_vec()))
}

fn server_records(ntp_port: u16) -> Vec<NtsRecord> {
    let port = ntp_port.to_be_bytes().to_vec();
    vec![
        NtsRecord { record_type: REC_NEXT_PROTO, body: vec![0, 0] },
        NtsRecord { record_type: REC_AEAD, body: vec![0, 15] },
        NtsRecord { record_type: REC_COOKIE, body: vec![0x42; 8] },
        NtsRecord { record_type: REC_SERVER, body: b"127.0.0.1".to_vec() },
        NtsRecord { record_type: REC_PORT, body: port },
        NtsRecord { record_type: REC_EOM, body: Vec::new() },
    ]
}

struct MockPorts {
    ke: SocketAddr,
    ntp: SocketAddr,
}

fn start_mock(scenario: NtsScenario) -> Result<MockPorts, String> {
    let ntp = UdpSocket::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let ntp_addr = ntp.local_addr().map_err(|e| e.to_string())?;
    std::thread::spawn(move || {
        let _ = ntp.set_read_timeout(Some(Duration::from_secs(3)));
        let mut buf = [0u8; 1024];
        if let Ok((n, from)) = ntp.recv_from(&mut buf) {
            if n >= 48 {
                let mut resp = buf[..n].to_vec();
                resp[0] = 0x24;
                resp[1] = 1;
                let tx = buf[40..48].to_vec();
                resp[24..32].copy_from_slice(&tx);
                let _ = ntp.send_to(&resp, from);
            }
        }
    });
    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let ke_addr = listener.local_addr().map_err(|e| e.to_string())?;
    if scenario == NtsScenario::KeDown {
        drop(listener);
        return Ok(MockPorts { ke: ke_addr, ntp: ntp_addr });
    }
    let (config, _der) = cert_material()?;
    let records = server_records(ntp_addr.port());
    std::thread::spawn(move || {
        if let Ok((mut sock, _)) = listener.accept() {
            let _ = sock.set_read_timeout(Some(Duration::from_secs(2)));
            let _ = sock.set_write_timeout(Some(Duration::from_secs(2)));
            let Ok(mut conn) = rustls::ServerConnection::new(config) else { return };
            let mut tls = rustls::Stream::new(&mut conn, &mut sock);
            let mut buf = [0u8; 1024];
            let Ok(n) = std::io::Read::read(&mut tls, &mut buf) else { return };
            if parse_nts_records(&buf[..n]).is_err() {
                return;
            }
            let bytes = encode_records(&records);
            let _ = std::io::Write::write_all(&mut tls, &bytes);
        }
    });
    Ok(MockPorts { ke: ke_addr, ntp: ntp_addr })
}

fn ke_once(addr: SocketAddr, timeout: Duration) -> Result<Vec<NtsRecord>, String> {
    ensure_crypto();
    let mut tcp = TcpStream::connect_timeout(&addr, timeout).map_err(|e| format!("ke connect failed: {e}"))?;
    let _ = tcp.set_read_timeout(Some(timeout));
    let _ = tcp.set_write_timeout(Some(timeout));
    let config = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(SkipServerVerification))
        .with_no_client_auth();
    let name: rustls::pki_types::ServerName<'static> = "localhost"
        .try_into()
        .map_err(|_| "bad SNI".to_string())?;
    let mut conn = rustls::ClientConnection::new(Arc::new(config), name).map_err(|e| e.to_string())?;
    let mut tls = rustls::Stream::new(&mut conn, &mut tcp);
    let bytes = encode_records(&client_ke_records());
    std::io::Write::write_all(&mut tls, &bytes).map_err(|e| format!("ke send failed: {e}"))?;
    let mut buf = [0u8; 2048];
    let n = std::io::Read::read(&mut tls, &mut buf).map_err(|e| format!("ke read failed: {e}"))?;
    if n == 0 {
        return Err("ke reply was empty".to_string());
    }
    parse_nts_records(&buf[..n]).map_err(|_| "ke reply did not parse".to_string())
}

fn ntp_once(addr: SocketAddr, cookie: Option<&[u8]>, timeout: Duration) -> Result<NtpView, String> {
    let sock = UdpSocket::bind("0.0.0.0:0").map_err(|e| format!("ntp bind failed: {e}"))?;
    sock.connect(addr).map_err(|e| format!("ntp connect failed: {e}"))?;
    let pkt = build_ntp_probe(cookie);
    sock.send(&pkt).map_err(|e| format!("ntp send failed: {e}"))?;
    sock.set_read_timeout(Some(timeout)).map_err(|e| e.to_string())?;
    let mut buf = [0u8; 1024];
    let n = match sock.recv(&mut buf) {
        Ok(n) => n,
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock || e.kind() == std::io::ErrorKind::TimedOut => {
            return Err("ntp silence".to_string());
        }
        Err(e) => return Err(format!("ntp read failed: {e}")),
    };
    parse_ntp(&buf[..n]).map_err(|_| "ntp reply did not parse".to_string())
}

fn refusal(reason: &str, opts: &NtsOpts) -> NtsReport {
    NtsReport {
        command: "nts-check".to_string(),
        verdict: Verdict::Refusal,
        findings: Vec::new(),
        reason: reason.to_string(),
        ke_ok: false,
        ke_port: opts.ke_port,
        ntp_extension_seen: false,
        ntp_outcome: "Refusal".to_string(),
        cookie_present: false,
        cookie_len: None,
        clock_modified: false,
        supplied_target: opts.target.clone(),
        probed: "none".to_string(),
        requested_timeout_ms: opts.timeout_ms,
        applied_timeout_ms: 0,
        requested_max_attempts: opts.max_attempts,
        applied_max_attempts: 0,
        attempts_used: 0,
    }
}

pub fn audit(opts: &NtsOpts) -> NtsReport {
    let bounds = match probe_bounds::apply_bounds(opts.timeout_ms, opts.max_attempts) {
        Ok(b) => b,
        Err(e) => return refusal(&e, opts),
    };
    if opts.mock_scenario.is_some() && !opts.mock {
        return refusal("mock-scenario requires --mock", opts);
    }
    if !opts.mock && opts.target.is_none() {
        return refusal("missing --target. Nothing was probed", opts);
    }
    let scenario = opts.mock_scenario.unwrap_or(NtsScenario::Ok);
    let timeout = Duration::from_millis(bounds.applied_timeout_ms);
    let (ke_addr, ntp_hint, probed, ke_port) = if opts.mock {
        match start_mock(scenario) {
            Ok(p) => (p.ke, Some(p.ntp), format!("ke {} ntp {}", p.ke, p.ntp), p.ke.port()),
            Err(e) => return refusal(&e, opts),
        }
    } else {
        let host = opts.target.clone().unwrap_or_default();
        let spec = format!("{host}:{}", opts.ke_port);
        match spec.to_socket_addrs().ok().and_then(|mut i| i.next()) {
            Some(a) => (a, None, spec, opts.ke_port),
            None => return refusal("target did not resolve", opts),
        }
    };
    let mut attempts_used = 0u32;
    let mut ke_records = None;
    let mut ke_err = String::new();
    for n in 1..=bounds.applied_max_attempts {
        attempts_used = n;
        match ke_once(ke_addr, timeout) {
            Ok(r) => {
                ke_records = Some(r);
                break;
            }
            Err(e) => ke_err = e,
        }
    }
    let Some(records) = ke_records else {
        return NtsReport {
            command: "nts-check".to_string(),
            verdict: Verdict::Unavailable,
            findings: Vec::new(),
            reason: format!("NTS-KE on port {ke_port} failed ({ke_err}). Unavailable, not Pass"),
            ke_ok: false,
            ke_port,
            ntp_extension_seen: false,
            ntp_outcome: "not-attempted".to_string(),
            cookie_present: false,
            cookie_len: None,
            clock_modified: false,
            supplied_target: opts.target.clone(),
            probed,
            requested_timeout_ms: bounds.requested_timeout_ms,
            applied_timeout_ms: bounds.applied_timeout_ms,
            requested_max_attempts: bounds.requested_max_attempts,
            applied_max_attempts: bounds.applied_max_attempts,
            attempts_used,
        };
    };
    let cookie = records.iter().find(|r| r.record_type == REC_COOKIE).map(|r| r.body.clone());
    let server = records.iter().find(|r| r.record_type == REC_SERVER).and_then(|r| String::from_utf8(r.body.clone()).ok());
    let port = records.iter().find(|r| r.record_type == REC_PORT).and_then(|r| {
        if r.body.len() == 2 {
            Some(u16::from_be_bytes([r.body[0], r.body[1]]))
        } else {
            None
        }
    });
    let ntp_addr = if let Some(hint) = ntp_hint {
        hint
    } else {
        let host = server.unwrap_or_else(|| opts.target.clone().unwrap_or_default());
        let p = port.unwrap_or(123);
        match format!("{host}:{p}").to_socket_addrs().ok().and_then(|mut i| i.next()) {
            Some(a) => a,
            None => {
                return NtsReport {
                    command: "nts-check".to_string(),
                    verdict: Verdict::NoEvidence,
                    findings: Vec::new(),
                    reason: "NTS-KE completed but the NTP server address did not resolve".to_string(),
                    ke_ok: true,
                    ke_port,
                    ntp_extension_seen: false,
                    ntp_outcome: "NoEvidence".to_string(),
                    cookie_present: cookie.is_some(),
                    cookie_len: cookie.as_ref().map(|c| c.len()),
                    clock_modified: false,
                    supplied_target: opts.target.clone(),
                    probed,
                    requested_timeout_ms: bounds.requested_timeout_ms,
                    applied_timeout_ms: bounds.applied_timeout_ms,
                    requested_max_attempts: bounds.requested_max_attempts,
                    applied_max_attempts: bounds.applied_max_attempts,
                    attempts_used,
                };
            }
        }
    };
    let ntp = ntp_once(ntp_addr, cookie.as_deref(), timeout);
    let (ext_seen, ntp_outcome, verdict, reason) = match ntp {
        Ok(view) if view.extension_types.contains(&NTP_UNIQUE_ID) => (
            true,
            "extension".to_string(),
            Verdict::Pass,
            "NTS-KE completed and the NTP reply carried an extension. The system clock was not changed".to_string(),
        ),
        Ok(_) => (
            false,
            "no-extension".to_string(),
            Verdict::NoEvidence,
            "NTP replied without the extension. This is NoEvidence, not Pass".to_string(),
        ),
        Err(e) if e.contains("silence") => (
            false,
            "Silence".to_string(),
            Verdict::NoEvidence,
            "NTS-KE completed but the NTP extension reply was silent. This is NoEvidence, not Pass".to_string(),
        ),
        Err(e) => (
            false,
            "NoEvidence".to_string(),
            Verdict::NoEvidence,
            format!("NTP extension check failed: {e}"),
        ),
    };
    NtsReport {
        command: "nts-check".to_string(),
        verdict,
        findings: Vec::new(),
        reason,
        ke_ok: true,
        ke_port,
        ntp_extension_seen: ext_seen,
        ntp_outcome,
        cookie_present: cookie.is_some(),
        cookie_len: cookie.as_ref().map(|c| c.len()),
        clock_modified: false,
        supplied_target: opts.target.clone(),
        probed,
        requested_timeout_ms: bounds.requested_timeout_ms,
        applied_timeout_ms: bounds.applied_timeout_ms,
        requested_max_attempts: bounds.requested_max_attempts,
        applied_max_attempts: bounds.applied_max_attempts,
        attempts_used,
    }
}

pub fn report_text(r: &NtsReport) -> String {
    format!(
        "NTS check verdict: {:?}\nKE port: {}\nKE ok: {}\nNTP extension seen: {}\nClock modified: {}\n{}",
        r.verdict, r.ke_port, r.ke_ok, r.ntp_extension_seen, r.clock_modified, r.reason
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parsers_do_not_panic_on_garbage() {
        assert_eq!(parse_nts_records(&[]).unwrap_err(), NtsParseError::Truncated);
        assert_eq!(parse_nts_records(&[0, 1, 0]).unwrap_err(), NtsParseError::Truncated);
        assert_eq!(parse_nts_records(&[0, 1, 0xff, 0xff, 1, 2, 3]).unwrap_err(), NtsParseError::Garbage);
        assert!(parse_ntp(&[]).is_err());
        assert!(parse_ntp(&[0xff; 40]).is_err());
        assert!(parse_ntp(&[0x24; 50]).is_err());
        let records = client_ke_records();
        let bytes = encode_records(&records);
        assert_eq!(parse_nts_records(&bytes).unwrap().len(), 3);
        let pkt = build_ntp_probe(Some(&[1, 2, 3, 4]));
        let view = parse_ntp(&pkt).unwrap();
        assert!(view.extension_types.contains(&NTP_UNIQUE_ID));
        assert!(view.extension_types.contains(&NTP_COOKIE));
    }

    #[test]
    fn mock_ok_does_not_change_clock_and_ke_down_is_unavailable() {
        let ok = audit(&NtsOpts {
            target: Some("203.0.113.8".to_string()),
            ke_port: NTS_KE_PORT,
            timeout_ms: 1500,
            max_attempts: 1,
            mock: true,
            mock_scenario: Some(NtsScenario::Ok),
        });
        assert_eq!(ok.verdict, Verdict::Pass, "{}", ok.reason);
        assert!(ok.ke_ok);
        assert!(ok.ntp_extension_seen);
        assert!(ok.cookie_present);
        assert_eq!(ok.cookie_len, Some(8));
        assert!(!ok.clock_modified);
        assert_eq!(ok.supplied_target.as_deref(), Some("203.0.113.8"));

        let down = audit(&NtsOpts {
            target: None,
            ke_port: NTS_KE_PORT,
            timeout_ms: 300,
            max_attempts: 1,
            mock: true,
            mock_scenario: Some(NtsScenario::KeDown),
        });
        assert_eq!(down.verdict, Verdict::Unavailable, "{}", down.reason);
        assert!(!down.ke_ok);
        assert_ne!(down.verdict, Verdict::Pass);
        assert!(!down.clock_modified);
    }

    #[test]
    fn missing_target_refuses() {
        let r = audit(&NtsOpts {
            target: None,
            ke_port: NTS_KE_PORT,
            timeout_ms: 200,
            max_attempts: 1,
            mock: false,
            mock_scenario: None,
        });
        assert_eq!(r.verdict, Verdict::Refusal);
        assert!(r.reason.contains("--target"));
    }
}
