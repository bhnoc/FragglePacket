//! QUIC Initial versus TCP/443 TLS handshake timing.
//!
//! Missing UDP is a finding even when TCP works. A send error is NoEvidence,
//! not a loss. The p50 delta uses the sample gate and is withheld for a
//! single pair. That withhold does not hide a UDP finding.

use serde::{Deserialize, Serialize};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::probe_bounds::{self, Verdict};
use crate::probe::quic::SkipServerVerification;
use crate::stats::gate::{gated_percentile, GatedMetric};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum)]
pub enum QuicScenario {
    Ok,
    UdpMissing,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SideOutcome {
    Ok,
    Silence,
    NoEvidence { reason: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuicAuditReport {
    pub command: String,
    pub verdict: Verdict,
    pub findings: Vec<String>,
    pub reason: String,
    pub tcp: SideOutcome,
    pub quic: SideOutcome,
    pub tcp_handshake_ms: Option<u128>,
    pub quic_handshake_ms: Option<u128>,
    pub handshake_delta_p50_ms: GatedMetric<f64>,
    pub supplied_target: Option<String>,
    pub probed: String,
    pub requested_timeout_ms: u64,
    pub applied_timeout_ms: u64,
    pub requested_max_attempts: u32,
    pub applied_max_attempts: u32,
    pub quic_attempts_used: u32,
}

#[derive(Debug, Clone)]
pub struct QuicAuditOpts {
    pub target: Option<String>,
    pub tcp_port: u16,
    pub quic_port: u16,
    pub timeout_ms: u64,
    pub max_attempts: u32,
    pub mock: bool,
    pub mock_scenario: Option<QuicScenario>,
}

pub fn decide(tcp: &SideOutcome, quic: &SideOutcome) -> (Verdict, Vec<String>, String) {
    match (tcp, quic) {
        (SideOutcome::Ok, SideOutcome::Ok) => (
            Verdict::Pass,
            Vec::new(),
            "TCP TLS and QUIC both completed a handshake".to_string(),
        ),
        (SideOutcome::Ok, SideOutcome::Silence) => (
            Verdict::Finding,
            vec!["UdpMissing".to_string()],
            "UDP did not answer. TCP worked. Missing UDP is a finding, not a pass".to_string(),
        ),
        (SideOutcome::Silence, SideOutcome::Ok) => (
            Verdict::Finding,
            vec!["TcpMissing".to_string()],
            "QUIC answered and TCP did not. The two paths disagree".to_string(),
        ),
        (SideOutcome::NoEvidence { .. }, _) | (_, SideOutcome::NoEvidence { .. }) => (
            Verdict::NoEvidence,
            Vec::new(),
            "a probe could not be sent. This is NoEvidence, not a loss".to_string(),
        ),
        _ => (
            Verdict::NoEvidence,
            Vec::new(),
            "neither path answered. This is NoEvidence, not a pass".to_string(),
        ),
    }
}

fn ensure_crypto() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

fn cert_and_key() -> Result<(Vec<rustls::pki_types::CertificateDer<'static>>, rustls::pki_types::PrivateKeyDer<'static>), String> {
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).map_err(|e| e.to_string())?;
    let cert = rustls::pki_types::CertificateDer::from(certified.cert.der().to_vec());
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
        certified.key_pair.serialize_der(),
    ));
    Ok((vec![cert], key))
}

fn start_tcp_tls(certs: Vec<rustls::pki_types::CertificateDer<'static>>, key: rustls::pki_types::PrivateKeyDer<'static>) -> Result<SocketAddr, String> {
    ensure_crypto();
    let config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| e.to_string())?;
    let config = Arc::new(config);
    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    std::thread::spawn(move || {
        for _ in 0..4 {
            let Ok((mut sock, _)) = listener.accept() else { break };
            let _ = sock.set_read_timeout(Some(Duration::from_secs(2)));
            let _ = sock.set_write_timeout(Some(Duration::from_secs(2)));
            let Ok(mut conn) = rustls::ServerConnection::new(config.clone()) else { break };
            let mut tls = rustls::Stream::new(&mut conn, &mut sock);
            let mut buf = [0u8; 16];
            let _ = std::io::Read::read(&mut tls, &mut buf);
            let _ = std::io::Write::write_all(&mut tls, b"pong");
        }
    });
    Ok(addr)
}

fn start_udp_blackhole() -> Result<SocketAddr, String> {
    let sock = UdpSocket::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let addr = sock.local_addr().map_err(|e| e.to_string())?;
    let _ = sock.set_read_timeout(Some(Duration::from_secs(3)));
    std::thread::spawn(move || {
        let mut buf = [0u8; 2048];
        for _ in 0..20 {
            if sock.recv(&mut buf).is_err() {
                break;
            }
        }
    });
    Ok(addr)
}

fn time_tcp(addr: SocketAddr, timeout: Duration) -> (SideOutcome, Option<u128>) {
    ensure_crypto();
    let started = Instant::now();
    let mut tcp = match TcpStream::connect_timeout(&addr, timeout) {
        Ok(s) => s,
        Err(e) => return (SideOutcome::NoEvidence { reason: format!("tcp connect failed: {e}") }, None),
    };
    let _ = tcp.set_read_timeout(Some(timeout));
    let _ = tcp.set_write_timeout(Some(timeout));
    let config = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(SkipServerVerification))
        .with_no_client_auth();
    let name: rustls::pki_types::ServerName<'static> = match "localhost".try_into() {
        Ok(n) => n,
        Err(_) => return (SideOutcome::NoEvidence { reason: "bad SNI".to_string() }, None),
    };
    let mut conn = match rustls::ClientConnection::new(Arc::new(config), name) {
        Ok(c) => c,
        Err(e) => return (SideOutcome::NoEvidence { reason: e.to_string() }, None),
    };
    let mut tls = rustls::Stream::new(&mut conn, &mut tcp);
    if let Err(e) = std::io::Write::write_all(&mut tls, b"ping") {
        if started.elapsed() >= timeout {
            return (SideOutcome::Silence, None);
        }
        return (SideOutcome::NoEvidence { reason: format!("tcp tls failed: {e}") }, None);
    }
    let mut buf = [0u8; 16];
    match std::io::Read::read(&mut tls, &mut buf) {
        Ok(_) => (SideOutcome::Ok, Some(started.elapsed().as_millis())),
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock || e.kind() == std::io::ErrorKind::TimedOut => {
            (SideOutcome::Silence, None)
        }
        Err(e) => (SideOutcome::NoEvidence { reason: format!("tcp tls read failed: {e}") }, None),
    }
}

async fn time_quic(addr: SocketAddr, timeout: Duration, attempts: u32) -> (SideOutcome, Option<u128>, u32) {
    ensure_crypto();
    let crypto = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(SkipServerVerification))
        .with_no_client_auth();
    let quic_crypto = match quinn::crypto::rustls::QuicClientConfig::try_from(crypto) {
        Ok(c) => c,
        Err(e) => return (SideOutcome::NoEvidence { reason: e.to_string() }, None, 0),
    };
    let mut transport = quinn::TransportConfig::default();
    if let Ok(idle) = Duration::from_millis(timeout.as_millis().max(1) as u64).try_into() {
        transport.max_idle_timeout(Some(idle));
    }
    let mut client_config = quinn::ClientConfig::new(Arc::new(quic_crypto));
    client_config.transport_config(Arc::new(transport));
    let mut endpoint = match quinn::Endpoint::client("0.0.0.0:0".parse().unwrap_or_else(|_| "127.0.0.1:0".parse().expect("loopback"))) {
        Ok(e) => e,
        Err(e) => return (SideOutcome::NoEvidence { reason: format!("udp endpoint failed: {e}") }, None, 0),
    };
    endpoint.set_default_client_config(client_config);
    let mut last = SideOutcome::Silence;
    let mut used = 0u32;
    for n in 1..=attempts {
        used = n;
        let started = Instant::now();
        let connecting = match endpoint.connect(addr, "localhost") {
            Ok(c) => c,
            Err(e) => {
                return (SideOutcome::NoEvidence { reason: format!("quic send failed: {e}") }, None, used);
            }
        };
        match tokio::time::timeout(timeout, connecting).await {
            Ok(Ok(_conn)) => return (SideOutcome::Ok, Some(started.elapsed().as_millis()), used),
            Ok(Err(e)) => {
                let text = e.to_string();
                if text.to_ascii_lowercase().contains("timed") {
                    last = SideOutcome::Silence;
                } else {
                    // The stack reported a protocol error after it sent. That is
                    // not silence. Keep it as NoEvidence only for local send faults.
                    last = SideOutcome::NoEvidence { reason: text };
                    return (last, None, used);
                }
            }
            Err(_) => last = SideOutcome::Silence,
        }
    }
    (last, None, used)
}

fn refusal(reason: &str, opts: &QuicAuditOpts) -> QuicAuditReport {
    QuicAuditReport {
        command: "quic-audit".to_string(),
        verdict: Verdict::Refusal,
        findings: Vec::new(),
        reason: reason.to_string(),
        tcp: SideOutcome::NoEvidence { reason: reason.to_string() },
        quic: SideOutcome::NoEvidence { reason: reason.to_string() },
        tcp_handshake_ms: None,
        quic_handshake_ms: None,
        handshake_delta_p50_ms: GatedMetric::withheld(reason),
        supplied_target: opts.target.clone(),
        probed: "none".to_string(),
        requested_timeout_ms: opts.timeout_ms,
        applied_timeout_ms: 0,
        requested_max_attempts: opts.max_attempts,
        applied_max_attempts: 0,
        quic_attempts_used: 0,
    }
}

pub fn audit(opts: &QuicAuditOpts) -> QuicAuditReport {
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
    let scenario = opts.mock_scenario.unwrap_or(QuicScenario::Ok);
    let timeout = Duration::from_millis(bounds.applied_timeout_ms);
    let (tcp_addr, quic_addr, probed) = if opts.mock {
        let (certs, key) = match cert_and_key() {
            Ok(v) => v,
            Err(e) => return refusal(&e, opts),
        };
        let tcp_addr = match start_tcp_tls(certs, key) {
            Ok(a) => a,
            Err(e) => return refusal(&e, opts),
        };
        let (qcerts, qkey) = match cert_and_key() {
            Ok(v) => v,
            Err(e) => return refusal(&e, opts),
        };
        let quic_addr = match scenario {
            QuicScenario::Ok => match start_quic_server(qcerts, qkey) {
                Ok(a) => a,
                Err(e) => return refusal(&e, opts),
            },
            QuicScenario::UdpMissing => match start_udp_blackhole() {
                Ok(a) => a,
                Err(e) => return refusal(&e, opts),
            },
        };
        (tcp_addr, quic_addr, format!("tcp {tcp_addr} quic {quic_addr}"))
    } else {
        let host = opts.target.clone().unwrap_or_default();
        let tcp_spec = format!("{host}:{}", opts.tcp_port);
        let quic_spec = format!("{host}:{}", opts.quic_port);
        let tcp_addr = match tcp_spec.to_socket_addrs().ok().and_then(|mut i| i.next()) {
            Some(a) => a,
            None => return refusal("tcp target did not resolve", opts),
        };
        let quic_addr = match quic_spec.to_socket_addrs().ok().and_then(|mut i| i.next()) {
            Some(a) => a,
            None => return refusal("quic target did not resolve", opts),
        };
        (tcp_addr, quic_addr, format!("tcp {tcp_spec} quic {quic_spec}"))
    };
    let (tcp, tcp_ms) = time_tcp(tcp_addr, timeout);
    let rt = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
        Ok(rt) => rt,
        Err(e) => return refusal(&e.to_string(), opts),
    };
    let (quic, quic_ms, used) = rt.block_on(time_quic(quic_addr, timeout, bounds.applied_max_attempts));
    let (verdict, findings, reason) = decide(&tcp, &quic);
    let delta = match (tcp_ms, quic_ms) {
        (Some(t), Some(q)) => {
            let d = (q as f64 - t as f64).abs();
            gated_percentile(&[d], 50.0)
        }
        _ => GatedMetric::withheld("no paired handshake samples"),
    };
    QuicAuditReport {
        command: "quic-audit".to_string(),
        verdict,
        findings,
        reason,
        tcp,
        quic,
        tcp_handshake_ms: tcp_ms,
        quic_handshake_ms: quic_ms,
        handshake_delta_p50_ms: delta,
        supplied_target: opts.target.clone(),
        probed,
        requested_timeout_ms: bounds.requested_timeout_ms,
        applied_timeout_ms: bounds.applied_timeout_ms,
        requested_max_attempts: bounds.requested_max_attempts,
        applied_max_attempts: bounds.applied_max_attempts,
        quic_attempts_used: used,
    }
}

fn start_quic_server(
    certs: Vec<rustls::pki_types::CertificateDer<'static>>,
    key: rustls::pki_types::PrivateKeyDer<'static>,
) -> Result<SocketAddr, String> {
    ensure_crypto();
    let server_config = quinn::ServerConfig::with_single_cert(certs, key).map_err(|e| e.to_string())?;
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|e| e.to_string())?;
    // Bind on this runtime, then keep the runtime alive on a thread.
    let (addr_tx, addr_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = rt.block_on(async move {
            let endpoint = match quinn::Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap()) {
                Ok(ep) => ep,
                Err(e) => {
                    let _ = addr_tx.send(Err(e.to_string()));
                    return;
                }
            };
            let addr = match endpoint.local_addr() {
                Ok(a) => a,
                Err(e) => {
                    let _ = addr_tx.send(Err(e.to_string()));
                    return;
                }
            };
            let _ = addr_tx.send(Ok(addr));
            let deadline = tokio::time::sleep(Duration::from_secs(8));
            tokio::pin!(deadline);
            loop {
                tokio::select! {
                    _ = &mut deadline => break,
                    incoming = endpoint.accept() => {
                        match incoming {
                            Some(inc) => {
                                if let Ok(connecting) = inc.accept() {
                                    if let Ok(conn) = connecting.await {
                                        tokio::time::timeout(Duration::from_secs(2), conn.closed()).await.ok();
                                    }
                                }
                            }
                            None => break,
                        }
                    }
                }
            }
        });
    });
    addr_rx.recv_timeout(Duration::from_secs(2)).map_err(|e| e.to_string())?
}

pub fn report_text(r: &QuicAuditReport) -> String {
    format!(
        "QUIC audit verdict: {:?}\nFindings: {:?}\nTCP: {:?} {} ms\nQUIC: {:?} {} ms\n{}",
        r.verdict,
        r.findings,
        r.tcp,
        r.tcp_handshake_ms.map(|n| n.to_string()).unwrap_or_else(|| "none".to_string()),
        r.quic,
        r.quic_handshake_ms.map(|n| n.to_string()).unwrap_or_else(|| "none".to_string()),
        r.reason
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_udp_is_a_finding_when_tcp_works() {
        let (v, f, reason) = decide(&SideOutcome::Ok, &SideOutcome::Silence);
        assert_eq!(v, Verdict::Finding);
        assert_eq!(f, vec!["UdpMissing".to_string()]);
        assert!(reason.contains("not a pass"));
        let (v, _, _) = decide(&SideOutcome::Silence, &SideOutcome::Silence);
        assert_eq!(v, Verdict::NoEvidence);
        assert_ne!(v, Verdict::Pass);
        let (v, _, reason) = decide(
            &SideOutcome::NoEvidence { reason: "send failed".to_string() },
            &SideOutcome::Silence,
        );
        assert_eq!(v, Verdict::NoEvidence);
        assert!(reason.contains("not a loss"));
    }

    #[test]
    fn single_sample_delta_is_withheld() {
        let gated = gated_percentile(&[12.0], 50.0);
        assert!(gated.value.is_none());
        assert!(gated.reason.unwrap().contains("20"));
    }

    #[test]
    fn mock_ok_and_udp_missing() {
        let ok = audit(&QuicAuditOpts {
            target: Some("203.0.113.9".to_string()),
            tcp_port: 443,
            quic_port: 443,
            timeout_ms: 1500,
            max_attempts: 1,
            mock: true,
            mock_scenario: Some(QuicScenario::Ok),
        });
        assert_eq!(ok.verdict, Verdict::Pass, "{} {:?}", ok.reason, ok.tcp);
        assert!(ok.tcp_handshake_ms.is_some());
        assert!(ok.quic_handshake_ms.is_some());
        assert!(ok.handshake_delta_p50_ms.value.is_none());
        assert_eq!(ok.supplied_target.as_deref(), Some("203.0.113.9"));
        assert!(ok.probed.contains("127.0.0.1"));

        let missing = audit(&QuicAuditOpts {
            target: None,
            tcp_port: 443,
            quic_port: 443,
            timeout_ms: 400,
            max_attempts: 1,
            mock: true,
            mock_scenario: Some(QuicScenario::UdpMissing),
        });
        assert_eq!(missing.verdict, Verdict::Finding, "{:?}", missing);
        assert!(missing.findings.iter().any(|f| f == "UdpMissing"));
        assert!(missing.tcp_handshake_ms.is_some());
        assert!(missing.quic_handshake_ms.is_none());
        assert_ne!(missing.verdict, Verdict::Pass);
    }

    #[test]
    fn missing_target_refuses() {
        let r = audit(&QuicAuditOpts {
            target: None,
            tcp_port: 443,
            quic_port: 443,
            timeout_ms: 200,
            max_attempts: 1,
            mock: false,
            mock_scenario: None,
        });
        assert_eq!(r.verdict, Verdict::Refusal);
        assert!(r.reason.contains("--target"));
    }
}
