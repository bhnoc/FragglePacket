//! DNS large-answer, TC/TCP fallback, split-horizon, and NXDOMAIN-hijack audit.
//!
//! This is not dns-secure and not dns-steering. Those commands stay as they are.
//! UDP silence is a black-hole finding. It is never a pass.

use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::probe_bounds::{self, Verdict};

const QTYPE_A: u16 = 1;
const QCLASS_IN: u16 = 1;
const QTYPE_OPT: u16 = 41;
const RCODE_NXDOMAIN: u8 = 3;
const DEFAULT_LARGE: &str = "large.example.test";
const DEFAULT_SPLIT: &str = "split.example.test";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum)]
pub enum DnsScenario {
    Faults,
    Clean,
    Blackhole,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdnsProbe {
    pub size: u16,
    pub outcome: String,
    pub tc: bool,
    pub tcp_fallback: String,
    pub answers: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NameCompare {
    pub name: String,
    pub venue_rcode: String,
    pub public_rcode: String,
    pub venue_answers: Vec<String>,
    pub public_answers: Vec<String>,
    pub venue_outcome: String,
    pub public_outcome: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsAuditReport {
    pub command: String,
    pub verdict: Verdict,
    pub findings: Vec<String>,
    pub reason: String,
    pub edns: Vec<EdnsProbe>,
    pub split_horizon: NameCompare,
    pub nxdomain: NameCompare,
    pub supplied_name: Option<String>,
    pub venue_resolver: String,
    pub public_resolver: String,
    pub requested_timeout_ms: u64,
    pub applied_timeout_ms: u64,
    pub requested_max_attempts: u32,
    pub applied_max_attempts: u32,
}

#[derive(Debug, Clone)]
pub struct DnsAuditOpts {
    pub name: Option<String>,
    pub large_name: Option<String>,
    pub nxdomain_name: Option<String>,
    pub venue_resolver: Option<String>,
    pub public_resolver: Option<String>,
    pub edns_sizes: String,
    pub timeout_ms: u64,
    pub max_attempts: u32,
    pub mock: bool,
    pub mock_scenario: Option<DnsScenario>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsMessage {
    pub id: u16,
    pub qr: bool,
    pub tc: bool,
    pub rcode: u8,
    pub questions: Vec<(String, u16, u16)>,
    pub answers: Vec<String>,
    pub edns_size: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseDnsError {
    Truncated,
    Garbage,
}

pub fn parse_dns_message(buf: &[u8]) -> Result<DnsMessage, ParseDnsError> {
    if buf.len() < 12 {
        return Err(ParseDnsError::Truncated);
    }
    let id = u16::from_be_bytes([buf[0], buf[1]]);
    let flags = u16::from_be_bytes([buf[2], buf[3]]);
    let qd = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let an = u16::from_be_bytes([buf[6], buf[7]]) as usize;
    let ns = u16::from_be_bytes([buf[8], buf[9]]) as usize;
    let ar = u16::from_be_bytes([buf[10], buf[11]]) as usize;
    if qd > 8 || an > 32 || ns > 32 || ar > 8 {
        return Err(ParseDnsError::Garbage);
    }
    let mut i = 12;
    let mut questions = Vec::new();
    for _ in 0..qd {
        let (name, next) = read_name(buf, i)?;
        i = next;
        if buf.len() < i + 4 {
            return Err(ParseDnsError::Truncated);
        }
        let qtype = u16::from_be_bytes([buf[i], buf[i + 1]]);
        let qclass = u16::from_be_bytes([buf[i + 2], buf[i + 3]]);
        i += 4;
        questions.push((name, qtype, qclass));
    }
    let mut answers = Vec::new();
    for _ in 0..an {
        let (_name, next) = read_name(buf, i)?;
        i = next;
        if buf.len() < i + 10 {
            return Err(ParseDnsError::Truncated);
        }
        let typ = u16::from_be_bytes([buf[i], buf[i + 1]]);
        let rdlen = u16::from_be_bytes([buf[i + 8], buf[i + 9]]) as usize;
        i += 10;
        if buf.len() < i + rdlen {
            return Err(ParseDnsError::Truncated);
        }
        if typ == QTYPE_A && rdlen == 4 {
            answers.push(format!("{}.{}.{}.{}", buf[i], buf[i + 1], buf[i + 2], buf[i + 3]));
        }
        i += rdlen;
    }
    for _ in 0..ns {
        i = skip_rr(buf, i)?;
    }
    let mut edns_size = None;
    for _ in 0..ar {
        let (name, next) = read_name(buf, i)?;
        i = next;
        if buf.len() < i + 10 {
            return Err(ParseDnsError::Truncated);
        }
        let typ = u16::from_be_bytes([buf[i], buf[i + 1]]);
        let class = u16::from_be_bytes([buf[i + 2], buf[i + 3]]);
        let rdlen = u16::from_be_bytes([buf[i + 8], buf[i + 9]]) as usize;
        i += 10;
        if buf.len() < i + rdlen {
            return Err(ParseDnsError::Truncated);
        }
        if typ == QTYPE_OPT && name.is_empty() {
            edns_size = Some(class);
        }
        i += rdlen;
    }
    Ok(DnsMessage {
        id,
        qr: flags & 0x8000 != 0,
        tc: flags & 0x0200 != 0,
        rcode: (flags & 0x000f) as u8,
        questions,
        answers,
        edns_size,
    })
}

fn read_name(buf: &[u8], mut i: usize) -> Result<(String, usize), ParseDnsError> {
    let mut labels = Vec::new();
    let mut jumps = 0;
    let mut end = None;
    loop {
        if i >= buf.len() {
            return Err(ParseDnsError::Truncated);
        }
        let len = buf[i];
        if len == 0 {
            if end.is_none() {
                end = Some(i + 1);
            }
            break;
        }
        if len & 0xc0 == 0xc0 {
            if i + 1 >= buf.len() {
                return Err(ParseDnsError::Truncated);
            }
            let ptr = (((len & 0x3f) as usize) << 8) | (buf[i + 1] as usize);
            if ptr >= buf.len() {
                return Err(ParseDnsError::Garbage);
            }
            if end.is_none() {
                end = Some(i + 2);
            }
            jumps += 1;
            if jumps > 8 {
                return Err(ParseDnsError::Garbage);
            }
            i = ptr;
            continue;
        }
        if len & 0xc0 != 0 {
            return Err(ParseDnsError::Garbage);
        }
        let n = len as usize;
        if i + 1 + n > buf.len() {
            return Err(ParseDnsError::Truncated);
        }
        let label = std::str::from_utf8(&buf[i + 1..i + 1 + n]).map_err(|_| ParseDnsError::Garbage)?;
        labels.push(label.to_string());
        i += 1 + n;
    }
    Ok((labels.join("."), end.unwrap_or(i)))
}

fn skip_rr(buf: &[u8], i: usize) -> Result<usize, ParseDnsError> {
    let (_n, next) = read_name(buf, i)?;
    if buf.len() < next + 10 {
        return Err(ParseDnsError::Truncated);
    }
    let rdlen = u16::from_be_bytes([buf[next + 8], buf[next + 9]]) as usize;
    if buf.len() < next + 10 + rdlen {
        return Err(ParseDnsError::Truncated);
    }
    Ok(next + 10 + rdlen)
}

fn encode_name(name: &str) -> Result<Vec<u8>, String> {
    if name.is_empty() || name.len() > 253 {
        return Err("DNS name length is out of bounds".to_string());
    }
    let mut out = Vec::new();
    for label in name.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 || !label.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(format!("bad DNS label in {name}"));
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    Ok(out)
}

pub fn build_query(id: u16, name: &str, edns_size: u16) -> Result<Vec<u8>, String> {
    let qname = encode_name(name)?;
    let mut msg = Vec::new();
    msg.extend_from_slice(&id.to_be_bytes());
    msg.extend_from_slice(&0x0100u16.to_be_bytes()); // RD
    msg.extend_from_slice(&1u16.to_be_bytes());
    msg.extend_from_slice(&0u16.to_be_bytes());
    msg.extend_from_slice(&0u16.to_be_bytes());
    msg.extend_from_slice(&1u16.to_be_bytes());
    msg.extend_from_slice(&qname);
    msg.extend_from_slice(&QTYPE_A.to_be_bytes());
    msg.extend_from_slice(&QCLASS_IN.to_be_bytes());
    msg.push(0); // root name
    msg.extend_from_slice(&QTYPE_OPT.to_be_bytes());
    msg.extend_from_slice(&edns_size.to_be_bytes());
    msg.extend_from_slice(&0u32.to_be_bytes());
    msg.extend_from_slice(&0u16.to_be_bytes());
    Ok(msg)
}

fn rcode_name(c: u8) -> String {
    match c {
        0 => "NOERROR".to_string(),
        2 => "SERVFAIL".to_string(),
        3 => "NXDOMAIN".to_string(),
        other => format!("RCODE{other}"),
    }
}

fn build_response(query: &DnsMessage, rcode: u8, tc: bool, answers: &[String]) -> Vec<u8> {
    let qname = query.questions.first().map(|(n, _, _)| n.clone()).unwrap_or_default();
    let encoded = encode_name(&qname).unwrap_or_else(|_| vec![0]);
    let mut flags = 0x8180u16; // QR RD RA
    if tc {
        flags |= 0x0200;
    }
    flags |= rcode as u16;
    let mut msg = Vec::new();
    msg.extend_from_slice(&query.id.to_be_bytes());
    msg.extend_from_slice(&flags.to_be_bytes());
    msg.extend_from_slice(&1u16.to_be_bytes());
    let an = if tc { 0 } else { answers.len() as u16 };
    msg.extend_from_slice(&an.to_be_bytes());
    msg.extend_from_slice(&0u16.to_be_bytes());
    msg.extend_from_slice(&0u16.to_be_bytes());
    msg.extend_from_slice(&encoded);
    msg.extend_from_slice(&QTYPE_A.to_be_bytes());
    msg.extend_from_slice(&QCLASS_IN.to_be_bytes());
    if !tc {
        for a in answers {
            msg.push(0xc0);
            msg.push(12);
            msg.extend_from_slice(&QTYPE_A.to_be_bytes());
            msg.extend_from_slice(&QCLASS_IN.to_be_bytes());
            msg.extend_from_slice(&60u32.to_be_bytes());
            msg.extend_from_slice(&4u16.to_be_bytes());
            for oct in a.split('.') {
                msg.push(oct.parse::<u8>().unwrap_or(0));
            }
        }
    }
    msg
}

#[derive(Clone)]
struct MockPlan {
    large_name: String,
    split_name: String,
    nx_name: String,
    scenario: DnsScenario,
    venue: bool,
}

fn answers_for(plan: &MockPlan, name: &str, udp: bool, edns: Option<u16>) -> (u8, bool, Vec<String>) {
    if plan.scenario == DnsScenario::Blackhole && plan.venue && udp {
        return (0, false, Vec::new());
    }
    if name.eq_ignore_ascii_case(&plan.nx_name) || name.ends_with(".invalid") {
        if plan.scenario == DnsScenario::Faults && plan.venue {
            return (0, false, vec!["192.0.2.66".to_string()]);
        }
        return (RCODE_NXDOMAIN, false, Vec::new());
    }
    if name.eq_ignore_ascii_case(&plan.split_name) {
        let addr = if plan.scenario == DnsScenario::Faults {
            if plan.venue { "192.0.2.10" } else { "192.0.2.20" }
        } else {
            "192.0.2.10"
        };
        return (0, false, vec![addr.to_string()]);
    }
    if name.eq_ignore_ascii_case(&plan.large_name) {
        let size = edns.unwrap_or(512);
        if udp && size < 1232 {
            return (0, true, Vec::new());
        }
        return (0, false, vec!["192.0.2.9".to_string()]);
    }
    (RCODE_NXDOMAIN, false, Vec::new())
}

fn serve_udp(sock: UdpSocket, plan: MockPlan, stop: Arc<AtomicBool>) {
    let _ = sock.set_read_timeout(Some(Duration::from_millis(100)));
    let mut buf = [0u8; 4096];
    while !stop.load(Ordering::Relaxed) {
        let (n, from) = match sock.recv_from(&mut buf) {
            Ok(v) => v,
            Err(_) => continue,
        };
        if plan.scenario == DnsScenario::Blackhole && plan.venue {
            continue;
        }
        let Ok(query) = parse_dns_message(&buf[..n]) else {
            continue;
        };
        let name = query.questions.first().map(|(nm, _, _)| nm.clone()).unwrap_or_default();
        let (rcode, tc, answers) = answers_for(&plan, &name, true, query.edns_size);
        let resp = build_response(&query, rcode, tc, &answers);
        let _ = sock.send_to(&resp, from);
    }
}

fn serve_tcp(listener: TcpListener, plan: MockPlan, stop: Arc<AtomicBool>) {
    listener.set_nonblocking(true).ok();
    while !stop.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((mut sock, _)) => {
                let _ = sock.set_read_timeout(Some(Duration::from_millis(500)));
                let _ = sock.set_write_timeout(Some(Duration::from_millis(500)));
                let mut len_buf = [0u8; 2];
                if sock.read_exact(&mut len_buf).is_err() {
                    continue;
                }
                let len = u16::from_be_bytes(len_buf) as usize;
                if len > 4096 {
                    continue;
                }
                let mut body = vec![0u8; len];
                if sock.read_exact(&mut body).is_err() {
                    continue;
                }
                let Ok(query) = parse_dns_message(&body) else {
                    continue;
                };
                let name = query.questions.first().map(|(nm, _, _)| nm.clone()).unwrap_or_default();
                let (rcode, tc, answers) = answers_for(&plan, &name, false, query.edns_size);
                let resp = build_response(&query, rcode, tc, &answers);
                let _ = sock.write_all(&(resp.len() as u16).to_be_bytes());
                let _ = sock.write_all(&resp);
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(_) => break,
        }
    }
}

struct MockResolvers {
    venue: SocketAddr,
    public: SocketAddr,
    stop: Arc<AtomicBool>,
}

fn start_mocks(plan_venue: MockPlan, plan_public: MockPlan) -> Result<MockResolvers, String> {
    let stop = Arc::new(AtomicBool::new(false));
    let venue = bind_pair(plan_venue, stop.clone())?;
    let public = bind_pair(plan_public, stop.clone())?;
    Ok(MockResolvers { venue, public, stop })
}

fn bind_pair(plan: MockPlan, stop: Arc<AtomicBool>) -> Result<SocketAddr, String> {
    let tcp = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let addr = tcp.local_addr().map_err(|e| e.to_string())?;
    let udp = UdpSocket::bind(addr).map_err(|e| e.to_string())?;
    let plan_udp = plan.clone();
    let stop_udp = stop.clone();
    std::thread::spawn(move || serve_udp(udp, plan_udp, stop_udp));
    std::thread::spawn(move || serve_tcp(tcp, plan, stop));
    Ok(addr)
}

fn parse_sizes(text: &str) -> Result<Vec<u16>, String> {
    if text.trim().is_empty() {
        return Err("edns-sizes is empty".to_string());
    }
    let mut out = Vec::new();
    for part in text.split(',') {
        let t = part.trim();
        let n: u16 = t.parse().map_err(|_| format!("bad edns size {t}"))?;
        if !(512..=4096).contains(&n) {
            return Err(format!("edns size {n} is outside 512..=4096"));
        }
        out.push(n);
    }
    Ok(out)
}

fn parse_resolver(text: &str) -> Result<SocketAddr, String> {
    text.to_socket_addrs()
        .map_err(|e| format!("resolver {text} did not resolve: {e}"))?
        .next()
        .ok_or_else(|| format!("resolver {text} did not resolve"))
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum UdpTry {
    Message(DnsMessage),
    Silence,
    NoEvidence(String),
}

fn udp_once(resolver: SocketAddr, name: &str, edns: u16, timeout: Duration) -> UdpTry {
    let id = rand::random::<u16>();
    let query = match build_query(id, name, edns) {
        Ok(q) => q,
        Err(e) => return UdpTry::NoEvidence(e),
    };
    let sock = match UdpSocket::bind("0.0.0.0:0") {
        Ok(s) => s,
        Err(e) => return UdpTry::NoEvidence(format!("udp bind failed: {e}")),
    };
    if let Err(e) = sock.connect(resolver) {
        return UdpTry::NoEvidence(format!("udp connect failed: {e}"));
    }
    if let Err(e) = sock.send(&query) {
        return UdpTry::NoEvidence(format!("udp send failed: {e}"));
    }
    let deadline = Instant::now() + timeout;
    let mut buf = [0u8; 4096];
    while Instant::now() < deadline {
        let remain = deadline.saturating_duration_since(Instant::now());
        if remain.is_zero() {
            break;
        }
        if sock.set_read_timeout(Some(remain)).is_err() {
            break;
        }
        match sock.recv(&mut buf) {
            Ok(n) => match parse_dns_message(&buf[..n]) {
                Ok(msg) if msg.id == id => return UdpTry::Message(msg),
                Ok(_) => continue,
                Err(_) => continue,
            },
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock || e.kind() == std::io::ErrorKind::TimedOut => {
                break;
            }
            Err(e) => return UdpTry::NoEvidence(format!("udp read failed: {e}")),
        }
    }
    UdpTry::Silence
}

fn udp_attempts(resolver: SocketAddr, name: &str, edns: u16, timeout: Duration, attempts: u32) -> UdpTry {
    let mut last = UdpTry::Silence;
    for _ in 0..attempts {
        last = udp_once(resolver, name, edns, timeout);
        if !matches!(last, UdpTry::Silence) {
            return last;
        }
    }
    last
}

fn tcp_query(resolver: SocketAddr, name: &str, edns: u16, timeout: Duration) -> UdpTry {
    let id = rand::random::<u16>();
    let query = match build_query(id, name, edns) {
        Ok(q) => q,
        Err(e) => return UdpTry::NoEvidence(e),
    };
    let mut sock = match TcpStream::connect_timeout(&resolver, timeout) {
        Ok(s) => s,
        Err(e) => return UdpTry::NoEvidence(format!("tcp connect failed: {e}")),
    };
    let _ = sock.set_read_timeout(Some(timeout));
    let _ = sock.set_write_timeout(Some(timeout));
    if sock.write_all(&(query.len() as u16).to_be_bytes()).is_err() || sock.write_all(&query).is_err() {
        return UdpTry::NoEvidence("tcp send failed".to_string());
    }
    let mut len_buf = [0u8; 2];
    if sock.read_exact(&mut len_buf).is_err() {
        return UdpTry::Silence;
    }
    let len = u16::from_be_bytes(len_buf) as usize;
    if len > 8192 {
        return UdpTry::NoEvidence("tcp DNS length is over the cap".to_string());
    }
    let mut body = vec![0u8; len];
    if sock.read_exact(&mut body).is_err() {
        return UdpTry::Silence;
    }
    match parse_dns_message(&body) {
        Ok(msg) if msg.id == id => UdpTry::Message(msg),
        Ok(_) => UdpTry::NoEvidence("tcp DNS id did not match".to_string()),
        Err(_) => UdpTry::NoEvidence("tcp DNS reply did not parse".to_string()),
    }
}

fn answers_of(t: &UdpTry) -> (String, String, Vec<String>, bool) {
    match t {
        UdpTry::Message(m) => ("Answer".to_string(), rcode_name(m.rcode), m.answers.clone(), m.tc),
        UdpTry::Silence => ("Silence".to_string(), "NONE".to_string(), Vec::new(), false),
        UdpTry::NoEvidence(r) => (format!("NoEvidence:{r}"), "NONE".to_string(), Vec::new(), false),
    }
}

fn refusal(reason: &str, opts: &DnsAuditOpts) -> DnsAuditReport {
    let empty = NameCompare {
        name: String::new(),
        venue_rcode: "NONE".to_string(),
        public_rcode: "NONE".to_string(),
        venue_answers: Vec::new(),
        public_answers: Vec::new(),
        venue_outcome: "Refusal".to_string(),
        public_outcome: "Refusal".to_string(),
    };
    DnsAuditReport {
        command: "dns-audit".to_string(),
        verdict: Verdict::Refusal,
        findings: Vec::new(),
        reason: reason.to_string(),
        edns: Vec::new(),
        split_horizon: empty.clone(),
        nxdomain: empty,
        supplied_name: opts.name.clone(),
        venue_resolver: opts.venue_resolver.clone().unwrap_or_default(),
        public_resolver: opts.public_resolver.clone().unwrap_or_default(),
        requested_timeout_ms: opts.timeout_ms,
        applied_timeout_ms: 0,
        requested_max_attempts: opts.max_attempts,
        applied_max_attempts: 0,
    }
}

pub fn audit(opts: &DnsAuditOpts) -> DnsAuditReport {
    let bounds = match probe_bounds::apply_bounds(opts.timeout_ms, opts.max_attempts) {
        Ok(b) => b,
        Err(e) => return refusal(&e, opts),
    };
    if opts.mock_scenario.is_some() && !opts.mock {
        return refusal("mock-scenario requires --mock", opts);
    }
    let sizes = match parse_sizes(&opts.edns_sizes) {
        Ok(s) => s,
        Err(e) => return refusal(&e, opts),
    };
    let scenario = opts.mock_scenario.unwrap_or(DnsScenario::Faults);
    let large_name = opts.large_name.clone().or_else(|| opts.name.clone()).unwrap_or_else(|| {
        if opts.mock { DEFAULT_LARGE.to_string() } else { String::new() }
    });
    let split_name = opts.name.clone().unwrap_or_else(|| {
        if opts.mock { DEFAULT_SPLIT.to_string() } else { String::new() }
    });
    let nx_name = opts.nxdomain_name.clone().unwrap_or_else(|| {
        format!("nx-{:08x}.invalid", rand::random::<u32>())
    });
    if !opts.mock && (opts.name.is_none() || opts.venue_resolver.is_none() || opts.public_resolver.is_none()) {
        return refusal("missing --name, --venue-resolver, or --public-resolver. Nothing was probed", opts);
    }
    if large_name.is_empty() || split_name.is_empty() {
        return refusal("missing DNS name. Nothing was probed", opts);
    }
    let mock = if opts.mock {
        let base = MockPlan {
            large_name: large_name.clone(),
            split_name: split_name.clone(),
            nx_name: nx_name.clone(),
            scenario,
            venue: true,
        };
        let mut public = base.clone();
        public.venue = false;
        match start_mocks(base, public) {
            Ok(m) => Some(m),
            Err(e) => return refusal(&e, opts),
        }
    } else {
        None
    };
    let venue = if let Some(m) = &mock {
        m.venue
    } else {
        match parse_resolver(opts.venue_resolver.as_deref().unwrap_or("")) {
            Ok(a) => a,
            Err(e) => return refusal(&e, opts),
        }
    };
    let public = if let Some(m) = &mock {
        m.public
    } else {
        match parse_resolver(opts.public_resolver.as_deref().unwrap_or("")) {
            Ok(a) => a,
            Err(e) => return refusal(&e, opts),
        }
    };
    let timeout = Duration::from_millis(bounds.applied_timeout_ms);
    let mut edns = Vec::new();
    let mut findings = Vec::new();
    for size in sizes {
        let udp = udp_attempts(venue, &large_name, size, timeout, bounds.applied_max_attempts);
        match &udp {
            UdpTry::Silence => {
                if !findings.iter().any(|f| f == "UdpBlackHole") {
                    findings.push("UdpBlackHole".to_string());
                }
                edns.push(EdnsProbe {
                    size,
                    outcome: "Silence".to_string(),
                    tc: false,
                    tcp_fallback: "not-attempted".to_string(),
                    answers: Vec::new(),
                });
            }
            UdpTry::NoEvidence(r) => {
                edns.push(EdnsProbe {
                    size,
                    outcome: format!("NoEvidence:{r}"),
                    tc: false,
                    tcp_fallback: "not-attempted".to_string(),
                    answers: Vec::new(),
                });
            }
            UdpTry::Message(m) if m.tc => {
                let tcp = tcp_query(venue, &large_name, size, timeout);
                let tcp_fallback = match &tcp {
                    UdpTry::Message(tm) if !tm.tc && tm.rcode == 0 => "ok".to_string(),
                    UdpTry::Silence => {
                        findings.push("TcpFallbackFailed".to_string());
                        "silence".to_string()
                    }
                    UdpTry::NoEvidence(_) => {
                        findings.push("TcpFallbackFailed".to_string());
                        "no-evidence".to_string()
                    }
                    UdpTry::Message(_) => {
                        findings.push("TcpFallbackFailed".to_string());
                        "bad-reply".to_string()
                    }
                };
                let answers = match &tcp {
                    UdpTry::Message(tm) => tm.answers.clone(),
                    _ => Vec::new(),
                };
                edns.push(EdnsProbe { size, outcome: "Truncated".to_string(), tc: true, tcp_fallback, answers });
            }
            UdpTry::Message(m) => {
                edns.push(EdnsProbe {
                    size,
                    outcome: "Answer".to_string(),
                    tc: false,
                    tcp_fallback: "not-needed".to_string(),
                    answers: m.answers.clone(),
                });
            }
        }
    }
    let split = compare_name(&split_name, venue, public, timeout, bounds.applied_max_attempts);
    let nx = compare_name(&nx_name, venue, public, timeout, bounds.applied_max_attempts);
    if split.venue_outcome == "Answer" && split.public_outcome == "Answer" && split.venue_answers != split.public_answers {
        findings.push("SplitHorizon".to_string());
    }
    let venue_hijack = nx.venue_outcome == "Answer" && nx.venue_rcode == "NOERROR" && !nx.venue_answers.is_empty();
    let public_nx = nx.public_outcome == "Answer" && nx.public_rcode == "NXDOMAIN";
    if venue_hijack && public_nx {
        findings.push("NxdomainHijack".to_string());
    }
    if let Some(m) = &mock {
        m.stop.store(true, Ordering::Relaxed);
    }
    let verdict = if !findings.is_empty() {
        Verdict::Finding
    } else if edns.iter().any(|e| e.outcome.starts_with("NoEvidence"))
        || split.venue_outcome.starts_with("NoEvidence")
        || split.public_outcome.starts_with("NoEvidence")
    {
        Verdict::NoEvidence
    } else if edns.iter().any(|e| e.outcome == "Silence") {
        Verdict::Finding
    } else {
        Verdict::Pass
    };
    let reason = if findings.iter().any(|f| f == "UdpBlackHole") {
        "UDP silence is a black hole. It is not a pass".to_string()
    } else if findings.is_empty() && verdict == Verdict::Pass {
        "large-answer, split-horizon, and NXDOMAIN checks agree".to_string()
    } else if findings.is_empty() {
        "a DNS probe did not complete".to_string()
    } else {
        format!("findings: {}", findings.join(", "))
    };
    DnsAuditReport {
        command: "dns-audit".to_string(),
        verdict,
        findings,
        reason,
        edns,
        split_horizon: split,
        nxdomain: nx,
        supplied_name: opts.name.clone(),
        venue_resolver: venue.to_string(),
        public_resolver: public.to_string(),
        requested_timeout_ms: bounds.requested_timeout_ms,
        applied_timeout_ms: bounds.applied_timeout_ms,
        requested_max_attempts: bounds.requested_max_attempts,
        applied_max_attempts: bounds.applied_max_attempts,
    }
}

fn compare_name(name: &str, venue: SocketAddr, public: SocketAddr, timeout: Duration, attempts: u32) -> NameCompare {
    let v = udp_attempts(venue, name, 1232, timeout, attempts);
    let p = udp_attempts(public, name, 1232, timeout, attempts);
    let (vo, vr, va, _) = answers_of(&v);
    let (po, pr, pa, _) = answers_of(&p);
    NameCompare {
        name: name.to_string(),
        venue_rcode: vr,
        public_rcode: pr,
        venue_answers: va,
        public_answers: pa,
        venue_outcome: vo,
        public_outcome: po,
    }
}

pub fn report_text(r: &DnsAuditReport) -> String {
    format!(
        "DNS audit verdict: {:?}\nFindings: {:?}\nReason: {}\nVenue: {}\nPublic: {}\nNXDOMAIN name: {}",
        r.verdict, r.findings, r.reason, r.venue_resolver, r.public_resolver, r.nxdomain.name
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parser_rejects_truncated_and_garbage_without_panic() {
        assert_eq!(parse_dns_message(&[]).unwrap_err(), ParseDnsError::Truncated);
        assert_eq!(parse_dns_message(&[0xff, 0x00, 0x01]).unwrap_err(), ParseDnsError::Truncated);
        assert!(parse_dns_message(&[0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 0xff, 0, 1, 0, 1]).is_err());
        let q = build_query(7, "split.example.test", 1232).unwrap();
        let parsed = parse_dns_message(&q).unwrap();
        assert_eq!(parsed.id, 7);
        assert_eq!(parsed.edns_size, Some(1232));
        assert_eq!(parsed.questions[0].0, "split.example.test");
    }

    #[test]
    fn mock_faults_report_tc_split_and_hijack() {
        let r = audit(&DnsAuditOpts {
            name: Some("split.example.test".to_string()),
            large_name: Some("large.example.test".to_string()),
            nxdomain_name: Some("nx-deadbeef.invalid".to_string()),
            venue_resolver: Some("198.51.100.1:53".to_string()),
            public_resolver: Some("198.51.100.2:53".to_string()),
            edns_sizes: "512,1232".to_string(),
            timeout_ms: 400,
            max_attempts: 1,
            mock: true,
            mock_scenario: Some(DnsScenario::Faults),
        });
        assert_eq!(r.verdict, Verdict::Finding);
        assert!(r.findings.iter().any(|f| f == "SplitHorizon"));
        assert!(r.findings.iter().any(|f| f == "NxdomainHijack"));
        assert!(r.edns.iter().any(|e| e.size == 512 && e.tc && e.tcp_fallback == "ok"));
        assert!(r.edns.iter().any(|e| e.size == 1232 && e.outcome == "Answer"));
        assert_eq!(r.supplied_name.as_deref(), Some("split.example.test"));
        assert!(r.venue_resolver.starts_with("127.0.0.1"));
        assert_ne!(r.verdict, Verdict::Pass);
    }

    #[test]
    fn mock_blackhole_is_not_a_pass_and_retries() {
        let started = Instant::now();
        let r = audit(&DnsAuditOpts {
            name: None,
            large_name: None,
            nxdomain_name: Some("nx-abc.invalid".to_string()),
            venue_resolver: None,
            public_resolver: None,
            edns_sizes: "512".to_string(),
            timeout_ms: 200,
            max_attempts: 2,
            mock: true,
            mock_scenario: Some(DnsScenario::Blackhole),
        });
        let elapsed = started.elapsed();
        assert!(r.findings.iter().any(|f| f == "UdpBlackHole"));
        assert_eq!(r.verdict, Verdict::Finding);
        assert_ne!(r.verdict, Verdict::Pass);
        assert!(r.reason.contains("black hole"));
        assert!(elapsed >= Duration::from_millis(300), "elapsed {elapsed:?}");
        assert!(elapsed < Duration::from_millis(3000), "elapsed {elapsed:?}");
    }

    #[test]
    fn mock_clean_can_pass() {
        let r = audit(&DnsAuditOpts {
            name: None,
            large_name: None,
            nxdomain_name: Some("nx-clean.invalid".to_string()),
            venue_resolver: None,
            public_resolver: None,
            edns_sizes: "512,1232".to_string(),
            timeout_ms: 400,
            max_attempts: 1,
            mock: true,
            mock_scenario: Some(DnsScenario::Clean),
        });
        assert_eq!(r.verdict, Verdict::Pass, "{:?}", r.findings);
        assert!(r.findings.is_empty());
        assert!(r.edns.iter().any(|e| e.tcp_fallback == "ok"));
    }

    #[test]
    fn bad_bounds_and_missing_args_refuse() {
        let r = audit(&DnsAuditOpts {
            name: Some("a.test".to_string()),
            large_name: None,
            nxdomain_name: None,
            venue_resolver: Some("127.0.0.1:53".to_string()),
            public_resolver: Some("127.0.0.1:53".to_string()),
            edns_sizes: "100".to_string(),
            timeout_ms: 200,
            max_attempts: 1,
            mock: false,
            mock_scenario: None,
        });
        assert_eq!(r.verdict, Verdict::Refusal);
        assert!(r.reason.contains("512"));
        let r = audit(&DnsAuditOpts {
            name: None,
            large_name: None,
            nxdomain_name: None,
            venue_resolver: None,
            public_resolver: None,
            edns_sizes: "512".to_string(),
            timeout_ms: 200,
            max_attempts: 1,
            mock: false,
            mock_scenario: None,
        });
        assert_eq!(r.verdict, Verdict::Refusal);
        assert!(r.reason.contains("--name"));
    }
}
