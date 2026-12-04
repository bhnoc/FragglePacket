//! TLS 1.3 ClientHello ossification probe and private-issuer check.
//!
//! Field layout follows RFC 9846 (which obsoletes RFC 8446). Checked against the RFC 9846 text:
//! section 4.2.2 (ClientHello, legacy_version 0x0303, legacy_session_id), section 5.1
//! (legacy_record_version 0x0301 allowed on the first ClientHello), Appendix B.4 (cipher suite
//! values) and Appendix E.4 (middlebox compatibility mode: non-empty session id plus a dummy
//! change_cipher_spec record).
//!
//! This module owns the ClientHello bytes, the flight parser, and the
//! issuer comparison. It does not complete a TLS 1.3 key schedule for the
//! ossification probe. Chain bytes come from a fixture or from rustls.

use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::probe_bounds::{self, Verdict};

/// TLS record content type: change_cipher_spec. RFC 9846 section 5.1.
pub const TLS_CONTENT_CCS: u8 = 20;
/// TLS record content type: alert.
pub const TLS_CONTENT_ALERT: u8 = 21;
/// TLS record content type: handshake.
pub const TLS_CONTENT_HANDSHAKE: u8 = 22;
/// Handshake type: client_hello.
pub const HS_CLIENT_HELLO: u8 = 1;
/// Handshake type: server_hello.
pub const HS_SERVER_HELLO: u8 = 2;
/// Handshake type: certificate.
pub const HS_CERTIFICATE: u8 = 11;
/// legacy_version inside ClientHello / ServerHello. TLS 1.2 value.
pub const TLS_LEGACY_VERSION: u16 = 0x0303;
/// Record version on a first ClientHello. RFC 9846 section 5.1 says SHOULD be 0x0301.
pub const TLS_RECORD_VERSION_COMPAT: u16 = 0x0301;
/// supported_versions value for TLS 1.3.
pub const TLS_13_VERSION: u16 = 0x0304;
/// Extension type: server_name.
pub const EXT_SERVER_NAME: u16 = 0;
/// Extension type: supported_groups.
pub const EXT_SUPPORTED_GROUPS: u16 = 10;
/// Extension type: signature_algorithms.
pub const EXT_SIGNATURE_ALGORITHMS: u16 = 13;
/// Extension type: supported_versions.
pub const EXT_SUPPORTED_VERSIONS: u16 = 43;
/// Extension type: key_share.
pub const EXT_KEY_SHARE: u16 = 51;
/// Named group: x25519.
pub const GROUP_X25519: u16 = 0x001d;
/// Cipher suite TLS_AES_128_GCM_SHA256.
pub const CIPHER_AES_128_GCM: u16 = 0x1301;

const PROBE_KEY_SHARE: [u8; 32] = [0x11; 32];
const DUMMY_SESSION_ID: [u8; 32] = [0xA5; 32];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HelloMode {
    Strict,
    Compatibility,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum)]
pub enum TlsScenario {
    Ossify,
    Silent,
    BothOk,
    PrivateIssuer,
    PublicIssuer,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum HelloOutcome {
    ServerHello,
    Alert { description: u8 },
    Closed,
    Silence,
    Unrecognized,
    NoEvidence { reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssuerStatus {
    pub status: String,
    pub reason: String,
    pub spki_sha256: Option<String>,
    pub issuer_dn: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsAuditReport {
    pub command: String,
    pub verdict: Verdict,
    pub findings: Vec<String>,
    pub reason: String,
    pub strict: HelloOutcome,
    pub compatibility: HelloOutcome,
    pub issuer: IssuerStatus,
    pub sni: String,
    pub supplied_target: Option<String>,
    pub probed: String,
    pub requested_timeout_ms: u64,
    pub applied_timeout_ms: u64,
    pub requested_max_attempts: u32,
    pub applied_max_attempts: u32,
    pub attempts_used_strict: u32,
    pub attempts_used_compatibility: u32,
}

#[derive(Debug, Clone)]
pub struct TlsAuditOpts {
    pub target: Option<String>,
    pub port: u16,
    pub sni: Option<String>,
    pub timeout_ms: u64,
    pub max_attempts: u32,
    pub trust_roots: Option<String>,
    pub chain_file: Option<String>,
    pub mock: bool,
    pub mock_scenario: Option<TlsScenario>,
}

pub fn sha256(message: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h = [
        0x6a09e667u32, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (message.len() as u64).saturating_mul(8);
    let mut data = Vec::with_capacity(message.len() + 72);
    data.extend_from_slice(message);
    data.push(0x80);
    while data.len() % 64 != 56 {
        data.push(0);
    }
    data.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in data.chunks(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            let mut b = [0u8; 4];
            b.copy_from_slice(&chunk[i * 4..i * 4 + 4]);
            w[i] = u32::from_be_bytes(b);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let mut a = h[0];
        let mut b = h[1];
        let mut c = h[2];
        let mut d = h[3];
        let mut e = h[4];
        let mut f = h[5];
        let mut g = h[6];
        let mut hh = h[7];
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    let mut out = [0u8; 32];
    for (i, v) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&v.to_be_bytes());
    }
    out
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

fn hex_decode(text: &str) -> Option<Vec<u8>> {
    let t: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    if t.len() % 2 != 0 {
        return None;
    }
    let bytes = t.as_bytes();
    let mut out = Vec::with_capacity(t.len() / 2);
    let mut i = 0;
    while i < bytes.len() {
        let hi = hex_val(bytes[i])?;
        let lo = hex_val(bytes[i + 1])?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Some(out)
}

fn hex_val(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

fn b64_decode(text: &str) -> Option<Vec<u8>> {
    fn val(c: u8) -> Option<u8> {
        match c {
            b'A'..=b'Z' => Some(c - b'A'),
            b'a'..=b'z' => Some(c - b'a' + 26),
            b'0'..=b'9' => Some(c - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let cleaned: Vec<u8> = text
        .bytes()
        .filter(|c| !c.is_ascii_whitespace() && *c != b'=')
        .collect();
    if cleaned.is_empty() {
        return Some(Vec::new());
    }
    let mut out = Vec::new();
    let mut i = 0;
    while i + 4 <= cleaned.len() {
        let a = val(cleaned[i])?;
        let b = val(cleaned[i + 1])?;
        let c = val(cleaned[i + 2])?;
        let d = val(cleaned[i + 3])?;
        out.push((a << 2) | (b >> 4));
        out.push((b << 4) | (c >> 2));
        out.push((c << 6) | d);
        i += 4;
    }
    let rem = cleaned.len() - i;
    if rem == 1 {
        return None;
    }
    if rem == 2 {
        let a = val(cleaned[i])?;
        let b = val(cleaned[i + 1])?;
        out.push((a << 2) | (b >> 4));
    } else if rem == 3 {
        let a = val(cleaned[i])?;
        let b = val(cleaned[i + 1])?;
        let c = val(cleaned[i + 2])?;
        out.push((a << 2) | (b >> 4));
        out.push((b << 4) | (c >> 2));
    }
    Some(out)
}

struct Reader<'a> {
    data: &'a [u8],
    i: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, i: 0 }
    }

    fn rest(&self) -> usize {
        self.data.len().saturating_sub(self.i)
    }

    fn read_exact(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.rest() < n {
            return None;
        }
        let s = &self.data[self.i..self.i + n];
        self.i += n;
        Some(s)
    }

    fn u8(&mut self) -> Option<u8> {
        self.read_exact(1).map(|b| b[0])
    }

    fn u16(&mut self) -> Option<u16> {
        let b = self.read_exact(2)?;
        Some(u16::from_be_bytes([b[0], b[1]]))
    }

    fn u24(&mut self) -> Option<usize> {
        let b = self.read_exact(3)?;
        Some(((b[0] as usize) << 16) | ((b[1] as usize) << 8) | (b[2] as usize))
    }

    /// Read one DER TLV. Returns (tag, full encoding, value).
    fn der_tlv(&mut self) -> Option<(u8, &'a [u8], &'a [u8])> {
        let start = self.i;
        let tag = self.u8()?;
        if self.rest() < 1 {
            return None;
        }
        let first = self.u8()?;
        let len = if first & 0x80 == 0 {
            first as usize
        } else {
            let nbytes = (first & 0x7f) as usize;
            if nbytes == 0 || nbytes > 3 || self.rest() < nbytes {
                return None;
            }
            let mut l = 0usize;
            for _ in 0..nbytes {
                l = (l << 8) | (self.u8()? as usize);
            }
            l
        };
        if self.rest() < len {
            return None;
        }
        let value = &self.data[self.i..self.i + len];
        self.i += len;
        let full = &self.data[start..self.i];
        Some((tag, full, value))
    }
}

fn push_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn ext(typ: u16, body: &[u8]) -> Vec<u8> {
    let mut e = Vec::with_capacity(4 + body.len());
    push_u16(&mut e, typ);
    push_u16(&mut e, body.len() as u16);
    e.extend_from_slice(body);
    e
}

fn build_extensions(sni: &str) -> Vec<u8> {
    let mut ext_blob = Vec::new();
    if !sni.is_empty() && sni.len() <= 200 {
        let mut name = Vec::new();
        push_u16(&mut name, (sni.len() + 3) as u16);
        name.push(0);
        push_u16(&mut name, sni.len() as u16);
        name.extend_from_slice(sni.as_bytes());
        ext_blob.extend_from_slice(&ext(EXT_SERVER_NAME, &name));
    }
    let mut versions = vec![2];
    push_u16(&mut versions, TLS_13_VERSION);
    ext_blob.extend_from_slice(&ext(EXT_SUPPORTED_VERSIONS, &versions));
    let mut sigs = Vec::new();
    push_u16(&mut sigs, 6);
    push_u16(&mut sigs, 0x0403);
    push_u16(&mut sigs, 0x0804);
    push_u16(&mut sigs, 0x0401);
    ext_blob.extend_from_slice(&ext(EXT_SIGNATURE_ALGORITHMS, &sigs));
    let mut groups = Vec::new();
    push_u16(&mut groups, 2);
    push_u16(&mut groups, GROUP_X25519);
    ext_blob.extend_from_slice(&ext(EXT_SUPPORTED_GROUPS, &groups));
    let mut share = Vec::new();
    push_u16(&mut share, 2 + 2 + 32);
    push_u16(&mut share, GROUP_X25519);
    push_u16(&mut share, 32);
    share.extend_from_slice(&PROBE_KEY_SHARE);
    ext_blob.extend_from_slice(&ext(EXT_KEY_SHARE, &share));
    ext_blob
}

/// Build one TLS 1.3 ClientHello record. Compatibility mode adds a 32-byte
/// legacy session id and a dummy ChangeCipherSpec record.
pub fn build_client_hello(mode: HelloMode, sni: &str, random: &[u8; 32]) -> Vec<u8> {
    let session_id: &[u8] = match mode {
        HelloMode::Strict => &[],
        HelloMode::Compatibility => &DUMMY_SESSION_ID,
    };
    let mut body = Vec::new();
    push_u16(&mut body, TLS_LEGACY_VERSION);
    body.extend_from_slice(random);
    body.push(session_id.len() as u8);
    body.extend_from_slice(session_id);
    let ciphers = [0x13, 0x01, 0x13, 0x02, 0x13, 0x03];
    push_u16(&mut body, ciphers.len() as u16);
    body.extend_from_slice(&ciphers);
    body.push(1);
    body.push(0);
    let extensions = build_extensions(sni);
    push_u16(&mut body, extensions.len() as u16);
    body.extend_from_slice(&extensions);

    let mut hs = Vec::new();
    hs.push(HS_CLIENT_HELLO);
    let n = body.len();
    hs.push((n >> 16) as u8);
    hs.push((n >> 8) as u8);
    hs.push(n as u8);
    hs.extend_from_slice(&body);

    let mut rec = Vec::new();
    rec.push(TLS_CONTENT_HANDSHAKE);
    push_u16(&mut rec, TLS_RECORD_VERSION_COMPAT);
    push_u16(&mut rec, hs.len() as u16);
    rec.extend_from_slice(&hs);
    if mode == HelloMode::Compatibility {
        rec.extend_from_slice(&[
            TLS_CONTENT_CCS,
            0x03,
            0x03,
            0x00,
            0x01,
            0x01,
        ]);
    }
    rec
}

pub fn build_server_hello() -> Vec<u8> {
    let mut body = Vec::new();
    push_u16(&mut body, TLS_LEGACY_VERSION);
    body.extend_from_slice(&[0x22; 32]);
    body.push(32);
    body.extend_from_slice(&DUMMY_SESSION_ID);
    push_u16(&mut body, CIPHER_AES_128_GCM);
    body.push(0);
    let mut ver = vec![2];
    push_u16(&mut ver, TLS_13_VERSION);
    let extensions = ext(EXT_SUPPORTED_VERSIONS, &ver);
    push_u16(&mut body, extensions.len() as u16);
    body.extend_from_slice(&extensions);
    let mut hs = Vec::new();
    hs.push(HS_SERVER_HELLO);
    let n = body.len();
    hs.push((n >> 16) as u8);
    hs.push((n >> 8) as u8);
    hs.push(n as u8);
    hs.extend_from_slice(&body);
    let mut rec = Vec::new();
    rec.push(TLS_CONTENT_HANDSHAKE);
    push_u16(&mut rec, TLS_LEGACY_VERSION);
    push_u16(&mut rec, hs.len() as u16);
    rec.extend_from_slice(&hs);
    rec
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedFlight {
    pub saw_server_hello: bool,
    pub saw_alert: bool,
    pub alert_description: Option<u8>,
    pub saw_ccs: bool,
    pub saw_certificate: bool,
    pub certificates: Vec<Vec<u8>>,
    pub truncated: bool,
    pub recognized: bool,
}

/// Parse a TLS flight. Never panics. Truncation and garbage return a
/// structured result.
pub fn parse_flight(bytes: &[u8]) -> ParsedFlight {
    let mut out = ParsedFlight {
        saw_server_hello: false,
        saw_alert: false,
        alert_description: None,
        saw_ccs: false,
        saw_certificate: false,
        certificates: Vec::new(),
        truncated: false,
        recognized: false,
    };
    if bytes.is_empty() {
        out.truncated = true;
        return out;
    }
    let mut i = 0;
    while i < bytes.len() {
        if bytes.len() - i < 5 {
            out.truncated = true;
            break;
        }
        let ctype = bytes[i];
        let len = u16::from_be_bytes([bytes[i + 3], bytes[i + 4]]) as usize;
        i += 5;
        if bytes.len() - i < len {
            out.truncated = true;
            break;
        }
        let body = &bytes[i..i + len];
        i += len;
        match ctype {
            TLS_CONTENT_CCS => {
                out.saw_ccs = true;
                out.recognized = true;
            }
            TLS_CONTENT_ALERT => {
                out.saw_alert = true;
                out.recognized = true;
                if body.len() >= 2 {
                    out.alert_description = Some(body[1]);
                } else {
                    out.truncated = true;
                }
            }
            TLS_CONTENT_HANDSHAKE => {
                if !parse_handshake_records(body, &mut out) {
                    out.truncated = true;
                }
            }
            _ => {}
        }
    }
    out
}

fn parse_handshake_records(body: &[u8], out: &mut ParsedFlight) -> bool {
    let mut r = Reader::new(body);
    if body.is_empty() {
        return false;
    }
    while r.rest() > 0 {
        if r.rest() < 4 {
            return false;
        }
        let typ = match r.u8() {
            Some(t) => t,
            None => return false,
        };
        let len = match r.u24() {
            Some(n) => n,
            None => return false,
        };
        let msg = match r.read_exact(len) {
            Some(m) => m,
            None => return false,
        };
        match typ {
            HS_SERVER_HELLO => {
                out.recognized = true;
                if parse_server_hello(msg) {
                    out.saw_server_hello = true;
                } else {
                    return false;
                }
            }
            HS_CERTIFICATE => {
                out.recognized = true;
                out.saw_certificate = true;
                if let Some(certs) = parse_certificate_message(msg) {
                    out.certificates.extend(certs);
                }
            }
            HS_CLIENT_HELLO => {
                out.recognized = true;
            }
            _ => {
                out.recognized = true;
            }
        }
    }
    true
}

fn parse_server_hello(body: &[u8]) -> bool {
    let mut r = Reader::new(body);
    if r.u16().is_none() || r.read_exact(32).is_none() {
        return false;
    }
    let sid_len = match r.u8() {
        Some(n) => n as usize,
        None => return false,
    };
    if sid_len > 32 || r.read_exact(sid_len).is_none() {
        return false;
    }
    if r.u16().is_none() || r.u8().is_none() {
        return false;
    }
    true
}

/// TLS 1.2 Certificate list (3-byte length, then certs). A TLS 1.3
/// Certificate is encrypted on the wire, so a cleartext fixture uses this
/// layout. Returns None only when the prefix is truncated.
fn parse_certificate_message(body: &[u8]) -> Option<Vec<Vec<u8>>> {
    let mut r = Reader::new(body);
    let list_len = r.u24()?;
    let list = r.read_exact(list_len)?;
    let mut c = Reader::new(list);
    let mut certs = Vec::new();
    while c.rest() > 0 {
        if c.rest() < 3 {
            return None;
        }
        let n = c.u24()?;
        let der = c.read_exact(n)?.to_vec();
        certs.push(der);
    }
    Some(certs)
}

pub fn client_session_id_len(bytes: &[u8]) -> Option<usize> {
    let mut r = Reader::new(bytes);
    let ctype = r.u8()?;
    if ctype != TLS_CONTENT_HANDSHAKE {
        return None;
    }
    let _ver = r.u16()?;
    let rec_len = r.u16()? as usize;
    let rec = r.read_exact(rec_len)?;
    let mut h = Reader::new(rec);
    let typ = h.u8()?;
    if typ != HS_CLIENT_HELLO {
        return None;
    }
    let n = h.u24()?;
    let body = h.read_exact(n)?;
    let mut b = Reader::new(body);
    b.u16()?;
    b.read_exact(32)?;
    let sid = b.u8()? as usize;
    if sid > 32 {
        return None;
    }
    Some(sid)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedCert {
    pub spki: Vec<u8>,
    pub issuer_dn: String,
    pub subject_dn: String,
}

pub fn parse_cert(der: &[u8]) -> Option<ParsedCert> {
    let mut outer = Reader::new(der);
    let (tag, _full, cert_val) = outer.der_tlv()?;
    if tag != 0x30 {
        return None;
    }
    let mut cert_r = Reader::new(cert_val);
    let (tbs_tag, _tbs_full, tbs) = cert_r.der_tlv()?;
    if tbs_tag != 0x30 {
        return None;
    }
    let mut f = Reader::new(tbs);
    let (first_tag, _, _) = f.der_tlv()?;
    // If the first field was not the version wrapper, it was the serial.
    // Re-walk so the field positions stay aligned.
    let mut f = Reader::new(tbs);
    if first_tag == 0xA0 {
        f.der_tlv()?;
    }
    f.der_tlv()?; // serial
    f.der_tlv()?; // signature algorithm
    let (itag, _issuer_full, issuer_val) = f.der_tlv()?;
    if itag != 0x30 {
        return None;
    }
    f.der_tlv()?; // validity
    let (stag, _subject_full, subject_val) = f.der_tlv()?;
    if stag != 0x30 {
        return None;
    }
    let (spki_tag, spki_full, _) = f.der_tlv()?;
    if spki_tag != 0x30 {
        return None;
    }
    Some(ParsedCert {
        spki: spki_full.to_vec(),
        issuer_dn: dn_text(issuer_val),
        subject_dn: dn_text(subject_val),
    })
}

fn dn_text(name_val: &[u8]) -> String {
    let mut r = Reader::new(name_val);
    let mut parts = Vec::new();
    while r.rest() > 0 {
        let Some((tag, _full, set_val)) = r.der_tlv() else {
            break;
        };
        if tag != 0x31 {
            continue;
        }
        let mut s = Reader::new(set_val);
        while s.rest() > 0 {
            let Some((at, _af, aval)) = s.der_tlv() else {
                break;
            };
            if at != 0x30 {
                continue;
            }
            let mut a = Reader::new(aval);
            let _ = a.der_tlv(); // oid
            if let Some((st, _sf, sval)) = a.der_tlv() {
                if matches!(st, 0x13 | 0x0c | 0x16 | 0x1e) {
                    if let Ok(text) = std::str::from_utf8(sval) {
                        let t = text.trim();
                        if !t.is_empty() {
                            parts.push(t.to_string());
                        }
                    }
                }
            }
        }
    }
    parts.join(", ")
}

#[derive(Debug, Clone, Default)]
pub struct RootSet {
    pub spki_sha256: Vec<String>,
    pub issuer_dn: Vec<String>,
}

impl RootSet {
    fn is_empty(&self) -> bool {
        self.spki_sha256.is_empty() && self.issuer_dn.is_empty()
    }
}

pub fn parse_roots_text(text: &str) -> Result<RootSet, String> {
    let mut roots = RootSet::default();
    let mut pem = String::new();
    let mut in_pem = false;
    for line in text.lines() {
        let t = line.trim();
        if t.starts_with("-----BEGIN ") {
            in_pem = true;
            pem.clear();
            continue;
        }
        if t.starts_with("-----END ") {
            in_pem = false;
            let der = b64_decode(&pem).ok_or_else(|| "trust root PEM is not valid base64".to_string())?;
            add_cert_as_root(&mut roots, &der)?;
            continue;
        }
        if in_pem {
            pem.push_str(t);
            continue;
        }
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if let Some(rest) = t.strip_prefix("spki-sha256") {
            let hex = rest.trim().trim_start_matches(':').trim();
            let raw = hex_decode(hex).ok_or_else(|| format!("bad spki-sha256 line: {hex}"))?;
            if raw.len() != 32 {
                return Err("spki-sha256 must be 32 bytes".to_string());
            }
            roots.spki_sha256.push(hex_encode(&raw));
        } else if let Some(rest) = t.strip_prefix("issuer-dn") {
            let dn = rest.trim().trim_start_matches(':').trim();
            if dn.is_empty() {
                return Err("issuer-dn line is empty".to_string());
            }
            roots.issuer_dn.push(dn.to_string());
        } else if t.chars().all(|c| c.is_ascii_hexdigit()) && t.len() == 64 {
            roots.spki_sha256.push(t.to_ascii_lowercase());
        } else {
            return Err(format!("unrecognized trust-root line: {t}"));
        }
    }
    Ok(roots)
}

fn add_cert_as_root(roots: &mut RootSet, der: &[u8]) -> Result<(), String> {
    let parsed = parse_cert(der).ok_or_else(|| "trust root certificate did not parse".to_string())?;
    roots.spki_sha256.push(hex_encode(&sha256(&parsed.spki)));
    if !parsed.subject_dn.is_empty() {
        roots.issuer_dn.push(parsed.subject_dn);
    }
    Ok(())
}

pub fn parse_chain_bytes(bytes: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    if bytes.is_empty() {
        return Err("chain file is empty".to_string());
    }
    let text = String::from_utf8_lossy(bytes);
    if text.contains("-----BEGIN ") {
        let mut chain = Vec::new();
        let mut pem = String::new();
        let mut in_pem = false;
        for line in text.lines() {
            let t = line.trim();
            if t.starts_with("-----BEGIN ") {
                in_pem = true;
                pem.clear();
                continue;
            }
            if t.starts_with("-----END ") {
                in_pem = false;
                let der = b64_decode(&pem).ok_or_else(|| "chain PEM is not valid base64".to_string())?;
                chain.push(der);
                continue;
            }
            if in_pem {
                pem.push_str(t);
            }
        }
        if chain.is_empty() {
            return Err("chain PEM contained no certificates".to_string());
        }
        return Ok(chain);
    }
    let mut chain = Vec::new();
    let mut r = Reader::new(bytes);
    while r.rest() > 0 {
        let start = r.i;
        let Some((tag, full, _)) = r.der_tlv() else {
            return Err("chain DER is truncated or garbage".to_string());
        };
        if tag != 0x30 {
            return Err("chain DER does not start with a SEQUENCE".to_string());
        }
        let _ = start;
        chain.push(full.to_vec());
    }
    Ok(chain)
}

pub fn classify_issuer(chain: &[Vec<u8>], roots: &RootSet) -> IssuerStatus {
    if chain.is_empty() {
        return IssuerStatus {
            status: "Withheld".to_string(),
            reason: "no certificate bytes".to_string(),
            spki_sha256: None,
            issuer_dn: None,
        };
    }
    if roots.is_empty() {
        return IssuerStatus {
            status: "Withheld".to_string(),
            reason: "no root list supplied; refusing to call the issuer private".to_string(),
            spki_sha256: None,
            issuer_dn: None,
        };
    }
    let mut last_hash = None;
    let mut last_dn = None;
    for der in chain {
        let Some(parsed) = parse_cert(der) else {
            continue;
        };
        let hash = hex_encode(&sha256(&parsed.spki));
        last_hash = Some(hash.clone());
        last_dn = Some(parsed.issuer_dn.clone());
        if roots.spki_sha256.iter().any(|h| h == &hash)
            || roots.issuer_dn.iter().any(|d| d == &parsed.issuer_dn || d == &parsed.subject_dn)
        {
            return IssuerStatus {
                status: "Public".to_string(),
                reason: "served chain matches a supplied public root".to_string(),
                spki_sha256: Some(hash),
                issuer_dn: Some(parsed.issuer_dn),
            };
        }
    }
    if last_hash.is_none() {
        return IssuerStatus {
            status: "Withheld".to_string(),
            reason: "certificate bytes did not parse".to_string(),
            spki_sha256: None,
            issuer_dn: None,
        };
    }
    IssuerStatus {
        status: "PrivateIssuer".to_string(),
        reason: "served chain root is not in the supplied public root list".to_string(),
        spki_sha256: last_hash,
        issuer_dn: last_dn,
    }
}

pub fn classify_pair(strict: &HelloOutcome, compat: &HelloOutcome) -> (Verdict, Vec<String>, String) {
    let strict_fail = matches!(
        strict,
        HelloOutcome::Silence
            | HelloOutcome::Closed
            | HelloOutcome::Unrecognized
            | HelloOutcome::Alert { .. }
    );
    let compat_ok = matches!(compat, HelloOutcome::ServerHello);
    let strict_ok = matches!(strict, HelloOutcome::ServerHello);
    let both_silence = matches!(strict, HelloOutcome::Silence) && matches!(compat, HelloOutcome::Silence);
    if both_silence {
        return (
            Verdict::NoEvidence,
            Vec::new(),
            "silent target: both ClientHello forms got no reply. This is NoEvidence, not Pass".to_string(),
        );
    }
    if strict_fail && compat_ok {
        return (
            Verdict::Finding,
            vec!["Ossification".to_string()],
            "strict TLS 1.3 ClientHello failed and the compatibility ClientHello got a ServerHello".to_string(),
        );
    }
    if strict_ok && compat_ok {
        return (
            Verdict::Pass,
            Vec::new(),
            "both ClientHello forms got a ServerHello".to_string(),
        );
    }
    if strict_ok && !compat_ok {
        return (
            Verdict::Finding,
            vec!["HelloDisagreement".to_string()],
            "the two ClientHello forms disagree. No winner is chosen".to_string(),
        );
    }
    let any_no_evidence = matches!(strict, HelloOutcome::NoEvidence { .. })
        || matches!(compat, HelloOutcome::NoEvidence { .. });
    if any_no_evidence {
        return (
            Verdict::NoEvidence,
            Vec::new(),
            "a probe could not be sent or the reply could not be read".to_string(),
        );
    }
    (
        Verdict::NoEvidence,
        Vec::new(),
        "neither ClientHello form produced a ServerHello".to_string(),
    )
}

fn merge_verdict(hello: Verdict, hello_findings: Vec<String>, issuer: &IssuerStatus) -> (Verdict, Vec<String>) {
    let mut findings = hello_findings;
    if issuer.status == "PrivateIssuer" {
        findings.push("PrivateIssuer".to_string());
    }
    if !findings.is_empty() {
        return (Verdict::Finding, findings);
    }
    if hello == Verdict::Pass && issuer.status != "Withheld" {
        return (Verdict::Pass, findings);
    }
    if hello == Verdict::Pass && issuer.status == "Public" {
        return (Verdict::Pass, findings);
    }
    if hello == Verdict::Pass && (issuer.status == "Withheld" || issuer.status == "not-checked") {
        // Issuer was not an applicable failed window when no roots were supplied.
        if issuer.reason.contains("no root list") || issuer.status == "not-checked" {
            return (Verdict::Pass, findings);
        }
        return (Verdict::Withheld, findings);
    }
    (hello, findings)
}

fn der_len(len: usize) -> Vec<u8> {
    if len < 128 {
        vec![len as u8]
    } else if len < 256 {
        vec![0x81, len as u8]
    } else {
        vec![0x82, (len >> 8) as u8, (len & 0xff) as u8]
    }
}

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut o = vec![tag];
    o.extend(der_len(content.len()));
    o.extend_from_slice(content);
    o
}

fn seq(content: &[u8]) -> Vec<u8> {
    tlv(0x30, content)
}

/// Stable fixture certificate. The subject and issuer text is "Test CA".
pub fn fixture_cert_der() -> Vec<u8> {
    let cn_oid = tlv(0x06, &[0x55, 0x04, 0x03]);
    let cn_val = tlv(0x13, b"Test CA");
    let mut at = cn_oid;
    at.extend_from_slice(&cn_val);
    let name = seq(&tlv(0x31, &seq(&at)));
    let rsa = tlv(0x06, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01]);
    let null = tlv(0x05, &[]);
    let mut alg_inner = rsa;
    alg_inner.extend_from_slice(&null);
    let alg = seq(&alg_inner);
    let mut spki_inner = alg;
    spki_inner.extend_from_slice(&tlv(0x03, &[0x00, 0x01, 0x02, 0x03, 0x04]));
    let spki = seq(&spki_inner);
    let sha = tlv(0x06, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b]);
    let mut sigalg_inner = sha;
    sigalg_inner.extend_from_slice(&null);
    let sigalg = seq(&sigalg_inner);
    let mut validity_inner = tlv(0x17, b"250101000000Z");
    validity_inner.extend_from_slice(&tlv(0x17, b"350101000000Z"));
    let validity = seq(&validity_inner);
    let version = tlv(0xA0, &tlv(0x02, &[0x02]));
    let serial = tlv(0x02, &[0x01]);
    let mut tbs_inner = version;
    tbs_inner.extend_from_slice(&serial);
    tbs_inner.extend_from_slice(&sigalg);
    tbs_inner.extend_from_slice(&name);
    tbs_inner.extend_from_slice(&validity);
    tbs_inner.extend_from_slice(&name);
    tbs_inner.extend_from_slice(&spki);
    let tbs = seq(&tbs_inner);
    let sig = tlv(0x03, &[0x00, 0xaa]);
    let mut cert_inner = tbs;
    cert_inner.extend_from_slice(&sigalg);
    cert_inner.extend_from_slice(&sig);
    seq(&cert_inner)
}

pub fn fixture_cert_spki_hex() -> String {
    let der = fixture_cert_der();
    let parsed = parse_cert(&der).expect("fixture cert parses");
    hex_encode(&sha256(&parsed.spki))
}

fn read_until(sock: &mut TcpStream, deadline: Instant, max: usize) -> Result<Vec<u8>, String> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 2048];
    while Instant::now() < deadline && buf.len() < max {
        let remain = deadline.saturating_duration_since(Instant::now());
        if remain.is_zero() {
            break;
        }
        sock.set_read_timeout(Some(remain)).map_err(|e| e.to_string())?;
        match sock.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock || e.kind() == std::io::ErrorKind::TimedOut => {
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {
                if buf.is_empty() {
                    return Err("connection reset".to_string());
                }
                break;
            }
            Err(e) => return Err(e.to_string()),
        }
    }
    Ok(buf)
}

fn outcome_from_bytes(bytes: &[u8], timed_out: bool, reset: bool) -> HelloOutcome {
    if reset && bytes.is_empty() {
        return HelloOutcome::Closed;
    }
    if bytes.is_empty() {
        return if timed_out { HelloOutcome::Silence } else { HelloOutcome::Closed };
    }
    let parsed = parse_flight(bytes);
    if parsed.saw_server_hello {
        HelloOutcome::ServerHello
    } else if parsed.saw_alert {
        HelloOutcome::Alert { description: parsed.alert_description.unwrap_or(0) }
    } else if parsed.recognized {
        HelloOutcome::Unrecognized
    } else {
        HelloOutcome::Unrecognized
    }
}

fn probe_once(addr: SocketAddr, mode: HelloMode, sni: &str, timeout: Duration) -> HelloOutcome {
    let mut sock = match TcpStream::connect_timeout(&addr, timeout) {
        Ok(s) => s,
        Err(e) => {
            return HelloOutcome::NoEvidence { reason: format!("connect failed: {e}") };
        }
    };
    let _ = sock.set_nodelay(true);
    let random = [0x22u8; 32];
    let hello = build_client_hello(mode, sni, &random);
    if let Err(e) = sock.write_all(&hello) {
        return HelloOutcome::NoEvidence { reason: format!("send failed: {e}") };
    }
    let deadline = Instant::now() + timeout;
    match read_until(&mut sock, deadline, 8192) {
        Ok(buf) => {
            let timed_out = Instant::now() >= deadline && buf.is_empty();
            outcome_from_bytes(&buf, timed_out || buf.is_empty(), false)
        }
        Err(e) if e.contains("reset") => HelloOutcome::Closed,
        Err(e) => HelloOutcome::NoEvidence { reason: e },
    }
}

fn probe_with_attempts(addr: SocketAddr, mode: HelloMode, sni: &str, timeout: Duration, attempts: u32) -> (HelloOutcome, u32) {
    let mut last = HelloOutcome::Silence;
    let mut used = 0u32;
    for n in 1..=attempts {
        used = n;
        last = probe_once(addr, mode, sni, timeout);
        if !matches!(last, HelloOutcome::Silence) {
            break;
        }
    }
    (last, used)
}

fn start_mock(scenario: TlsScenario, timeout: Duration, attempts: u32) -> Result<SocketAddr, String> {
    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    let slots = attempts.saturating_mul(4).saturating_add(4).max(4);
    std::thread::spawn(move || {
        for _ in 0..slots {
            let Ok((mut sock, _)) = listener.accept() else {
                break;
            };
            let _ = sock.set_read_timeout(Some(Duration::from_millis(1000)));
            let mut buf = Vec::new();
            let mut tmp = [0u8; 2048];
            let deadline = Instant::now() + Duration::from_millis(1000);
            while Instant::now() < deadline && buf.len() < 8192 {
                match sock.read(&mut tmp) {
                    Ok(0) => break,
                    Ok(n) => buf.extend_from_slice(&tmp[..n]),
                    Err(_) => break,
                }
                if client_session_id_len(&buf).is_some() {
                    break;
                }
            }
            let sid = client_session_id_len(&buf).unwrap_or(0);
            let respond = match scenario {
                TlsScenario::Ossify => sid > 0,
                TlsScenario::Silent => false,
                TlsScenario::BothOk | TlsScenario::PrivateIssuer | TlsScenario::PublicIssuer => true,
            };
            if respond {
                let _ = sock.write_all(&build_server_hello());
            } else {
                let hold = timeout + Duration::from_millis(400);
                std::thread::spawn(move || {
                    std::thread::sleep(hold);
                    drop(sock);
                });
            }
        }
    });
    Ok(addr)
}

fn ensure_crypto() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

#[derive(Debug)]
struct CaptureVerifier {
    certs: Mutex<Vec<Vec<u8>>>,
}

impl rustls::client::danger::ServerCertVerifier for CaptureVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        let mut chain = vec![end_entity.as_ref().to_vec()];
        for c in intermediates {
            chain.push(c.as_ref().to_vec());
        }
        if let Ok(mut g) = self.certs.lock() {
            *g = chain;
        }
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![
            rustls::SignatureScheme::RSA_PKCS1_SHA256,
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            rustls::SignatureScheme::RSA_PSS_SHA256,
            rustls::SignatureScheme::ED25519,
        ]
    }
}

pub fn fetch_chain(addr: SocketAddr, sni: &str, timeout: Duration) -> Result<Vec<Vec<u8>>, String> {
    ensure_crypto();
    let capture = Arc::new(CaptureVerifier { certs: Mutex::new(Vec::new()) });
    let config = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(capture.clone())
        .with_no_client_auth();
    let name: rustls::pki_types::ServerName<'static> = sni
        .to_string()
        .try_into()
        .map_err(|_| format!("SNI {sni} is not a DNS name"))?;
    let mut conn = rustls::ClientConnection::new(Arc::new(config), name).map_err(|e| e.to_string())?;
    let mut tcp = TcpStream::connect_timeout(&addr, timeout).map_err(|e| format!("chain connect failed: {e}"))?;
    let _ = tcp.set_read_timeout(Some(timeout));
    let _ = tcp.set_write_timeout(Some(timeout));
    let mut tls = rustls::Stream::new(&mut conn, &mut tcp);
    // A completed handshake is enough. A short write forces it.
    match tls.write_all(b"") {
        Ok(_) => {}
        Err(e) => {
            // rustls may error after the verifier already stored the chain.
            let _ = e;
        }
    }
    let certs = capture.certs.lock().map_err(|e| e.to_string())?.clone();
    if certs.is_empty() {
        return Err("TLS handshake did not present a certificate".to_string());
    }
    Ok(certs)
}

fn issuer_for(opts: &TlsAuditOpts, probed: Option<SocketAddr>, sni: &str, timeout: Duration) -> IssuerStatus {
    if let Some(scenario) = opts.mock_scenario {
        if opts.mock && scenario == TlsScenario::PrivateIssuer {
            let mut roots = RootSet::default();
            roots.spki_sha256.push("0000000000000000000000000000000000000000000000000000000000000000".to_string());
            return classify_issuer(&[fixture_cert_der()], &roots);
        }
        if opts.mock && scenario == TlsScenario::PublicIssuer {
            let mut roots = RootSet::default();
            roots.spki_sha256.push(fixture_cert_spki_hex());
            roots.issuer_dn.push("Test CA".to_string());
            return classify_issuer(&[fixture_cert_der()], &roots);
        }
    }
    let roots = if let Some(path) = &opts.trust_roots {
        match std::fs::read_to_string(path) {
            Ok(text) => match parse_roots_text(&text) {
                Ok(r) => r,
                Err(e) => {
                    return IssuerStatus {
                        status: "Withheld".to_string(),
                        reason: e,
                        spki_sha256: None,
                        issuer_dn: None,
                    };
                }
            },
            Err(e) => {
                return IssuerStatus {
                    status: "Withheld".to_string(),
                    reason: format!("cannot read trust roots: {e}"),
                    spki_sha256: None,
                    issuer_dn: None,
                };
            }
        }
    } else {
        RootSet::default()
    };
    if roots.is_empty() && opts.chain_file.is_none() {
        return IssuerStatus {
            status: "not-checked".to_string(),
            reason: "no root list supplied; refusing to call the issuer private".to_string(),
            spki_sha256: None,
            issuer_dn: None,
        };
    }
    let chain = if let Some(path) = &opts.chain_file {
        match std::fs::read(path) {
            Ok(b) => match parse_chain_bytes(&b) {
                Ok(c) => c,
                Err(e) => {
                    return IssuerStatus {
                        status: "Withheld".to_string(),
                        reason: e,
                        spki_sha256: None,
                        issuer_dn: None,
                    };
                }
            },
            Err(e) => {
                return IssuerStatus {
                    status: "Withheld".to_string(),
                    reason: format!("cannot read chain file: {e}"),
                    spki_sha256: None,
                    issuer_dn: None,
                };
            }
        }
    } else if let Some(addr) = probed {
        if opts.mock {
            return IssuerStatus {
                status: "Withheld".to_string(),
                reason: "mock hello probe does not present a certificate; pass --chain-file".to_string(),
                spki_sha256: None,
                issuer_dn: None,
            };
        }
        match fetch_chain(addr, sni, timeout) {
            Ok(c) => c,
            Err(e) => {
                return IssuerStatus {
                    status: "Withheld".to_string(),
                    reason: e,
                    spki_sha256: None,
                    issuer_dn: None,
                };
            }
        }
    } else {
        Vec::new()
    };
    classify_issuer(&chain, &roots)
}

fn refusal(bounds_err: &str, opts: &TlsAuditOpts) -> TlsAuditReport {
    TlsAuditReport {
        command: "tls-audit".to_string(),
        verdict: Verdict::Refusal,
        findings: Vec::new(),
        reason: bounds_err.to_string(),
        strict: HelloOutcome::NoEvidence { reason: bounds_err.to_string() },
        compatibility: HelloOutcome::NoEvidence { reason: bounds_err.to_string() },
        issuer: IssuerStatus {
            status: "Withheld".to_string(),
            reason: bounds_err.to_string(),
            spki_sha256: None,
            issuer_dn: None,
        },
        sni: opts.sni.clone().unwrap_or_default(),
        supplied_target: opts.target.clone(),
        probed: "none".to_string(),
        requested_timeout_ms: opts.timeout_ms,
        applied_timeout_ms: 0,
        requested_max_attempts: opts.max_attempts,
        applied_max_attempts: 0,
        attempts_used_strict: 0,
        attempts_used_compatibility: 0,
    }
}

pub fn audit(opts: &TlsAuditOpts) -> TlsAuditReport {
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
    let scenario = opts.mock_scenario.unwrap_or(TlsScenario::Ossify);
    let timeout = Duration::from_millis(bounds.applied_timeout_ms);
    let (addr, probed_label, sni) = if opts.mock {
        match start_mock(scenario, timeout, bounds.applied_max_attempts) {
            Ok(a) => (a, format!("{a}"), opts.sni.clone().unwrap_or_else(|| "localhost".to_string())),
            Err(e) => return refusal(&e, opts),
        }
    } else {
        let host = opts.target.clone().unwrap_or_default();
        let sni = opts.sni.clone().unwrap_or_else(|| host.clone());
        let specified = format!("{host}:{}", opts.port);
        match specified.to_socket_addrs() {
            Ok(mut it) => match it.next() {
                Some(a) => (a, specified, sni),
                None => return refusal("target did not resolve", opts),
            },
            Err(e) => return refusal(&format!("target did not resolve: {e}"), opts),
        }
    };
    let (strict, used_s) = probe_with_attempts(addr, HelloMode::Strict, &sni, timeout, bounds.applied_max_attempts);
    let (compat, used_c) = probe_with_attempts(addr, HelloMode::Compatibility, &sni, timeout, bounds.applied_max_attempts);
    let (hello_verdict, hello_findings, hello_reason) = classify_pair(&strict, &compat);
    let issuer = issuer_for(opts, Some(addr), &sni, timeout);
    let (verdict, findings) = merge_verdict(hello_verdict, hello_findings, &issuer);
    let reason = if findings.iter().any(|f| f == "PrivateIssuer") && !findings.iter().any(|f| f == "Ossification") {
        issuer.reason.clone()
    } else if findings.iter().any(|f| f == "Ossification") {
        hello_reason
    } else if verdict == Verdict::Withheld {
        issuer.reason.clone()
    } else {
        hello_reason
    };
    TlsAuditReport {
        command: "tls-audit".to_string(),
        verdict,
        findings,
        reason,
        strict,
        compatibility: compat,
        issuer,
        sni,
        supplied_target: opts.target.clone(),
        probed: probed_label,
        requested_timeout_ms: bounds.requested_timeout_ms,
        applied_timeout_ms: bounds.applied_timeout_ms,
        requested_max_attempts: bounds.requested_max_attempts,
        applied_max_attempts: bounds.applied_max_attempts,
        attempts_used_strict: used_s,
        attempts_used_compatibility: used_c,
    }
}

pub fn report_text(r: &TlsAuditReport) -> String {
    format!(
        "TLS audit verdict: {:?}\nStrict ClientHello: {:?}\nCompatibility ClientHello: {:?}\nFindings: {:?}\nIssuer: {} {}\nProbed: {}\nTimeout ms applied: {}\nAttempts applied: {}",
        r.verdict, r.strict, r.compatibility, r.findings, r.issuer.status, r.issuer.reason, r.probed, r.applied_timeout_ms, r.applied_max_attempts
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_the_abc_vector() {
        let got = hex_encode(&sha256(b"abc"));
        assert_eq!(got, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }

    #[test]
    fn strict_hello_has_empty_session_id_and_no_ccs_record() {
        let bytes = build_client_hello(HelloMode::Strict, "localhost", &[0x22; 32]);
        assert_eq!(client_session_id_len(&bytes), Some(0));
        assert!(!bytes.windows(6).any(|w| w == [20, 3, 3, 0, 1, 1]));
    }

    #[test]
    fn compatibility_hello_has_session_id_and_ccs() {
        let bytes = build_client_hello(HelloMode::Compatibility, "localhost", &[0x22; 32]);
        assert_eq!(client_session_id_len(&bytes), Some(32));
        assert!(bytes.windows(6).any(|w| w == [20, 3, 3, 0, 1, 1]));
    }

    #[test]
    fn parser_reads_server_hello_alert_and_certificate() {
        let sh = build_server_hello();
        let parsed = parse_flight(&sh);
        assert!(parsed.saw_server_hello);
        assert!(!parsed.truncated);

        let alert = [21u8, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28];
        let ap = parse_flight(&alert);
        assert!(ap.saw_alert);
        assert_eq!(ap.alert_description, Some(0x28));

        let cert = fixture_cert_der();
        let mut list = Vec::new();
        let n = cert.len();
        list.push((n >> 16) as u8);
        list.push((n >> 8) as u8);
        list.push(n as u8);
        list.extend_from_slice(&cert);
        let mut hs_body = Vec::new();
        let ln = list.len();
        hs_body.push((ln >> 16) as u8);
        hs_body.push((ln >> 8) as u8);
        hs_body.push(ln as u8);
        hs_body.extend_from_slice(&list);
        let mut hs = vec![HS_CERTIFICATE];
        let hn = hs_body.len();
        hs.push((hn >> 16) as u8);
        hs.push((hn >> 8) as u8);
        hs.push(hn as u8);
        hs.extend_from_slice(&hs_body);
        let mut rec = vec![TLS_CONTENT_HANDSHAKE, 0x03, 0x03];
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        let cp = parse_flight(&rec);
        assert!(cp.saw_certificate);
        assert_eq!(cp.certificates.len(), 1);
        assert!(parse_cert(&cp.certificates[0]).is_some());
    }

    #[test]
    fn parser_does_not_panic_on_truncated_or_garbage() {
        let samples: [&[u8]; 5] = [&[], &[0x16], &[0x16, 0x03, 0x03, 0x00, 0x20, 0x02], &[0xff, 0x00, 0x01], &[0x15, 0x03, 0x03, 0xff, 0xff]];
        for s in samples {
            let _ = parse_flight(s);
        }
        assert!(parse_flight(&[0x16, 0x03]).truncated);
        assert!(parse_cert(&[0x30, 0x02, 0x01]).is_none());
        assert!(parse_cert(&[]).is_none());
        assert!(parse_certificate_message(&[0x00, 0x00]).is_none());
    }

    #[test]
    fn private_issuer_needs_a_root_list() {
        let chain = vec![fixture_cert_der()];
        let empty = classify_issuer(&chain, &RootSet::default());
        assert_eq!(empty.status, "Withheld");
        assert!(empty.reason.contains("refusing to call the issuer private"));
        let mut roots = RootSet::default();
        roots.issuer_dn.push("Some Other CA".to_string());
        let priv_i = classify_issuer(&chain, &roots);
        assert_eq!(priv_i.status, "PrivateIssuer");
        roots.issuer_dn.push("Test CA".to_string());
        let public = classify_issuer(&chain, &roots);
        assert_eq!(public.status, "Public");
    }

    #[test]
    fn only_strict_failure_is_ossification_and_silence_is_not_pass() {
        let (v, f, _) = classify_pair(&HelloOutcome::Silence, &HelloOutcome::ServerHello);
        assert_eq!(v, Verdict::Finding);
        assert_eq!(f, vec!["Ossification".to_string()]);
        let (v, f, reason) = classify_pair(&HelloOutcome::Silence, &HelloOutcome::Silence);
        assert_eq!(v, Verdict::NoEvidence);
        assert!(f.is_empty());
        assert!(reason.contains("NoEvidence"));
        assert_ne!(v, Verdict::Pass);
    }

    #[test]
    fn mock_ossify_and_silent_and_private_issuer() {
        let oss = audit(&TlsAuditOpts {
            target: Some("203.0.113.5".to_string()),
            port: 443,
            sni: None,
            timeout_ms: 300,
            max_attempts: 1,
            trust_roots: None,
            chain_file: None,
            mock: true,
            mock_scenario: Some(TlsScenario::Ossify),
        });
        assert_eq!(oss.verdict, Verdict::Finding);
        assert!(oss.findings.iter().any(|f| f == "Ossification"));
        assert_eq!(oss.supplied_target.as_deref(), Some("203.0.113.5"));
        assert!(oss.probed.starts_with("127.0.0.1"));
        assert!(oss.issuer.reason.contains("refusing to call the issuer private"));

        let started = Instant::now();
        let silent = audit(&TlsAuditOpts {
            target: None,
            port: 443,
            sni: None,
            timeout_ms: 200,
            max_attempts: 2,
            trust_roots: None,
            chain_file: None,
            mock: true,
            mock_scenario: Some(TlsScenario::Silent),
        });
        let elapsed = started.elapsed();
        assert_eq!(silent.verdict, Verdict::NoEvidence);
        assert!(silent.findings.is_empty());
        assert_ne!(silent.verdict, Verdict::Pass);
        assert!(elapsed >= Duration::from_millis(300), "elapsed {elapsed:?}");
        assert!(elapsed < Duration::from_millis(3000), "elapsed {elapsed:?}");
        assert_eq!(silent.attempts_used_strict, 2);

        let private = audit(&TlsAuditOpts {
            target: None,
            port: 443,
            sni: None,
            timeout_ms: 400,
            max_attempts: 1,
            trust_roots: None,
            chain_file: None,
            mock: true,
            mock_scenario: Some(TlsScenario::PrivateIssuer),
        });
        assert_eq!(private.verdict, Verdict::Finding);
        assert!(private.findings.iter().any(|f| f == "PrivateIssuer"));

        let public = audit(&TlsAuditOpts {
            target: None,
            port: 443,
            sni: None,
            timeout_ms: 400,
            max_attempts: 1,
            trust_roots: None,
            chain_file: None,
            mock: true,
            mock_scenario: Some(TlsScenario::PublicIssuer),
        });
        assert_eq!(public.verdict, Verdict::Pass);
        assert_eq!(public.issuer.status, "Public");
    }

    #[test]
    fn missing_target_and_bad_bounds_refuse() {
        let r = audit(&TlsAuditOpts {
            target: None,
            port: 443,
            sni: None,
            timeout_ms: 200,
            max_attempts: 1,
            trust_roots: None,
            chain_file: None,
            mock: false,
            mock_scenario: None,
        });
        assert_eq!(r.verdict, Verdict::Refusal);
        assert!(r.reason.contains("--target"));
        let r = audit(&TlsAuditOpts {
            target: Some("127.0.0.1".to_string()),
            port: 1,
            sni: None,
            timeout_ms: 0,
            max_attempts: 1,
            trust_roots: None,
            chain_file: None,
            mock: false,
            mock_scenario: None,
        });
        assert_eq!(r.verdict, Verdict::Refusal);
        assert!(r.reason.contains("timeout-ms"));
    }

    #[test]
    fn caps_are_visible() {
        let r = audit(&TlsAuditOpts {
            target: None,
            port: 443,
            sni: Some("localhost".to_string()),
            timeout_ms: 90_000,
            max_attempts: 9,
            trust_roots: None,
            chain_file: None,
            mock: true,
            mock_scenario: Some(TlsScenario::BothOk),
        });
        assert_eq!(r.applied_timeout_ms, probe_bounds::MAX_TIMEOUT_MS);
        assert_eq!(r.applied_max_attempts, probe_bounds::MAX_ATTEMPTS);
        assert_eq!(r.requested_max_attempts, 9);
        assert_eq!(r.sni, "localhost");
        assert_eq!(r.verdict, Verdict::Pass);
    }
}
