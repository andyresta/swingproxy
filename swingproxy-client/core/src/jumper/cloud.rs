//! Jumper Cloud: use a jumper over the internet, through the SwingPRO server
//! both PCs already use (same server link). The server only joins two
//! streams (see `swingproxy_protocol::hub`); inside, the two PCs speak TLS to
//! each other with their own keys, so the server cannot read or pose as either.
//!
//! Pairing, once per PC: the jumper shows a code (`ABCD-EFGH-JKLM-NPQR-STUV`)
//! made of its id (which jumper, 40 bits) and a one-time secret (60 bits,
//! valid [`CODE_VALID`], [`CODE_TRIES`] wrong tries). The other PC joins that
//! jumper, and both prove they know the secret with an HMAC over the TLS
//! session's exported key: someone in the middle (the server included) has a
//! different session on each side, so it can neither pass the proof along
//! nor learn the secret from it. Then each keeps the other's certificate:
//! afterwards only that certificate is accepted, on both sides.

use super::{JumperEntry, PATH, PORT, PinnedCert};
use crate::link::Endpoint;
use crate::tunnel::Tunnel;
use sha2::{Digest, Sha256};
use std::io;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use swingproxy_protocol::{Addr, MuxStream};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// How long a pairing code works.
pub const CODE_VALID: Duration = Duration::from_secs(10 * 60);
/// Wrong tries before a code stops working.
pub const CODE_TRIES: u32 = 5;
/// Prefix of a cloud jumper's address in the settings.
pub const PREFIX: &str = "cloud:";
/// Name the TLS between the two PCs is made for (both certificates carry it).
const TLS_NAME: &str = "swingpro-jumper";
/// Time for the whole way to a jumper (server, the jumper answering, TLS).
pub const OPEN_TIMEOUT: Duration = Duration::from_secs(25);
const EXPORT_LABEL: &[u8] = b"EXPORTER-swingpro-pair";
const MAX_LINE: usize = 512;

/// Crockford base32: no I, L, O, U (nothing to misread).
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

fn random(buf: &mut [u8]) {
    #[allow(deprecated)]
    let p = rustls::crypto::ring::default_provider();
    p.secure_random.fill(buf).expect("OS random generator unavailable");
}

/// `n` base32 characters from the bits of `bytes`.
fn base32(bytes: &[u8], n: usize) -> String {
    let mut out = String::with_capacity(n);
    let (mut acc, mut bits) = (0u64, 0u32);
    let mut it = bytes.iter();
    while out.len() < n {
        if bits < 5 {
            acc = (acc << 8) | u64::from(*it.next().unwrap_or(&0));
            bits += 8;
        }
        bits -= 5;
        out.push(ALPHABET[((acc >> bits) & 31) as usize] as char);
    }
    out
}

/// A jumper's id: from its certificate, so it never changes.
pub fn jumper_id(cert: &[u8]) -> String {
    base32(&Sha256::digest(cert)[..5], 8).to_ascii_lowercase()
}

/// A pairing code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairCode {
    /// Which jumper (lowercase, as the server knows it).
    pub id: String,
    /// The one-time secret.
    pub secret: String,
}

impl PairCode {
    pub fn new(id: &str) -> PairCode {
        let mut b = [0u8; 8];
        random(&mut b);
        PairCode { id: id.to_string(), secret: base32(&b, 12) }
    }

    /// Typed by people: case, dashes and spaces do not matter; O is 0, I and L are 1.
    pub fn parse(s: &str) -> Result<PairCode, String> {
        let clean: String = s
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .map(|c| match c.to_ascii_uppercase() {
                'O' => '0',
                'I' | 'L' => '1',
                c => c,
            })
            .collect();
        if clean.len() != 20 || !clean.bytes().all(|b| ALPHABET.contains(&b)) {
            return Err("kode tidak valid (20 huruf/angka, seperti ABCD-EFGH-JKLM-NPQR-STUV)".into());
        }
        Ok(PairCode { id: clean[..8].to_ascii_lowercase(), secret: clean[8..].to_string() })
    }

    /// For people: `ABCD-EFGH-JKLM-NPQR-STUV`.
    pub fn show(&self) -> String {
        let all = format!("{}{}", self.id.to_ascii_uppercase(), self.secret);
        all.as_bytes().chunks(4).map(|c| String::from_utf8_lossy(c).into_owned()).collect::<Vec<_>>().join("-")
    }

    /// Whether `s` looks like a code rather than an address.
    pub fn looks_like(s: &str) -> bool {
        PairCode::parse(s).is_ok() && s.trim().contains('-')
    }
}

fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        k[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let (mut inner, mut outer) = (Sha256::new(), Sha256::new());
    inner.update(k.map(|b| b ^ 0x36));
    for p in parts {
        inner.update(p);
    }
    outer.update(k.map(|b| b ^ 0x5c));
    outer.update(inner.finalize());
    outer.finalize().into()
}

/// Proof that `role` knows `secret`, bound to one TLS session.
fn proof(secret: &str, role: &str, session: &[u8; 32]) -> String {
    hex(&hmac_sha256(secret.as_bytes(), &[role.as_bytes(), b"|", session]))
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

pub(crate) fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok()).collect()
}

/// This PC's own key for one cloud jumper (made when pairing).
pub struct Identity {
    pub cert: Vec<u8>,
    pub key: Vec<u8>,
}

impl Identity {
    pub fn new() -> io::Result<Identity> {
        let ck = rcgen::generate_simple_self_signed(vec![TLS_NAME.into()]).map_err(io::Error::other)?;
        Ok(Identity { cert: ck.cert.der().to_vec(), key: ck.signing_key.serialize_der() })
    }

    fn of(e: &JumperEntry) -> io::Result<Identity> {
        match (unhex(&e.cert), unhex(&e.key)) {
            (Some(cert), Some(key)) if !cert.is_empty() && !key.is_empty() => Ok(Identity { cert, key }),
            _ => Err(io::Error::new(io::ErrorKind::InvalidData, "kunci Jumper Cloud rusak: hapus lalu pasangkan lagi")),
        }
    }
}

/// TLS to a cloud jumper: showing our certificate, accepting only `pin`
/// (or any while pairing: then what it showed lands in `seen`).
pub(crate) fn connector(me: &Identity, pin: &str, seen: Arc<Mutex<String>>) -> io::Result<tokio_rustls::TlsConnector> {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = Arc::new(PinnedCert { pin: pin.to_ascii_lowercase(), seen, provider: provider.clone() });
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(io::Error::other)?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_auth_cert(vec![CertificateDer::from(me.cert.clone())], PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(me.key.clone())))
        .map_err(io::Error::other)?;
    Ok(tokio_rustls::TlsConnector::from(Arc::new(cfg)))
}

/// The settings entry's connector (an already paired jumper).
pub(crate) fn connector_for(e: &JumperEntry) -> io::Result<tokio_rustls::TlsConnector> {
    connector(&Identity::of(e)?, &e.pin, Arc::default())
}

/// The jumper's end: its certificate, any client certificate (checked
/// against the paired ones after the handshake). TLS 1.3 only.
pub(crate) fn acceptor(cert: Vec<u8>, key: Vec<u8>) -> io::Result<tokio_rustls::TlsAcceptor> {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(io::Error::other)?
        .with_client_cert_verifier(Arc::new(AnyClient { provider }))
        .with_single_cert(vec![CertificateDer::from(cert)], PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key)))
        .map_err(io::Error::other)?;
    Ok(tokio_rustls::TlsAcceptor::from(Arc::new(cfg)))
}

/// Requires a client certificate and its signature; which certificates
/// are welcome is decided afterwards (the paired list can change any time).
#[derive(Debug)]
struct AnyClient {
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl rustls::server::danger::ClientCertVerifier for AnyClient {
    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::server::danger::ClientCertVerified, rustls::Error> {
        Ok(rustls::server::danger::ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

/// The relay names on the server.
pub(crate) fn relay(verb: &str, id: &str) -> Addr {
    Addr::Domain(format!("{verb}.{id}.relay.swingpro"), 0)
}

/// A server that does not know the relay names (an older version).
pub(crate) fn server_error(e: io::Error) -> io::Error {
    let msg = e.to_string();
    if e.kind() == io::ErrorKind::ConnectionRefused && !msg.starts_with("relay:") {
        return io::Error::new(io::ErrorKind::Unsupported, "server VPN belum mendukung Jumper Cloud (perbarui swingproxy-server di VPS)");
    }
    match msg.strip_prefix("relay: ") {
        Some(m) => io::Error::new(e.kind(), m.to_string()),
        None => e,
    }
}

/// Is cloud jumper `id` online at the server?
pub async fn ping(server: &Tunnel, id: &str) -> io::Result<()> {
    server.open_tcp_confirmed(&relay("ping", id)).await.map(drop).map_err(server_error)
}

/// What the PC says first, inside the TLS.
pub(crate) enum Hello<'a> {
    /// Already paired.
    Use,
    /// Pairing with a code; `name`: this computer's name.
    Pair { secret: &'a str, name: &'a str },
}

async fn read_line<S: AsyncRead + Unpin>(s: &mut S) -> io::Result<String> {
    let mut line = Vec::new();
    loop {
        let b = s.read_u8().await?;
        if b == b'\n' {
            return Ok(String::from_utf8_lossy(&line).trim().to_string());
        }
        if line.len() >= MAX_LINE {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "baris terlalu panjang"));
        }
        line.push(b);
    }
}

fn session_key<S>(conn: &rustls::ConnectionCommon<S>) -> io::Result<[u8; 32]> {
    conn.export_keying_material([0u8; 32], EXPORT_LABEL, None).map_err(io::Error::other)
}

/// Through the server to jumper `id`, TLS with it, then `hello`. Returns
/// the TLS stream (ready for the jumper protocol) and what the jumper
/// added after `OK` (its name, when pairing).
pub(crate) async fn open(
    server: &Tunnel,
    id: &str,
    tls: &tokio_rustls::TlsConnector,
    hello: Hello<'_>,
) -> io::Result<(tokio_rustls::client::TlsStream<MuxStream>, String)> {
    let s = server.open_tcp_confirmed(&relay("join", id)).await.map_err(server_error)?;
    let name = rustls::pki_types::ServerName::try_from(TLS_NAME).map_err(io::Error::other)?;
    let mut t = tls.connect(name, s).await?;
    let key = session_key(t.get_ref().1)?;
    let expect = match hello {
        Hello::Use => {
            t.write_all(b"SWP1 USE\n").await?;
            None
        }
        Hello::Pair { secret, name } => {
            let name: String = name.chars().filter(|c| !c.is_control()).take(64).collect();
            t.write_all(format!("SWP1 PAIR {} {name}\n", proof(secret, "pc", &key)).as_bytes()).await?;
            Some(proof(secret, "jumper", &key))
        }
    };
    t.flush().await?;
    let line = read_line(&mut t).await?;
    let rest = match line.strip_prefix("OK") {
        Some(r) => r.trim().to_string(),
        None => {
            let why = line.strip_prefix("NO").map(str::trim).filter(|w| !w.is_empty()).unwrap_or("jumper menolak");
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, why.to_string()));
        }
    };
    let Some(expect) = expect else { return Ok((t, rest)) };
    // The jumper proves it knows the secret too (not someone posing as it).
    let (got, name) = rest.split_once(' ').unwrap_or((&rest, ""));
    if !ct_eq(got.as_bytes(), expect.as_bytes()) {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "jawaban jumper tidak cocok dengan kode"));
    }
    Ok((t, name.trim().to_string()))
}

/// Pairs this PC with the jumper that showed `code`, through the server
/// of `link`; the result goes into the jumper list.
pub async fn pair(link: &str, code: &str, direct: crate::direct::DirectNet) -> Result<JumperEntry, String> {
    let code = PairCode::parse(code)?;
    let ep = Endpoint::parse(link).map_err(|_| "Jumper Cloud perlu link server VPN yang valid di pengaturan".to_string())?;
    let server = Tunnel::new(ep, Arc::default(), Arc::default());
    server.set_direct(direct);
    let me = Identity::new().map_err(|e| e.to_string())?;
    let seen = Arc::new(Mutex::new(String::new()));
    let tls = connector(&me, "", seen.clone()).map_err(|e| e.to_string())?;
    let here = super::computer_name();
    let r = tokio::time::timeout(OPEN_TIMEOUT, open(&server, &code.id, &tls, Hello::Pair { secret: &code.secret, name: &here })).await;
    server.close().await;
    let (_, name) = r.map_err(|_| "jumper tidak menjawab (timeout)".to_string())?.map_err(|e| e.to_string())?;
    let pin = seen.lock().unwrap().clone();
    Ok(JumperEntry { addr: format!("{PREFIX}{}", code.id.to_ascii_uppercase()), name, pin, cert: hex(&me.cert), key: hex(&me.key) })
}

/// What the jumper's end decides about the first line.
pub(crate) enum Verdict {
    /// A paired PC (its fingerprint).
    Known(String),
    /// Paired just now with the code: (fingerprint, its name).
    Paired(String, String),
}

/// The jumper's end of [`open`]: who is this, and may it come in?
/// `paired`: is this fingerprint welcome; `code`: the pairing code on
/// screen, if any (taken when used, a try counted when wrong).
pub(crate) async fn welcome<S: AsyncRead + AsyncWrite + Unpin>(
    t: &mut tokio_rustls::server::TlsStream<S>,
    paired: impl Fn(&str) -> bool,
    code: impl FnOnce(&dyn Fn(&str) -> bool) -> bool,
    my_name: &str,
) -> io::Result<Verdict> {
    let fp = match t.get_ref().1.peer_certificates().and_then(|c| c.first()) {
        Some(c) => super::fingerprint(c),
        None => return Err(io::Error::new(io::ErrorKind::PermissionDenied, "tanpa sertifikat")),
    };
    let key = session_key(t.get_ref().1)?;
    let line = read_line(t).await?;
    let mut parts = line.splitn(4, ' ');
    let verdict = match (parts.next(), parts.next()) {
        (Some("SWP1"), Some("USE")) if paired(&fp) => Ok(Verdict::Known(fp)),
        (Some("SWP1"), Some("USE")) => Err("perangkat ini belum dipasangkan (atau sudah dicabut): pasangkan lagi dengan kode"),
        (Some("SWP1"), Some("PAIR")) => {
            let got = parts.next().unwrap_or("").to_string();
            let name: String = parts.next().unwrap_or("").chars().filter(|c| !c.is_control()).take(64).collect();
            let answer = std::cell::RefCell::new(None);
            let ok = code(&|secret: &str| {
                let good = ct_eq(got.as_bytes(), proof(secret, "pc", &key).as_bytes());
                if good {
                    *answer.borrow_mut() = Some(proof(secret, "jumper", &key));
                }
                good
            });
            match (ok, answer.into_inner()) {
                (true, Some(a)) => {
                    let me: String = my_name.chars().filter(|c| !c.is_control()).take(64).collect();
                    t.write_all(format!("OK {a} {me}\n").as_bytes()).await?;
                    t.flush().await?;
                    return Ok(Verdict::Paired(fp, if name.is_empty() { "PC".into() } else { name }));
                }
                _ => Err("kode salah atau sudah kedaluwarsa: buat kode baru di PC jumper"),
            }
        }
        _ => Err("permintaan tidak dikenal"),
    };
    match verdict {
        Ok(v) => {
            t.write_all(b"OK\n").await?;
            t.flush().await?;
            Ok(v)
        }
        Err(why) => {
            let _ = t.write_all(format!("NO {why}\n").as_bytes()).await;
            let _ = t.flush().await;
            Err(io::Error::new(io::ErrorKind::PermissionDenied, why))
        }
    }
}

/// The endpoint the jumper protocol is spoken to inside the TLS (no real host).
pub(crate) fn inner_endpoint() -> Endpoint {
    Endpoint { host: TLS_NAME.into(), port: PORT, path: PATH.into(), tls: false, token: String::new() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes() {
        let c = PairCode::new("ab12cd34");
        let shown = c.show();
        assert_eq!(shown.len(), 24);
        assert_eq!(shown.matches('-').count(), 4);
        assert_eq!(PairCode::parse(&shown).unwrap(), c);
        assert_eq!(PairCode::parse(&shown.to_lowercase().replace('-', " ")).unwrap(), c);
        assert!(PairCode::looks_like(&shown));
        assert!(!PairCode::looks_like("192.168.1.20"));
        assert!(PairCode::parse("ABCD-EFGH").is_err());
        assert!(PairCode::parse("ABCD-EFGH-JKLM-NPQR-STUU").is_err(), "U is not in the alphabet");
        // Misread letters still work.
        let o = PairCode::parse("0000-0000-0000-0000-0001").unwrap();
        assert_eq!(PairCode::parse("OOOO-OOOO-OOOO-OOOO-OOOI").unwrap(), o);
        assert_ne!(PairCode::new("ab12cd34").secret, PairCode::new("ab12cd34").secret);
    }

    #[test]
    fn ids_are_stable_and_short() {
        let a = jumper_id(b"cert one");
        assert_eq!(a, jumper_id(b"cert one"));
        assert_ne!(a, jumper_id(b"cert two"));
        assert_eq!(a.len(), 8);
        assert!(a.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()));
    }

    #[test]
    fn hmac_matches_rfc4231() {
        // RFC 4231 test case 2.
        let mac = hmac_sha256(b"Jefe", &[b"what do ya want ", b"for nothing?"]);
        assert_eq!(hex(&mac), "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
        assert_eq!(unhex(&hex(&[0, 1, 254, 255])).unwrap(), vec![0, 1, 254, 255]);
        assert!(unhex("abc").is_none());
    }
}
