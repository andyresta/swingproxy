use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

/// A destination: either a literal socket address or a host name that the
/// *server* resolves (so DNS blocking on the local network has no effect).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Addr {
    Socket(SocketAddr),
    Domain(String, u16),
}

const ATYP_V4: u8 = 1;
const ATYP_DOMAIN: u8 = 3;
const ATYP_V6: u8 = 4;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddrError(pub &'static str);

impl fmt::Display for AddrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for AddrError {}

impl Addr {
    pub fn port(&self) -> u16 {
        match self {
            Addr::Socket(s) => s.port(),
            Addr::Domain(_, p) => *p,
        }
    }

    /// Appends the SOCKS5-style encoding (`atyp`, address, big endian port).
    pub fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Addr::Socket(SocketAddr::V4(a)) => {
                out.push(ATYP_V4);
                out.extend_from_slice(&a.ip().octets());
                out.extend_from_slice(&a.port().to_be_bytes());
            }
            Addr::Socket(SocketAddr::V6(a)) => {
                out.push(ATYP_V6);
                out.extend_from_slice(&a.ip().octets());
                out.extend_from_slice(&a.port().to_be_bytes());
            }
            Addr::Domain(d, p) => {
                let bytes = d.as_bytes();
                let len = bytes.len().min(255);
                out.push(ATYP_DOMAIN);
                out.push(len as u8);
                out.extend_from_slice(&bytes[..len]);
                out.extend_from_slice(&p.to_be_bytes());
            }
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(32);
        self.encode(&mut v);
        v
    }

    /// Decodes an address from the start of `buf`, returning it together with
    /// the number of bytes consumed.
    pub fn decode(buf: &[u8]) -> Result<(Addr, usize), AddrError> {
        let short = AddrError("address truncated");
        let atyp = *buf.first().ok_or(short.clone())?;
        match atyp {
            ATYP_V4 => {
                let b = buf.get(1..7).ok_or(short)?;
                let ip = Ipv4Addr::new(b[0], b[1], b[2], b[3]);
                let port = u16::from_be_bytes([b[4], b[5]]);
                Ok((Addr::Socket(SocketAddr::V4(SocketAddrV4::new(ip, port))), 7))
            }
            ATYP_V6 => {
                let b = buf.get(1..19).ok_or(short)?;
                let mut o = [0u8; 16];
                o.copy_from_slice(&b[..16]);
                let port = u16::from_be_bytes([b[16], b[17]]);
                Ok((Addr::Socket(SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::from(o), port, 0, 0))), 19))
            }
            ATYP_DOMAIN => {
                let len = *buf.get(1).ok_or(short.clone())? as usize;
                let b = buf.get(2..2 + len + 2).ok_or(short)?;
                let name = std::str::from_utf8(&b[..len]).map_err(|_| AddrError("domain is not utf-8"))?;
                if name.is_empty() {
                    return Err(AddrError("empty domain"));
                }
                let port = u16::from_be_bytes([b[len], b[len + 1]]);
                Ok((Addr::Domain(name.to_string(), port), 2 + len + 2))
            }
            _ => Err(AddrError("unknown address type")),
        }
    }
}

impl fmt::Display for Addr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Addr::Socket(s) => write!(f, "{s}"),
            Addr::Domain(d, p) => write!(f, "{d}:{p}"),
        }
    }
}

impl From<SocketAddr> for Addr {
    fn from(s: SocketAddr) -> Self {
        Addr::Socket(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let cases = [
            Addr::Socket("1.2.3.4:443".parse().unwrap()),
            Addr::Socket("[2001:db8::1]:8080".parse().unwrap()),
            Addr::Domain("github.com".into(), 443),
        ];
        for a in cases {
            let mut v = a.to_bytes();
            v.extend_from_slice(b"rest");
            let (b, n) = Addr::decode(&v).unwrap();
            assert_eq!(a, b);
            assert_eq!(&v[n..], b"rest");
        }
    }

    #[test]
    fn truncated() {
        assert!(Addr::decode(&[1, 2, 3]).is_err());
        assert!(Addr::decode(&[3, 10, b'a']).is_err());
        assert!(Addr::decode(&[]).is_err());
    }
}
