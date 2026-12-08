//! Frame layout (one WebSocket binary message = one frame):
//!
//! ```text
//! +--------+----------------+-------------------+
//! | kind u8| stream id u32  | payload ...       |
//! +--------+----------------+-------------------+
//! ```

use bytes::{BufMut, Bytes, BytesMut};

pub const HEADER_LEN: usize = 5;

/// client -> server: open a TCP stream. payload = [`crate::Addr`]
pub const OPEN_TCP: u8 = 0x01;
/// client -> server: open a UDP session. payload = empty
pub const OPEN_UDP: u8 = 0x02;
/// server -> client: the stream/session is ready
pub const OPEN_OK: u8 = 0x03;
/// server -> client: could not open. payload = utf-8 reason
pub const OPEN_ERR: u8 = 0x04;
/// both: stream data
pub const DATA: u8 = 0x05;
/// both: sender will not write any more (half close)
pub const FIN: u8 = 0x06;
/// both: abort the stream in both directions
pub const RST: u8 = 0x07;
/// both: receiver consumed data, payload = u32 credit increment
pub const WINDOW: u8 = 0x08;
/// both: UDP datagram. payload = [`crate::Addr`] + datagram.
/// client -> server the address is the destination, server -> client the source.
pub const UDP_DATA: u8 = 0x09;

pub fn encode(kind: u8, id: u32, payload: &[u8]) -> Bytes {
    let mut b = BytesMut::with_capacity(HEADER_LEN + payload.len());
    b.put_u8(kind);
    b.put_u32(id);
    b.put_slice(payload);
    b.freeze()
}

pub fn encode2(kind: u8, id: u32, a: &[u8], b2: &[u8]) -> Bytes {
    let mut b = BytesMut::with_capacity(HEADER_LEN + a.len() + b2.len());
    b.put_u8(kind);
    b.put_u32(id);
    b.put_slice(a);
    b.put_slice(b2);
    b.freeze()
}

/// Splits a raw frame into `(kind, id, payload)` without copying the payload.
pub fn decode(mut raw: Bytes) -> Option<(u8, u32, Bytes)> {
    if raw.len() < HEADER_LEN {
        return None;
    }
    let kind = raw[0];
    let id = u32::from_be_bytes([raw[1], raw[2], raw[3], raw[4]]);
    let payload = raw.split_off(HEADER_LEN);
    Some((kind, id, payload))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let f = encode(DATA, 0xdead_beef, b"hello");
        let (k, id, p) = decode(f).unwrap();
        assert_eq!(k, DATA);
        assert_eq!(id, 0xdead_beef);
        assert_eq!(&p[..], b"hello");
        assert!(decode(Bytes::from_static(&[1, 2])).is_none());
    }
}
