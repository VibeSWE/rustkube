//! WebSocket opening-handshake helpers (RFC 6455 §4) and Kubernetes subprotocol selection.
//!
//! The HTTP exchange itself belongs to the server (`hyper` upgrade in `rk-apiserver`);
//! this module supplies the pieces that must be bit-exact: `Sec-WebSocket-Accept`,
//! client keys, and subprotocol negotiation. SHA-1 and base64 are implemented in-house
//! (~80 lines) rather than pulling in two crates for one handshake hash.

use crate::channel::StreamProtocol;

/// `Sec-WebSocket-Protocol` header name.
pub const SEC_WEBSOCKET_PROTOCOL: &str = "Sec-WebSocket-Protocol";
/// RFC 6455 handshake GUID.
pub const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// Port-forward over WebSocket subprotocols.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortForwardProtocol {
    /// `v4.channel.k8s.io`: two channels per port, first frame on each prefixed with the
    /// 2-byte little-endian port (kubelet / legacy WebSocket clients).
    V4Channel,
    /// `SPDY/3.1+portforward.k8s.io`: a full SPDY/3.1 session tunnelled through binary
    /// messages (`kubectl port-forward` ≥ 1.30).
    SpdyTunnel,
}

impl PortForwardProtocol {
    /// Upstream preference order.
    pub const PREFERENCE: [Self; 2] = [Self::SpdyTunnel, Self::V4Channel];

    /// Wire name.
    pub fn name(self) -> &'static str {
        match self {
            Self::V4Channel => "v4.channel.k8s.io",
            Self::SpdyTunnel => "SPDY/3.1+portforward.k8s.io",
        }
    }

    /// Parse a wire name.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::PREFERENCE
            .into_iter()
            .find(|p| p.name() == name.trim())
    }
}

/// First client-offered port-forward subprotocol (client order) the server supports.
pub fn negotiate_port_forward<'a>(
    offered: impl IntoIterator<Item = &'a str>,
    supported: &[PortForwardProtocol],
) -> Option<PortForwardProtocol> {
    offered
        .into_iter()
        .flat_map(|v| v.split(','))
        .filter_map(PortForwardProtocol::from_name)
        .find(|p| supported.contains(p))
}

/// Comma-separated `Sec-WebSocket-Protocol` offer for exec/attach clients (typically
/// [`StreamProtocol::WEBSOCKET_PREFERENCE`]; SPDY offers use
/// [`StreamProtocol::SPDY_PREFERENCE`]).
pub fn exec_offer(protocols: &[StreamProtocol]) -> String {
    protocols
        .iter()
        .map(|p| p.name())
        .collect::<Vec<_>>()
        .join(", ")
}

/// `Sec-WebSocket-Accept` for a client's `Sec-WebSocket-Key`.
pub fn accept_key(client_key: &str) -> String {
    let mut input = Vec::with_capacity(client_key.len() + WS_GUID.len());
    input.extend_from_slice(client_key.trim().as_bytes());
    input.extend_from_slice(WS_GUID.as_bytes());
    base64(&sha1(&input))
}

/// A fresh random `Sec-WebSocket-Key` (16 random bytes, base64).
pub fn generate_key() -> String {
    let mut nonce = [0u8; 16];
    super::frame::fill_random(&mut nonce);
    base64(&nonce)
}

/// Standard base64 with padding.
pub fn base64(input: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b = [
            chunk.first().copied().unwrap_or(0),
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                if let Some(&ch) = ALPHABET.get(((n >> (18 - 6 * i)) & 0x3F) as usize) {
                    out.push(char::from(ch));
                }
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// SHA-1 (FIPS 180-4). Used only for the handshake accept hash.
pub fn sha1(input: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [
        0x6745_2301,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ];
    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut msg = input.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for block in msg.chunks_exact(64) {
        let mut w = [0u32; 80];
        for (dst, word) in w.iter_mut().zip(block.chunks_exact(4)) {
            if let Some(&bytes) = word.first_chunk::<4>() {
                *dst = u32::from_be_bytes(bytes);
            }
        }
        for i in 16..80 {
            if let (Some(&w3), Some(&w8), Some(&w14), Some(&w16)) =
                (w.get(i - 3), w.get(i - 8), w.get(i - 14), w.get(i - 16))
            {
                if let Some(slot) = w.get_mut(i) {
                    *slot = (w3 ^ w8 ^ w14 ^ w16).rotate_left(1);
                }
            }
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | (!b & d), 0x5A82_7999),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let t = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(*wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = t;
        }
        for (hi, v) in h.iter_mut().zip([a, b, c, d, e]) {
            *hi = hi.wrapping_add(v);
        }
    }
    let mut out = [0u8; 20];
    for (chunk, word) in out.chunks_exact_mut(4).zip(h) {
        chunk.copy_from_slice(&word.to_be_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6455_accept_key() {
        assert_eq!(
            accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[test]
    fn sha1_and_base64_vectors() {
        let hex = |d: [u8; 20]| {
            use std::fmt::Write as _;
            let mut s = String::with_capacity(40);
            for b in d {
                #[allow(clippy::let_underscore_must_use)]
                let _ = write!(s, "{b:02x}");
            }
            s
        };
        assert_eq!(
            hex(sha1(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(hex(sha1(b"")), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
        assert_eq!(
            hex(sha1(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
        );
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foobar"), "Zm9vYmFy");
        assert_eq!(generate_key().len(), 24);
    }

    #[test]
    fn port_forward_negotiation() {
        let all = PortForwardProtocol::PREFERENCE;
        assert_eq!(
            negotiate_port_forward(["SPDY/3.1+portforward.k8s.io"], &all),
            Some(PortForwardProtocol::SpdyTunnel)
        );
        assert_eq!(
            negotiate_port_forward(["base64.channel.k8s.io, v4.channel.k8s.io"], &all),
            Some(PortForwardProtocol::V4Channel)
        );
        assert_eq!(negotiate_port_forward(["v5.channel.k8s.io"], &all), None);
        assert_eq!(
            exec_offer(&StreamProtocol::PREFERENCE),
            "v5.channel.k8s.io, v4.channel.k8s.io, v3.channel.k8s.io, v2.channel.k8s.io, channel.k8s.io"
        );
    }
}
