//! Stored-value prefixes and the RustKube local-AEAD frame.
//!
//! ```text
//! stored value = PREFIX || BODY
//!
//! PREFIX (ASCII, routes reads; the name is the EncryptionConfiguration provider name):
//!   k8s:enc:kms:v2:<provider>:      upstream KMS v2 envelope; BODY is the upstream
//!                                   protobuf `EncryptedObject` (see [`crate::envelope`])
//!   k8s:enc:rk-aead:v1:<key-name>:  RustKube local static-key AEAD; BODY is the frame below
//!
//! rk-aead FRAME (big-endian integers):
//!   magic   [3] = A7 'R' 'K'
//!   version u8  = 1
//!   alg     u8  (1 = AES-256-GCM, 2 = ChaCha20-Poly1305)
//!   salt  [32]   per-write HKDF salt
//!   nonce [12]
//!   ciphertext || tag[16]
//! ```
//!
//! The rk-aead AAD is `DOMAIN || u32(len key) || storage key || u32(len hdr) || hdr`
//! where `hdr` is every stored byte before the ciphertext (prefix, version, algorithm,
//! salt and nonce). Copying a ciphertext to another storage key, or editing any header
//! byte, fails authentication. Everything RustKube-specific lives under the `rk-*`
//! prefix namespace; `k8s:enc:kms:v2:` is byte-for-byte upstream.

use crate::aead::{AeadAlgorithm, NONCE_LEN, SALT_LEN, TAG_LEN};
use crate::error::{KmsError, KmsErrorKind, err};

/// Every encrypted value starts with this; a value with it that no configured provider
/// owns is an error, never plaintext, and no plaintext may be stored with it.
pub const ENC_PREFIX_ROOT: &[u8] = b"k8s:enc:";
/// Upstream KMS v2 envelope prefix (followed by `<provider>:`).
pub const KMS_V2_PREFIX: &str = "k8s:enc:kms:v2:";
/// Local static-key AEAD prefix (followed by `<key-name>:`).
pub const LOCAL_AEAD_V1_PREFIX: &str = "k8s:enc:rk-aead:v1:";
/// rk-aead frame magic.
pub const FRAME_MAGIC: [u8; 3] = [0xA7, b'R', b'K'];
/// Current rk-aead frame version.
pub const FRAME_VERSION: u8 = 1;
/// Longest provider / key name.
pub const MAX_NAME_LEN: usize = 64;

const AAD_DOMAIN: &[u8] = b"rk-crypto-kms/aad/v1\0";

/// Validates a provider / key name: `[A-Za-z0-9._-]{1,64}` (never `:`).
pub(crate) fn validate_name(name: &str) -> Result<(), KmsError> {
    let ok = !name.is_empty()
        && name.len() <= MAX_NAME_LEN
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if ok {
        Ok(())
    } else {
        Err(err(
            KmsErrorKind::InvalidConfig,
            "provider/key name must match [A-Za-z0-9._-]{1,64}",
        ))
    }
}

/// `base || name || ':'`.
pub(crate) fn make_prefix(base: &str, name: &str) -> Box<[u8]> {
    let mut p = Vec::with_capacity(base.len() + name.len() + 1);
    p.extend_from_slice(base.as_bytes());
    p.extend_from_slice(name.as_bytes());
    p.push(b':');
    p.into_boxed_slice()
}

/// A parsed, not yet authenticated, rk-aead frame.
#[derive(Debug)]
pub(crate) struct Frame<'a> {
    /// Every byte before the ciphertext (bound into the AAD).
    pub(crate) header: &'a [u8],
    pub(crate) alg: AeadAlgorithm,
    pub(crate) salt: &'a [u8; SALT_LEN],
    pub(crate) nonce: [u8; NONCE_LEN],
    pub(crate) ciphertext: &'a [u8],
}

/// Parses `stored` whose first `prefix_len` bytes were already matched by the caller.
pub(crate) fn parse(stored: &[u8], prefix_len: usize) -> Result<Frame<'_>, KmsError> {
    let Some(body) = stored.get(prefix_len..) else {
        return Err(corrupt("value shorter than its prefix"));
    };
    let mut r = Reader { buf: body };
    let magic = r.take(FRAME_MAGIC.len())?;
    if magic != FRAME_MAGIC {
        return Err(err(
            KmsErrorKind::UnsupportedFormat,
            "not a RustKube rk-aead frame",
        ));
    }
    let version = r.u8()?;
    if version != FRAME_VERSION {
        return Err(err(
            KmsErrorKind::UnsupportedFormat,
            "unsupported envelope frame version",
        ));
    }
    let alg = AeadAlgorithm::from_u8(r.u8()?)
        .ok_or_else(|| err(KmsErrorKind::UnsupportedFormat, "unknown aead algorithm"))?;
    let salt: &[u8; SALT_LEN] = r
        .take(SALT_LEN)?
        .try_into()
        .map_err(|_err| corrupt("salt"))?;
    let nonce: [u8; NONCE_LEN] = r
        .take(NONCE_LEN)?
        .try_into()
        .map_err(|_err| corrupt("nonce"))?;
    let ciphertext = r.buf;
    if ciphertext.len() < TAG_LEN {
        return Err(corrupt("ciphertext shorter than tag"));
    }
    let header_len = stored.len() - ciphertext.len();
    let header = stored.get(..header_len).ok_or_else(|| corrupt("header"))?;
    Ok(Frame {
        header,
        alg,
        salt,
        nonce,
        ciphertext,
    })
}

/// Writes `prefix || magic || version || alg` (no salt / nonce yet).
pub(crate) fn write_header(out: &mut Vec<u8>, prefix: &[u8], alg: AeadAlgorithm) {
    out.extend_from_slice(prefix);
    out.extend_from_slice(&FRAME_MAGIC);
    out.push(FRAME_VERSION);
    out.push(alg.to_u8());
}

/// `DOMAIN || u32(len key) || key || u32(len header) || header`.
pub(crate) fn build_aad(storage_key: &[u8], header: &[u8]) -> Result<Vec<u8>, KmsError> {
    let klen = u32::try_from(storage_key.len())
        .map_err(|_err| err(KmsErrorKind::InvalidConfig, "storage key too long"))?;
    let hlen = u32::try_from(header.len()).map_err(|_err| corrupt("header too long"))?;
    let mut aad = Vec::with_capacity(AAD_DOMAIN.len() + 8 + storage_key.len() + header.len());
    aad.extend_from_slice(AAD_DOMAIN);
    aad.extend_from_slice(&klen.to_be_bytes());
    aad.extend_from_slice(storage_key);
    aad.extend_from_slice(&hlen.to_be_bytes());
    aad.extend_from_slice(header);
    Ok(aad)
}

/// rk-aead AADs up to this many bytes are held inline (on the stack): every Secret
/// storage key `/registry/secrets/<ns>/<name>` (<= 335 bytes) under a 64-byte key
/// name (header <= 133 bytes) fits. Longer AADs fall back to [`build_aad`]'s heap
/// buffer.
pub(crate) const AAD_INLINE_LEN: usize = 512;

/// Exactly [`build_aad`]'s bytes, held inline when they fit in [`AAD_INLINE_LEN`]
/// bytes so a per-value seal / open allocates nothing for its AAD.
pub(crate) struct AadBuf {
    inline: [u8; AAD_INLINE_LEN],
    /// Bytes of `inline` in use: `1..=AAD_INLINE_LEN` (checked by [`AadBuf::new`]),
    /// or 0 when `heap` holds the AAD (never empty: it starts with the domain).
    inline_len: usize,
    heap: Vec<u8>,
}

impl AadBuf {
    /// `DOMAIN || u32(len key) || key || u32(len header) || header`, with the same
    /// errors as [`build_aad`].
    pub(crate) fn new(storage_key: &[u8], header: &[u8]) -> Result<Self, KmsError> {
        let klen = u32::try_from(storage_key.len())
            .map_err(|_err| err(KmsErrorKind::InvalidConfig, "storage key too long"))?;
        let hlen = u32::try_from(header.len()).map_err(|_err| corrupt("header too long"))?;
        let (kb, hb) = (klen.to_be_bytes(), hlen.to_be_bytes());
        let parts: [&[u8]; 5] = [AAD_DOMAIN, &kb, storage_key, &hb, header];
        let len = AAD_DOMAIN.len() + 8 + storage_key.len() + header.len();
        let mut inline = [0u8; AAD_INLINE_LEN];
        if let Some(dst) = inline.get_mut(..len) {
            if fill_parts(dst, &parts) {
                return Ok(Self {
                    inline,
                    inline_len: len,
                    heap: Vec::new(),
                });
            }
        }
        Ok(Self {
            inline,
            inline_len: 0,
            heap: build_aad(storage_key, header)?,
        })
    }

    /// The AAD bytes.
    pub(crate) fn as_slice(&self) -> &[u8] {
        if self.inline_len == 0 {
            &self.heap
        } else {
            // `new` only sets `inline_len` after `inline.get_mut(..inline_len)`
            // succeeded, so the fallback is unreachable.
            self.inline
                .get(..self.inline_len)
                .unwrap_or(self.inline.as_slice())
        }
    }
}

/// Copies `parts` back to back into `dst`; `false` unless they fill it exactly.
fn fill_parts(dst: &mut [u8], parts: &[&[u8]]) -> bool {
    let mut pos = 0usize;
    for &p in parts {
        let end = pos.saturating_add(p.len());
        let Some(slot) = dst.get_mut(pos..end) else {
            return false;
        };
        slot.copy_from_slice(p);
        pos = end;
    }
    pos == dst.len()
}

#[cold]
#[inline(never)]
fn corrupt(detail: &'static str) -> KmsError {
    err(KmsErrorKind::CorruptEnvelope, detail)
}

struct Reader<'a> {
    buf: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], KmsError> {
        let (head, rest) = self
            .buf
            .split_at_checked(n)
            .ok_or_else(|| corrupt("truncated envelope"))?;
        self.buf = rest;
        Ok(head)
    }

    fn u8(&mut self) -> Result<u8, KmsError> {
        match self.take(1)? {
            [b] => Ok(*b),
            _ => Err(corrupt("truncated envelope")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_prefixes() {
        assert!(validate_name("key-v1.a_b").is_ok());
        for bad in ["", "a:b", "sp ace", &"x".repeat(65)] {
            assert_eq!(
                validate_name(bad).unwrap_err().kind(),
                KmsErrorKind::InvalidConfig
            );
        }
        assert_eq!(
            &*make_prefix(KMS_V2_PREFIX, "vault"),
            b"k8s:enc:kms:v2:vault:"
        );
    }

    #[test]
    fn parse_roundtrip_and_truncation() {
        let prefix = make_prefix(LOCAL_AEAD_V1_PREFIX, "k");
        let mut v = Vec::new();
        write_header(&mut v, &prefix, AeadAlgorithm::Aes256Gcm);
        v.extend_from_slice(&[1; SALT_LEN]);
        v.extend_from_slice(&[2; NONCE_LEN]);
        v.extend_from_slice(&[3; TAG_LEN + 4]);
        let f = parse(&v, prefix.len()).unwrap();
        assert_eq!(f.ciphertext.len(), TAG_LEN + 4);
        assert_eq!(f.header.len(), v.len() - TAG_LEN - 4);
        for cut in prefix.len()..v.len() - TAG_LEN - 4 {
            assert!(parse(&v[..cut], prefix.len()).is_err());
        }
        let mut foreign = prefix.to_vec();
        foreign.extend_from_slice(&[0x0A, 0x20, 0x01, 0x02]);
        foreign.extend_from_slice(&[0; 64]);
        assert_eq!(
            parse(&foreign, prefix.len()).unwrap_err().kind(),
            KmsErrorKind::UnsupportedFormat
        );
        let aad_a = build_aad(b"/registry/secrets/a/x", f.header).unwrap();
        let aad_b = build_aad(b"/registry/secrets/a/y", f.header).unwrap();
        assert_ne!(aad_a, aad_b);
    }

    /// crate-perf: the inline [`AadBuf`] is byte-identical to the reference heap
    /// [`build_aad`] on both sides of the inline boundary (a 64-byte key name and a
    /// longest Secret storage key stay inline).
    #[test]
    fn inline_aad_matches_build_aad() {
        let prefix = make_prefix(LOCAL_AEAD_V1_PREFIX, &"k".repeat(MAX_NAME_LEN));
        let mut header = Vec::new();
        write_header(&mut header, &prefix, AeadAlgorithm::ChaCha20Poly1305);
        header.extend_from_slice(&[1; SALT_LEN]);
        header.extend_from_slice(&[2; NONCE_LEN]);
        assert_eq!(header.len(), 133);
        let fixed = AAD_DOMAIN.len() + 8 + header.len();
        let edge = AAD_INLINE_LEN - fixed;
        let secret_key = format!("/registry/secrets/{}/{}", "n".repeat(63), "s".repeat(253));
        assert!(secret_key.len() <= edge);
        let mut keys: Vec<Vec<u8>> = [0, 1, 32, edge - 1, edge, edge + 1, edge + 2, 4096]
            .into_iter()
            .map(|n| vec![b'/'; n])
            .collect();
        keys.push(secret_key.into_bytes());
        for key in &keys {
            for hdr in [&header[..], &header[..5], &b""[..]] {
                let a = AadBuf::new(key, hdr).unwrap();
                assert_eq!(a.as_slice(), build_aad(key, hdr).unwrap().as_slice());
                let inline = AAD_DOMAIN.len() + 8 + key.len() + hdr.len() <= AAD_INLINE_LEN;
                assert_eq!(
                    a.inline_len != 0,
                    inline,
                    "key {} hdr {}",
                    key.len(),
                    hdr.len()
                );
            }
        }
    }
}
