//! HKDF-derived one-time AEAD keys (Track 04 §2.7 "no nonce-reuse ceiling").
//!
//! Every seal draws a fresh 256-bit random `salt` and 96-bit random nonce and derives
//! a one-time key `HKDF-SHA256(salt, ikm = seed, info = DOMAIN || alg)`. The derived
//! key bytes never leave ring (`Okm` → `UnboundKey` directly), so they are never
//! materialized in this crate's memory. A `(seed, salt)` collision needs ~2^128
//! writes, so even a long-lived static key has no practical nonce-reuse limit; KMS
//! DEK seeds are additionally re-wrapped after a configurable write budget.

use ring::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::hkdf;
use zeroize::Zeroizing;

use crate::error::{KmsError, KmsErrorKind, err};
use crate::secret::SecretKey;

/// Bytes of the per-write random HKDF salt.
pub const SALT_LEN: usize = 32;
/// Bytes of the AEAD nonce (96-bit, both algorithms).
pub const NONCE_LEN: usize = aead::NONCE_LEN;
/// Bytes of the AEAD authentication tag.
pub const TAG_LEN: usize = 16;

const HKDF_DOMAIN: &[u8] = b"rk-crypto-kms/v1/one-time-key";

/// AEAD algorithm of an envelope (stored as one byte in the frame).
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum AeadAlgorithm {
    /// AES-256-GCM (hardware AES-NI / ARMv8 CE in ring).
    Aes256Gcm,
    /// ChaCha20-Poly1305 (RFC 8439), constant-time on CPUs without AES instructions.
    ChaCha20Poly1305,
}

impl AeadAlgorithm {
    /// Frame byte.
    #[must_use]
    pub const fn to_u8(self) -> u8 {
        match self {
            Self::Aes256Gcm => 1,
            Self::ChaCha20Poly1305 => 2,
        }
    }

    /// Parses a frame byte.
    #[must_use]
    pub const fn from_u8(b: u8) -> Option<Self> {
        match b {
            1 => Some(Self::Aes256Gcm),
            2 => Some(Self::ChaCha20Poly1305),
            _ => None,
        }
    }

    /// Stable lowercase name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Aes256Gcm => "aes256gcm",
            Self::ChaCha20Poly1305 => "chacha20poly1305",
        }
    }

    fn ring(self) -> &'static aead::Algorithm {
        match self {
            Self::Aes256Gcm => &aead::AES_256_GCM,
            Self::ChaCha20Poly1305 => &aead::CHACHA20_POLY1305,
        }
    }

    fn derive(self, seed: &SecretKey, salt: &[u8]) -> Result<LessSafeKey, KmsError> {
        let alg_byte = [self.to_u8()];
        let info: [&[u8]; 2] = [HKDF_DOMAIN, &alg_byte];
        let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, salt).extract(seed.expose());
        let okm = prk
            .expand(&info, self.ring())
            .map_err(|_err| err(KmsErrorKind::EncryptFailed, "hkdf expand failed"))?;
        Ok(LessSafeKey::new(UnboundKey::from(okm)))
    }
}

/// Appends `AEAD_k(plaintext)` (ciphertext followed by the tag) to `out`, where
/// `k = HKDF(salt, seed)`. The plaintext copy inside `out` is overwritten in place.
pub(crate) fn seal_append(
    alg: AeadAlgorithm,
    seed: &SecretKey,
    salt: &[u8; SALT_LEN],
    nonce: [u8; NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), KmsError> {
    let key = alg.derive(seed, salt)?;
    let start = out.len();
    out.reserve(plaintext.len() + TAG_LEN);
    out.extend_from_slice(plaintext);
    let Some(tail) = out.get_mut(start..) else {
        return Err(err(KmsErrorKind::EncryptFailed, "seal buffer"));
    };
    let tag = key
        .seal_in_place_separate_tag(Nonce::assume_unique_for_key(nonce), Aad::from(aad), tail)
        .map_err(|_err| err(KmsErrorKind::EncryptFailed, "aead seal failed"))?;
    out.extend_from_slice(tag.as_ref());
    Ok(())
}

/// Authenticates and decrypts `ciphertext || tag` into a zeroize-on-drop buffer.
pub(crate) fn open(
    alg: AeadAlgorithm,
    seed: &SecretKey,
    salt: &[u8; SALT_LEN],
    nonce: [u8; NONCE_LEN],
    aad: &[u8],
    ciphertext_and_tag: &[u8],
) -> Result<Zeroizing<Vec<u8>>, KmsError> {
    if ciphertext_and_tag.len() < TAG_LEN {
        return Err(err(
            KmsErrorKind::CorruptEnvelope,
            "ciphertext shorter than tag",
        ));
    }
    let key = alg.derive(seed, salt)?;
    let mut buf = Zeroizing::new(ciphertext_and_tag.to_vec());
    let plain_len = key
        .open_in_place(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(aad),
            buf.as_mut_slice(),
        )
        .map_err(|_err| err(KmsErrorKind::AuthenticationFailed, "aead tag mismatch"))?
        .len();
    buf.truncate(plain_len);
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_open_roundtrip_and_tamper_detection_for_both_algorithms() {
        for alg in [AeadAlgorithm::Aes256Gcm, AeadAlgorithm::ChaCha20Poly1305] {
            assert_eq!(AeadAlgorithm::from_u8(alg.to_u8()), Some(alg));
            let seed = SecretKey::generate().unwrap();
            let salt = [7u8; SALT_LEN];
            let nonce = [9u8; NONCE_LEN];
            let mut out = b"hdr".to_vec();
            seal_append(alg, &seed, &salt, nonce, b"aad", b"hello", &mut out).unwrap();
            assert_eq!(out.len(), 3 + 5 + TAG_LEN);
            assert_eq!(&out[..3], b"hdr");
            assert!(!out.windows(5).any(|w| w == b"hello"));
            let ct = &out[3..];
            assert_eq!(
                open(alg, &seed, &salt, nonce, b"aad", ct)
                    .unwrap()
                    .as_slice(),
                b"hello"
            );
            for bad in [
                open(alg, &seed, &salt, nonce, b"aaX", ct),
                open(alg, &seed, &[8u8; SALT_LEN], nonce, b"aad", ct),
                open(alg, &seed, &salt, [0u8; NONCE_LEN], b"aad", ct),
            ] {
                assert_eq!(bad.unwrap_err().kind(), KmsErrorKind::AuthenticationFailed);
            }
            let mut flipped = ct.to_vec();
            flipped[0] ^= 1;
            assert_eq!(
                open(alg, &seed, &salt, nonce, b"aad", &flipped)
                    .unwrap_err()
                    .kind(),
                KmsErrorKind::AuthenticationFailed
            );
            assert_eq!(
                open(alg, &seed, &salt, nonce, b"aad", &ct[..4])
                    .unwrap_err()
                    .kind(),
                KmsErrorKind::CorruptEnvelope
            );
        }
        assert_eq!(AeadAlgorithm::from_u8(0), None);
    }
}
