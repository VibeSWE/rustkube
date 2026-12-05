//! Key material hygiene: [`SecretKey`] zeroizes on drop and never prints its bytes.

use core::fmt;

use ring::rand::{SecureRandom, SystemRandom};
use zeroize::Zeroize;

use crate::error::{KmsError, KmsErrorKind, err};

/// Length of every symmetric key, KEK and DEK seed in this crate (256 bits).
pub const KEY_LEN: usize = 32;

/// A 256-bit symmetric secret (static KEK, local AEAD key or KMS DEK seed).
///
/// Zeroized on drop; `Debug` is redacted; there is no `Display`, `Serialize` or
/// accessor that hands out the bytes outside this crate.
pub struct SecretKey([u8; KEY_LEN]);

impl SecretKey {
    /// Takes ownership of raw key bytes.
    #[must_use]
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(bytes)
    }

    /// Copies key bytes from a slice; the slice must be exactly [`KEY_LEN`] bytes.
    ///
    /// The bytes are copied straight into the zeroize-on-drop key (no intermediate
    /// stack array is left behind).
    pub fn from_slice(bytes: &[u8]) -> Result<Self, KmsError> {
        if bytes.len() != KEY_LEN {
            return Err(err(
                KmsErrorKind::InvalidKey,
                "key must be exactly 32 bytes",
            ));
        }
        let mut k = Self([0; KEY_LEN]);
        k.0.copy_from_slice(bytes);
        Ok(k)
    }

    /// Draws a fresh key from the operating system CSPRNG.
    pub fn generate() -> Result<Self, KmsError> {
        let mut k = Self([0; KEY_LEN]);
        fill_random(&mut k.0)?;
        Ok(k)
    }

    /// Crate-internal view of the bytes (fed straight into ring's key schedule / HKDF).
    pub(crate) fn expose(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

impl Clone for SecretKey {
    fn clone(&self) -> Self {
        Self(self.0)
    }
}

impl Drop for SecretKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretKey(<redacted>)")
    }
}

/// Fills `buf` from the OS CSPRNG (`getrandom(2)` via ring).
pub(crate) fn fill_random(buf: &mut [u8]) -> Result<(), KmsError> {
    SystemRandom::new()
        .fill(buf)
        .map_err(|_err| err(KmsErrorKind::RandomFailure, "getrandom failed"))
}

/// A random 128-bit request UID rendered as 32 lowercase hex digits (KMS v2 `uid`).
pub(crate) fn random_uid() -> Result<String, KmsError> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut raw = [0u8; 16];
    fill_random(&mut raw)?;
    let mut s = String::with_capacity(32);
    for b in raw {
        for nib in [b >> 4, b & 0x0f] {
            if let Some(&c) = HEX.get(usize::from(nib)) {
                s.push(char::from(c));
            }
        }
    }
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_is_redacted_and_slices_are_length_checked() {
        let k = SecretKey::from_bytes([0xAB; KEY_LEN]);
        let dbg = format!("{k:?}");
        assert_eq!(dbg, "SecretKey(<redacted>)");
        assert!(!dbg.contains("ab") && !dbg.contains("171"));
        assert_eq!(
            SecretKey::from_slice(&[1; 31]).unwrap_err().kind(),
            KmsErrorKind::InvalidKey
        );
        let a = SecretKey::generate().unwrap();
        let b = SecretKey::generate().unwrap();
        assert_ne!(a.expose(), b.expose());
        let uid = random_uid().unwrap();
        assert_eq!(uid.len(), 32);
        assert!(uid.bytes().all(|c| c.is_ascii_hexdigit()));
    }
}
