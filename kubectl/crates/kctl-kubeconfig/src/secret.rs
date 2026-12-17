//! Redacting secret wrappers with safe-Rust zeroization on drop.

use std::fmt;

/// UTF-8 secret value whose `Debug` and `Display` output is always `[REDACTED]`.
///
/// The backing byte buffer is filled with zeros in `Drop` using safe Rust.
#[derive(Clone, Default, Eq, PartialEq, Hash)]
pub struct SecretString(Vec<u8>);

impl SecretString {
    /// Creates a secret string from a UTF-8 `str`.
    #[must_use]
    pub fn new(value: &str) -> Self {
        Self(value.as_bytes().to_vec())
    }

    /// Exposes the underlying secret string.
    #[must_use]
    pub fn expose_secret(&self) -> &str {
        core::str::from_utf8(&self.0).unwrap_or("")
    }

    /// Returns the secret length in bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Returns `true` when the secret is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl fmt::Display for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl From<&str> for SecretString {
    fn from(value: &str) -> Self {
        Self::new(value)
    }
}

impl From<String> for SecretString {
    fn from(value: String) -> Self {
        Self(value.into_bytes())
    }
}

impl Drop for SecretString {
    fn drop(&mut self) {
        self.0.fill(0);
        self.0.clear();
    }
}

/// Binary secret value whose `Debug` and `Display` output is always `[REDACTED]`.
///
/// The backing byte buffer is filled with zeros in `Drop` using safe Rust.
#[derive(Clone, Default, Eq, PartialEq, Hash)]
pub struct SecretBytes(Vec<u8>);

impl SecretBytes {
    /// Creates a secret byte buffer by taking ownership of `bytes`.
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// Creates a secret byte buffer by copying `bytes`.
    #[must_use]
    pub fn from_slice(bytes: &[u8]) -> Self {
        Self(bytes.to_vec())
    }

    /// Exposes the underlying secret bytes.
    #[must_use]
    pub fn expose_secret(&self) -> &[u8] {
        &self.0
    }

    /// Returns the secret length in bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Returns `true` when the secret is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl fmt::Display for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl From<Vec<u8>> for SecretBytes {
    fn from(value: Vec<u8>) -> Self {
        Self::new(value)
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        self.0.fill(0);
        self.0.clear();
    }
}
