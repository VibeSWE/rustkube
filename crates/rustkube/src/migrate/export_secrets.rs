//! Secrets encryption bridge for RustKube -> K3s rollback export (F-023):
//!
//! * **Decrypt from RustKube:** reuses `rustkube_server_single::store`'s
//!   `KmsConfig` + `build_encryption_config` (`rk-crypto-kms`), supporting
//!   `--kms-key-file`, `--kms-config` (incl. `previousKeys` rotation keyring),
//!   and `--kms-socket` (upstream KMS v2 Unix-socket plugin). Fails closed on
//!   any undecryptable `k8s:enc:` value.
//! * **Re-encrypt for K3s:** parses K3s's `apiserver.config.k8s.io/v1`
//!   `EncryptionConfiguration` JSON (e.g.
//!   `/var/lib/rancher/k3s/server/cred/encryption-config.json`) and writes
//!   Secrets in the exact format K3s expects:
//!   - `identity`: plaintext `k8s\0` protobuf
//!   - `aescbc`: `k8s:enc:aescbc:v1:<name>:` + 16-byte random IV + AES-CBC
//!     (PKCS#7) per `k8s.io/apiserver/pkg/storage/value/encrypt/aes/aes.go`
//!   - `aesgcm`: `k8s:enc:aesgcm:v1:<name>:` + 12-byte random nonce + AES-GCM
//!     ciphertext + 16-byte tag with AAD = storage key bytes
//!
//! Raw key material is held in `zeroize::Zeroizing` buffers and never printed
//! in `Debug` or error messages.

use std::fs;
use std::path::Path;

use bytes::Bytes;
use ring::aead::{AES_128_GCM, AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::rand::{SecureRandom, SystemRandom};
use rustkube_server_single::store::{
    EncryptionConfig, KmsConfig, build_encryption_config, parse_kms_config_file,
};
use serde_json::Value;
use zeroize::Zeroizing;

use super::{Error, ErrorKind};

const MAX_ENC_CONFIG_BYTES: u64 = 64 * 1024;
const AES_BLOCK: usize = 16;
const AESGCM_NONCE: usize = 12;

/// Target K3s storage encryption mode for `/registry/secrets/`.
pub enum K3sSecretTarget {
    /// Plaintext `k8s\0` protobuf (`identity: {}`).
    Identity,
    /// `k8s:enc:aescbc:v1:<key_name>:` + 16-byte IV + AES-128/192/256-CBC PKCS#7.
    AesCbc {
        /// Key name from K3s `EncryptionConfiguration`.
        key_name: String,
        /// Raw 16, 24, or 32-byte AES key.
        key: Zeroizing<Vec<u8>>,
    },
    /// `k8s:enc:aesgcm:v1:<key_name>:` + 12-byte nonce + AES-128/256-GCM (AAD = storage key).
    AesGcm {
        /// Key name from K3s `EncryptionConfiguration`.
        key_name: String,
        /// Raw 16 or 32-byte AES key.
        key: Zeroizing<Vec<u8>>,
    },
}

impl core::fmt::Debug for K3sSecretTarget {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Identity => f.write_str("K3sSecretTarget::Identity"),
            Self::AesCbc { key_name, key } => f
                .debug_struct("K3sSecretTarget::AesCbc")
                .field("key_name", key_name)
                .field("key_bits", &(key.len() * 8))
                .finish(),
            Self::AesGcm { key_name, key } => f
                .debug_struct("K3sSecretTarget::AesGcm")
                .field("key_name", key_name)
                .field("key_bits", &(key.len() * 8))
                .finish(),
        }
    }
}

impl K3sSecretTarget {
    /// Stable mode label recorded in `ExportManifest.secrets_encryption_mode`.
    #[must_use]
    pub fn mode_name(&self) -> String {
        match self {
            Self::Identity => "identity".to_owned(),
            Self::AesCbc { key_name, .. } => format!("aescbc:v1:{key_name}"),
            Self::AesGcm { key_name, .. } => format!("aesgcm:v1:{key_name}"),
        }
    }

    /// Expected storage value prefix (`None` for plaintext `identity`).
    #[must_use]
    pub fn expected_prefix(&self) -> Option<String> {
        match self {
            Self::Identity => None,
            Self::AesCbc { key_name, .. } => Some(format!("k8s:enc:aescbc:v1:{key_name}:")),
            Self::AesGcm { key_name, .. } => Some(format!("k8s:enc:aesgcm:v1:{key_name}:")),
        }
    }

    /// Parses a K3s `EncryptionConfiguration` JSON file (`apiserver.config.k8s.io/v1`).
    pub fn from_k3s_config_file(path: &Path) -> Result<Self, Error> {
        let meta = fs::symlink_metadata(path).map_err(|e| {
            Error::new(
                ErrorKind::Io,
                format!("stat K3s encryption config `{}`: {e}", path.display()),
            )
        })?;
        if meta.file_type().is_symlink() {
            return Err(Error::new(
                ErrorKind::Refused,
                format!(
                    "K3s encryption config `{}` is a symlink: pass the real file",
                    path.display()
                ),
            ));
        }
        if meta.len() > MAX_ENC_CONFIG_BYTES {
            return Err(Error::new(
                ErrorKind::Refused,
                format!(
                    "K3s encryption config `{}` exceeds {MAX_ENC_CONFIG_BYTES} bytes",
                    path.display()
                ),
            ));
        }
        let raw = fs::read(path).map_err(|e| {
            Error::new(
                ErrorKind::Io,
                format!("read K3s encryption config `{}`: {e}", path.display()),
            )
        })?;
        Self::parse_k3s_config_json(&raw)
    }

    /// Parses a K3s `EncryptionConfiguration` JSON payload.
    pub fn parse_k3s_config_json(bytes: &[u8]) -> Result<Self, Error> {
        let doc: Value = serde_json::from_slice(bytes).map_err(|e| {
            Error::new(
                ErrorKind::Corrupt,
                format!("parse K3s EncryptionConfiguration JSON: {e}"),
            )
        })?;
        let obj = doc.as_object().ok_or_else(|| {
            Error::new(
                ErrorKind::Corrupt,
                "K3s EncryptionConfiguration root must be a JSON object",
            )
        })?;
        let kind = obj.get("kind").and_then(Value::as_str).unwrap_or_default();
        let av = obj
            .get("apiVersion")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if kind != "EncryptionConfiguration" || av != "apiserver.config.k8s.io/v1" {
            return Err(Error::new(
                ErrorKind::Unsupported,
                format!(
                    "expected apiserver.config.k8s.io/v1 EncryptionConfiguration, got {av:?} {kind:?}"
                ),
            ));
        }
        let resources = obj
            .get("resources")
            .and_then(Value::as_array)
            .ok_or_else(|| {
                Error::new(
                    ErrorKind::Corrupt,
                    "K3s EncryptionConfiguration missing `resources` array",
                )
            })?;
        let rule = resources.iter().find(|r| {
            r.get("resources")
                .and_then(Value::as_array)
                .is_some_and(|arr| {
                    arr.iter()
                        .any(|s| matches!(s.as_str(), Some("secrets" | "*.secrets" | "*.*" | "*")))
                })
        });
        let Some(rule) = rule else {
            return Ok(Self::Identity);
        };
        let providers = rule
            .get("providers")
            .and_then(Value::as_array)
            .ok_or_else(|| {
                Error::new(
                    ErrorKind::Corrupt,
                    "K3s EncryptionConfiguration secrets rule missing `providers` array",
                )
            })?;
        let first = providers
            .first()
            .and_then(Value::as_object)
            .ok_or_else(|| {
                Error::new(
                    ErrorKind::Corrupt,
                    "K3s EncryptionConfiguration secrets rule has empty `providers`",
                )
            })?;
        if first.contains_key("identity") {
            return Ok(Self::Identity);
        }
        if let Some(cfg) = first.get("aescbc") {
            let (key_name, key) = parse_first_key(cfg, "aescbc", &[16, 24, 32])?;
            return Ok(Self::AesCbc { key_name, key });
        }
        if let Some(cfg) = first.get("aesgcm") {
            let (key_name, key) = parse_first_key(cfg, "aesgcm", &[16, 32])?;
            return Ok(Self::AesGcm { key_name, key });
        }
        let name = first.keys().next().map_or("<empty>", String::as_str);
        Err(Error::new(
            ErrorKind::Unsupported,
            format!(
                "unsupported K3s primary Secrets encryption provider `{name}` (supported: identity, aescbc, aesgcm)"
            ),
        ))
    }

    /// Encrypts `plaintext` for `storage_key` in the configured K3s format.
    pub fn encrypt(&self, storage_key: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, String> {
        if plaintext.starts_with(b"k8s:enc:") {
            return Err("refusing to encrypt Secret plaintext starting with `k8s:enc:`".to_owned());
        }
        let rng = SystemRandom::new();
        match self {
            Self::Identity => Ok(plaintext.to_vec()),
            Self::AesCbc { key_name, key } => {
                let mut iv = [0u8; AES_BLOCK];
                rng.fill(&mut iv)
                    .map_err(|_e| "CSPRNG failed generating AES-CBC IV".to_owned())?;
                let ct = aes_cbc_encrypt(key, &iv, plaintext)?;
                let prefix = format!("k8s:enc:aescbc:v1:{key_name}:");
                let mut out = Vec::with_capacity(prefix.len() + AES_BLOCK + ct.len());
                out.extend_from_slice(prefix.as_bytes());
                out.extend_from_slice(&iv);
                out.extend_from_slice(&ct);
                Ok(out)
            }
            Self::AesGcm { key_name, key } => {
                let alg = match key.len() {
                    16 => &AES_128_GCM,
                    32 => &AES_256_GCM,
                    n => return Err(format!("invalid AES-GCM key length {n} bytes")),
                };
                let unbound = UnboundKey::new(alg, key)
                    .map_err(|_e| "failed initializing AES-GCM key".to_owned())?;
                let lsk = LessSafeKey::new(unbound);
                let mut nonce_bytes = [0u8; AESGCM_NONCE];
                rng.fill(&mut nonce_bytes)
                    .map_err(|_e| "CSPRNG failed generating AES-GCM nonce".to_owned())?;
                let nonce = Nonce::assume_unique_for_key(nonce_bytes);
                let mut in_out = plaintext.to_vec();
                lsk.seal_in_place_append_tag(nonce, Aad::from(storage_key), &mut in_out)
                    .map_err(|_e| "AES-GCM seal failed".to_owned())?;
                let prefix = format!("k8s:enc:aesgcm:v1:{key_name}:");
                let mut out = Vec::with_capacity(prefix.len() + AESGCM_NONCE + in_out.len());
                out.extend_from_slice(prefix.as_bytes());
                out.extend_from_slice(&nonce_bytes);
                out.extend_from_slice(&in_out);
                Ok(out)
            }
        }
    }
}

/// Complete RustKube KMS decrypt + K3s re-encrypt pipeline.
pub struct SecretPipeline {
    kms: Option<EncryptionConfig>,
    target: K3sSecretTarget,
}

impl core::fmt::Debug for SecretPipeline {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SecretPipeline")
            .field("has_kms", &self.kms.is_some())
            .field("target", &self.target)
            .finish()
    }
}

impl SecretPipeline {
    /// Builds a Secrets pipeline from an optional RustKube [`KmsConfig`] and a
    /// target [`K3sSecretTarget`]. Runs the KMS self-test immediately.
    pub fn new(kms_cfg: Option<&KmsConfig>, target: K3sSecretTarget) -> Result<Self, Error> {
        let kms = match kms_cfg {
            Some(cfg) => {
                let enc = build_encryption_config(cfg).map_err(|e| {
                    Error::new(
                        ErrorKind::Refused,
                        format!("initialize RustKube KMS decryptor: {e}"),
                    )
                })?;
                Some(enc)
            }
            None => None,
        };
        Ok(Self { kms, target })
    }

    /// Loads a RustKube `--kms-config` JSON file via `rustkube-server-single`.
    pub fn load_kms_config(path: &Path) -> Result<KmsConfig, Error> {
        parse_kms_config_file(path).map_err(|e| {
            Error::new(
                ErrorKind::Refused,
                format!("load RustKube KMS config `{}`: {e}", path.display()),
            )
        })
    }

    /// Stable target encryption mode label.
    #[must_use]
    pub fn mode_name(&self) -> String {
        self.target.mode_name()
    }

    /// Expected prefix on exported Secrets (`None` for plaintext).
    #[must_use]
    pub fn expected_prefix(&self) -> Option<String> {
        self.target.expected_prefix()
    }

    /// Decrypts a stored Secret if it carries `k8s:enc:`; fails closed if
    /// encrypted without KMS config or if authentication fails.
    pub fn decrypt(&self, storage_key: &[u8], raw: &[u8]) -> Result<(Vec<u8>, bool), String> {
        if !raw.starts_with(b"k8s:enc:") {
            return Ok((raw.to_vec(), false));
        }
        let Some(kms) = &self.kms else {
            return Err(
                "Secret is encrypted at rest (`k8s:enc:`): pass RustKube KMS decryption config (--kms-key-file, --kms-config, or --kms-socket)"
                    .to_owned(),
            );
        };
        let dec = kms
            .decrypt_value(storage_key, &Bytes::copy_from_slice(raw))
            .map_err(|e| format!("RustKube KMS decrypt failed: {e}"))?;
        Ok((dec.value.to_vec(), true))
    }

    /// Encrypts plaintext `Secret` bytes for K3s storage.
    pub fn encrypt(&self, storage_key: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, String> {
        self.target.encrypt(storage_key, plaintext)
    }
}

fn parse_first_key(
    cfg: &Value,
    provider: &str,
    valid_lens: &[usize],
) -> Result<(String, Zeroizing<Vec<u8>>), Error> {
    let keys = cfg.get("keys").and_then(Value::as_array).ok_or_else(|| {
        Error::new(
            ErrorKind::Corrupt,
            format!("K3s `{provider}` provider missing `keys` array"),
        )
    })?;
    let first = keys.first().and_then(Value::as_object).ok_or_else(|| {
        Error::new(
            ErrorKind::Corrupt,
            format!("K3s `{provider}` provider has empty `keys` array"),
        )
    })?;
    let name = first
        .get("name")
        .and_then(Value::as_str)
        .filter(|s| {
            !s.is_empty()
                && s.len() <= 128
                && !s.contains(':')
                && s.bytes().all(|b| b.is_ascii_graphic())
        })
        .ok_or_else(|| {
            Error::new(
                ErrorKind::Corrupt,
                format!("K3s `{provider}` key has invalid or missing `name`"),
            )
        })?;
    let b64 = first.get("secret").and_then(Value::as_str).ok_or_else(|| {
        Error::new(
            ErrorKind::Corrupt,
            format!("K3s `{provider}` key `{name}` missing `secret`"),
        )
    })?;
    let raw = Zeroizing::new(decode_base64_std(b64).map_err(|msg| {
        Error::new(
            ErrorKind::Corrupt,
            format!("K3s `{provider}` key `{name}` invalid base64: {msg}"),
        )
    })?);
    if !valid_lens.contains(&raw.len()) {
        return Err(Error::new(
            ErrorKind::Corrupt,
            format!(
                "K3s `{provider}` key `{name}` has unsupported length {} bytes (expected one of {valid_lens:?})",
                raw.len()
            ),
        ));
    }
    Ok((name.to_owned(), raw))
}

fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn decode_base64_std(input: &str) -> Result<Vec<u8>, &'static str> {
    let s = input.trim().as_bytes();
    if s.is_empty() || s.len() % 4 != 0 {
        return Err("length must be a non-zero multiple of 4");
    }
    let mut out = Vec::with_capacity((s.len() / 4) * 3);
    let chunks = s.chunks_exact(4);
    let total = chunks.len();
    for (idx, chunk) in chunks.enumerate() {
        let (Some(&c0), Some(&c1), Some(&c2), Some(&c3)) =
            (chunk.first(), chunk.get(1), chunk.get(2), chunk.get(3))
        else {
            return Err("short base64 quantum");
        };
        let v0 = b64_val(c0).ok_or("invalid base64 character")?;
        let v1 = b64_val(c1).ok_or("invalid base64 character")?;
        out.push((v0 << 2) | (v1 >> 4));
        if c2 == b'=' {
            if c3 != b'=' || idx + 1 != total {
                return Err("malformed base64 padding");
            }
            if (v1 & 0x0f) != 0 {
                return Err("non-zero canonical padding bits");
            }
        } else {
            let v2 = b64_val(c2).ok_or("invalid base64 character")?;
            out.push((v1 << 4) | (v2 >> 2));
            if c3 == b'=' {
                if idx + 1 != total {
                    return Err("malformed base64 padding");
                }
                if (v2 & 0x03) != 0 {
                    return Err("non-zero canonical padding bits");
                }
            } else {
                let v3 = b64_val(c3).ok_or("invalid base64 character")?;
                out.push((v2 << 6) | v3);
            }
        }
    }
    Ok(out)
}

// ------------------------------------------------ FIPS-197 AES-128/192/256-CBC (PKCS#7)

#[rustfmt::skip]
const SBOX: [u8; 256] = [
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
];

const RCON: [u8; 11] = [
    0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36,
];

#[inline]
fn sbox(b: u8) -> u8 {
    SBOX.get(usize::from(b)).copied().unwrap_or(0)
}

#[inline]
fn xtime(x: u8) -> u8 {
    (x << 1) ^ if (x & 0x80) != 0 { 0x1b } else { 0 }
}

struct AesEncKey {
    rk: Zeroizing<Vec<[u8; 16]>>,
}

impl AesEncKey {
    fn new(key: &[u8]) -> Result<Self, String> {
        let (nk, nr) = match key.len() {
            16 => (4usize, 10usize),
            24 => (6usize, 12usize),
            32 => (8usize, 14usize),
            n => return Err(format!("invalid AES key length {n} bytes")),
        };
        let total_words = 4 * (nr + 1);
        let mut w = Zeroizing::new(vec![[0u8; 4]; total_words]);
        for (i, chunk) in key.chunks_exact(4).enumerate() {
            if let (Some(dst), Some(&b0), Some(&b1), Some(&b2), Some(&b3)) = (
                w.get_mut(i),
                chunk.first(),
                chunk.get(1),
                chunk.get(2),
                chunk.get(3),
            ) {
                *dst = [b0, b1, b2, b3];
            }
        }
        for i in nk..total_words {
            let mut temp = w.get(i - 1).copied().unwrap_or([0; 4]);
            if i % nk == 0 {
                let rc = RCON.get(i / nk).copied().unwrap_or(0);
                temp = [
                    sbox(temp[1]) ^ rc,
                    sbox(temp[2]),
                    sbox(temp[3]),
                    sbox(temp[0]),
                ];
            } else if nk > 6 && i % nk == 4 {
                temp = [sbox(temp[0]), sbox(temp[1]), sbox(temp[2]), sbox(temp[3])];
            }
            let prev = w.get(i - nk).copied().unwrap_or([0; 4]);
            if let Some(dst) = w.get_mut(i) {
                *dst = [
                    prev[0] ^ temp[0],
                    prev[1] ^ temp[1],
                    prev[2] ^ temp[2],
                    prev[3] ^ temp[3],
                ];
            }
        }
        let mut rk = Zeroizing::new(vec![[0u8; 16]; nr + 1]);
        for (r, round_key) in rk.iter_mut().enumerate() {
            for c in 0..4 {
                let word = w.get(r * 4 + c).copied().unwrap_or([0; 4]);
                if let Some(dst) = round_key.get_mut(c * 4..c * 4 + 4) {
                    dst.copy_from_slice(&word);
                }
            }
        }
        Ok(Self { rk })
    }

    fn encrypt_block(&self, block: [u8; 16]) -> [u8; 16] {
        let mut s = block;
        let nr = self.rk.len().saturating_sub(1);
        if let Some(k0) = self.rk.first() {
            add_round_key(&mut s, k0);
        }
        for r in 1..nr {
            sub_shift_mix(&mut s);
            if let Some(kr) = self.rk.get(r) {
                add_round_key(&mut s, kr);
            }
        }
        sub_shift(&mut s);
        if let Some(klast) = self.rk.last() {
            add_round_key(&mut s, klast);
        }
        s
    }
}

fn add_round_key(s: &mut [u8; 16], rk: &[u8; 16]) {
    for (a, &b) in s.iter_mut().zip(rk.iter()) {
        *a ^= b;
    }
}

fn sub_shift(s: &mut [u8; 16]) {
    let t = [
        sbox(s[0]),
        sbox(s[5]),
        sbox(s[10]),
        sbox(s[15]),
        sbox(s[4]),
        sbox(s[9]),
        sbox(s[14]),
        sbox(s[3]),
        sbox(s[8]),
        sbox(s[13]),
        sbox(s[2]),
        sbox(s[7]),
        sbox(s[12]),
        sbox(s[1]),
        sbox(s[6]),
        sbox(s[11]),
    ];
    *s = t;
}

fn sub_shift_mix(s: &mut [u8; 16]) {
    sub_shift(s);
    for col in s.chunks_exact_mut(4) {
        if let (Some(&a0), Some(&a1), Some(&a2), Some(&a3)) =
            (col.first(), col.get(1), col.get(2), col.get(3))
        {
            let t = a0 ^ a1 ^ a2 ^ a3;
            let r0 = a0 ^ t ^ xtime(a0 ^ a1);
            let r1 = a1 ^ t ^ xtime(a1 ^ a2);
            let r2 = a2 ^ t ^ xtime(a2 ^ a3);
            let r3 = a3 ^ t ^ xtime(a3 ^ a0);
            col.copy_from_slice(&[r0, r1, r2, r3]);
        }
    }
}

/// Encrypts `plaintext` with AES-128/192/256-CBC and PKCS#7 padding.
pub(crate) fn aes_cbc_encrypt(
    key: &[u8],
    iv: &[u8; AES_BLOCK],
    plaintext: &[u8],
) -> Result<Vec<u8>, String> {
    let aes = AesEncKey::new(key)?;
    let pad_len = AES_BLOCK - (plaintext.len() % AES_BLOCK);
    let pad_byte = u8::try_from(pad_len).unwrap_or(16);
    let total = plaintext
        .len()
        .checked_add(pad_len)
        .ok_or_else(|| "AES-CBC plaintext size overflow".to_owned())?;
    let mut padded = Zeroizing::new(Vec::with_capacity(total));
    padded.extend_from_slice(plaintext);
    padded.resize(total, pad_byte);

    let mut out = Vec::with_capacity(total);
    let mut prev = *iv;
    for chunk in padded.chunks_exact(AES_BLOCK) {
        let mut blk = [0u8; AES_BLOCK];
        for ((o, &p), &c) in blk.iter_mut().zip(chunk.iter()).zip(prev.iter()) {
            *o = p ^ c;
        }
        prev = aes.encrypt_block(blk);
        out.extend_from_slice(&prev);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use std::os::unix::fs::PermissionsExt;

    use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
    use rk_api_core::Secret;
    use rk_api_meta::ObjectMeta;
    use rk_apiserver::ApiKind;

    use super::*;

    fn hex_to_bytes(s: &str) -> Vec<u8> {
        let b = s.as_bytes();
        (0..b.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(core::str::from_utf8(&b[i..i + 2]).unwrap(), 16).unwrap())
            .collect()
    }

    /// Official NIST FIPS-197 Appendix C.1 (AES-128), C.2 (AES-192), C.3 (AES-256).
    #[test]
    fn fips197_official_block_vectors() {
        let pt: [u8; 16] = hex_to_bytes("00112233445566778899aabbccddeeff")
            .try_into()
            .unwrap();
        let k128 = hex_to_bytes("000102030405060708090a0b0c0d0e0f");
        let ct128 = AesEncKey::new(&k128).unwrap().encrypt_block(pt);
        assert_eq!(
            rk_raft_store_snapshot::hex(&ct128),
            "69c4e0d86a7b0430d8cdb78070b4c55a"
        );
        let k192 = hex_to_bytes("000102030405060708090a0b0c0d0e0f1011121314151617");
        let ct192 = AesEncKey::new(&k192).unwrap().encrypt_block(pt);
        assert_eq!(
            rk_raft_store_snapshot::hex(&ct192),
            "dda97ca4864cdfe06eaf70a0ec0d7191"
        );
        let k256 = hex_to_bytes("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        let ct256 = AesEncKey::new(&k256).unwrap().encrypt_block(pt);
        assert_eq!(
            rk_raft_store_snapshot::hex(&ct256),
            "8ea2b7ca516745bfeafc49904b496089"
        );
    }

    /// Official NIST SP 800-38A F.2.5 CBC-AES256 first two blocks.
    #[test]
    fn nist_sp800_38a_cbc_aes256_vector() {
        let key = hex_to_bytes("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4");
        let iv: [u8; 16] = hex_to_bytes("000102030405060708090a0b0c0d0e0f")
            .try_into()
            .unwrap();
        let pt = hex_to_bytes("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51");
        let ct = aes_cbc_encrypt(&key, &iv, &pt).unwrap();
        // Two 16-byte data blocks + one full 16-byte PKCS#7 padding block (0x10 * 16).
        assert_eq!(ct.len(), 48);
        assert_eq!(
            rk_raft_store_snapshot::hex(&ct[..32]),
            "f58c4c04d6e5f1ba779eabfb5f7bfbd69cfc4e967edb808d679f777bc6702c7d"
        );
    }

    #[test]
    fn kms_decrypt_and_reencrypt_to_k3s_identity_aescbc_and_aesgcm() {
        let dir =
            std::env::temp_dir().join(format!("rk-export-secrets-test-{}", std::process::id()));
        drop(fs::remove_dir_all(&dir));
        fs::create_dir_all(&dir).unwrap();
        let kek_path = dir.join("kms.key");
        fs::write(
            &kek_path,
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n",
        )
        .unwrap();
        fs::set_permissions(&kek_path, fs::Permissions::from_mode(0o600)).unwrap();

        let kms_cfg = KmsConfig::key_file(&kek_path);
        let enc_cfg = build_encryption_config(&kms_cfg).unwrap();

        let mut sec = Secret {
            metadata: ObjectMeta {
                name: "db-creds".to_owned(),
                namespace: "default".to_owned(),
                uid: "uid-sec-kms".to_owned(),
                ..ObjectMeta::default()
            },
            data: Some(std::collections::BTreeMap::from([(
                "pass".to_owned(),
                Some(b"s3cr3t-val".to_vec()),
            )])),
            type_: "Opaque".to_owned(),
            ..Secret::default()
        };
        sec.stamp_type_meta();
        let mut plain = Vec::new();
        sec.encode_for_storage(&mut plain).unwrap();
        let key = b"/registry/secrets/default/db-creds";
        let kms_ct = enc_cfg
            .encrypt_value(key, &Bytes::copy_from_slice(&plain))
            .unwrap();
        assert!(kms_ct.starts_with(b"k8s:enc:kms:v2:local-kms:"));

        // 1. Decrypt to K3s identity (plaintext).
        let pipe_id = SecretPipeline::new(Some(&kms_cfg), K3sSecretTarget::Identity).unwrap();
        let (dec, was_enc) = pipe_id.decrypt(key, &kms_ct).unwrap();
        assert!(was_enc);
        assert_eq!(dec, plain);
        assert_eq!(pipe_id.encrypt(key, &dec).unwrap(), plain);

        // 2. Decrypt to K3s aescbc (parsed from K3s EncryptionConfiguration JSON).
        // 32-byte key "0123456789abcdef0123456789abcdef" in base64:
        let b64_32 = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";
        let k3s_cbc_json = serde_json::json!({
            "apiVersion": "apiserver.config.k8s.io/v1",
            "kind": "EncryptionConfiguration",
            "resources": [{
                "resources": ["secrets"],
                "providers": [
                    { "aescbc": { "keys": [{ "name": "aescbckey", "secret": b64_32 }] } },
                    { "identity": {} }
                ]
            }]
        });
        let target_cbc =
            K3sSecretTarget::parse_k3s_config_json(&serde_json::to_vec(&k3s_cbc_json).unwrap())
                .unwrap();
        assert_eq!(target_cbc.mode_name(), "aescbc:v1:aescbckey");
        assert_eq!(
            target_cbc.expected_prefix().as_deref(),
            Some("k8s:enc:aescbc:v1:aescbckey:")
        );
        let out_cbc = target_cbc.encrypt(key, &dec).unwrap();
        let prefix = b"k8s:enc:aescbc:v1:aescbckey:";
        assert!(out_cbc.starts_with(prefix));
        // IV (16) + padded ciphertext (multiple of 16, >= 16).
        let body = &out_cbc[prefix.len()..];
        assert!(body.len() >= 32 && body.len() % 16 == 0);

        // 3. Decrypt to K3s aesgcm and verify decryption with ring + storage_key AAD.
        let k3s_gcm_json = serde_json::json!({
            "apiVersion": "apiserver.config.k8s.io/v1",
            "kind": "EncryptionConfiguration",
            "resources": [{
                "resources": ["secrets"],
                "providers": [
                    { "aesgcm": { "keys": [{ "name": "gcmkey", "secret": b64_32 }] } },
                    { "identity": {} }
                ]
            }]
        });
        let target_gcm =
            K3sSecretTarget::parse_k3s_config_json(&serde_json::to_vec(&k3s_gcm_json).unwrap())
                .unwrap();
        let out_gcm = target_gcm.encrypt(key, &dec).unwrap();
        let gprefix = b"k8s:enc:aesgcm:v1:gcmkey:";
        assert!(out_gcm.starts_with(gprefix));
        let gbody = &out_gcm[gprefix.len()..];
        let nonce = Nonce::try_assume_unique_for_key(&gbody[..12]).unwrap();
        let mut ct_buf = gbody[12..].to_vec();
        let lsk = LessSafeKey::new(
            UnboundKey::new(&AES_256_GCM, b"0123456789abcdef0123456789abcdef").unwrap(),
        );
        let opened = lsk
            .open_in_place(nonce, Aad::from(key.as_slice()), &mut ct_buf)
            .unwrap();
        assert_eq!(opened, plain.as_slice());

        // 4. Negative: tampered KMS ciphertext or wrong storage key fails closed.
        let mut bad_ct = kms_ct.to_vec();
        let last = bad_ct.len() - 1;
        bad_ct[last] ^= 1;
        assert!(pipe_id.decrypt(key, &bad_ct).is_err());
        assert!(
            pipe_id
                .decrypt(b"/registry/secrets/default/other-name", &kms_ct)
                .is_err()
        );

        // 5. Negative: unsupported K3s provider fails closed.
        let bad_cfg = serde_json::json!({
            "apiVersion": "apiserver.config.k8s.io/v1",
            "kind": "EncryptionConfiguration",
            "resources": [{
                "resources": ["secrets"],
                "providers": [{ "secretbox": { "keys": [{ "name": "k", "secret": b64_32 }] } }]
            }]
        });
        assert_eq!(
            K3sSecretTarget::parse_k3s_config_json(&serde_json::to_vec(&bad_cfg).unwrap())
                .unwrap_err()
                .kind(),
            ErrorKind::Unsupported
        );

        drop(fs::remove_dir_all(&dir));
    }
}
