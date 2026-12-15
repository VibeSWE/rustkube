//! The upstream Kubernetes KMS v2 on-disk envelope, byte-compatible with
//! `k8s.io/apiserver/pkg/storage/value/encrypt/envelope/kmsv2` (`envelope.go`) and
//! `.../encrypt/aes` (`aes_extended_nonce.go`).
//!
//! ```text
//! stored = "k8s:enc:kms:v2:<provider>:" || protobuf EncryptedObject
//!
//! message EncryptedObject {                    // kmsv2/v2/api.proto
//!   bytes  encryptedData          = 1;
//!   string keyID                  = 2;         // KEK id, 1..=1024 bytes
//!   bytes  encryptedDEKSource     = 3;         // KMS-wrapped seed, 1..=1024 bytes
//!   map<string, bytes> annotations = 4;        // FQDN keys, total <= 32 KiB
//!   EncryptedDEKSourceType encryptedDEKSourceType = 5;
//! }
//! enum EncryptedDEKSourceType { AES_GCM_KEY = 0; HKDF_SHA256_XNONCE_AES_GCM_SEED = 1; }
//!
//! HKDF_SHA256_XNONCE_AES_GCM_SEED (what RustKube writes, upstream default since 1.29):
//!   encryptedData = info[32] || nonce[12] || AES-256-GCM(k, nonce, plaintext, aad) || tag[16]
//!   k             = HKDF-Expand-SHA256(prk = seed, info, 32)      (expand only, no extract)
//! AES_GCM_KEY (legacy, read-only here):
//!   encryptedData = nonce[12] || AES-GCM(seed, nonce, plaintext, aad) || tag[16]
//! aad = the storage key, e.g. "/registry/secrets/<ns>/<name>"
//! ```
//!
//! Fields are emitted in ascending field order with map entries sorted by key (the
//! gogo/golang protobuf layout); any field order is accepted on read. Decoding is
//! strict and fails closed before any cache lookup, allocation of the annotation map or
//! KMS I/O: unknown or duplicated fields, wrong wire types, an unknown DEK source type,
//! empty data, an oversized key id / wrapped seed, a non-FQDN annotation key or more
//! than 32 KiB of annotation keys + values are all rejected (entry by entry, before
//! the entry is appended). Stored envelopes carry **no** entry-count cap beyond what
//! the byte budget implies (every valid key is at least 3 bytes, so at most
//! [`MAX_STORED_ANNOTATION_ENTRIES`]): any envelope an earlier RustKube or a
//! kube-apiserver wrote within the 32 KiB budget stays readable and rotatable.
//!
//! The upstream format authenticates only the storage key as AAD; the key id, wrapped
//! seed and annotations are authenticated by the KMS plugin on `Decrypt` (exactly as in
//! kube-apiserver), so a mixed Kubernetes / RustKube control plane can read each
//! other's Secrets with the same plugin.

use std::collections::BTreeMap;

use ring::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::hkdf;
use zeroize::Zeroizing;

use crate::aead::{NONCE_LEN, TAG_LEN};
use crate::error::{KmsError, KmsErrorKind, err};
use crate::frame::FRAME_MAGIC;
use crate::secret::{SecretKey, fill_random};

/// KMS v2 annotations (`map<string, bytes>`), kept sorted for a canonical encoding.
pub type Annotations = BTreeMap<String, Vec<u8>>;

/// Upstream `KeyIDMaxSize` (1 KiB).
pub const MAX_KEY_ID_LEN: usize = 1024;
/// Upstream `encryptedDEKSourceMaxSize` (1 KiB).
pub const MAX_DEK_SOURCE_LEN: usize = 1024;
/// Upstream `annotationsMaxSize`: total bytes of every annotation key + value (32 KiB).
///
/// Counted **exactly** as upstream (and RustKube R2) does — `sum(key.len() +
/// value.len())`, no per-entry surcharge — so every envelope a kube-apiserver or an
/// earlier RustKube wrote with up to 32 KiB of annotations still decodes.
pub const MAX_ANNOTATIONS_LEN: usize = 32 * 1024;
/// Write-side defence in depth: at most this many annotation map entries in a **new**
/// KMS `EncryptResponse` (checked before an entry is inserted, together with the exact
/// 32 KiB byte budget).
///
/// Never applied on read: stored envelopes and `DecryptRequest`s are bounded by the
/// byte budget alone (see [`MAX_STORED_ANNOTATION_ENTRIES`]), because earlier RustKube
/// releases accepted any count within 32 KiB (R3 up to ~936 short FQDN keys) and
/// those envelopes must keep decrypting and rotating after an upgrade. 1024 is
/// strictly above that historical ceiling and far above any real plugin.
pub const MAX_ANNOTATION_COUNT: usize = 1024;
/// Shortest valid annotation key: an FQDN of two one-byte labels (`a.b`).
pub const MIN_ANNOTATION_KEY_LEN: usize = 3;
/// Implied read-side entry bound: the 32 KiB key + value budget charged before every
/// entry is appended, with keys of at least [`MIN_ANNOTATION_KEY_LEN`] bytes.
pub const MAX_STORED_ANNOTATION_ENTRIES: usize = MAX_ANNOTATIONS_LEN / MIN_ANNOTATION_KEY_LEN;
const _: () = assert!(MAX_ANNOTATION_COUNT == 1024); // matches the error detail below
const _: () = assert!(MAX_STORED_ANNOTATION_ENTRIES == 10_922);
/// Upstream `infoSizeExtendedNonceGCM`: random HKDF info bytes per write.
pub const INFO_LEN: usize = 32;

/// `EncryptedObject.encryptedDEKSourceType`.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum DekSourceType {
    /// `AES_GCM_KEY = 0`: the unwrapped DEK is used directly as the AES-GCM key
    /// (pre-1.29 kube-apiserver; read-only here, reported stale).
    AesGcmKey,
    /// `HKDF_SHA256_XNONCE_AES_GCM_SEED = 1`: the unwrapped DEK is a seed; every write
    /// derives a one-time AES-256-GCM key from it (what RustKube writes).
    HkdfSha256XNonceAesGcmSeed,
}

impl DekSourceType {
    /// Protobuf enum value.
    #[must_use]
    pub const fn to_u64(self) -> u64 {
        match self {
            Self::AesGcmKey => 0,
            Self::HkdfSha256XNonceAesGcmSeed => 1,
        }
    }

    /// Parses a protobuf enum value.
    #[must_use]
    pub const fn from_u64(v: u64) -> Option<Self> {
        match v {
            0 => Some(Self::AesGcmKey),
            1 => Some(Self::HkdfSha256XNonceAesGcmSeed),
            _ => None,
        }
    }
}

/// A decoded, validated (not yet decrypted) upstream `EncryptedObject` borrowing the
/// stored bytes. Annotations are sorted by key.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EncryptedObject<'a> {
    /// Field 1.
    pub encrypted_data: &'a [u8],
    /// Field 2.
    pub key_id: &'a str,
    /// Field 3.
    pub encrypted_dek_source: &'a [u8],
    /// Field 4, sorted by key, keys unique.
    pub annotations: Vec<(&'a str, &'a [u8])>,
    /// Field 5.
    pub dek_source_type: DekSourceType,
}

impl EncryptedObject<'_> {
    /// Owned annotation map (only built for a KMS `Decrypt` call).
    #[must_use]
    pub fn annotations_map(&self) -> Annotations {
        self.annotations
            .iter()
            .map(|&(k, v)| (k.to_owned(), v.to_vec()))
            .collect()
    }
}

#[cold]
#[inline(never)]
fn corrupt(detail: &'static str) -> KmsError {
    err(KmsErrorKind::CorruptEnvelope, detail)
}

/// Validates a KMS `key_id`: non-empty, at most [`MAX_KEY_ID_LEN`] bytes.
pub(crate) fn check_key_id(key_id: &str) -> Result<(), KmsError> {
    if key_id.is_empty() || key_id.len() > MAX_KEY_ID_LEN {
        return Err(err(
            KmsErrorKind::ProtocolError,
            "kms key_id empty or longer than 1 KiB",
        ));
    }
    Ok(())
}

/// Validates a wrapped DEK source: non-empty, at most [`MAX_DEK_SOURCE_LEN`] bytes.
pub(crate) fn check_dek_source(wrapped: &[u8]) -> Result<(), KmsError> {
    if wrapped.is_empty() || wrapped.len() > MAX_DEK_SOURCE_LEN {
        return Err(err(
            KmsErrorKind::ProtocolError,
            "kms wrapped DEK source empty or longer than 1 KiB",
        ));
    }
    Ok(())
}

/// Upstream `validation.IsFullyQualifiedDomainName`: an optional trailing dot, a DNS-1123
/// subdomain of at most 253 bytes, at least two labels of 1..=63 `[a-z0-9-]` bytes
/// starting and ending alphanumerically.
pub(crate) fn is_fqdn(name: &str) -> bool {
    let name = name.strip_suffix('.').unwrap_or(name);
    if name.is_empty() || name.len() > 253 {
        return false;
    }
    let mut labels = 0usize;
    for label in name.split('.') {
        labels += 1;
        let b = label.as_bytes();
        let alnum = |c: &u8| c.is_ascii_lowercase() || c.is_ascii_digit();
        let ok = !b.is_empty()
            && b.len() <= 63
            && b.first().is_some_and(alnum)
            && b.last().is_some_and(alnum)
            && b.iter().all(|c| alnum(c) || *c == b'-');
        if !ok {
            return false;
        }
    }
    labels >= 2
}

/// Running annotation budget, charged once per map entry **before** the entry is
/// appended / inserted anywhere: FQDN key and `sum(key.len() + value.len()) <=
/// `[`MAX_ANNOTATIONS_LEN`] (exact upstream), plus — for new `EncryptResponse`s only
/// ([`AnnotationBudget::new_write`]) — at most [`MAX_ANNOTATION_COUNT`] entries.
pub(crate) struct AnnotationBudget {
    count: usize,
    bytes: usize,
    max_count: Option<usize>,
}

impl AnnotationBudget {
    /// Budget for reading what is already stored (an `EncryptedObject` on disk, a
    /// `DecryptRequest` for one): FQDN keys + exact 32 KiB bytes, no count cap (the
    /// byte budget implies at most [`MAX_STORED_ANNOTATION_ENTRIES`]).
    pub(crate) const fn stored() -> Self {
        Self {
            count: 0,
            bytes: 0,
            max_count: None,
        }
    }

    /// Budget for a **new** KMS `EncryptResponse`: FQDN keys + exact 32 KiB bytes +
    /// at most [`MAX_ANNOTATION_COUNT`] entries.
    pub(crate) const fn new_write() -> Self {
        Self {
            count: 0,
            bytes: 0,
            max_count: Some(MAX_ANNOTATION_COUNT),
        }
    }

    /// Validates and charges one entry; `Err` carries a static detail for the caller's
    /// error kind (`CorruptEnvelope` on disk, `ProtocolError` from a plugin).
    pub(crate) fn charge(&mut self, k: &str, v: &[u8]) -> Result<(), &'static str> {
        if !is_fqdn(k) {
            return Err("annotation key is not a fully qualified domain name");
        }
        if self.max_count.is_some_and(|max| self.count >= max) {
            return Err("more than 1024 annotations");
        }
        let bytes = self.bytes.saturating_add(k.len()).saturating_add(v.len());
        if bytes > MAX_ANNOTATIONS_LEN {
            return Err("annotations exceed 32 KiB");
        }
        self.count += 1;
        self.bytes = bytes;
        Ok(())
    }
}

/// Upstream `validateAnnotations` for a **new** `EncryptResponse`: FQDN keys, total
/// key + value bytes <= 32 KiB, plus the write-side [`MAX_ANNOTATION_COUNT`] bound.
pub(crate) fn validate_annotations<'a>(
    ann: impl IntoIterator<Item = (&'a str, &'a [u8])>,
) -> Result<(), KmsError> {
    let mut budget = AnnotationBudget::new_write();
    for (k, v) in ann {
        budget
            .charge(k, v)
            .map_err(|d| err(KmsErrorKind::ProtocolError, d))?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------------
// protobuf wire helpers (proto3)

const WT_VARINT: u64 = 0;
const WT_LEN: u64 = 2;

pub(crate) fn put_varint(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push((v & 0x7f) as u8 | 0x80);
        v >>= 7;
    }
    out.push((v & 0x7f) as u8);
}

fn put_len_field(out: &mut Vec<u8>, field: u64, data: &[u8]) {
    put_varint(out, (field << 3) | WT_LEN);
    put_varint(out, data.len() as u64);
    out.extend_from_slice(data);
}

fn varint_len(mut v: u64) -> usize {
    let mut n = 1;
    while v >= 0x80 {
        v >>= 7;
        n += 1;
    }
    n
}

fn get_varint(buf: &mut &[u8]) -> Result<u64, KmsError> {
    let mut v: u64 = 0;
    for shift in (0..64).step_by(7) {
        let (&b, rest) = buf
            .split_first()
            .ok_or_else(|| corrupt("truncated varint"))?;
        *buf = rest;
        v |= u64::from(b & 0x7f) << shift;
        if b & 0x80 == 0 {
            return Ok(v);
        }
    }
    Err(corrupt("varint overflow"))
}

fn get_len<'a>(buf: &mut &'a [u8]) -> Result<&'a [u8], KmsError> {
    let n = usize::try_from(get_varint(buf)?).map_err(|_err| corrupt("length overflow"))?;
    let (head, rest) = buf
        .split_at_checked(n)
        .ok_or_else(|| corrupt("truncated field"))?;
    *buf = rest;
    Ok(head)
}

fn utf8(b: &[u8]) -> Result<&str, KmsError> {
    core::str::from_utf8(b).map_err(|_err| corrupt("string field is not UTF-8"))
}

/// Decodes and validates an upstream `EncryptedObject` (the bytes after the prefix).
pub fn decode(body: &[u8]) -> Result<EncryptedObject<'_>, KmsError> {
    if body.starts_with(&FRAME_MAGIC) {
        return Err(err(
            KmsErrorKind::UnsupportedFormat,
            "pre-release RustKube frame under the upstream kms:v2 prefix",
        ));
    }
    let mut buf = body;
    let mut data: Option<&[u8]> = None;
    let mut key_id: Option<&str> = None;
    let mut dek: Option<&[u8]> = None;
    let mut ty: Option<u64> = None;
    let mut annotations: Vec<(&str, &[u8])> = Vec::new();
    let mut budget = AnnotationBudget::stored();
    while !buf.is_empty() {
        let tag = get_varint(&mut buf)?;
        let set_once = |slot_set: bool| {
            if slot_set {
                Err(corrupt("duplicate EncryptedObject field"))
            } else {
                Ok(())
            }
        };
        match (tag >> 3, tag & 7) {
            (1, WT_LEN) => {
                set_once(data.is_some())?;
                data = Some(get_len(&mut buf)?);
            }
            (2, WT_LEN) => {
                set_once(key_id.is_some())?;
                key_id = Some(utf8(get_len(&mut buf)?)?);
            }
            (3, WT_LEN) => {
                set_once(dek.is_some())?;
                dek = Some(get_len(&mut buf)?);
            }
            (4, WT_LEN) => {
                let (k, v) = decode_map_entry(get_len(&mut buf)?)?;
                // Each entry is validated (FQDN key, >= 3 bytes) and charged against
                // the exact 32 KiB key + value budget *before* it is appended, so a
                // flood of empty / tiny map entries can never grow the vector past
                // MAX_STORED_ANNOTATION_ENTRIES slots. No count cap: every envelope
                // written within the budget (R2 / R3 / upstream) stays readable.
                budget.charge(k, v).map_err(corrupt)?;
                annotations.push((k, v));
            }
            (5, WT_VARINT) => {
                set_once(ty.is_some())?;
                ty = Some(get_varint(&mut buf)?);
            }
            _ => return Err(corrupt("unknown or mistyped EncryptedObject field")),
        }
    }
    let dek_source_type = DekSourceType::from_u64(ty.unwrap_or(0)).ok_or_else(|| {
        err(
            KmsErrorKind::UnsupportedFormat,
            "unknown encryptedDEKSourceType",
        )
    })?;
    let encrypted_data = data
        .filter(|d| !d.is_empty())
        .ok_or_else(|| corrupt("encrypted data is empty"))?;
    let key_id = key_id.unwrap_or("");
    if key_id.is_empty() || key_id.len() > MAX_KEY_ID_LEN {
        return Err(corrupt("keyID empty or longer than 1 KiB"));
    }
    let encrypted_dek_source = dek.unwrap_or(&[]);
    if encrypted_dek_source.is_empty() || encrypted_dek_source.len() > MAX_DEK_SOURCE_LEN {
        return Err(corrupt("encryptedDEKSource empty or longer than 1 KiB"));
    }
    annotations.sort_unstable_by(|a, b| a.0.cmp(b.0));
    if annotations
        .windows(2)
        .any(|w| matches!(w, [a, b] if a.0 == b.0))
    {
        return Err(corrupt("duplicate annotation key"));
    }
    Ok(EncryptedObject {
        encrypted_data,
        key_id,
        encrypted_dek_source,
        annotations,
        dek_source_type,
    })
}

fn decode_map_entry(mut raw: &[u8]) -> Result<(&str, &[u8]), KmsError> {
    let mut k: Option<&str> = None;
    let mut v: Option<&[u8]> = None;
    while !raw.is_empty() {
        let tag = get_varint(&mut raw)?;
        match (tag >> 3, tag & 7) {
            (1, WT_LEN) if k.is_none() => k = Some(utf8(get_len(&mut raw)?)?),
            (2, WT_LEN) if v.is_none() => v = Some(get_len(&mut raw)?),
            _ => return Err(corrupt("malformed annotations map entry")),
        }
    }
    Ok((k.unwrap_or(""), v.unwrap_or(&[])))
}

/// Appends `EncryptedObject` (ascending fields, sorted map, enum omitted when zero).
///
/// Reference encoder (tests): the write path emits the same bytes in place via
/// `put_data_field_header` + sealed payload + `encode_after_data`.
#[cfg(test)]
pub(crate) fn encode(
    out: &mut Vec<u8>,
    encrypted_data: &[u8],
    key_id: &str,
    encrypted_dek_source: &[u8],
    annotations: &Annotations,
    ty: DekSourceType,
) {
    put_data_field_header(out, encrypted_data.len());
    out.extend_from_slice(encrypted_data);
    encode_after_data(out, key_id, encrypted_dek_source, annotations, ty);
}

/// Appends the `encryptedData` (field 1) tag and length for a `data_len`-byte payload.
/// The caller appends exactly `data_len` payload bytes next and then
/// [`encode_after_data`]: together byte-identical to the reference `encode`.
pub(crate) fn put_data_field_header(out: &mut Vec<u8>, data_len: usize) {
    put_varint(out, (1 << 3) | WT_LEN);
    put_varint(out, data_len as u64);
}

/// Appends every `EncryptedObject` field after `encryptedData` (fields 2..=5, sorted
/// map, enum omitted when zero).
pub(crate) fn encode_after_data(
    out: &mut Vec<u8>,
    key_id: &str,
    encrypted_dek_source: &[u8],
    annotations: &Annotations,
    ty: DekSourceType,
) {
    put_len_field(out, 2, key_id.as_bytes());
    put_len_field(out, 3, encrypted_dek_source);
    for (k, v) in annotations {
        let entry_len =
            1 + varint_len(k.len() as u64) + k.len() + 1 + varint_len(v.len() as u64) + v.len();
        put_varint(out, (4 << 3) | WT_LEN);
        put_varint(out, entry_len as u64);
        put_len_field(out, 1, k.as_bytes());
        put_len_field(out, 2, v);
    }
    if ty.to_u64() != 0 {
        put_varint(out, (5 << 3) | WT_VARINT);
        put_varint(out, ty.to_u64());
    }
}

/// Upper bound of the encoded size (for `reserve`).
pub(crate) fn encoded_len_hint(
    data_len: usize,
    key_id: &str,
    wrapped: &[u8],
    ann: &Annotations,
) -> usize {
    let ann_len: usize = ann.iter().map(|(k, v)| k.len() + v.len() + 16).sum();
    data_len + key_id.len() + wrapped.len() + ann_len + 32
}

// ---------------------------------------------------------------------------------
// data transformers

/// `HKDF-Expand-SHA256(prk = seed, info)` → one-time AES-256-GCM key. The derived key
/// bytes go straight from ring's `Okm` into its key schedule; they are never
/// materialized in this crate's memory.
fn seed_key(seed: &SecretKey, info: &[u8]) -> Result<LessSafeKey, KmsError> {
    let prk = hkdf::Prk::new_less_safe(hkdf::HKDF_SHA256, seed.expose());
    let info = [info];
    let okm = prk
        .expand(&info, &aead::AES_256_GCM)
        .map_err(|_err| err(KmsErrorKind::EncryptFailed, "hkdf expand failed"))?;
    Ok(LessSafeKey::new(UnboundKey::from(okm)))
}

/// Upstream `extendedNonceGCM.TransformToStorage`: appends
/// `info || nonce || ciphertext || tag` to `out`.
pub(crate) fn seal_seed(
    seed: &SecretKey,
    aad: &[u8],
    plaintext: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), KmsError> {
    let mut info = [0u8; INFO_LEN];
    let mut nonce = [0u8; NONCE_LEN];
    fill_random(&mut info)?;
    fill_random(&mut nonce)?;
    let key = seed_key(seed, &info)?;
    out.reserve(INFO_LEN + NONCE_LEN + plaintext.len() + TAG_LEN);
    out.extend_from_slice(&info);
    out.extend_from_slice(&nonce);
    let start = out.len();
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

/// Upstream `TransformFromStorage` of either DEK source type.
pub(crate) fn open_data(
    ty: DekSourceType,
    seed: &SecretKey,
    aad: &[u8],
    data: &[u8],
) -> Result<Zeroizing<Vec<u8>>, KmsError> {
    let (key, rest) = match ty {
        DekSourceType::HkdfSha256XNonceAesGcmSeed => {
            let (info, rest) = data
                .split_at_checked(INFO_LEN)
                .ok_or_else(|| corrupt("encrypted data shorter than the hkdf info"))?;
            (seed_key(seed, info)?, rest)
        }
        DekSourceType::AesGcmKey => {
            let unbound = UnboundKey::new(&aead::AES_256_GCM, seed.expose())
                .map_err(|_err| err(KmsErrorKind::InvalidKey, "bad aes-gcm key"))?;
            (LessSafeKey::new(unbound), data)
        }
    };
    let (nonce, sealed) = rest
        .split_first_chunk::<NONCE_LEN>()
        .ok_or_else(|| corrupt("encrypted data shorter than the nonce"))?;
    if sealed.len() < TAG_LEN {
        return Err(corrupt("ciphertext shorter than tag"));
    }
    let mut buf = Zeroizing::new(sealed.to_vec());
    let plain_len = key
        .open_in_place(
            Nonce::assume_unique_for_key(*nonce),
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
    fn fqdn_matches_upstream_rules() {
        for ok in ["a.io", "version.encryption.remote.io", "x-1.y.", "0.a"] {
            assert!(is_fqdn(ok), "{ok}");
        }
        for bad in [
            "",
            "io",
            "A.io",
            "-a.io",
            "a-.io",
            "a..io",
            "kms.rustkube.io/region",
            &format!("{}.io", "a".repeat(64)),
        ] {
            assert!(!is_fqdn(bad), "{bad}");
        }
    }

    /// The write path reserves `encoded_len_hint` once and seals plaintext in
    /// place, so the hint must cover the whole envelope: an underestimate
    /// would reallocate (and leave a copy of) a buffer holding plaintext.
    #[test]
    fn encoded_len_hint_covers_the_whole_envelope() {
        let mut one = Annotations::new();
        one.insert("a.example.com".into(), b"v".to_vec());
        let long_kid = "k".repeat(MAX_KEY_ID_LEN);
        for ann in [Annotations::new(), one] {
            for (data_len, kid, wrapped) in [
                (0usize, "k", &b"w"[..]),
                (100, "key-v1", &[7u8; 60][..]),
                (70_000, long_kid.as_str(), &[7u8; MAX_DEK_SOURCE_LEN][..]),
            ] {
                let mut out = Vec::new();
                encode(
                    &mut out,
                    &vec![0u8; data_len],
                    kid,
                    wrapped,
                    &ann,
                    DekSourceType::HkdfSha256XNonceAesGcmSeed,
                );
                let hint = encoded_len_hint(data_len, kid, wrapped, &ann);
                assert!(
                    hint >= out.len(),
                    "hint {hint} < {} ({data_len})",
                    out.len()
                );
            }
        }
    }

    /// 253 bytes is the longest FQDN; one more is not a name.
    #[test]
    fn fqdn_length_limit_is_253_bytes() {
        let l63 = "a".repeat(63);
        let name = format!("{l63}.{l63}.{l63}.{}", "a".repeat(61));
        assert_eq!(name.len(), 253);
        assert!(is_fqdn(&name));
        assert!(is_fqdn(&format!("{name}.")));
        let long = format!("{l63}.{l63}.{l63}.{}", "a".repeat(62));
        assert!(!is_fqdn(&long));
        assert!(!is_fqdn(&format!("{l63}.{l63}.{l63}.{l63}.{l63}")));
    }

    /// A KMS reply and a stored envelope accept a key ID / wrapped DEK of up
    /// to 1 KiB and nothing longer.
    #[test]
    fn key_id_and_dek_source_limits_are_inclusive_1_kib() {
        let at = "k".repeat(MAX_KEY_ID_LEN);
        let over = "k".repeat(MAX_KEY_ID_LEN + 1);
        let far = "k".repeat(MAX_KEY_ID_LEN * 2);
        assert!(check_key_id(&at).is_ok());
        for bad in ["", over.as_str(), far.as_str()] {
            assert_eq!(
                check_key_id(bad).map_err(|e| e.kind()),
                Err(KmsErrorKind::ProtocolError)
            );
        }
        assert!(check_dek_source(at.as_bytes()).is_ok());
        for bad in [&b""[..], over.as_bytes(), far.as_bytes()] {
            assert_eq!(
                check_dek_source(bad).map_err(|e| e.kind()),
                Err(KmsErrorKind::ProtocolError)
            );
        }

        let ann = Annotations::new();
        let ty = DekSourceType::HkdfSha256XNonceAesGcmSeed;
        let enc = |kid: &str, dek: &[u8]| {
            let mut out = Vec::new();
            encode(&mut out, b"data", kid, dek, &ann, ty);
            out
        };
        let ok = enc(&at, at.as_bytes());
        let o = decode(&ok).expect("1 KiB key ID and DEK source decode");
        assert_eq!((o.key_id.len(), o.encrypted_dek_source.len()), (1024, 1024));
        for body in [
            enc(&over, b"w"),
            enc(&far, b"w"),
            enc("kid", over.as_bytes()),
            enc("kid", far.as_bytes()),
        ] {
            assert_eq!(
                decode(&body).map(|_| ()).map_err(|e| e.kind()),
                Err(KmsErrorKind::CorruptEnvelope)
            );
        }
    }

    #[test]
    fn encode_decode_roundtrip_layout_and_strictness() {
        let mut ann = Annotations::new();
        ann.insert("z.example.com".into(), b"2".to_vec());
        ann.insert("a.example.com".into(), Vec::new());
        let mut out = Vec::new();
        encode(
            &mut out,
            b"data",
            "kid",
            b"wrapped",
            &ann,
            DekSourceType::HkdfSha256XNonceAesGcmSeed,
        );
        assert_eq!(&out[..6], &[0x0a, 4, b'd', b'a', b't', b'a']);
        assert_eq!(&out[out.len() - 2..], &[0x28, 0x01]);
        let o = decode(&out).unwrap();
        assert_eq!(o.encrypted_data, b"data");
        assert_eq!((o.key_id, o.encrypted_dek_source), ("kid", &b"wrapped"[..]));
        assert_eq!(o.annotations_map(), ann);
        assert_eq!(o.dek_source_type, DekSourceType::HkdfSha256XNonceAesGcmSeed);

        // Unknown field, duplicate field, wrong wire type, unknown type: fail closed.
        let mut unknown = out.clone();
        unknown.extend_from_slice(&[0x30, 0x01]);
        assert_eq!(
            decode(&unknown).unwrap_err().kind(),
            KmsErrorKind::CorruptEnvelope
        );
        let mut dup = out.clone();
        dup.extend_from_slice(&[0x12, 0x01, b'x']);
        assert_eq!(
            decode(&dup).unwrap_err().kind(),
            KmsErrorKind::CorruptEnvelope
        );
        let mut ty9 = out[..out.len() - 2].to_vec();
        ty9.extend_from_slice(&[0x28, 0x09]);
        assert_eq!(
            decode(&ty9).unwrap_err().kind(),
            KmsErrorKind::UnsupportedFormat
        );
        assert_eq!(
            decode(&[0xA7, b'R', b'K', 1]).unwrap_err().kind(),
            KmsErrorKind::UnsupportedFormat
        );
        // Truncation inside a field fails closed; truncation at a field boundary is a
        // shorter (valid protobuf) object that can never pass as the original.
        for cut in 0..out.len() {
            if let Ok(o) = decode(&out[..cut]) {
                assert_ne!(
                    (o.annotations.len(), o.dek_source_type),
                    (2, DekSourceType::HkdfSha256XNonceAesGcmSeed),
                    "cut {cut}"
                );
            }
        }
    }

    #[test]
    fn annotation_budget_is_enforced_while_parsing() {
        let mut out = Vec::new();
        encode(
            &mut out,
            b"d",
            "k",
            b"w",
            &Annotations::new(),
            DekSourceType::HkdfSha256XNonceAesGcmSeed,
        );
        // 33 entries of ~1 KiB each: rejected once the running total passes 32 KiB.
        for i in 0..33u8 {
            let mut entry = Vec::new();
            put_len_field(&mut entry, 1, format!("k{i}.example.com").as_bytes());
            put_len_field(&mut entry, 2, &[0u8; 1000]);
            put_len_field(&mut out, 4, &entry);
        }
        let e = decode(&out).unwrap_err();
        assert_eq!(e.kind(), KmsErrorKind::CorruptEnvelope);
        assert!(e.detail().contains("32 KiB"), "{e}");
    }

    /// P2.8 + Astra R3 P1-5 + R4 P2-6: thousands of empty (or non-FQDN) map entries
    /// are rejected on the very first entry, and a flood of tiny valid entries hits the
    /// 32 KiB byte budget (checked before the entry is appended, so the vector never
    /// exceeds [`MAX_STORED_ANNOTATION_ENTRIES`]); any *count* within the budget
    /// decodes, while a new `EncryptResponse` is capped at [`MAX_ANNOTATION_COUNT`].
    #[test]
    fn annotation_entries_are_validated_and_capped_before_append() {
        let base = || {
            let mut out = Vec::new();
            encode(
                &mut out,
                b"d",
                "k",
                b"w",
                &Annotations::new(),
                DekSourceType::HkdfSha256XNonceAesGcmSeed,
            );
            out
        };
        // 100 000 empty map entries (2 wire bytes each): rejected immediately.
        let mut empty = base();
        for _ in 0..100_000 {
            put_len_field(&mut empty, 4, &[]);
        }
        let e = decode(&empty).unwrap_err();
        assert_eq!(e.kind(), KmsErrorKind::CorruptEnvelope);
        assert!(e.detail().contains("fully qualified"), "{e}");

        // 100 000 tiny valid entries ("a.io" + empty value, 4 key bytes each):
        // rejected by the byte budget at entry 8193, before it is appended.
        let mut tiny = base();
        let mut entry = Vec::new();
        put_len_field(&mut entry, 1, b"a.io");
        for _ in 0..100_000 {
            put_len_field(&mut tiny, 4, &entry);
        }
        let e = decode(&tiny).unwrap_err();
        assert_eq!(e.kind(), KmsErrorKind::CorruptEnvelope);
        assert!(e.detail().contains("32 KiB"), "{e}");

        // Distinct short keys: any count within 32 KiB decodes on read (300, the R3
        // ceiling ~936, and beyond the write cap); the byte budget alone bounds it.
        let entries = |n: usize| {
            let mut out = base();
            for i in 0..n {
                let mut entry = Vec::new();
                put_len_field(&mut entry, 1, format!("a{i}.io").as_bytes());
                put_len_field(&mut out, 4, &entry);
            }
            out
        };
        for n in [300, 936, MAX_ANNOTATION_COUNT + 1, 3000] {
            assert_eq!(decode(&entries(n)).unwrap().annotations.len(), n);
        }
        // Minimal 3-byte keys: the budget admits exactly MAX_STORED_ANNOTATION_ENTRIES
        // wire entries (charged per entry even when duplicated, then rejected as
        // duplicates), never one more.
        let minimal = |n: usize| {
            let mut out = base();
            let mut entry = Vec::new();
            put_len_field(&mut entry, 1, b"a.b");
            for _ in 0..n {
                put_len_field(&mut out, 4, &entry);
            }
            out
        };
        assert!(
            decode(&minimal(MAX_STORED_ANNOTATION_ENTRIES))
                .unwrap_err()
                .detail()
                .contains("duplicate")
        );
        assert!(
            decode(&minimal(MAX_STORED_ANNOTATION_ENTRIES + 1))
                .unwrap_err()
                .detail()
                .contains("32 KiB")
        );

        // A plugin response with empty / too many entries fails the same budget.
        assert!(validate_annotations([("", &b""[..])]).is_err());
        let many = |n: usize| -> Vec<(String, Vec<u8>)> {
            (0..n).map(|i| (format!("a{i}.io"), Vec::new())).collect()
        };
        let ok = many(MAX_ANNOTATION_COUNT);
        assert!(validate_annotations(ok.iter().map(|(k, v)| (k.as_str(), v.as_slice()))).is_ok());
        let over = many(MAX_ANNOTATION_COUNT + 1);
        let e =
            validate_annotations(over.iter().map(|(k, v)| (k.as_str(), v.as_slice()))).unwrap_err();
        assert_eq!(e.kind(), KmsErrorKind::ProtocolError);
        assert!(e.detail().contains("1024"), "{e}");
    }

    /// Astra R3 P1-5: the wire budget is exactly upstream's `sum(key + value) <= 32
    /// KiB` (no per-entry surcharge): an R2 / kube-apiserver envelope with exactly
    /// 32 KiB of annotations decodes; one byte more is rejected.
    #[test]
    fn exact_32_kib_annotation_budget_matches_upstream() {
        let build = |total: usize| {
            // 32 entries "kNN.example.com" (15 bytes) + values padding to `total`.
            let keys: Vec<String> = (0..32).map(|i| format!("k{i:02}.example.com")).collect();
            let key_bytes: usize = keys.iter().map(String::len).sum();
            let mut ann = Annotations::new();
            let mut left = total - key_bytes;
            for (i, k) in keys.iter().enumerate() {
                let n = if i == keys.len() - 1 {
                    left
                } else {
                    left.min(1000)
                };
                left -= n;
                ann.insert(k.clone(), vec![b'v'; n]);
            }
            assert_eq!(
                ann.iter().map(|(k, v)| k.len() + v.len()).sum::<usize>(),
                total
            );
            let mut out = Vec::new();
            encode(
                &mut out,
                b"d",
                "k",
                b"w",
                &ann,
                DekSourceType::HkdfSha256XNonceAesGcmSeed,
            );
            (out, ann)
        };
        let (ok, ann) = build(MAX_ANNOTATIONS_LEN);
        let o = decode(&ok).unwrap();
        assert_eq!(o.annotations_map(), ann);
        assert!(validate_annotations(ann.iter().map(|(k, v)| (k.as_str(), v.as_slice()))).is_ok());
        let (too_big, ann) = build(MAX_ANNOTATIONS_LEN + 1);
        let e = decode(&too_big).unwrap_err();
        assert_eq!(e.kind(), KmsErrorKind::CorruptEnvelope);
        assert!(e.detail().contains("32 KiB"), "{e}");
        assert_eq!(
            validate_annotations(ann.iter().map(|(k, v)| (k.as_str(), v.as_slice())))
                .unwrap_err()
                .kind(),
            KmsErrorKind::ProtocolError
        );
    }

    /// FNV-1a 64 (golden digests).
    fn fnv1a64(bytes: &[u8]) -> u64 {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for &b in bytes {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
        h
    }

    /// Golden: a complete upstream KMS v2 stored value (`k8s:enc:kms:v2:<name>:` +
    /// `EncryptedObject`) for a fixed seed, HKDF info, nonce, key id, wrapped seed and
    /// annotations. `encryptedData` is sealed with exactly the steps of [`seal_seed`]
    /// (`info || nonce || AES-256-GCM(seed_key(seed, info)) || tag`) because
    /// `seal_seed` draws its info / nonce from the CSPRNG; the production read path
    /// must open it. F-038: the full stored bytes are pinned in
    /// `src/testdata/kms_v2_envelope.hex` (captured from the wave5 tip); the
    /// seed, info, nonce and wrapped seed are fixed synthetic test values,
    /// never real key material.
    fn golden_kms_v2_stored() -> Vec<u8> {
        let seed = SecretKey::from_bytes([0x5A; 32]);
        let info = [0x11u8; INFO_LEN];
        let nonce = [0x22u8; NONCE_LEN];
        let aad: &[u8] = b"/registry/secrets/default/golden";
        let plaintext: &[u8] = b"k8s\0golden-secret-payload";
        let mut data = Vec::new();
        data.extend_from_slice(&info);
        data.extend_from_slice(&nonce);
        let start = data.len();
        data.extend_from_slice(plaintext);
        let tag = seed_key(&seed, &info)
            .unwrap()
            .seal_in_place_separate_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(aad),
                &mut data[start..],
            )
            .unwrap();
        data.extend_from_slice(tag.as_ref());
        let mut ann = Annotations::new();
        ann.insert("version.encryption.remote.io".into(), b"1".to_vec());
        ann.insert("a.example.com".into(), vec![0xFF; 3]);
        let prefix = crate::frame::make_prefix(crate::frame::KMS_V2_PREFIX, "golden");
        let mut stored = prefix.to_vec();
        encode(
            &mut stored,
            &data,
            "key-v1",
            &[0x33; 48],
            &ann,
            DekSourceType::HkdfSha256XNonceAesGcmSeed,
        );
        let o = decode(&stored[prefix.len()..]).unwrap();
        assert_eq!(o.encrypted_data, data.as_slice());
        assert_eq!(o.annotations_map(), ann);
        assert_eq!(
            open_data(o.dek_source_type, &seed, aad, o.encrypted_data)
                .unwrap()
                .as_slice(),
            plaintext
        );
        stored
    }

    const KMS_V2_FIXTURE: &str = "src/testdata/kms_v2_envelope.hex";

    #[test]
    fn golden_kms_v2_envelope_bytes() {
        let stored = golden_kms_v2_stored();
        crate::golden_fixture::assert_golden(
            &format!("kms v2 envelope (fnv1a64 {:#018x})", fnv1a64(&stored)),
            include_str!("testdata/kms_v2_envelope.hex"),
            &stored,
        );
    }

    /// Regenerates [`KMS_V2_FIXTURE`] (a deliberate format change only).
    #[test]
    #[ignore = "regenerates the golden fixture; run deliberately"]
    fn regenerate_kms_v2_envelope_fixture() {
        crate::golden_fixture::regenerate(
            &format!("{}/{KMS_V2_FIXTURE}", env!("CARGO_MANIFEST_DIR")),
            "F-038 golden: KMS v2 stored value (envelope::tests::golden_kms_v2_stored); \
             regenerate: cargo test -p rk-crypto-kms --lib regenerate_kms_v2_envelope_fixture -- --ignored",
            &golden_kms_v2_stored(),
        );
    }

    #[test]
    fn seed_and_legacy_data_roundtrip() {
        let seed = SecretKey::from_bytes([7; 32]);
        let mut data = Vec::new();
        seal_seed(&seed, b"/registry/secrets/a/b", b"hello", &mut data).unwrap();
        assert_eq!(data.len(), INFO_LEN + NONCE_LEN + 5 + TAG_LEN);
        let ty = DekSourceType::HkdfSha256XNonceAesGcmSeed;
        assert_eq!(
            open_data(ty, &seed, b"/registry/secrets/a/b", &data)
                .unwrap()
                .as_slice(),
            b"hello"
        );
        assert_eq!(
            open_data(ty, &seed, b"/registry/secrets/a/c", &data)
                .unwrap_err()
                .kind(),
            KmsErrorKind::AuthenticationFailed
        );
        assert_eq!(
            open_data(
                DekSourceType::AesGcmKey,
                &seed,
                b"/registry/secrets/a/b",
                &data
            )
            .unwrap_err()
            .kind(),
            KmsErrorKind::AuthenticationFailed
        );
    }
}
