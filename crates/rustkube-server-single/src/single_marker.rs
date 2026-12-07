//! Single-node durable Secrets encryption marker (`v2` key-set format),
//! startup admission, bounded compaction-tolerant upgrade scan, offline
//! `--reseal-encryption-marker`, and pre-commit live-rotation [`WriteKeyGate`].
//!
//! Strictly scoped to single-node `RaftStore` (`ServerStore::Single*`): the
//! 3-voter HA path keeps its existing v1 single-key marker, admission, reseal,
//! and Raft apply unchanged in [`crate::store`], [`crate::ha_server`], and
//! [`crate::reseal`].

use core::future::Future;
use core::pin::Pin;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, PoisonError, RwLock};
use std::time::{Duration, Instant};

use rk_crypto_kms::{EncryptionConfig, WriteKeyGate};
use rk_informer::ShutdownSignal;
use rk_raft_store::RaftStore;
use rk_store_api::{
    BatchTxnRequest, KvStore, ListPage, Revision, StoreError, TxnOutcome, TxnRequest,
};

use crate::error::{ServerError, err_cancelled, err_config, err_storage};
use crate::store::{
    ENCRYPTION_MARKER_KMS_PREFIX, ENCRYPTION_MARKER_PLAINTEXT, EncryptionMarkerCheck,
    KEY_SECRETS_ENCRYPTION_MARKER, MARKER_RPC_TIMEOUT, ServerStore,
};

/// V2 marker payload prefix: JSON key-set marker listing every KMS key ID that
/// may hold live Secrets (`{ keyId, canaryHex }`), the active write key ID, and
/// a `plaintext` flag.
pub const ENCRYPTION_MARKER_V2_PREFIX: &[u8] = b"rk-secrets-encryption:v2:";
/// Storage key bound (as AAD) into every cluster canary envelope: under
/// `/registry/secrets/` so the Secrets KMS rule applies, but never written there.
const CANARY_STORAGE_KEY: &[u8] = b"/registry/secrets/rustkube.internal/cluster-kms-canary";
/// Canary plaintext sealed by each cluster KMS key in [`KEY_SECRETS_ENCRYPTION_MARKER`].
const CANARY_PLAINTEXT: &[u8] = b"rustkube-cluster-kms-canary-v1";
/// Page size of the single-node `/registry/secrets/` scan.
const SECRETS_SCAN_PAGE: usize = 256;
/// Transient retry attempts per page before abandoning an attempt.
const SECRETS_SCAN_PAGE_ATTEMPTS: u32 = 4;
/// Pause between transient retries of one page.
const SECRETS_SCAN_PAGE_RETRY: Duration = Duration::from_millis(200);
/// Maximum CAS retries for reseal and live-rotation marker updates.
const MARKER_CAS_MAX_RETRIES: u32 = 8;
/// Initial retry pause during [`admit_single_node_encryption_marker`].
const MARKER_ADMIT_POLL: Duration = Duration::from_millis(100);
/// Backoff ceiling during [`admit_single_node_encryption_marker`].
const MARKER_ADMIT_RETRY_MAX: Duration = Duration::from_millis(500);
/// Consecutive pre-marker re-audits / transient pending attempts before
/// single-node admission fails closed.
const MARKER_MAX_REAUDITS: u32 = 8;
/// Default total time bound for a single-node startup or reseal Secret scan
/// (prevents unbounded looping on very slow KMS providers).
pub(crate) const SINGLE_MARKER_SCAN_TIMEOUT: Duration = Duration::from_secs(600);
/// Maximum distinct KMS key IDs permitted in one durable encryption marker
/// (P2 aggregate memory/size guard).
const MAX_MARKER_KEYS: usize = 64;
/// Maximum aggregate bytes across all canary envelopes stored in one durable
/// encryption marker (1 MiB; P2 memory/size guard).
const MAX_MARKER_CANARY_BYTES: usize = 1024 * 1024;

/// Durable single-node Secrets encryption marker: the SET of KMS key IDs that
/// may hold live Secrets (each paired with a canary envelope sealed under that
/// key), the active write key ID, the store revision up to which Secrets were
/// last verified, and a `plaintext` flag.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EncryptionMarker {
    /// `true` when the store keeps Secrets in plaintext (no KMS).
    pub plaintext: bool,
    /// Active KMS write key ID (`Some` when `!plaintext`).
    pub active_write_key_id: Option<String>,
    /// Store revision at which all `/registry/secrets/` entries were last
    /// scanned and verified (`None` on legacy v1 or pre-R4 markers).
    pub verified_rev: Option<u64>,
    /// Set of KMS key IDs that may hold live Secrets -> canary envelope bytes.
    pub keys: BTreeMap<String, Vec<u8>>,
}

/// Enforces [`MAX_MARKER_KEYS`] and [`MAX_MARKER_CANARY_BYTES`] before
/// adding/replacing a canary envelope in a marker key set.
fn check_marker_key_budget(
    keys: &BTreeMap<String, Vec<u8>>,
    key_id: &str,
    canary_len: usize,
) -> Result<(), ServerError> {
    let is_new = !keys.contains_key(key_id);
    if is_new && keys.len() >= MAX_MARKER_KEYS {
        return Err(err_config(format!(
            "Secrets encryption marker exceeds maximum of {MAX_MARKER_KEYS} distinct KMS key IDs; rewrite older Secrets under the active key and run --reseal-encryption-marker"
        )));
    }
    let existing_bytes: usize = keys
        .iter()
        .filter(|(k, _)| k.as_str() != key_id)
        .map(|(_, v)| v.len())
        .sum();
    if existing_bytes.saturating_add(canary_len) > MAX_MARKER_CANARY_BYTES {
        return Err(err_config(format!(
            "Secrets encryption marker exceeds maximum aggregate canary size ({MAX_MARKER_CANARY_BYTES} bytes); rewrite older Secrets under the active key and run --reseal-encryption-marker"
        )));
    }
    Ok(())
}

/// Returns `true` when `raw` is a KMS encryption marker (either v2 key-set with
/// `plaintext == false` or legacy v1 single-canary).
#[must_use]
pub fn is_kms_encryption_marker(raw: &[u8]) -> bool {
    decode_encryption_marker(raw).is_ok_and(|m| !m.plaintext && !m.keys.is_empty())
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'A'..=b'F' => Some(b - b'A' + 10),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        let hi = usize::from(b >> 4);
        let lo = usize::from(b & 0x0f);
        if let (Some(&h), Some(&l)) = (HEX.get(hi), HEX.get(lo)) {
            out.push(char::from(h));
            out.push(char::from(l));
        }
    }
    out
}

fn hex_decode(s: &str) -> Result<Vec<u8>, ServerError> {
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes.len() % 2 != 0 {
        return Err(err_config(
            "malformed hex canary in Secrets encryption marker",
        ));
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let (Some(&h), Some(&l)) = (pair.first(), pair.get(1)) else {
            return Err(err_config(
                "malformed hex canary in Secrets encryption marker",
            ));
        };
        let (Some(hi), Some(lo)) = (hex_nibble(h), hex_nibble(l)) else {
            return Err(err_config(
                "non-hex character in Secrets encryption marker canary",
            ));
        };
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

/// Decodes a durable [`KEY_SECRETS_ENCRYPTION_MARKER`] payload (v1 plaintext,
/// legacy v1 single-key KMS, or v2 key-set JSON).
///
/// # Errors
/// [`crate::ErrorKind::Config`] on unrecognized or malformed marker bytes.
pub fn decode_encryption_marker(raw: &[u8]) -> Result<EncryptionMarker, ServerError> {
    let marker_key = String::from_utf8_lossy(KEY_SECRETS_ENCRYPTION_MARKER);
    if raw == ENCRYPTION_MARKER_PLAINTEXT {
        return Ok(EncryptionMarker {
            plaintext: true,
            active_write_key_id: None,
            verified_rev: None,
            keys: BTreeMap::new(),
        });
    }
    if let Some(envelope) = raw.strip_prefix(ENCRYPTION_MARKER_KMS_PREFIX) {
        let key_id = rk_crypto_kms::envelope::extract_kms_v2_key_id(envelope)
            .map_err(|e| {
                err_config(format!(
                    "malformed legacy v1 KMS Secrets encryption marker under {marker_key}: {e}"
                ))
            })?
            .ok_or_else(|| {
                err_config(format!(
                    "legacy v1 KMS Secrets encryption marker under {marker_key} is not a KMS v2 envelope"
                ))
            })?;
        let mut keys = BTreeMap::new();
        keys.insert(key_id.clone(), envelope.to_vec());
        return Ok(EncryptionMarker {
            plaintext: false,
            active_write_key_id: Some(key_id),
            verified_rev: None,
            keys,
        });
    }
    let Some(json_bytes) = raw.strip_prefix(ENCRYPTION_MARKER_V2_PREFIX) else {
        return Err(err_config(format!(
            "unrecognized cluster Secrets encryption marker under {marker_key} ({} bytes); refusing to start",
            raw.len()
        )));
    };
    decode_v2_encryption_marker(json_bytes, &marker_key)
}

fn decode_v2_encryption_marker(
    json_bytes: &[u8],
    marker_key: &str,
) -> Result<EncryptionMarker, ServerError> {
    let val: serde_json::Value = serde_json::from_slice(json_bytes).map_err(|e| {
        err_config(format!(
            "malformed v2 Secrets encryption marker under {marker_key}: {e}"
        ))
    })?;
    let obj = val.as_object().ok_or_else(|| {
        err_config(format!(
            "v2 Secrets encryption marker under {marker_key} must be a JSON object"
        ))
    })?;
    let plaintext = obj
        .get("plaintext")
        .and_then(serde_json::Value::as_bool)
        .ok_or_else(|| {
            err_config(format!(
                "v2 Secrets encryption marker under {marker_key} missing boolean `plaintext`"
            ))
        })?;
    let active_write_key_id = parse_v2_active_key_id(obj, marker_key)?;
    let verified_rev = parse_v2_verified_rev(obj, marker_key)?;
    let keys = parse_v2_marker_keys(obj, marker_key)?;
    if plaintext {
        if !keys.is_empty() || active_write_key_id.is_some() {
            return Err(err_config(format!(
                "v2 Secrets encryption marker under {marker_key}: plaintext marker cannot also list KMS keys"
            )));
        }
    } else {
        if keys.is_empty() {
            return Err(err_config(format!(
                "v2 Secrets encryption marker under {marker_key}: KMS marker must list at least one key"
            )));
        }
        let Some(active) = active_write_key_id.as_deref() else {
            return Err(err_config(format!(
                "v2 Secrets encryption marker under {marker_key}: KMS marker missing `activeWriteKeyId`"
            )));
        };
        if !keys.contains_key(active) {
            return Err(err_config(format!(
                "v2 Secrets encryption marker under {marker_key}: `activeWriteKeyId` {active:?} is not in `keys`"
            )));
        }
    }
    Ok(EncryptionMarker {
        plaintext,
        active_write_key_id,
        verified_rev,
        keys,
    })
}

fn parse_v2_verified_rev(
    obj: &serde_json::Map<String, serde_json::Value>,
    marker_key: &str,
) -> Result<Option<u64>, ServerError> {
    match obj.get("verifiedRev") {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(v) => v.as_u64().map(Some).ok_or_else(|| {
            err_config(format!(
                "v2 Secrets encryption marker under {marker_key}: `verifiedRev` must be a non-negative integer"
            ))
        }),
    }
}

fn parse_v2_active_key_id(
    obj: &serde_json::Map<String, serde_json::Value>,
    marker_key: &str,
) -> Result<Option<String>, ServerError> {
    match obj.get("activeWriteKeyId") {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(v) => {
            let s = v.as_str().ok_or_else(|| {
                err_config(format!(
                    "v2 Secrets encryption marker under {marker_key}: `activeWriteKeyId` must be a string"
                ))
            })?;
            if s.is_empty() {
                return Err(err_config(format!(
                    "v2 Secrets encryption marker under {marker_key}: `activeWriteKeyId` must not be empty"
                )));
            }
            Ok(Some(s.to_owned()))
        }
    }
}

fn parse_v2_marker_keys(
    obj: &serde_json::Map<String, serde_json::Value>,
    marker_key: &str,
) -> Result<BTreeMap<String, Vec<u8>>, ServerError> {
    let entries = obj
        .get("keys")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| {
            err_config(format!(
                "v2 Secrets encryption marker under {marker_key} missing `keys` array"
            ))
        })?;
    let mut keys = BTreeMap::new();
    for item in entries {
        let entry_obj = item.as_object().ok_or_else(|| {
            err_config(format!(
                "v2 Secrets encryption marker under {marker_key}: each `keys` entry must be an object"
            ))
        })?;
        let key_id = entry_obj
            .get("keyId")
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                err_config(format!(
                    "v2 Secrets encryption marker under {marker_key}: key entry missing non-empty `keyId`"
                ))
            })?;
        let canary_hex = entry_obj
            .get("canaryHex")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                err_config(format!(
                    "v2 Secrets encryption marker under {marker_key}: key entry {key_id:?} missing `canaryHex`"
                ))
            })?;
        let canary = hex_decode(canary_hex)?;
        check_marker_key_budget(&keys, key_id, canary.len())?;
        if keys.insert(key_id.to_owned(), canary).is_some() {
            return Err(err_config(format!(
                "v2 Secrets encryption marker under {marker_key}: duplicate keyId {key_id:?}"
            )));
        }
    }
    Ok(keys)
}

/// Encodes `marker` into its canonical durable wire representation.
/// Plaintext-only markers encode as [`ENCRYPTION_MARKER_PLAINTEXT`] so
/// plaintext single-node stores remain byte-compatible.
#[must_use]
pub fn encode_encryption_marker(marker: &EncryptionMarker) -> Vec<u8> {
    if marker.plaintext && marker.keys.is_empty() {
        return ENCRYPTION_MARKER_PLAINTEXT.to_vec();
    }
    let key_entries: Vec<serde_json::Value> = marker
        .keys
        .iter()
        .map(|(key_id, canary)| {
            serde_json::json!({
                "keyId": key_id,
                "canaryHex": hex_encode(canary),
            })
        })
        .collect();
    let mut doc = serde_json::json!({
        "plaintext": marker.plaintext,
        "activeWriteKeyId": marker.active_write_key_id,
        "keys": key_entries,
    });
    if let (Some(rev), Some(obj)) = (marker.verified_rev, doc.as_object_mut()) {
        obj.insert("verifiedRev".to_owned(), serde_json::json!(rev));
    }
    let body = serde_json::to_vec(&doc).unwrap_or_default();
    let mut out = Vec::with_capacity(ENCRYPTION_MARKER_V2_PREFIX.len() + body.len());
    out.extend_from_slice(ENCRYPTION_MARKER_V2_PREFIX);
    out.extend_from_slice(&body);
    out
}

/// Verifies single-node KMS configuration against `stored`, cold-decrypting
/// EVERY canary in the marker's key set and requiring the live active write key
/// to match `active_write_key_id`, strictly bounded by `deadline`.
fn verify_single_node_marker_parsed_bounded(
    stored: &[u8],
    encryption: Option<&EncryptionConfig>,
    deadline: Instant,
    max_duration: Duration,
) -> Result<EncryptionMarker, ServerError> {
    let marker_key = String::from_utf8_lossy(KEY_SECRETS_ENCRYPTION_MARKER);
    check_deadline(deadline, max_duration, "before marker verification")?;
    let marker = decode_encryption_marker(stored)?;
    if marker.plaintext {
        return match encryption {
            None => Ok(marker),
            Some(_) => Err(err_config(format!(
                "Secrets encryption drift: the durable Secrets encryption marker ({marker_key}) records PLAINTEXT, but this server was started with --kms-*; refusing to start (an explicit storage migration is required to enable KMS)"
            ))),
        };
    }
    let Some(enc) = encryption else {
        return Err(err_config(format!(
            "Secrets encryption drift: the durable Secrets encryption marker ({marker_key}) indicates KMS encryption, but this server was started WITHOUT --kms-key-file / --kms-socket / --kms-config; refusing to start (it would commit plaintext Secrets or serve raw ciphertext; restart with the cluster's --kms-* configuration, or use --reseal-encryption-marker with a keyring during an intentional key rotation)"
        )));
    };
    let live_write_key_id = enc
        .active_kms_key_id(CANARY_STORAGE_KEY)
        .map_err(|e| {
            err_config(format!(
                "Secrets encryption drift: this server's KMS provider failed its Status poll while verifying the durable Secrets encryption marker ({marker_key}): {e}"
            ))
        })?
        .ok_or_else(|| {
            err_config(format!(
                "Secrets encryption drift: no KMS v2 write provider covers /registry/secrets/ while verifying {marker_key}"
            ))
        })?;
    check_deadline(deadline, max_duration, "after KMS Status poll")?;
    for (key_id, envelope) in &marker.keys {
        check_deadline(deadline, max_duration, "before canary cold decrypt")?;
        verify_canary_entry_cold(key_id, envelope, enc)?;
        check_deadline(deadline, max_duration, "after canary cold decrypt")?;
    }
    if marker.active_write_key_id.as_deref() != Some(live_write_key_id.as_str()) {
        return Err(err_config(format!(
            "Secrets encryption drift: this server's KMS ACTIVE WRITE key ({live_write_key_id:?}) differs from the durable Secrets encryption marker ({marker_key}) active write key ({:?}); refusing to start (it would commit Secrets under a second write key). If this is an intentional KMS key rotation, stop the server and re-run ONCE with its same flags plus `--reseal-encryption-marker` (`rustkube-server-single server ... --reseal-encryption-marker`) to re-seal the encryption marker under the new write key, then restart normally",
            marker.active_write_key_id
        )));
    }
    check_deadline(deadline, max_duration, "after marker verification")?;
    Ok(marker)
}

/// Cold-decrypts one marker canary entry (bypassing the KMS DEK cache) and
/// confirms its embedded `key_id` matches `expected_key_id` and its plaintext
/// equals [`CANARY_PLAINTEXT`].
fn verify_canary_entry_cold(
    expected_key_id: &str,
    envelope: &[u8],
    enc: &EncryptionConfig,
) -> Result<(), ServerError> {
    let marker_key = String::from_utf8_lossy(KEY_SECRETS_ENCRYPTION_MARKER);
    let embedded_key_id = rk_crypto_kms::envelope::extract_kms_v2_key_id(envelope)
        .map_err(|e| {
            err_config(format!(
                "Secrets encryption drift: malformed canary envelope for key {expected_key_id:?} in durable Secrets encryption marker ({marker_key}): {e}"
            ))
        })?
        .ok_or_else(|| {
            err_config(format!(
                "Secrets encryption drift: canary for key {expected_key_id:?} in durable Secrets encryption marker ({marker_key}) is not a KMS v2 envelope"
            ))
        })?;
    if embedded_key_id != expected_key_id {
        return Err(err_config(format!(
            "Secrets encryption drift: durable Secrets encryption marker ({marker_key}) lists key {expected_key_id:?} but its canary envelope is sealed under {embedded_key_id:?}"
        )));
    }
    let decrypted = enc
        .decrypt_value_cold(CANARY_STORAGE_KEY, &bytes::Bytes::copy_from_slice(envelope))
        .map_err(|e| {
            err_config(format!(
                "Secrets encryption drift: this server's KMS configuration cannot decrypt the durable Secrets encryption marker ({marker_key}) KMS canary for key {expected_key_id:?} (missing read key, different key, key id, or provider than the cluster): {e}. If this is an intentional KMS key rotation, configure a keyring that still decrypts every previous key and run `--reseal-encryption-marker` before restarting"
            ))
        })?;
    if decrypted.value.as_ref() != CANARY_PLAINTEXT {
        return Err(err_config(format!(
            "Secrets encryption drift: the durable Secrets encryption marker ({marker_key}) KMS canary for key {expected_key_id:?} decrypted to unexpected bytes"
        )));
    }
    Ok(())
}

/// Secrets observed during a single-node pre-marker upgrade or reseal scan.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct SingleExistingSecrets {
    pub(crate) encrypted: usize,
    pub(crate) plaintext: usize,
    pub(crate) observed_canaries: BTreeMap<String, Vec<u8>>,
}

fn audit_single_node_existing_secret(
    key: &[u8],
    value: &bytes::Bytes,
    encryption: Option<&EncryptionConfig>,
    seen: &mut SingleExistingSecrets,
) -> Result<(), ServerError> {
    let shown = String::from_utf8_lossy(key);
    if !value.starts_with(rk_crypto_kms::frame::ENC_PREFIX_ROOT) {
        seen.plaintext += 1;
        if encryption.is_some() {
            return Err(err_config(format!(
                "Secrets encryption upgrade: this store has no durable encryption marker yet but already holds the PLAINTEXT Secret {shown}, and this server was started with --kms-*; refusing to stamp a KMS marker over an unmigrated plaintext store (restart without --kms-*, or explicitly re-encrypt every Secret first)"
            )));
        }
        return Ok(());
    }
    seen.encrypted += 1;
    let Some(enc) = encryption else {
        return Err(err_config(format!(
            "Secrets encryption upgrade: this store has no durable encryption marker yet but already holds the KMS-ENCRYPTED Secret {shown}, and this server was started WITHOUT --kms-key-file / --kms-socket / --kms-config; refusing to record a plaintext marker (it would commit plaintext Secrets into an encrypted cluster)"
        )));
    };
    let key_id = enc
        .stored_kms_key_id(key, value)
        .map_err(|e| {
            err_config(format!(
                "Secrets encryption upgrade: existing Secret {shown} has an unreadable KMS envelope: {e}"
            ))
        })?
        .ok_or_else(|| {
            err_config(format!(
                "Secrets encryption upgrade: existing Secret {shown} is encrypted with a non-KMS-v2 format"
            ))
        })?;
    if !seen.observed_canaries.contains_key(&key_id) {
        let (derived_id, canary) = enc
            .derive_canary_from_stored(key, value, CANARY_STORAGE_KEY, CANARY_PLAINTEXT)
            .map_err(|e| {
                err_config(format!(
                    "Secrets encryption upgrade: this server's KMS configuration cannot decrypt the existing Secret {shown} (key {key_id:?}; different key, key id, or provider than the cluster): {e}"
                ))
            })?;
        check_marker_key_budget(&seen.observed_canaries, &derived_id, canary.len())?;
        seen.observed_canaries.insert(derived_id, canary.to_vec());
    } else {
        // Every Secret must still decrypt under the configured provider and
        // read keys (non-primary readable keys are allowed; undecryptable
        // fails closed).
        enc.decrypt_value(key, value).map_err(|e| {
            err_config(format!(
                "Secrets encryption upgrade: this server's KMS configuration cannot decrypt the existing Secret {shown} (key {key_id:?}; different key, key id, or provider than the cluster): {e}"
            ))
        })?;
    }
    Ok(())
}

/// Scans `/registry/secrets/` for single-node marker bootstrap, post-rollback
/// catch-up, or reseal:
/// - Skips entries whose `mod_rev <= after_rev` when catching up from a
///   previously verified marker revision (`after_rev = 0` scans every Secret).
/// - Tolerates `StoreError::Compacted` by dropping the expired pinned revision
///   (`at = None`) while keeping `start_after`, so a slow multi-page scan
///   never restarts from page 1.
/// - Enforces a hard `deadline` checked before every page and before AND after
///   every Secret decrypt, failing closed ONCE with a clear error instead of
///   overrunning or looping.
pub(crate) async fn audit_single_node_secret_pages_bounded<F, Fut>(
    encryption: Option<&EncryptionConfig>,
    rpc_timeout: Duration,
    deadline: Instant,
    max_scan_duration: Duration,
    after_rev: u64,
    list: F,
) -> Result<Option<(SingleExistingSecrets, Revision)>, ServerError>
where
    F: Fn(Option<bytes::Bytes>, Option<Revision>) -> Fut,
    Fut: Future<Output = Result<ListPage, StoreError>>,
{
    check_deadline(deadline, max_scan_duration, "before scan KMS Status poll")?;
    if let Some(enc) = encryption {
        enc.refresh_status().map_err(|e| {
            err_config(format!(
                "Secrets encryption upgrade: this server's KMS provider failed its Status poll: {e}"
            ))
        })?;
        check_deadline(deadline, max_scan_duration, "after scan KMS Status poll")?;
    }
    let mut seen = SingleExistingSecrets::default();
    let mut start_after: Option<bytes::Bytes> = None;
    let mut at: Option<Revision> = None;
    loop {
        let page = fetch_scan_page(
            deadline,
            rpc_timeout,
            max_scan_duration,
            &start_after,
            &mut at,
            &seen,
            &list,
        )
        .await?;
        let Some(page) = page else {
            return Ok(None);
        };
        at = Some(page.rev);
        for entry in &page.entries {
            if entry.mod_rev.get() <= after_rev {
                continue;
            }
            check_scan_deadline(deadline, max_scan_duration, &seen)?;
            audit_single_node_existing_secret(&entry.key, &entry.value, encryption, &mut seen)?;
            check_scan_deadline(deadline, max_scan_duration, &seen)?;
        }
        match page.continue_after {
            Some(next) => start_after = Some(next),
            None => {
                check_scan_deadline(deadline, max_scan_duration, &seen)?;
                return Ok(Some((seen, page.rev)));
            }
        }
    }
}

fn check_deadline(
    deadline: Instant,
    max_scan_duration: Duration,
    stage: &str,
) -> Result<(), ServerError> {
    if Instant::now() >= deadline {
        return Err(err_storage(format!(
            "Secrets encryption scan timed out after {max_scan_duration:?} ({stage}); refusing to start (bounded startup scan)"
        )));
    }
    Ok(())
}

fn check_scan_deadline(
    deadline: Instant,
    max_scan_duration: Duration,
    seen: &SingleExistingSecrets,
) -> Result<(), ServerError> {
    if Instant::now() >= deadline {
        return Err(err_storage(format!(
            "Secrets encryption scan timed out after {max_scan_duration:?} ({} encrypted, {} plaintext Secrets scanned); refusing to start (bounded startup scan)",
            seen.encrypted, seen.plaintext
        )));
    }
    Ok(())
}

async fn fetch_scan_page<F, Fut>(
    deadline: Instant,
    rpc_timeout: Duration,
    max_scan_duration: Duration,
    start_after: &Option<bytes::Bytes>,
    at: &mut Option<Revision>,
    seen: &SingleExistingSecrets,
    list: &F,
) -> Result<Option<ListPage>, ServerError>
where
    F: Fn(Option<bytes::Bytes>, Option<Revision>) -> Fut,
    Fut: Future<Output = Result<ListPage, StoreError>>,
{
    let mut attempt = 0_u32;
    loop {
        check_scan_deadline(deadline, max_scan_duration, seen)?;
        let remaining = deadline.saturating_duration_since(Instant::now());
        let call_timeout = rpc_timeout.min(remaining);
        let res =
            tokio::time::timeout(call_timeout, Box::pin(list(start_after.clone(), *at))).await;
        match res {
            Ok(Ok(page)) => return Ok(Some(page)),
            // Snapshot lease expired or compacted mid-scan: drop the pinned
            // revision and continue forward from `start_after` instead of
            // restarting from page 1.
            Ok(Err(StoreError::Compacted { .. })) if at.is_some() => {
                *at = None;
            }
            Ok(Err(StoreError::Compacted { .. })) => return Ok(None),
            Ok(Err(_)) | Err(_) => {
                attempt += 1;
                if attempt >= SECRETS_SCAN_PAGE_ATTEMPTS {
                    return Ok(None);
                }
                let sleep_for =
                    SECRETS_SCAN_PAGE_RETRY.min(deadline.saturating_duration_since(Instant::now()));
                if !sleep_for.is_zero() {
                    tokio::time::sleep(sleep_for).await;
                }
            }
        }
    }
}

/// One single-node marker check / bootstrap attempt (production defaults).
pub(crate) async fn check_or_init_single_node_encryption_marker(
    store: &ServerStore,
) -> Result<EncryptionMarkerCheck, ServerError> {
    check_or_init_single_node_encryption_marker_bounded(store, SINGLE_MARKER_SCAN_TIMEOUT).await
}

/// One single-node marker check / bootstrap attempt with an explicit total
/// deadline budget `max_scan_duration`.
async fn check_or_init_single_node_encryption_marker_bounded(
    store: &ServerStore,
    max_scan_duration: Duration,
) -> Result<EncryptionMarkerCheck, ServerError> {
    let prefix = rk_crypto_kms::DEFAULT_SECRETS_PREFIX.as_bytes();
    check_or_init_single_node_encryption_marker_with(
        store,
        MARKER_RPC_TIMEOUT,
        max_scan_duration,
        |start, at| async move {
            Box::pin(store.raw_list_page(prefix, start.as_deref(), SECRETS_SCAN_PAGE, at)).await
        },
    )
    .await
}

/// Returns `true` when the store may contain Secret writes that occurred after
/// the marker was last verified (e.g., normal writes or a writable rollback to
/// an older binary that did not update the marker).
const fn marker_needs_catchup_scan(
    marker: &EncryptionMarker,
    marker_mod_rev: Revision,
    head_rev: Revision,
) -> bool {
    match marker.verified_rev {
        None => true,
        Some(v) => {
            head_rev.get() > marker_mod_rev.get() || v.saturating_add(1) < marker_mod_rev.get()
        }
    }
}

/// [`check_or_init_single_node_encryption_marker`] with explicit per-call RPC
/// timeout, total scan time bound, and Secret page source.
pub(crate) async fn check_or_init_single_node_encryption_marker_with<F, Fut>(
    store: &ServerStore,
    rpc_timeout: Duration,
    max_scan_duration: Duration,
    list: F,
) -> Result<EncryptionMarkerCheck, ServerError>
where
    F: Fn(Option<bytes::Bytes>, Option<Revision>) -> Fut,
    Fut: Future<Output = Result<ListPage, StoreError>>,
{
    let deadline = Instant::now() + max_scan_duration;
    let enc = store.encryption_config();
    check_deadline(deadline, max_scan_duration, "before read_index")?;
    let head_rev = match tokio::time::timeout(
        rpc_timeout.min(deadline.saturating_duration_since(Instant::now())),
        store.read_index(),
    )
    .await
    {
        Ok(Ok(rev)) => rev,
        _ => {
            check_deadline(deadline, max_scan_duration, "during read_index")?;
            return Ok(EncryptionMarkerCheck::Pending);
        }
    };
    let entry = match tokio::time::timeout(
        rpc_timeout.min(deadline.saturating_duration_since(Instant::now())),
        Box::pin(store.raw_get(KEY_SECRETS_ENCRYPTION_MARKER, None)),
    )
    .await
    {
        Ok(Ok((entry, _))) => entry,
        _ => {
            check_deadline(deadline, max_scan_duration, "during marker read")?;
            return Ok(EncryptionMarkerCheck::Pending);
        }
    };
    if let Some(entry) = entry {
        return Box::pin(verify_or_catchup_existing_marker(
            store,
            &entry,
            head_rev,
            enc.as_deref(),
            rpc_timeout,
            deadline,
            max_scan_duration,
            list,
        ))
        .await;
    }
    let Some((existing, scan_rev)) = Box::pin(audit_single_node_secret_pages_bounded(
        enc.as_deref(),
        rpc_timeout,
        deadline,
        max_scan_duration,
        0,
        list,
    ))
    .await?
    else {
        return Ok(EncryptionMarkerCheck::Pending);
    };
    check_contradicting_secrets(enc.as_deref(), &existing)?;
    let value = build_bootstrap_marker_bytes(
        enc.as_deref(),
        existing.observed_canaries,
        scan_rev,
        deadline,
        max_scan_duration,
    )?;
    Box::pin(commit_and_verify_marker(
        store,
        value,
        rk_store_api::ExpectRev::Absent,
        scan_rev,
        enc.as_deref(),
        rpc_timeout,
        deadline,
        max_scan_duration,
    ))
    .await
}

fn check_contradicting_secrets(
    encryption: Option<&EncryptionConfig>,
    existing: &SingleExistingSecrets,
) -> Result<(), ServerError> {
    let contradicts = match encryption {
        Some(_) => existing.plaintext != 0,
        None => existing.encrypted != 0,
    };
    if contradicts {
        return Err(err_config(
            "Secrets encryption upgrade: the Secrets at rest contradict this server's encryption configuration; refusing to stamp the encryption marker",
        ));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn verify_or_catchup_existing_marker<F, Fut>(
    store: &ServerStore,
    entry: &rk_store_api::KvEntry,
    head_rev: Revision,
    encryption: Option<&EncryptionConfig>,
    rpc_timeout: Duration,
    deadline: Instant,
    max_scan_duration: Duration,
    list: F,
) -> Result<EncryptionMarkerCheck, ServerError>
where
    F: Fn(Option<bytes::Bytes>, Option<Revision>) -> Fut,
    Fut: Future<Output = Result<ListPage, StoreError>>,
{
    let mut marker = verify_single_node_marker_parsed_bounded(
        &entry.value,
        encryption,
        deadline,
        max_scan_duration,
    )?;
    if !marker_needs_catchup_scan(&marker, entry.mod_rev, head_rev) {
        check_deadline(deadline, max_scan_duration, "after marker verification")?;
        return Ok(EncryptionMarkerCheck::Verified);
    }
    let after_rev = marker.verified_rev.unwrap_or(0);
    let Some((existing, scan_rev)) = Box::pin(audit_single_node_secret_pages_bounded(
        encryption,
        rpc_timeout,
        deadline,
        max_scan_duration,
        after_rev,
        list,
    ))
    .await?
    else {
        return Ok(EncryptionMarkerCheck::Pending);
    };
    check_contradicting_secrets(encryption, &existing)?;
    if marker.plaintext {
        check_deadline(deadline, max_scan_duration, "after plaintext catch-up scan")?;
        return Ok(EncryptionMarkerCheck::Verified);
    }
    for (key_id, canary) in existing.observed_canaries {
        if !marker.keys.contains_key(&key_id) {
            check_marker_key_budget(&marker.keys, &key_id, canary.len())?;
            marker.keys.insert(key_id, canary);
        }
    }
    marker.verified_rev = Some(scan_rev.get());
    let value = encode_encryption_marker(&marker);
    verify_single_node_marker_parsed_bounded(&value, encryption, deadline, max_scan_duration)?;
    Box::pin(commit_and_verify_marker(
        store,
        value,
        rk_store_api::ExpectRev::Exact(entry.mod_rev),
        scan_rev,
        encryption,
        rpc_timeout,
        deadline,
        max_scan_duration,
    ))
    .await
}

#[allow(clippy::too_many_arguments)]
async fn commit_and_verify_marker(
    store: &ServerStore,
    value: Vec<u8>,
    expect: rk_store_api::ExpectRev,
    scan_rev: Revision,
    encryption: Option<&EncryptionConfig>,
    rpc_timeout: Duration,
    deadline: Instant,
    max_scan_duration: Duration,
) -> Result<EncryptionMarkerCheck, ServerError> {
    // Hard B2 gate: never commit a marker after the scan deadline has elapsed.
    check_deadline(deadline, max_scan_duration, "before marker commit")?;
    let req = BatchTxnRequest::new(vec![
        rk_store_api::BatchOp::put(KEY_SECRETS_ENCRYPTION_MARKER, value).with_expect(expect),
    ])
    .with_expect_head(scan_rev);
    let commit_timeout = rpc_timeout.min(deadline.saturating_duration_since(Instant::now()));
    match tokio::time::timeout(commit_timeout, Box::pin(store.raw_batch_txn(req))).await {
        Ok(Ok(_)) => {
            check_deadline(deadline, max_scan_duration, "after marker commit")?;
            let read_timeout = rpc_timeout.min(deadline.saturating_duration_since(Instant::now()));
            let Ok(Ok((Some(committed), _))) = tokio::time::timeout(
                read_timeout,
                Box::pin(store.raw_get(KEY_SECRETS_ENCRYPTION_MARKER, None)),
            )
            .await
            else {
                check_deadline(
                    deadline,
                    max_scan_duration,
                    "during post-commit marker read",
                )?;
                return Ok(EncryptionMarkerCheck::Raced);
            };
            verify_single_node_marker_parsed_bounded(
                &committed.value,
                encryption,
                deadline,
                max_scan_duration,
            )?;
            Ok(EncryptionMarkerCheck::Verified)
        }
        Ok(Err(_)) | Err(_) => {
            check_deadline(deadline, max_scan_duration, "during marker commit")?;
            Ok(EncryptionMarkerCheck::Raced)
        }
    }
}

fn build_bootstrap_marker_bytes(
    encryption: Option<&EncryptionConfig>,
    mut observed_canaries: BTreeMap<String, Vec<u8>>,
    scan_rev: Revision,
    deadline: Instant,
    max_scan_duration: Duration,
) -> Result<Vec<u8>, ServerError> {
    check_deadline(deadline, max_scan_duration, "before bootstrap canary wrap")?;
    let Some(enc) = encryption else {
        return Ok(ENCRYPTION_MARKER_PLAINTEXT.to_vec());
    };
    let (active_key_id, active_canary) = enc
        .encrypt_and_verify_canary_cold(CANARY_STORAGE_KEY, CANARY_PLAINTEXT)
        .map_err(|e| {
            err_config(format!(
                "Secrets encryption bootstrap: active write key failed cold canary round-trip before marker commit: {e}"
            ))
        })?;
    check_deadline(deadline, max_scan_duration, "after bootstrap canary wrap")?;
    check_marker_key_budget(&observed_canaries, &active_key_id, active_canary.len())?;
    observed_canaries.insert(active_key_id.clone(), active_canary.to_vec());
    let marker = EncryptionMarker {
        plaintext: false,
        active_write_key_id: Some(active_key_id),
        verified_rev: Some(scan_rev.get()),
        keys: observed_canaries,
    };
    let encoded = encode_encryption_marker(&marker);
    // Round-trip every canary in the marker (cold decrypt) BEFORE CAS commits.
    verify_single_node_marker_parsed_bounded(&encoded, Some(enc), deadline, max_scan_duration)?;
    Ok(encoded)
}

/// Blocks single-node startup (cancellably, bounded by
/// [`SINGLE_MARKER_SCAN_TIMEOUT`]) until [`KEY_SECRETS_ENCRYPTION_MARKER`]
/// exists and matches this server's KMS configuration.
///
/// # Errors
/// Fails closed on any encryption drift, unreadable canary, scan timeout,
/// repeated local storage unavailability, or cancellation.
pub(crate) async fn admit_single_node_encryption_marker(
    store: &ServerStore,
    shutdown: &mut ShutdownSignal,
) -> Result<(), ServerError> {
    let deadline = Instant::now() + SINGLE_MARKER_SCAN_TIMEOUT;
    let mut backoff = MARKER_ADMIT_POLL;
    let mut reaudits = 0_u32;
    let mut pending = 0_u32;
    loop {
        if shutdown.is_triggered() {
            return Err(err_cancelled(
                "startup cancelled while verifying the Secrets encryption marker",
            ));
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(err_storage(format!(
                "Secrets encryption marker admission timed out after {SINGLE_MARKER_SCAN_TIMEOUT:?}; refusing to start"
            )));
        }
        let attempt = tokio::select! {
            () = shutdown.cancelled() => {
                return Err(err_cancelled(
                    "startup cancelled while verifying the Secrets encryption marker",
                ));
            }
            r = Box::pin(check_or_init_single_node_encryption_marker_bounded(store, remaining)) => r?,
        };
        match attempt {
            EncryptionMarkerCheck::Verified => return Ok(()),
            EncryptionMarkerCheck::Pending => {
                reaudits = 0;
                pending += 1;
                if pending >= MARKER_MAX_REAUDITS {
                    return Err(err_storage(format!(
                        "Secrets encryption marker: local single-node store remained unavailable across {pending} verification attempts; refusing to start"
                    )));
                }
            }
            EncryptionMarkerCheck::Raced => {
                pending = 0;
                reaudits += 1;
                if reaudits >= MARKER_MAX_REAUDITS {
                    return Err(err_storage(format!(
                        "Secrets encryption upgrade: {reaudits} consecutive pre-marker Secret audits completed but every head-fenced marker create lost to a concurrent store write; refusing to start (stop writers to the store, then restart)"
                    )));
                }
            }
        }
        tokio::select! {
            () = shutdown.cancelled() => {
                return Err(err_cancelled(
                    "startup cancelled while verifying the Secrets encryption marker",
                ));
            }
            () = tokio::time::sleep(backoff) => {}
        }
        backoff = (backoff * 2).min(MARKER_ADMIT_RETRY_MAX);
    }
}

/// Single-node `--reseal-encryption-marker` step:
/// - Bootstraps a v2 key-set marker when no marker exists yet (scanning live
///   Secrets under `/registry/secrets/`).
/// - When a marker exists (legacy v1 or v2), verifies every existing canary
///   cold, scans all live Secrets, retains EVERY key ID still encrypting at
///   least one Secret, prunes old key IDs with zero live Secrets, refreshes a
///   cold-verified canary for `enc`'s current active write key, and commits
///   with a head-fenced CAS + post-commit cold re-verify.
///
/// Returns `Ok(true)` when the marker was created or updated (`Resealed`), or
/// `Ok(false)` when the durable v2 marker already matched (`Verified`).
///
/// # Errors
/// [`ServerError`] on plaintext marker/Secrets, undecryptable canary/Secret,
/// scan timeout, or concurrent store writes.
pub async fn reseal_single_node_encryption_marker(
    store: &ServerStore,
    enc: &EncryptionConfig,
) -> Result<bool, ServerError> {
    for _attempt in 0..MARKER_CAS_MAX_RETRIES {
        if let Some(changed) = Box::pin(reseal_single_node_once(store, enc)).await? {
            return Ok(changed);
        }
    }
    Err(err_config(
        "KMS canary re-seal: the marker or store changed concurrently; stop writers and re-run the rotation step",
    ))
}

async fn reseal_single_node_once(
    store: &ServerStore,
    enc: &EncryptionConfig,
) -> Result<Option<bool>, ServerError> {
    let deadline = Instant::now() + SINGLE_MARKER_SCAN_TIMEOUT;
    let prefix = rk_crypto_kms::DEFAULT_SECRETS_PREFIX.as_bytes();
    tokio::time::timeout(MARKER_RPC_TIMEOUT, store.read_index())
        .await
        .map_err(|_elapsed| err_storage("read index before KMS canary re-seal: timed out"))?
        .map_err(|e| err_storage(format!("read index before KMS canary re-seal: {e}")))?;
    let (entry, _) = tokio::time::timeout(
        MARKER_RPC_TIMEOUT,
        Box::pin(store.raw_get(KEY_SECRETS_ENCRYPTION_MARKER, None)),
    )
    .await
    .map_err(|_elapsed| err_storage("read KMS marker: timed out"))?
    .map_err(|e| err_storage(format!("read KMS marker: {e}")))?;
    let old_marker = match &entry {
        Some(e) => Some(verify_existing_marker_for_reseal(&e.value, enc, deadline)?),
        None => None,
    };
    let Some((existing, scan_rev)) = Box::pin(audit_single_node_secret_pages_bounded(
        Some(enc),
        MARKER_RPC_TIMEOUT,
        deadline,
        SINGLE_MARKER_SCAN_TIMEOUT,
        0,
        |start, at| async move {
            Box::pin(store.raw_list_page(prefix, start.as_deref(), SECRETS_SCAN_PAGE, at)).await
        },
    ))
    .await?
    else {
        return Err(err_storage(
            "KMS canary re-seal: transient error while scanning existing Secrets",
        ));
    };
    if existing.plaintext != 0 {
        return Err(err_config(
            "KMS canary re-seal: the store holds plaintext Secrets; refusing to stamp a KMS marker over an unmigrated plaintext store",
        ));
    }
    let new_marker = build_resealed_marker(
        old_marker.as_ref(),
        existing.observed_canaries,
        scan_rev,
        enc,
    )?;
    if let (Some(e), Some(old)) = (&entry, &old_marker)
        && e.value.starts_with(ENCRYPTION_MARKER_V2_PREFIX)
        && old.active_write_key_id == new_marker.active_write_key_id
        && old.keys.keys().eq(new_marker.keys.keys())
        && old.verified_rev.is_some()
    {
        return Ok(Some(false));
    }
    let value = encode_encryption_marker(&new_marker);
    verify_single_node_marker_parsed_bounded(
        &value,
        Some(enc),
        deadline,
        SINGLE_MARKER_SCAN_TIMEOUT,
    )?;
    check_deadline(
        deadline,
        SINGLE_MARKER_SCAN_TIMEOUT,
        "before reseal marker commit",
    )?;
    let expect = match &entry {
        Some(e) => rk_store_api::ExpectRev::Exact(e.mod_rev),
        None => rk_store_api::ExpectRev::Absent,
    };
    Box::pin(commit_resealed_marker(
        store, value, expect, scan_rev, enc, deadline,
    ))
    .await
}

async fn commit_resealed_marker(
    store: &ServerStore,
    value: Vec<u8>,
    expect: rk_store_api::ExpectRev,
    scan_rev: Revision,
    enc: &EncryptionConfig,
    deadline: Instant,
) -> Result<Option<bool>, ServerError> {
    let req = BatchTxnRequest::new(vec![
        rk_store_api::BatchOp::put(KEY_SECRETS_ENCRYPTION_MARKER, value).with_expect(expect),
    ])
    .with_expect_head(scan_rev);
    match tokio::time::timeout(MARKER_RPC_TIMEOUT, Box::pin(store.raw_batch_txn(req))).await {
        Ok(Ok(_)) => {
            let (committed, _) = tokio::time::timeout(
                MARKER_RPC_TIMEOUT,
                Box::pin(store.raw_get(KEY_SECRETS_ENCRYPTION_MARKER, None)),
            )
            .await
            .map_err(|_elapsed| err_storage("re-read re-sealed KMS marker: timed out"))?
            .map_err(|e| err_storage(format!("re-read re-sealed KMS marker: {e}")))?;
            let Some(committed) = committed else {
                return Err(err_storage(
                    "KMS canary re-seal: marker missing immediately after commit",
                ));
            };
            verify_single_node_marker_parsed_bounded(
                &committed.value,
                Some(enc),
                deadline,
                SINGLE_MARKER_SCAN_TIMEOUT,
            )?;
            Ok(Some(true))
        }
        Ok(Err(StoreError::Conflict { .. })) => Ok(None),
        Ok(Err(e)) => Err(err_storage(format!("KMS canary re-seal: {e}"))),
        Err(_elapsed) => Err(err_storage("KMS canary re-seal: timed out")),
    }
}

fn verify_existing_marker_for_reseal(
    raw: &[u8],
    enc: &EncryptionConfig,
    deadline: Instant,
) -> Result<EncryptionMarker, ServerError> {
    let decoded = decode_encryption_marker(raw)?;
    if decoded.plaintext {
        return Err(err_config(
            "KMS canary re-seal: the store marker is not a KMS marker",
        ));
    }
    for (key_id, canary) in &decoded.keys {
        check_deadline(
            deadline,
            SINGLE_MARKER_SCAN_TIMEOUT,
            "before reseal canary cold decrypt",
        )?;
        verify_canary_entry_cold(key_id, canary, enc).map_err(|err| {
            err_config(format!(
                "KMS canary re-seal: cannot decrypt the current canary for key {key_id:?}: {err}"
            ))
        })?;
        check_deadline(
            deadline,
            SINGLE_MARKER_SCAN_TIMEOUT,
            "after reseal canary cold decrypt",
        )?;
    }
    Ok(decoded)
}

fn build_resealed_marker(
    old_marker: Option<&EncryptionMarker>,
    observed_canaries: BTreeMap<String, Vec<u8>>,
    scan_rev: Revision,
    enc: &EncryptionConfig,
) -> Result<EncryptionMarker, ServerError> {
    let (active_key_id, active_canary) = enc
        .encrypt_and_verify_canary_cold(CANARY_STORAGE_KEY, CANARY_PLAINTEXT)
        .map_err(|e| {
            err_storage(format!(
                "KMS canary re-seal: encrypt and cold-verify new canary: {e}"
            ))
        })?;
    let mut new_keys = BTreeMap::new();
    for (key_id, derived_canary) in observed_canaries {
        let canary = old_marker
            .and_then(|m| m.keys.get(&key_id).cloned())
            .unwrap_or(derived_canary);
        check_marker_key_budget(&new_keys, &key_id, canary.len())?;
        new_keys.insert(key_id, canary);
    }
    check_marker_key_budget(&new_keys, &active_key_id, active_canary.len())?;
    new_keys.insert(active_key_id.clone(), active_canary.to_vec());
    Ok(EncryptionMarker {
        plaintext: false,
        active_write_key_id: Some(active_key_id),
        verified_rev: Some(scan_rev.get()),
        keys: new_keys,
    })
}

/// Builds the single-node pre-commit [`WriteKeyGate`] attached ONLY in
/// [`ServerStore::single`] (never on HA).
pub(crate) fn single_node_write_key_gate(raw: RaftStore) -> Arc<dyn WriteKeyGate> {
    Arc::new(SingleNodeWriteKeyGate::new(raw))
}

struct SingleNodeWriteKeyGate {
    raw: RaftStore,
    admitted: RwLock<(Option<String>, BTreeSet<String>)>,
    cas_lock: tokio::sync::Mutex<()>,
}

impl SingleNodeWriteKeyGate {
    fn new(raw: RaftStore) -> Self {
        Self {
            raw,
            admitted: RwLock::new((None, BTreeSet::new())),
            cas_lock: tokio::sync::Mutex::new(()),
        }
    }

    fn record_admitted(&self, marker: &EncryptionMarker) {
        let mut guard = self
            .admitted
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        guard.0.clone_from(&marker.active_write_key_id);
        guard.1 = marker.keys.keys().cloned().collect();
    }

    async fn cas_admit_once(
        &self,
        cfg: &EncryptionConfig,
        storage_key: &[u8],
        key_id: &str,
        ciphertext: &bytes::Bytes,
    ) -> Result<bool, StoreError> {
        self.raw.read_index().await?;
        let (entry, _) = Box::pin(self.raw.get(KEY_SECRETS_ENCRYPTION_MARKER, None)).await?;
        let Some(entry) = entry else {
            return Err(StoreError::Transient(
                "Secrets encryption marker absent; refusing KMS Secret write",
            ));
        };
        let mut marker = decode_encryption_marker(&entry.value).map_err(|_err| {
            StoreError::Transient("Secrets encryption marker corrupt; refusing KMS Secret write")
        })?;
        if marker.plaintext {
            return Err(StoreError::Transient(
                "Secrets encryption marker is plaintext; refusing KMS Secret write",
            ));
        }
        if marker.active_write_key_id.as_deref() == Some(key_id)
            && let Some(existing_canary) = marker.keys.get(key_id)
        {
            if verify_canary_entry_cold(key_id, existing_canary, cfg).is_err() {
                cfg.clear_dek_caches();
                return Err(StoreError::Transient(
                    "Secrets encryption marker canary failed cold decrypt; refusing write",
                ));
            }
            self.record_admitted(&marker);
            return Ok(true);
        }
        let Ok((derived_id, canary)) = cfg.derive_canary_from_stored(
            storage_key,
            ciphertext,
            CANARY_STORAGE_KEY,
            CANARY_PLAINTEXT,
        ) else {
            cfg.clear_dek_caches();
            return Err(StoreError::Transient(
                "live KMS rotation canary failed cold decrypt; refusing Secret write",
            ));
        };
        if derived_id != key_id {
            cfg.clear_dek_caches();
            return Err(StoreError::Transient(
                "live KMS rotation canary key id mismatch; refusing Secret write",
            ));
        }
        if check_marker_key_budget(&marker.keys, key_id, canary.len()).is_err() {
            cfg.clear_dek_caches();
            return Err(StoreError::Transient(
                "Secrets encryption marker key cap exceeded during live KMS rotation; refusing write",
            ));
        }
        marker.keys.insert(key_id.to_owned(), canary.to_vec());
        marker.active_write_key_id = Some(key_id.to_owned());
        let encoded = encode_encryption_marker(&marker);
        verify_encoded_key_canary(&encoded, key_id, cfg)?;
        let req = TxnRequest::update(KEY_SECRETS_ENCRYPTION_MARKER, entry.mod_rev, encoded);
        match Box::pin(self.raw.txn(req)).await? {
            TxnOutcome::Committed { .. } => {
                let (committed, _) =
                    Box::pin(self.raw.get(KEY_SECRETS_ENCRYPTION_MARKER, None)).await?;
                let Some(committed) = committed else {
                    return Err(StoreError::Transient(
                        "Secrets encryption marker missing after live-rotation CAS",
                    ));
                };
                let committed_marker = verify_encoded_key_canary(&committed.value, key_id, cfg)?;
                self.record_admitted(&committed_marker);
                Ok(true)
            }
            TxnOutcome::Conflict { .. } => Ok(false),
        }
    }
}

fn verify_encoded_key_canary(
    raw: &[u8],
    key_id: &str,
    cfg: &EncryptionConfig,
) -> Result<EncryptionMarker, StoreError> {
    let marker = decode_encryption_marker(raw)
        .map_err(|_err| StoreError::Transient("Secrets encryption marker corrupt"))?;
    let Some(canary) = marker.keys.get(key_id) else {
        return Err(StoreError::Transient(
            "Secrets encryption marker missing rotated key",
        ));
    };
    if verify_canary_entry_cold(key_id, canary, cfg).is_err() {
        cfg.clear_dek_caches();
        return Err(StoreError::Transient(
            "Secrets encryption marker canary failed cold decrypt",
        ));
    }
    Ok(marker)
}

impl WriteKeyGate for SingleNodeWriteKeyGate {
    fn is_key_admitted(&self, key_id: &str) -> bool {
        let guard = self.admitted.read().unwrap_or_else(PoisonError::into_inner);
        guard.0.as_deref() == Some(key_id) && guard.1.contains(key_id)
    }

    fn admit_write_key<'a>(
        &'a self,
        cfg: &'a EncryptionConfig,
        storage_key: &'a [u8],
        key_id: &'a str,
        ciphertext: &'a bytes::Bytes,
    ) -> Pin<Box<dyn Future<Output = Result<(), StoreError>> + Send + 'a>> {
        Box::pin(async move {
            let _serial = self.cas_lock.lock().await;
            if self.is_key_admitted(key_id) {
                return Ok(());
            }
            for _attempt in 0..MARKER_CAS_MAX_RETRIES {
                if Box::pin(self.cas_admit_once(cfg, storage_key, key_id, ciphertext)).await? {
                    return Ok(());
                }
            }
            Err(StoreError::Transient(
                "Secrets encryption marker CAS conflict during live KMS rotation; refusing write",
            ))
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use rk_crypto_kms::{
        AeadAlgorithm, KEY_LEN, KmsEnvelopeOptions, KmsProvider, LocalKms, SecretKey, Transformer,
        TransformerChain,
    };
    use zeroize::Zeroizing;

    use super::*;
    use crate::store::DEFAULT_LOCAL_KMS_PROVIDER;

    const SECRET_KEY: &[u8] = b"/registry/secrets/default/db-password";
    const SECRET_JSON: &[u8] =
        br#"{"kind":"Secret","apiVersion":"v1","metadata":{"name":"db-password"}}"#;

    fn mem_raft() -> RaftStore {
        let geo = rk_wal::Geometry {
            segment_len: 4 << 20,
            slots: 4,
        };
        let (store, _) = RaftStore::open(
            rk_wal::MemStore::new(geo).unwrap(),
            rk_raft_store::MemCheckpointStore::default(),
            rk_raft_store::RaftConfig::default(),
        )
        .unwrap();
        store
    }

    fn kek(byte: u8) -> SecretKey {
        SecretKey::from_slice(&[byte; KEY_LEN]).unwrap()
    }

    fn kms_ab(primary: &str) -> Arc<LocalKms> {
        let kms = LocalKms::new("key-a", kek(0xA1), AeadAlgorithm::Aes256Gcm).unwrap();
        kms.add_key("key-b", kek(0xB2)).unwrap();
        kms.set_primary(primary).unwrap();
        Arc::new(kms)
    }

    fn enc_from(kms: &Arc<LocalKms>) -> EncryptionConfig {
        let cloned = Arc::clone(kms);
        let provider: Arc<dyn KmsProvider> = cloned;
        let t = Transformer::kms(
            DEFAULT_LOCAL_KMS_PROVIDER,
            provider,
            KmsEnvelopeOptions::default(),
        )
        .unwrap();
        let enc = EncryptionConfig::secrets(TransformerChain::new(vec![t]).unwrap());
        enc.self_test().unwrap();
        enc
    }

    async fn marker_absent(store: &ServerStore) -> bool {
        store
            .raw_get(KEY_SECRETS_ENCRYPTION_MARKER, None)
            .await
            .unwrap()
            .0
            .is_none()
    }

    struct ToggleDecryptKms {
        inner: Arc<LocalKms>,
        fail_decrypt: AtomicBool,
    }

    impl KmsProvider for ToggleDecryptKms {
        fn status(&self) -> Result<rk_crypto_kms::KmsStatus, rk_crypto_kms::KmsError> {
            self.inner.status()
        }

        fn encrypt(
            &self,
            uid: &str,
            plaintext: &[u8],
        ) -> Result<rk_crypto_kms::KmsEncryptResponse, rk_crypto_kms::KmsError> {
            self.inner.encrypt(uid, plaintext)
        }

        fn decrypt(
            &self,
            uid: &str,
            ciphertext: &[u8],
            key_id: &str,
            annotations: &rk_crypto_kms::Annotations,
        ) -> Result<Zeroizing<Vec<u8>>, rk_crypto_kms::KmsError> {
            if self.fail_decrypt.load(Ordering::SeqCst) {
                return Err(rk_crypto_kms::KmsError::new(
                    rk_crypto_kms::KmsErrorKind::AuthenticationFailed,
                    "simulated unreadable key seed",
                ));
            }
            self.inner.decrypt(uid, ciphertext, key_id, annotations)
        }
    }

    struct SlowDecryptKms {
        inner: Arc<LocalKms>,
        delay: Duration,
    }

    impl KmsProvider for SlowDecryptKms {
        fn status(&self) -> Result<rk_crypto_kms::KmsStatus, rk_crypto_kms::KmsError> {
            self.inner.status()
        }

        fn encrypt(
            &self,
            uid: &str,
            plaintext: &[u8],
        ) -> Result<rk_crypto_kms::KmsEncryptResponse, rk_crypto_kms::KmsError> {
            self.inner.encrypt(uid, plaintext)
        }

        fn decrypt(
            &self,
            uid: &str,
            ciphertext: &[u8],
            key_id: &str,
            annotations: &rk_crypto_kms::Annotations,
        ) -> Result<Zeroizing<Vec<u8>>, rk_crypto_kms::KmsError> {
            std::thread::sleep(self.delay);
            self.inner.decrypt(uid, ciphertext, key_id, annotations)
        }
    }

    /// Astra R2 Blocker 1 (c): a valid pre-fix single-node store (no marker
    /// yet) holds Secrets under A and B with A retained. Both upgrade startup
    /// admission AND `--reseal-encryption-marker` bootstrap MUST succeed.
    #[tokio::test]
    async fn pre_fix_store_with_a_and_b_secrets_boots_and_reseals_without_marker() {
        let enc_a = enc_from(&kms_ab("key-a"));
        let enc_b = enc_from(&kms_ab("key-b"));
        let key_s_a: &[u8] = b"/registry/secrets/default/s-a";
        let key_s_b: &[u8] = b"/registry/secrets/default/s-b";
        let ct_a = enc_a
            .encrypt_value(key_s_a, &bytes::Bytes::from_static(SECRET_JSON))
            .unwrap();
        let ct_b = enc_b
            .encrypt_value(key_s_b, &bytes::Bytes::from_static(SECRET_JSON))
            .unwrap();

        let raft1 = mem_raft();
        raft1
            .txn(TxnRequest::create(key_s_a, ct_a.clone()))
            .await
            .unwrap();
        raft1
            .txn(TxnRequest::create(key_s_b, ct_b.clone()))
            .await
            .unwrap();
        let upgraded = ServerStore::single(raft1.clone(), Some(enc_from(&kms_ab("key-b"))));
        assert!(marker_absent(&upgraded).await);
        assert_eq!(
            check_or_init_single_node_encryption_marker(&upgraded)
                .await
                .unwrap(),
            EncryptionMarkerCheck::Verified
        );
        assert_eq!(
            upgraded.get(key_s_a, None).await.unwrap().0.unwrap().value,
            SECRET_JSON
        );
        assert_eq!(
            upgraded.get(key_s_b, None).await.unwrap().0.unwrap().value,
            SECRET_JSON
        );
        let b_only = enc_from(&Arc::new(
            LocalKms::new("key-b", kek(0xB2), AeadAlgorithm::Aes256Gcm).unwrap(),
        ));
        assert!(
            check_or_init_single_node_encryption_marker(&ServerStore::single(raft1, Some(b_only)))
                .await
                .is_err()
        );

        let raft2 = mem_raft();
        raft2.txn(TxnRequest::create(key_s_a, ct_a)).await.unwrap();
        raft2.txn(TxnRequest::create(key_s_b, ct_b)).await.unwrap();
        let reseal_store = ServerStore::single(raft2.clone(), Some(enc_from(&kms_ab("key-b"))));
        let reseal_enc = reseal_store.encryption_config().unwrap();
        assert!(
            reseal_single_node_encryption_marker(&reseal_store, &reseal_enc)
                .await
                .unwrap()
        );
        assert_eq!(
            check_or_init_single_node_encryption_marker(&reseal_store)
                .await
                .unwrap(),
            EncryptionMarkerCheck::Verified
        );
        let b_only2 = enc_from(&Arc::new(
            LocalKms::new("key-b", kek(0xB2), AeadAlgorithm::Aes256Gcm).unwrap(),
        ));
        assert!(
            check_or_init_single_node_encryption_marker(&ServerStore::single(raft2, Some(b_only2)))
                .await
                .is_err()
        );
    }

    /// Astra R2 Blocker 2 (c): an unreadable key-B seed on first boot MUST be
    /// rejected at first boot before marker CAS commits.
    #[tokio::test]
    async fn first_boot_rejects_unreadable_canary_seed_before_commit() {
        let local = Arc::new(LocalKms::new("key-b", kek(0xB2), AeadAlgorithm::Aes256Gcm).unwrap());
        let flaky = Arc::new(ToggleDecryptKms {
            inner: local,
            fail_decrypt: AtomicBool::new(false),
        });
        let t = Transformer::kms(
            DEFAULT_LOCAL_KMS_PROVIDER,
            Arc::clone(&flaky) as Arc<dyn KmsProvider>,
            KmsEnvelopeOptions::default(),
        )
        .unwrap();
        let enc = EncryptionConfig::secrets(TransformerChain::new(vec![t]).unwrap());
        enc.self_test().unwrap();
        flaky.fail_decrypt.store(true, Ordering::SeqCst);

        let store = ServerStore::single(mem_raft(), Some(enc));
        let res = check_or_init_single_node_encryption_marker(&store).await;
        assert!(
            res.is_err(),
            "first boot must reject an unreadable B canary seed before committing: {res:?}"
        );
        assert!(marker_absent(&store).await);
    }

    /// Astra R2 Blocker 3 (a): live provider rotation A -> B at runtime MUST
    /// CAS-append `{B, canary}` before committing under B; restarting with A
    /// alone MUST fail closed, and rotating to an unreadable key fails 503.
    #[tokio::test]
    async fn live_provider_rotation_a_to_b_appends_marker_and_restart_with_a_alone_fails_closed() {
        let kms = kms_ab("key-a");
        let t = Transformer::kms(
            DEFAULT_LOCAL_KMS_PROVIDER,
            Arc::clone(&kms) as Arc<dyn KmsProvider>,
            KmsEnvelopeOptions {
                status_ttl: Duration::ZERO,
                ..KmsEnvelopeOptions::default()
            },
        )
        .unwrap();
        let enc = EncryptionConfig::secrets(TransformerChain::new(vec![t]).unwrap());
        enc.self_test().unwrap();

        let raft = mem_raft();
        let store = ServerStore::single(raft.clone(), Some(enc));
        assert_eq!(
            check_or_init_single_node_encryption_marker(&store)
                .await
                .unwrap(),
            EncryptionMarkerCheck::Verified
        );

        let key_a_secret: &[u8] = b"/registry/secrets/default/live-a";
        let key_b_secret: &[u8] = b"/registry/secrets/default/live-b";
        store
            .txn(TxnRequest::create(key_a_secret, SECRET_JSON))
            .await
            .unwrap();

        kms.set_primary("key-b").unwrap();
        store
            .txn(TxnRequest::create(key_b_secret, SECRET_JSON))
            .await
            .expect("live A->B rotation must update marker and commit");

        let a_only_enc = enc_from(&Arc::new(
            LocalKms::new("key-a", kek(0xA1), AeadAlgorithm::Aes256Gcm).unwrap(),
        ));
        let err = check_or_init_single_node_encryption_marker(&ServerStore::single(
            raft.clone(),
            Some(a_only_enc),
        ))
        .await
        .expect_err("restart with A alone after live A->B rotation must fail closed");
        assert!(err.to_string().contains("cannot decrypt"), "{err}");

        let ba = ServerStore::single(raft.clone(), Some(enc_from(&kms_ab("key-b"))));
        assert_eq!(
            check_or_init_single_node_encryption_marker(&ba)
                .await
                .unwrap(),
            EncryptionMarkerCheck::Verified
        );

        let flaky_local = kms_ab("key-b");
        flaky_local.add_key("key-c", kek(0xC3)).unwrap();
        let flaky = Arc::new(ToggleDecryptKms {
            inner: Arc::clone(&flaky_local),
            fail_decrypt: AtomicBool::new(false),
        });
        let t_flaky = Transformer::kms(
            DEFAULT_LOCAL_KMS_PROVIDER,
            Arc::clone(&flaky) as Arc<dyn KmsProvider>,
            KmsEnvelopeOptions {
                status_ttl: Duration::ZERO,
                ..KmsEnvelopeOptions::default()
            },
        )
        .unwrap();
        let flaky_enc = EncryptionConfig::secrets(TransformerChain::new(vec![t_flaky]).unwrap());
        flaky_enc.self_test().unwrap();
        let flaky_store = ServerStore::single(raft, Some(flaky_enc));
        flaky_local.set_primary("key-c").unwrap();
        flaky.fail_decrypt.store(true, Ordering::SeqCst);
        let key_c_secret: &[u8] = b"/registry/secrets/default/live-c";
        let err = flaky_store
            .txn(TxnRequest::create(key_c_secret, SECRET_JSON))
            .await
            .expect_err("live rotation to unreadable key-c must fail closed");
        assert_eq!(err.http_status(), 503, "{err}");
        assert!(
            flaky_store
                .raw_get(key_c_secret, None)
                .await
                .unwrap()
                .0
                .is_none()
        );
    }

    /// Astra R2 Blocker 4 (c): reseal to B with A retained MUST NOT drop A
    /// while any Secret uses A; restarting without A fails closed; once A's
    /// Secrets are rewritten to B, reseal prunes A and B-only boots.
    #[tokio::test]
    async fn reseal_to_b_retains_key_a_and_restart_without_a_fails_closed() {
        let raft = mem_raft();
        let store_a = ServerStore::single(raft.clone(), Some(enc_from(&kms_ab("key-a"))));
        assert_eq!(
            check_or_init_single_node_encryption_marker(&store_a)
                .await
                .unwrap(),
            EncryptionMarkerCheck::Verified
        );
        store_a
            .txn(TxnRequest::create(SECRET_KEY, SECRET_JSON))
            .await
            .unwrap();

        let store_ba = ServerStore::single(raft.clone(), Some(enc_from(&kms_ab("key-b"))));
        let enc_ba = store_ba.encryption_config().unwrap();
        assert!(
            reseal_single_node_encryption_marker(&store_ba, &enc_ba)
                .await
                .unwrap()
        );
        assert_eq!(
            check_or_init_single_node_encryption_marker(&store_ba)
                .await
                .unwrap(),
            EncryptionMarkerCheck::Verified
        );

        let b_only_enc = enc_from(&Arc::new(
            LocalKms::new("key-b", kek(0xB2), AeadAlgorithm::Aes256Gcm).unwrap(),
        ));
        let err = check_or_init_single_node_encryption_marker(&ServerStore::single(
            raft.clone(),
            Some(b_only_enc),
        ))
        .await
        .expect_err("restart without key-a after reseal must fail closed while A Secrets exist");
        assert!(err.to_string().contains("cannot decrypt"), "{err}");

        let cur_rev = store_ba
            .get(SECRET_KEY, None)
            .await
            .unwrap()
            .0
            .unwrap()
            .mod_rev;
        store_ba
            .txn(TxnRequest::update(SECRET_KEY, cur_rev, SECRET_JSON))
            .await
            .unwrap();
        assert!(
            reseal_single_node_encryption_marker(&store_ba, &enc_ba)
                .await
                .unwrap()
        );
        let b_only_after = ServerStore::single(
            raft,
            Some(enc_from(&Arc::new(
                LocalKms::new("key-b", kek(0xB2), AeadAlgorithm::Aes256Gcm).unwrap(),
            ))),
        );
        assert_eq!(
            check_or_init_single_node_encryption_marker(&b_only_after)
                .await
                .unwrap(),
            EncryptionMarkerCheck::Verified
        );
    }

    /// Astra R3 Item 3: a single-node startup scan of 300 Secrets with slow
    /// decrypts MUST NOT loop forever when a pinned snapshot revision compacts
    /// mid-scan (it advances past the expired revision keeping `start_after`),
    /// and MUST fail closed ONCE with a clear timeout error if the total scan
    /// bound is exceeded.
    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn single_node_startup_scan_300_secrets_completes_across_compaction_and_bounds_total_time()
     {
        const SECRETS: usize = 300;
        const PAGE: usize = 100;

        let local = Arc::new(LocalKms::new("key-a", kek(0xA1), AeadAlgorithm::Aes256Gcm).unwrap());
        let seed_enc = enc_from(&local);
        let raft = mem_raft();
        for i in 0..SECRETS {
            let key = format!("/registry/secrets/default/s-{i:03}");
            let body = format!(
                r#"{{"kind":"Secret","apiVersion":"v1","metadata":{{"name":"s-{i:03}"}}}}"#
            );
            // Distinct wrapped DEK seed per 60 Secrets so decrypt exercises KMS
            // RPCs across every page.
            if i % 60 == 0 {
                seed_enc.clear_dek_caches();
            }
            let ct = seed_enc
                .encrypt_value(key.as_bytes(), &bytes::Bytes::from(body.into_bytes()))
                .unwrap();
            raft.txn(TxnRequest::create(key.into_bytes(), ct))
                .await
                .unwrap();
        }

        let slow_provider = Arc::new(SlowDecryptKms {
            inner: Arc::clone(&local),
            delay: Duration::from_millis(20),
        });
        let slow_t = Transformer::kms(
            DEFAULT_LOCAL_KMS_PROVIDER,
            slow_provider as Arc<dyn KmsProvider>,
            KmsEnvelopeOptions::default(),
        )
        .unwrap();
        let slow_enc = EncryptionConfig::secrets(TransformerChain::new(vec![slow_t]).unwrap());
        slow_enc.self_test().unwrap();

        let store = ServerStore::single(raft.clone(), Some(slow_enc));
        let prefix = rk_crypto_kms::DEFAULT_SECRETS_PREFIX.as_bytes();
        let page_calls = Arc::new(AtomicUsize::new(0));
        let compacted_once = Arc::new(AtomicBool::new(false));
        let list_with_compaction = |start: Option<bytes::Bytes>, at: Option<Revision>| {
            let store = store.clone();
            let page_calls = Arc::clone(&page_calls);
            let compacted_once = Arc::clone(&compacted_once);
            async move {
                // Simulate a snapshot lease expiring between page 1 and page 2:
                // every request pinning `at = Some(rev)` after page 1 returns
                // `StoreError::Compacted`.
                if start.is_some()
                    && let Some(requested) = at
                {
                    compacted_once.store(true, Ordering::SeqCst);
                    return Err(StoreError::Compacted {
                        requested,
                        compacted: Revision::MAX,
                    });
                }
                page_calls.fetch_add(1, Ordering::SeqCst);
                store
                    .raw_list_page(prefix, start.as_deref(), PAGE, at)
                    .await
            }
        };

        // Contrast (pre-R3 behavior): the unfixed `audit_secret_pages` abandons
        // the scan on `Compacted` (returning `Ok(None)` so admission restarts
        // from page 1 forever).
        assert_eq!(
            crate::store::audit_secret_pages(
                store.encryption_config().as_deref(),
                MARKER_RPC_TIMEOUT,
                &list_with_compaction,
            )
            .await
            .unwrap(),
            None,
            "pre-R3 audit_secret_pages abandons scan on mid-scan Compacted"
        );

        // Part 1: tight total scan bound fails closed ONCE with a clear error
        // (never returning Pending to loop forever) and commits no marker.
        let err = check_or_init_single_node_encryption_marker_with(
            &store,
            MARKER_RPC_TIMEOUT,
            Duration::from_millis(30),
            &list_with_compaction,
        )
        .await
        .expect_err("tight total scan bound must fail closed once");
        assert!(
            err.to_string()
                .contains("Secrets encryption scan timed out"),
            "expected clear scan timeout error: {err}"
        );
        assert!(marker_absent(&store).await);

        // Part 2: generous bound completes all 300 Secrets in ONE forward pass
        // even though every pinned-revision page after page 1 returns Compacted.
        page_calls.store(0, Ordering::SeqCst);
        compacted_once.store(false, Ordering::SeqCst);
        store.encryption_config().unwrap().clear_dek_caches();
        assert_eq!(
            check_or_init_single_node_encryption_marker_with(
                &store,
                MARKER_RPC_TIMEOUT,
                Duration::from_secs(30),
                &list_with_compaction,
            )
            .await
            .unwrap(),
            EncryptionMarkerCheck::Verified
        );
        assert!(
            compacted_once.load(Ordering::SeqCst),
            "test must exercise mid-scan StoreError::Compacted"
        );
        assert_eq!(
            page_calls.load(Ordering::SeqCst),
            SECRETS.div_ceil(PAGE),
            "must complete all 300 Secrets in 1 forward pass without restarting from page 1"
        );
        let (m, _) = store
            .raw_get(KEY_SECRETS_ENCRYPTION_MARKER, None)
            .await
            .unwrap();
        assert!(is_kms_encryption_marker(&m.unwrap().value));
    }

    /// Astra R3 Blocker 1 (stale marker after a writable rollback):
    /// 1. Stamp the marker under A.
    /// 2. Simulate a rollback to base `8cb87397` with B primary + A retained:
    ///    write Secret `b` encrypted under B directly to the raw store (no
    ///    write gate, no marker update).
    /// 3. Upgrade again with A alone -> MUST refuse before serving (the
    ///    revision-tracked catch-up scan sees `b.mod_rev > verified_rev` and
    ///    fails to decrypt `b`).
    /// 4. Same rollback with the SAME keyring and unchanged write key A ->
    ///    MUST boot and serve all Secrets cleanly.
    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn stale_marker_after_writable_rollback_refuses_dropped_key_and_admits_unchanged_key() {
        let key_a1: &[u8] = b"/registry/secrets/default/a1";
        let key_b: &[u8] = b"/registry/secrets/default/b";
        let key_a2: &[u8] = b"/registry/secrets/default/a2";

        // Case 1: rollback wrote Secret `b` under B without updating marker A.
        let raft1 = mem_raft();
        let a_only_1 = ServerStore::single(
            raft1.clone(),
            Some(enc_from(&Arc::new(
                LocalKms::new("key-a", kek(0xA1), AeadAlgorithm::Aes256Gcm).unwrap(),
            ))),
        );
        assert_eq!(
            check_or_init_single_node_encryption_marker(&a_only_1)
                .await
                .unwrap(),
            EncryptionMarkerCheck::Verified
        );
        a_only_1
            .txn(TxnRequest::create(key_a1, SECRET_JSON))
            .await
            .unwrap();

        // Base binary (`8cb87397`) writes Secret `b` under B directly (no gate,
        // marker still lists only A).
        let enc_b = enc_from(&kms_ab("key-b"));
        let ct_b = enc_b
            .encrypt_value(key_b, &bytes::Bytes::from_static(SECRET_JSON))
            .unwrap();
        raft1.txn(TxnRequest::create(key_b, ct_b)).await.unwrap();

        // Upgraded binary restarts with A alone -> MUST fail closed.
        let a_only_restart = ServerStore::single(
            raft1.clone(),
            Some(enc_from(&Arc::new(
                LocalKms::new("key-a", kek(0xA1), AeadAlgorithm::Aes256Gcm).unwrap(),
            ))),
        );
        let err = check_or_init_single_node_encryption_marker(&a_only_restart)
            .await
            .expect_err("upgrade with A alone after rollback wrote B Secret must refuse");
        assert!(
            err.to_string().contains("cannot decrypt"),
            "expected undecryptable rollback Secret error: {err}"
        );

        // If upgraded with A+B (same active write key A, reading B), startup
        // discovers B, records B in the marker set, and boots; dropping B
        // afterwards still fails closed.
        let ab_restart = ServerStore::single(raft1.clone(), Some(enc_from(&kms_ab("key-a"))));
        assert_eq!(
            check_or_init_single_node_encryption_marker(&ab_restart)
                .await
                .unwrap(),
            EncryptionMarkerCheck::Verified
        );
        assert_eq!(
            ab_restart.get(key_b, None).await.unwrap().0.unwrap().value,
            SECRET_JSON
        );
        let a_only_after = ServerStore::single(
            raft1,
            Some(enc_from(&Arc::new(
                LocalKms::new("key-a", kek(0xA1), AeadAlgorithm::Aes256Gcm).unwrap(),
            ))),
        );
        assert!(
            check_or_init_single_node_encryption_marker(&a_only_after)
                .await
                .is_err()
        );

        // Case 2: rollback with the SAME keyring and unchanged write key A ->
        // boots cleanly and serves both pre- and post-rollback Secrets.
        let raft2 = mem_raft();
        let a_only_2 = ServerStore::single(
            raft2.clone(),
            Some(enc_from(&Arc::new(
                LocalKms::new("key-a", kek(0xA1), AeadAlgorithm::Aes256Gcm).unwrap(),
            ))),
        );
        assert_eq!(
            check_or_init_single_node_encryption_marker(&a_only_2)
                .await
                .unwrap(),
            EncryptionMarkerCheck::Verified
        );
        a_only_2
            .txn(TxnRequest::create(key_a1, SECRET_JSON))
            .await
            .unwrap();
        let enc_a = enc_from(&Arc::new(
            LocalKms::new("key-a", kek(0xA1), AeadAlgorithm::Aes256Gcm).unwrap(),
        ));
        let ct_a2 = enc_a
            .encrypt_value(key_a2, &bytes::Bytes::from_static(SECRET_JSON))
            .unwrap();
        raft2.txn(TxnRequest::create(key_a2, ct_a2)).await.unwrap();

        let a_only_2_restart = ServerStore::single(
            raft2,
            Some(enc_from(&Arc::new(
                LocalKms::new("key-a", kek(0xA1), AeadAlgorithm::Aes256Gcm).unwrap(),
            ))),
        );
        assert_eq!(
            check_or_init_single_node_encryption_marker(&a_only_2_restart)
                .await
                .unwrap(),
            EncryptionMarkerCheck::Verified
        );
        assert_eq!(
            a_only_2_restart
                .get(key_a2, None)
                .await
                .unwrap()
                .0
                .unwrap()
                .value,
            SECRET_JSON
        );
    }

    /// Astra R3 Blocker 2 (scan returns Verified past its deadline):
    /// 1. Slow provider (20 ms per Decrypt), ONE encrypted Secret, 30 ms budget:
    ///    two cold decrypts take >= 40 ms -> MUST time out with marker absent
    ///    (never committing or returning Verified past the deadline).
    /// 2. Existing multi-key marker verification MUST also enforce the same
    ///    admission deadline (2 keys x 20 ms >= 40 ms > 30 ms budget -> timeout).
    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn single_node_scan_deadline_enforced_after_final_secret_and_on_existing_marker() {
        let local = Arc::new(LocalKms::new("key-a", kek(0xA1), AeadAlgorithm::Aes256Gcm).unwrap());
        let seed_enc = enc_from(&local);
        let ct = seed_enc
            .encrypt_value(SECRET_KEY, &bytes::Bytes::from_static(SECRET_JSON))
            .unwrap();

        let raft1 = mem_raft();
        raft1.txn(TxnRequest::create(SECRET_KEY, ct)).await.unwrap();

        let slow_provider = Arc::new(SlowDecryptKms {
            inner: Arc::clone(&local),
            delay: Duration::from_millis(20),
        });
        let slow_t = Transformer::kms(
            DEFAULT_LOCAL_KMS_PROVIDER,
            slow_provider as Arc<dyn KmsProvider>,
            KmsEnvelopeOptions::default(),
        )
        .unwrap();
        let slow_enc = EncryptionConfig::secrets(TransformerChain::new(vec![slow_t]).unwrap());
        slow_enc.self_test().unwrap();

        let store1 = ServerStore::single(raft1, Some(slow_enc));
        let prefix = rk_crypto_kms::DEFAULT_SECRETS_PREFIX.as_bytes();
        let err = check_or_init_single_node_encryption_marker_with(
            &store1,
            MARKER_RPC_TIMEOUT,
            Duration::from_millis(30),
            |start, at| {
                let store = store1.clone();
                async move {
                    store
                        .raw_list_page(prefix, start.as_deref(), SECRETS_SCAN_PAGE, at)
                        .await
                }
            },
        )
        .await
        .expect_err("single Secret exceeding 30 ms scan budget must time out");
        assert!(
            err.to_string()
                .contains("Secrets encryption scan timed out"),
            "expected scan timeout error: {err}"
        );
        assert!(
            marker_absent(&store1).await,
            "timed-out bootstrap must not commit a marker"
        );

        // Existing 2-key marker verification must also respect the deadline.
        let raft2 = mem_raft();
        let ab = kms_ab("key-b");
        let fast_ab = enc_from(&ab);
        let (_, canary_a) = enc_from(&kms_ab("key-a"))
            .encrypt_and_verify_canary_cold(CANARY_STORAGE_KEY, CANARY_PLAINTEXT)
            .unwrap();
        let (_, canary_b) = fast_ab
            .encrypt_and_verify_canary_cold(CANARY_STORAGE_KEY, CANARY_PLAINTEXT)
            .unwrap();
        let mut keys = BTreeMap::new();
        keys.insert("key-a".to_owned(), canary_a.to_vec());
        keys.insert("key-b".to_owned(), canary_b.to_vec());
        let encoded = encode_encryption_marker(&EncryptionMarker {
            plaintext: false,
            active_write_key_id: Some("key-b".to_owned()),
            verified_rev: Some(0),
            keys,
        });
        raft2
            .txn(TxnRequest::create(KEY_SECRETS_ENCRYPTION_MARKER, encoded))
            .await
            .unwrap();

        let slow_ab = Arc::new(SlowDecryptKms {
            inner: ab,
            delay: Duration::from_millis(20),
        });
        let slow_ab_t = Transformer::kms(
            DEFAULT_LOCAL_KMS_PROVIDER,
            slow_ab as Arc<dyn KmsProvider>,
            KmsEnvelopeOptions::default(),
        )
        .unwrap();
        let slow_ab_enc =
            EncryptionConfig::secrets(TransformerChain::new(vec![slow_ab_t]).unwrap());
        slow_ab_enc.self_test().unwrap();
        let store2 = ServerStore::single(raft2, Some(slow_ab_enc));
        let err2 = check_or_init_single_node_encryption_marker_with(
            &store2,
            MARKER_RPC_TIMEOUT,
            Duration::from_millis(30),
            |start, at| {
                let store = store2.clone();
                async move {
                    store
                        .raw_list_page(prefix, start.as_deref(), SECRETS_SCAN_PAGE, at)
                        .await
                }
            },
        )
        .await
        .expect_err("existing multi-key marker verification exceeding budget must time out");
        assert!(
            err2.to_string()
                .contains("Secrets encryption scan timed out"),
            "expected timeout on slow existing marker verify: {err2}"
        );
    }
}
