//! Server-private rollback provenance ledger (stored under
//! [`KEY_ROLLBACK_PROVENANCE_PREFIX`]).
//!
//! Whenever RustKube's own control plane (startup bootstrap, one-time RBAC
//! migrations, local CSI bootstrap, `node-config` publisher, or the
//! `extension-apiserver-authentication` publisher) creates or modifies a
//! Kubernetes object, it records the exact pre-mutation bytes (when modifying
//! an existing object, such as one imported from K3s) and the SHA-256 digest
//! of the post-mutation stored value bytes.
//!
//! During reverse export (`rustkube migrate export-snapshot`), the exporter
//! checks each object against its provenance record:
//!
//! * [`ProvenanceRecord::Created`] whose current stored bytes still match
//!   `written_sha256` -> created solely by RustKube and never modified by an
//!   operator -> safely skipped on rollback to K3s.
//! * [`ProvenanceRecord::Modified`] whose current stored bytes still match
//!   `written_sha256` -> modified solely by RustKube from an existing object
//!   and never edited afterwards -> faithfully restored to `original_value` on
//!   rollback to K3s.
//! * Any object whose current stored bytes no longer match `written_sha256`,
//!   or whose record is [`ProvenanceRecord::OperatorModified`], or which has
//!   no provenance record at all -> preserved verbatim so legitimate
//!   post-import edits and user-created objects are never lost or filtered by
//!   name.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use rk_store_api::{KvStore, StoreError, TxnOutcome, TxnRequest};
use serde_json::{Value, json};

/// Server-private key prefix under `/registry/rustkube.internal/` holding one
/// [`ProvenanceRecord`] per control-plane-touched Kubernetes storage key.
///
/// Outside all Kubernetes API prefixes, so no API caller can read, modify, or
/// delete it; automatically replicated across HA Raft voters, included in
/// `RKSNAP` archives, and skipped from exported K3s etcd snapshots.
pub const KEY_ROLLBACK_PROVENANCE_PREFIX: &str = "/registry/rustkube.internal/rollback-provenance/";

/// Current on-disk JSON schema version of [`ProvenanceRecord`].
const FORMAT_VERSION: u64 = 1;

/// Provenance recorded for one control-plane-created or -modified object.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ProvenanceRecord {
    /// The object did not exist before RustKube created it.
    Created {
        /// Diagnostic label naming the RustKube component that wrote it.
        writer: String,
        /// Lowercase hex SHA-256 of the exact stored value bytes last written
        /// by RustKube.
        written_sha256: String,
    },
    /// The object already existed before RustKube first modified it.
    Modified {
        /// Diagnostic label naming the RustKube component that modified it.
        writer: String,
        /// Standard base64 of the exact stored value bytes immediately before
        /// RustKube's first mutation.
        original_value_b64: String,
        /// Lowercase hex SHA-256 of the exact stored value bytes last written
        /// by RustKube.
        written_sha256: String,
    },
    /// An operator modified the object after a previous RustKube write;
    /// rollback must preserve the operator's state and subsequent RustKube
    /// reconciles must never overwrite this marker.
    OperatorModified,
}

impl ProvenanceRecord {
    /// Encodes this record as compact v1 JSON bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let v = match self {
            Self::Created {
                writer,
                written_sha256,
            } => json!({
                "v": FORMAT_VERSION,
                "kind": "created",
                "writer": writer,
                "writtenSha256": written_sha256,
            }),
            Self::Modified {
                writer,
                original_value_b64,
                written_sha256,
            } => json!({
                "v": FORMAT_VERSION,
                "kind": "modified",
                "writer": writer,
                "originalValue": original_value_b64,
                "writtenSha256": written_sha256,
            }),
            Self::OperatorModified => json!({
                "v": FORMAT_VERSION,
                "kind": "operator-modified",
            }),
        };
        serde_json::to_vec(&v).unwrap_or_default()
    }

    /// Decodes a v1 JSON provenance record.
    ///
    /// # Errors
    /// Description of why the record is malformed or unsupported.
    pub fn decode(raw: &[u8]) -> Result<Self, String> {
        let v: Value = serde_json::from_slice(raw)
            .map_err(|e| format!("invalid rollback provenance JSON: {e}"))?;
        let ver = v.get("v").and_then(Value::as_u64);
        if ver != Some(FORMAT_VERSION) {
            return Err(format!(
                "unsupported rollback provenance format version {ver:?} (expected {FORMAT_VERSION})"
            ));
        }
        let kind = v
            .get("kind")
            .and_then(Value::as_str)
            .ok_or_else(|| "rollback provenance missing `kind`".to_owned())?;
        let req_str = |field: &str| -> Result<String, String> {
            v.get(field)
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .ok_or_else(|| format!("rollback provenance missing `{field}`"))
        };
        match kind {
            "created" => Ok(Self::Created {
                writer: req_str("writer")?,
                written_sha256: req_str("writtenSha256")?,
            }),
            "modified" => Ok(Self::Modified {
                writer: req_str("writer")?,
                original_value_b64: req_str("originalValue")?,
                written_sha256: req_str("writtenSha256")?,
            }),
            "operator-modified" => Ok(Self::OperatorModified),
            other => Err(format!("unknown rollback provenance kind `{other}`")),
        }
    }

    /// Decodes `original_value_b64` from a [`Self::Modified`] record.
    ///
    /// # Errors
    /// Description of a base64 decoding failure.
    pub fn decode_original_bytes(original_value_b64: &str) -> Result<Vec<u8>, String> {
        BASE64_STD
            .decode(original_value_b64)
            .map_err(|e| format!("invalid rollback provenance originalValue base64: {e}"))
    }
}

/// Returns the store key for `storage_key`'s provenance record.
#[must_use]
pub fn provenance_key(storage_key: &str) -> Vec<u8> {
    let mut key = Vec::with_capacity(KEY_ROLLBACK_PROVENANCE_PREFIX.len() + storage_key.len());
    key.extend_from_slice(KEY_ROLLBACK_PROVENANCE_PREFIX.as_bytes());
    key.extend_from_slice(storage_key.as_bytes());
    key
}

/// Extracts the tracked Kubernetes storage key from a provenance store key,
/// returning `None` if `prov_key` is not under
/// [`KEY_ROLLBACK_PROVENANCE_PREFIX`] or has an empty target key.
#[must_use]
pub fn storage_key_from_provenance(prov_key: &str) -> Option<&str> {
    prov_key
        .strip_prefix(KEY_ROLLBACK_PROVENANCE_PREFIX)
        .filter(|s| !s.is_empty())
}

/// Computes the lowercase hex SHA-256 digest of `bytes`.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = ring::digest::digest(&ring::digest::SHA256, bytes);
    let mut out = String::with_capacity(64);
    for &b in digest.as_ref() {
        out.push(char::from(
            HEX.get(usize::from(b >> 4)).copied().unwrap_or(b'0'),
        ));
        out.push(char::from(
            HEX.get(usize::from(b & 0x0f)).copied().unwrap_or(b'0'),
        ));
    }
    out
}

/// Reads the raw stored value bytes at `storage_key` (`None` if absent).
///
/// # Errors
/// Storage read errors.
pub async fn read_raw_value<S: KvStore>(
    store: &S,
    storage_key: &str,
) -> Result<Option<Vec<u8>>, StoreError> {
    store
        .get(storage_key.as_bytes(), None)
        .await
        .map(|(entry, _)| entry.map(|e| e.value.to_vec()))
}

/// Pure state transition of a provenance record after a RustKube control-plane
/// write to `storage_key`.
///
/// Returns `None` when the existing stored record already captures the right
/// state (no provenance write needed).
#[must_use]
pub fn next_record(
    existing: Option<ProvenanceRecord>,
    writer: &str,
    before: Option<&[u8]>,
    after: &[u8],
) -> Option<ProvenanceRecord> {
    let after_sha = sha256_hex(after);
    match existing {
        None => Some(match before {
            None => ProvenanceRecord::Created {
                writer: writer.to_owned(),
                written_sha256: after_sha,
            },
            Some(orig) => ProvenanceRecord::Modified {
                writer: writer.to_owned(),
                original_value_b64: BASE64_STD.encode(orig),
                written_sha256: after_sha,
            },
        }),
        Some(ProvenanceRecord::Created {
            writer: prev_writer,
            written_sha256,
        }) => {
            if before.is_none() || before.is_some_and(|b| sha256_hex(b) == written_sha256) {
                Some(ProvenanceRecord::Created {
                    writer: prev_writer,
                    written_sha256: after_sha,
                })
            } else {
                Some(ProvenanceRecord::OperatorModified)
            }
        }
        Some(ProvenanceRecord::Modified {
            writer: prev_writer,
            original_value_b64,
            written_sha256,
        }) => {
            if before.is_some_and(|b| sha256_hex(b) == written_sha256) {
                Some(ProvenanceRecord::Modified {
                    writer: prev_writer,
                    original_value_b64,
                    written_sha256: after_sha,
                })
            } else {
                Some(ProvenanceRecord::OperatorModified)
            }
        }
        Some(ProvenanceRecord::OperatorModified) => {
            if before.is_none() {
                Some(ProvenanceRecord::Created {
                    writer: writer.to_owned(),
                    written_sha256: after_sha,
                })
            } else {
                None
            }
        }
    }
}

/// Records rollback provenance for a RustKube control-plane mutation of
/// `storage_key` from `before` (`None` when newly created) to `after`.
///
/// # Errors
/// Storage read/write errors.
pub async fn record_mutation<S: KvStore>(
    store: &S,
    storage_key: &str,
    writer: &str,
    before: Option<&[u8]>,
    after: &[u8],
) -> Result<(), StoreError> {
    let pkey = provenance_key(storage_key);
    let existing = match store.get(&pkey, None).await?.0 {
        Some(entry) => ProvenanceRecord::decode(&entry.value).ok(),
        None => None,
    };
    let Some(next) = next_record(existing, writer, before, after) else {
        return Ok(());
    };
    match store.txn(TxnRequest::put(pkey, next.encode())).await? {
        TxnOutcome::Committed { .. } | TxnOutcome::Conflict { .. } => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_state_transitions() {
        let orig = b"k3s-original-bytes";
        let v1 = b"rk-mutated-v1";
        let v2 = b"rk-mutated-v2";
        let op = b"operator-edited";
        let v3 = b"rk-mutated-after-op";

        // 1. Created by RustKube, then updated again by RustKube -> stays Created.
        let r1 = next_record(None, "bootstrap", None, v1).expect("created");
        assert_eq!(
            ProvenanceRecord::decode(&r1.encode()).unwrap(),
            r1
        );
        let r2 = next_record(Some(r1), "node-config", Some(v1), v2).expect("still created");
        assert!(matches!(
            r2,
            ProvenanceRecord::Created { ref written_sha256, .. } if *written_sha256 == sha256_hex(v2)
        ));

        // Operator edits it, then RustKube touches it -> OperatorModified.
        let r3 = next_record(Some(r2), "node-config", Some(op), v3).expect("operator modified");
        assert_eq!(r3, ProvenanceRecord::OperatorModified);
        assert_eq!(
            ProvenanceRecord::decode(&r3.encode()).unwrap(),
            ProvenanceRecord::OperatorModified
        );
        // Subsequent RustKube write while still present stays OperatorModified (no-op).
        assert_eq!(next_record(Some(r3), "node-config", Some(v3), v2), None);

        // 2. Modified from K3s original, then modified a second time by RustKube -> preserves original.
        let m1 = next_record(None, "bootstrap", Some(orig), v1).expect("modified");
        let m2 = next_record(Some(m1), "rbac-migration", Some(v1), v2).expect("still modified");
        match &m2 {
            ProvenanceRecord::Modified {
                original_value_b64,
                written_sha256,
                ..
            } => {
                assert_eq!(
                    ProvenanceRecord::decode_original_bytes(original_value_b64).unwrap(),
                    orig
                );
                assert_eq!(*written_sha256, sha256_hex(v2));
            }
            other => panic!("expected Modified, got {other:?}"),
        }
        // Operator edits it, then RustKube writes -> OperatorModified (never clobbers).
        let m3 = next_record(Some(m2), "rbac-migration", Some(op), v3).expect("tainted");
        assert_eq!(m3, ProvenanceRecord::OperatorModified);
    }
}
