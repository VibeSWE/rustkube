//! # `rk-crypto-kms` — fail-closed Secrets encryption at rest (Track 04 §2.5)
//!
//! The `rk-crypto-kms` build-graph node: envelope encryption of Secrets (and any other
//! configured resource prefix) between the API server and any [`rk_store_api::KvStore`],
//! with key rotation and a versioned on-disk prefix.
//!
//! | piece | where |
//! | :--- | :--- |
//! | upstream KMS v2 on-disk envelope (`EncryptedObject`, HKDF seed + AES-256-GCM) | [`envelope`] |
//! | HKDF-derived one-time AES-256-GCM / ChaCha20-Poly1305 local keys (ring) | [`AeadAlgorithm`], [`frame`] |
//! | KMS v2 seam (`Status` / `Encrypt` / `Decrypt`), static-KEK [`LocalKms`] | [`KmsProvider`] |
//! | upstream `v2` protobuf codec, gRPC-over-HTTP/2 Unix socket transport | [`kmsv2`], [`UnixSocketTransport`] |
//! | `identity` / local AEAD / KMS envelope providers, ordered fail-closed chain | [`TransformerChain`] |
//! | resource-prefix routing, cold self-test | [`EncryptionConfig`] |
//! | transparent wrapper (get / list / txn / batch / live-config watch) | [`EncryptedKvStore`] |
//! | online CAS rotation behind an in-flight writer fence | [`EncryptedKvStore::rotate_prefix`] |
//!
//! ## On-disk format
//!
//! * `k8s:enc:kms:v2:<provider>:` + upstream protobuf `EncryptedObject` — byte-for-byte
//!   the kube-apiserver KMS v2 format (seed mode, AAD = storage key), so unmodified
//!   upstream KMS v2 plugins work and a mixed Kubernetes / RustKube control plane reads
//!   each other's Secrets. Legacy `AES_GCM_KEY` objects are read (and reported stale).
//! * `k8s:enc:rk-aead:v1:<key>:` + RustKube frame — local static key, RustKube-only,
//!   AAD = storage key + every header byte.
//!
//! `rk-raft-store` stores values as opaque bytes, so the raft log and checkpoints carry
//! exactly these ciphertext bytes.
//!
//! ## Invariants
//!
//! * **Fail closed.** Unknown `k8s:enc:` prefix, unknown frame version / DEK source
//!   type, unknown `key_id`, truncated or corrupt envelope, failed authentication,
//!   unhealthy or unreachable KMS: always a typed [`KmsError`], never ciphertext
//!   returned as plaintext and never a fallback to identity. Plaintext under an
//!   encrypted prefix is accepted only when `identity` is explicitly in the chain, and
//!   plaintext beginning with the reserved `k8s:enc:` is never stored.
//! * **Bound ciphertexts.** Every AEAD binds the storage key: a ciphertext copied to
//!   another key fails authentication.
//! * **No nonce-reuse ceiling.** Every write derives a one-time key via HKDF from a
//!   random 256-bit salt / info; KMS DEK seeds are additionally re-wrapped after
//!   [`KmsEnvelopeOptions::dek_max_writes`] writes or a `key_id` change.
//! * **KMS I/O never under a lock.** `Status`/`Encrypt`/`Decrypt` run with the
//!   transformer state unlocked (single-flight for status and wraps); the gRPC
//!   transport enforces one absolute deadline over connect, writes and reads.
//! * **Key hygiene.** [`SecretKey`], unwrapped seeds, KMS request/response buffers and
//!   rotation / self-test plaintext temporaries are zeroized on drop and never
//!   reallocated with secrets inside; `Debug` never prints key bytes or plaintext
//!   ([`Decrypted`] prints only a length); errors never carry key bytes, plaintext or
//!   text received from a KMS plugin. Boundaries: decrypted values handed to callers
//!   are ordinary [`bytes::Bytes`] (like upstream's watch cache), and AES/ChaCha key
//!   schedules derived inside `ring` (`LessSafeKey`) are ring-owned memory that ring
//!   does not zeroize on drop; HKDF output goes straight from ring's `Okm` into that
//!   schedule and is never materialized in this crate.
//! * **Online rotation is lossless.** Rotation drains writers that encrypted under an
//!   older configuration / key, pins its scan to a revision after that, rewrites with
//!   a `mod_rev` CAS and re-reads on conflict, so neither a concurrent update nor a
//!   delayed old-key write is ever left behind.

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing)]
#![warn(missing_docs)]

mod aead;
mod config;
pub mod envelope;
mod error;
mod flight;
pub mod frame;
#[cfg(test)]
mod golden_fixture;
#[cfg(unix)]
mod grpc;
#[cfg(unix)]
mod hpack;
#[cfg(unix)]
mod hpack_tables;
mod kms;
pub mod kmsv2;
mod rotation;
mod secret;
mod store;
mod transformer;

pub use crate::aead::{AeadAlgorithm, NONCE_LEN, SALT_LEN, TAG_LEN};
pub use crate::config::{DEFAULT_SECRETS_PREFIX, EncryptionConfig, ResourceRule};
pub use crate::envelope::{Annotations, DekSourceType};
pub use crate::error::{KmsError, KmsErrorKind, MAX_ERROR_DETAIL_LEN};
#[cfg(unix)]
pub use crate::grpc::{
    DEFAULT_MAX_KMS_MESSAGE, KmsV2UnixSocketProvider, MAX_KMS_MESSAGE_LIMIT, UnixSocketTransport,
};
pub use crate::kms::{
    KMS_API_VERSION, KMS_HEALTHZ_OK, KmsEncryptResponse, KmsProvider, KmsStatus, LocalKms,
};
pub use crate::kmsv2::{DEFAULT_KMS_TIMEOUT, KmsMethod, KmsTransport, KmsV2Client};
pub use crate::rotation::{
    MAX_ROTATION_EPOCH_ATTEMPTS, MAX_ROTATION_RETRIES_PER_KEY, RotationOptions, RotationReport,
    rotate_prefix,
};
pub use crate::secret::{KEY_LEN, SecretKey};
pub use crate::store::{EncStoreError, EncryptedKvStore, EncryptedWatch};
pub use crate::transformer::{
    DEFAULT_KMS_WAIT_TIMEOUT, Decrypted, KmsEnvelopeOptions, KmsEnvelopeTransformer,
    KmsTransformerStats, LocalAeadTransformer, MAX_STATUS_REFRESH_ATTEMPTS, Transformer,
    TransformerChain,
};

const _: () = assert!(core::mem::size_of::<KmsError>() <= 24);
const _: () = assert!(core::mem::size_of::<RotationReport>() <= 64);
