//! The KMS v2 provider seam ([`KmsProvider`]) and the in-process static-KEK
//! [`LocalKms`] keyring.
//!
//! Semantics follow upstream `k8s.io/kms/apis/v2` (`Status`, `Encrypt`, `Decrypt`):
//! the provider wraps a locally generated DEK seed under its current KEK, returning
//! the opaque ciphertext, the `key_id` of the KEK and optional annotations; `Decrypt`
//! gets all three back. The plugin, not RustKube, owns old KEKs: removing a `key_id`
//! from the plugin makes every envelope still wrapped under it fail closed.

use std::collections::BTreeMap;
use std::sync::{PoisonError, RwLock};

use zeroize::Zeroizing;

use crate::aead::{self, AeadAlgorithm, NONCE_LEN, SALT_LEN};
use crate::envelope::{Annotations, check_key_id};
use crate::error::{KmsError, KmsErrorKind, err};
use crate::secret::{SecretKey, fill_random};

/// Upstream `StatusResponse.version` every v2 plugin must report.
pub const KMS_API_VERSION: &str = "v2";
/// Upstream `StatusResponse.healthz` of a healthy plugin.
pub const KMS_HEALTHZ_OK: &str = "ok";

/// KMS v2 `StatusResponse`.
#[derive(Clone, Debug, Eq, PartialEq, Default)]
pub struct KmsStatus {
    /// API version (`"v2"`).
    pub version: String,
    /// `"ok"` when healthy, otherwise a reason.
    pub healthz: String,
    /// The KEK id new `Encrypt` calls use.
    pub key_id: String,
}

impl KmsStatus {
    /// A healthy v2 status for `key_id`.
    #[must_use]
    pub fn ok(key_id: impl Into<String>) -> Self {
        Self {
            version: KMS_API_VERSION.to_owned(),
            healthz: KMS_HEALTHZ_OK.to_owned(),
            key_id: key_id.into(),
        }
    }

    /// Fails closed unless `version == "v2"`, `healthz == "ok"` and the key id is
    /// non-empty and at most 1 KiB (upstream validation).
    pub fn check(&self) -> Result<(), KmsError> {
        if self.version != KMS_API_VERSION {
            return Err(err(
                KmsErrorKind::ProviderUnhealthy,
                "kms plugin does not speak v2",
            ));
        }
        if self.healthz != KMS_HEALTHZ_OK {
            return Err(err(
                KmsErrorKind::ProviderUnhealthy,
                "kms plugin healthz is not ok",
            ));
        }
        check_key_id(&self.key_id)
    }
}

/// KMS v2 `EncryptResponse`.
#[derive(Clone, Debug, Eq, PartialEq, Default)]
pub struct KmsEncryptResponse {
    /// Opaque wrapped DEK seed.
    pub ciphertext: Vec<u8>,
    /// KEK id that wrapped it.
    pub key_id: String,
    /// Plugin annotations returned verbatim on `Decrypt`.
    pub annotations: Annotations,
}

/// A KMS v2 plugin (gRPC socket, cloud KMS, HSM or [`LocalKms`]).
///
/// Calls are blocking and must enforce their own deadline; the envelope transformer
/// only calls them on DEK-seed rotation, status refresh, cold-cache decrypts and the
/// startup self-test, never per write, and never while holding its state lock (a slow
/// plugin cannot stall warm reads or writes).
pub trait KmsProvider: Send + Sync {
    /// `Status`: health, API version and the current KEK `key_id`.
    fn status(&self) -> Result<KmsStatus, KmsError>;

    /// `Encrypt`: wrap `plaintext` (a 32-byte DEK seed) under the current KEK.
    fn encrypt(&self, uid: &str, plaintext: &[u8]) -> Result<KmsEncryptResponse, KmsError>;

    /// `Decrypt`: unwrap `ciphertext` with the KEK named by `key_id`; an unknown
    /// `key_id` must fail with [`KmsErrorKind::UnknownKeyId`].
    fn decrypt(
        &self,
        uid: &str,
        ciphertext: &[u8],
        key_id: &str,
        annotations: &Annotations,
    ) -> Result<Zeroizing<Vec<u8>>, KmsError>;
}

const LOCAL_KMS_AAD_DOMAIN: &[u8] = b"rk-crypto-kms/local-kms/v1\0";

/// In-process static-KEK KMS v2 provider for single-node clusters and tests.
///
/// Holds a keyring of 256-bit KEKs by `key_id` with one primary. Wrapped seeds are
/// `salt || nonce || AEAD(KEK-derived, seed)` with the `key_id` bound as AAD.
/// [`LocalKms::set_available`] simulates an outage (every call then fails with
/// [`KmsErrorKind::ProviderUnavailable`]).
pub struct LocalKms {
    alg: AeadAlgorithm,
    state: RwLock<LocalKmsState>,
}

struct LocalKmsState {
    primary: String,
    keys: BTreeMap<String, SecretKey>,
    available: bool,
}

impl core::fmt::Debug for LocalKms {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let st = self.state.read().unwrap_or_else(PoisonError::into_inner);
        f.debug_struct("LocalKms")
            .field("alg", &self.alg)
            .field("primary", &st.primary)
            .field("key_ids", &st.keys.keys().collect::<Vec<_>>())
            .field("available", &st.available)
            .finish()
    }
}

impl LocalKms {
    /// A keyring whose only (primary) KEK is `kek` under `key_id`.
    pub fn new(
        key_id: impl Into<String>,
        kek: SecretKey,
        alg: AeadAlgorithm,
    ) -> Result<Self, KmsError> {
        let key_id = key_id.into();
        check_key_id(&key_id)?;
        let mut keys = BTreeMap::new();
        keys.insert(key_id.clone(), kek);
        Ok(Self {
            alg,
            state: RwLock::new(LocalKmsState {
                primary: key_id,
                keys,
                available: true,
            }),
        })
    }

    /// Adds a KEK without making it primary.
    ///
    /// An existing `key_id` is never replaced (even with identical material): seeds
    /// wrapped under the live KEK would otherwise become silently undecryptable. Retire
    /// a key with [`LocalKms::remove_key`] and add new material under a new id.
    pub fn add_key(&self, key_id: impl Into<String>, kek: SecretKey) -> Result<(), KmsError> {
        let key_id = key_id.into();
        check_key_id(&key_id)?;
        let mut st = self.write();
        if st.keys.contains_key(&key_id) {
            return Err(err(
                KmsErrorKind::InvalidConfig,
                "kms key_id already exists; refusing to replace a live KEK",
            ));
        }
        st.keys.insert(key_id, kek);
        Ok(())
    }

    /// Makes an existing KEK primary (KMS-side key rotation: `Status` reports it next).
    pub fn set_primary(&self, key_id: &str) -> Result<(), KmsError> {
        let mut st = self.write();
        if !st.keys.contains_key(key_id) {
            return Err(err(KmsErrorKind::UnknownKeyId, key_id.to_owned()));
        }
        key_id.clone_into(&mut st.primary);
        Ok(())
    }

    /// Destroys a non-primary KEK; envelopes still wrapped under it then fail closed.
    pub fn remove_key(&self, key_id: &str) -> Result<(), KmsError> {
        let mut st = self.write();
        if st.primary == key_id {
            return Err(err(
                KmsErrorKind::InvalidConfig,
                "cannot remove the primary kms key",
            ));
        }
        st.keys
            .remove(key_id)
            .map(drop)
            .ok_or_else(|| err(KmsErrorKind::UnknownKeyId, key_id.to_owned()))
    }

    /// Key ids currently in the keyring.
    #[must_use]
    pub fn key_ids(&self) -> Vec<String> {
        self.read().keys.keys().cloned().collect()
    }

    /// Simulates (or ends) a provider outage.
    pub fn set_available(&self, available: bool) {
        self.write().available = available;
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, LocalKmsState> {
        self.state.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn write(&self) -> std::sync::RwLockWriteGuard<'_, LocalKmsState> {
        self.state.write().unwrap_or_else(PoisonError::into_inner)
    }

    fn aad(key_id: &str) -> Vec<u8> {
        let mut aad = Vec::with_capacity(LOCAL_KMS_AAD_DOMAIN.len() + key_id.len());
        aad.extend_from_slice(LOCAL_KMS_AAD_DOMAIN);
        aad.extend_from_slice(key_id.as_bytes());
        aad
    }
}

fn unavailable() -> KmsError {
    err(
        KmsErrorKind::ProviderUnavailable,
        "local kms is unavailable",
    )
}

impl KmsProvider for LocalKms {
    fn status(&self) -> Result<KmsStatus, KmsError> {
        let st = self.read();
        if !st.available {
            return Err(unavailable());
        }
        Ok(KmsStatus::ok(st.primary.clone()))
    }

    fn encrypt(&self, _uid: &str, plaintext: &[u8]) -> Result<KmsEncryptResponse, KmsError> {
        // Snapshot the primary KEK (zeroized on drop) so sealing runs outside the lock.
        let (key_id, kek) = {
            let st = self.read();
            if !st.available {
                return Err(unavailable());
            }
            let kek = st
                .keys
                .get(&st.primary)
                .ok_or_else(|| err(KmsErrorKind::UnknownKeyId, st.primary.clone()))?
                .clone();
            (st.primary.clone(), kek)
        };
        let mut salt = [0u8; SALT_LEN];
        let mut nonce = [0u8; NONCE_LEN];
        fill_random(&mut salt)?;
        fill_random(&mut nonce)?;
        let mut out = Vec::with_capacity(SALT_LEN + NONCE_LEN + plaintext.len() + 16);
        out.extend_from_slice(&salt);
        out.extend_from_slice(&nonce);
        aead::seal_append(
            self.alg,
            &kek,
            &salt,
            nonce,
            &Self::aad(&key_id),
            plaintext,
            &mut out,
        )?;
        Ok(KmsEncryptResponse {
            ciphertext: out,
            key_id,
            annotations: Annotations::new(),
        })
    }

    fn decrypt(
        &self,
        _uid: &str,
        ciphertext: &[u8],
        key_id: &str,
        _annotations: &Annotations,
    ) -> Result<Zeroizing<Vec<u8>>, KmsError> {
        let kek = {
            let st = self.read();
            if !st.available {
                return Err(unavailable());
            }
            st.keys
                .get(key_id)
                .ok_or_else(|| err(KmsErrorKind::UnknownKeyId, key_id.to_owned()))?
                .clone()
        };
        let (salt, rest) = ciphertext
            .split_first_chunk::<SALT_LEN>()
            .ok_or_else(|| err(KmsErrorKind::CorruptEnvelope, "wrapped DEK truncated"))?;
        let (nonce, sealed) = rest
            .split_first_chunk::<NONCE_LEN>()
            .ok_or_else(|| err(KmsErrorKind::CorruptEnvelope, "wrapped DEK truncated"))?;
        aead::open(self.alg, &kek, salt, *nonce, &Self::aad(key_id), sealed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_kms_wraps_rotates_and_fails_closed() {
        let kms = LocalKms::new(
            "key-v1",
            SecretKey::generate().unwrap(),
            AeadAlgorithm::Aes256Gcm,
        )
        .unwrap();
        assert_eq!(kms.status().unwrap(), KmsStatus::ok("key-v1"));
        let w1 = kms.encrypt("uid", &[5; 32]).unwrap();
        assert_eq!(w1.key_id, "key-v1");
        let none = Annotations::new();
        assert_eq!(
            kms.decrypt("uid", &w1.ciphertext, "key-v1", &none)
                .unwrap()
                .as_slice(),
            &[5; 32]
        );
        kms.add_key("key-v2", SecretKey::generate().unwrap())
            .unwrap();
        // Re-adding a live key id is refused, with other or identical material.
        for dup in ["key-v1", "key-v2"] {
            assert_eq!(
                kms.add_key(dup, SecretKey::generate().unwrap())
                    .unwrap_err()
                    .kind(),
                KmsErrorKind::InvalidConfig
            );
        }
        assert_eq!(
            kms.decrypt("uid", &w1.ciphertext, "key-v1", &none)
                .unwrap()
                .as_slice(),
            &[5; 32]
        );
        kms.set_primary("key-v2").unwrap();
        assert_eq!(kms.status().unwrap().key_id, "key-v2");
        // Wrong key id: unknown, or bound-AAD mismatch.
        assert_eq!(
            kms.decrypt("uid", &w1.ciphertext, "key-v2", &none)
                .unwrap_err()
                .kind(),
            KmsErrorKind::AuthenticationFailed
        );
        kms.remove_key("key-v1").unwrap();
        assert_eq!(
            kms.decrypt("uid", &w1.ciphertext, "key-v1", &none)
                .unwrap_err()
                .kind(),
            KmsErrorKind::UnknownKeyId
        );
        assert!(kms.remove_key("key-v2").is_err());
        kms.set_available(false);
        assert_eq!(
            kms.status().unwrap_err().kind(),
            KmsErrorKind::ProviderUnavailable
        );
        assert!(!format!("{kms:?}").contains("SecretKey"));
        let bad = KmsStatus {
            healthz: "degraded".into(),
            ..KmsStatus::ok("k")
        };
        assert_eq!(
            bad.check().unwrap_err().kind(),
            KmsErrorKind::ProviderUnhealthy
        );
    }
}
