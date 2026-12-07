//! Resource-prefix routing ([`EncryptionConfig`]): which storage keys are encrypted
//! and by which [`TransformerChain`].

use bytes::Bytes;
use rk_store_api::KvEntry;

use crate::error::{KmsError, KmsErrorKind, err};
use crate::frame::ENC_PREFIX_ROOT;
use crate::transformer::{Decrypted, StatusWitness, TransformerChain, check_not_reserved};

/// Reads of keys no rule covers pass through, except that an envelope-looking value is
/// never handed out as plaintext (for example after an encryption rule was dropped
/// before its data was rotated to identity, or a watch that outlived a config change).
fn passthrough_check(stored: &[u8]) -> Result<(), KmsError> {
    if stored.starts_with(ENC_PREFIX_ROOT) {
        return Err(err(
            KmsErrorKind::UnknownPrefix,
            "encrypted value under a key no encryption rule covers",
        ));
    }
    Ok(())
}

/// Storage prefix of core/v1 Secrets, the default encrypted resource.
pub const DEFAULT_SECRETS_PREFIX: &str = "/registry/secrets/";

const SELF_TEST_PLAINTEXT: &[u8] = b"rk-crypto-kms self-test probe";

/// One encrypted resource prefix and its provider chain.
#[derive(Debug)]
pub struct ResourceRule {
    prefix: Bytes,
    chain: TransformerChain,
}

impl ResourceRule {
    /// A rule for every storage key starting with `prefix` (must start and end with
    /// `/`, e.g. `/registry/secrets/` or `/registry/configmaps/`).
    pub fn new(prefix: impl Into<Bytes>, chain: TransformerChain) -> Result<Self, KmsError> {
        let prefix = prefix.into();
        check_resource_prefix(&prefix)?;
        Ok(Self { prefix, chain })
    }

    /// The storage-key prefix.
    #[must_use]
    pub fn prefix(&self) -> &[u8] {
        &self.prefix
    }

    /// The provider chain.
    #[must_use]
    pub fn chain(&self) -> &TransformerChain {
        &self.chain
    }
}

/// The complete encryption-at-rest configuration (upstream `EncryptionConfiguration`).
///
/// Keys matching no rule pass through untouched, except that the reserved `k8s:enc:`
/// prefix is never written as plaintext nor read back as plaintext. Nested prefixes
/// resolve to the longest match.
///
/// **TTL guard.** Store TTLs are rejected on every encrypted key *and* on every key
/// under a TTL-guarded prefix ([`EncryptionConfig::ttl_guard_prefixes`]; default
/// `/registry/secrets/`, guarded even while it is not encrypted). Rotation rewrites
/// values through `KvEntry`, which carries no TTL, so a TTL'd row written while its
/// resource was unconfigured would silently lose its expiry once the resource is
/// migrated to encryption and rotated. Guard every resource you may encrypt later
/// with [`EncryptionConfig::with_ttl_guard_prefix`].
#[derive(Debug)]
pub struct EncryptionConfig {
    rules: Box<[ResourceRule]>,
    ttl_guard: Box<[Bytes]>,
}

impl Default for EncryptionConfig {
    /// No encryption rule; `/registry/secrets/` stays TTL-guarded.
    fn default() -> Self {
        Self {
            rules: Box::new([]),
            ttl_guard: default_ttl_guard(),
        }
    }
}

fn default_ttl_guard() -> Box<[Bytes]> {
    Box::new([Bytes::from_static(DEFAULT_SECRETS_PREFIX.as_bytes())])
}

fn check_resource_prefix(prefix: &[u8]) -> Result<(), KmsError> {
    if prefix.len() < 2 || !prefix.starts_with(b"/") || !prefix.ends_with(b"/") {
        return Err(err(
            KmsErrorKind::InvalidConfig,
            "resource prefix must start and end with '/'",
        ));
    }
    Ok(())
}

impl EncryptionConfig {
    /// A configuration from `rules` (prefixes must be unique).
    pub fn new(mut rules: Vec<ResourceRule>) -> Result<Self, KmsError> {
        rules.sort_by(|a, b| {
            b.prefix
                .len()
                .cmp(&a.prefix.len())
                .then(a.prefix.cmp(&b.prefix))
        });
        if rules
            .windows(2)
            .any(|w| matches!(w, [a, b] if a.prefix == b.prefix))
        {
            return Err(err(
                KmsErrorKind::InvalidConfig,
                "duplicate resource prefix",
            ));
        }
        Ok(Self {
            rules: rules.into_boxed_slice(),
            ttl_guard: default_ttl_guard(),
        })
    }

    /// Also rejects store TTLs under `prefix` (must start and end with `/`), whether or
    /// not it is encrypted, so the resource can later be migrated to encryption and
    /// rotated without silently stripping expiries.
    ///
    /// **Guard from day one.** [`rk_store_api::KvEntry`] carries no TTL metadata, so
    /// rotation cannot see (let alone preserve) the TTL of a row written *before* the
    /// guard was installed. A prefix must therefore be guarded from the store's initial
    /// creation — or every TTL-bearing row under it must have expired / been drained —
    /// before it is encrypted and rotated.
    /// [`EncryptedKvStore::rotate_prefix`](crate::EncryptedKvStore::rotate_prefix)
    /// refuses to rewrite any encrypted resource no guard covers.
    pub fn with_ttl_guard_prefix(mut self, prefix: impl Into<Bytes>) -> Result<Self, KmsError> {
        let prefix = prefix.into();
        check_resource_prefix(&prefix)?;
        if !self.ttl_guard.contains(&prefix) {
            let mut v = self.ttl_guard.into_vec();
            v.push(prefix);
            self.ttl_guard = v.into_boxed_slice();
        }
        Ok(self)
    }

    /// Prefixes under which store TTLs are rejected even when no rule encrypts them.
    #[must_use]
    pub fn ttl_guard_prefixes(&self) -> &[Bytes] {
        &self.ttl_guard
    }

    /// `true` when a TTL-bearing write to `storage_key` must be rejected: the key is
    /// encrypted or TTL-guarded.
    #[must_use]
    pub fn ttl_forbidden(&self, storage_key: &[u8]) -> bool {
        self.chain_for(storage_key).is_some()
            || self.ttl_guard.iter().any(|p| storage_key.starts_with(p))
    }

    /// Encrypts only `/registry/secrets/` with `chain`.
    #[must_use]
    pub fn secrets(chain: TransformerChain) -> Self {
        Self {
            rules: Box::new([ResourceRule {
                prefix: Bytes::from_static(DEFAULT_SECRETS_PREFIX.as_bytes()),
                chain,
            }]),
            ttl_guard: default_ttl_guard(),
        }
    }

    /// Rules, longest prefix first.
    #[must_use]
    pub fn rules(&self) -> &[ResourceRule] {
        &self.rules
    }

    /// The chain responsible for `storage_key`, if any (`None` = passthrough).
    #[inline]
    #[must_use]
    pub fn chain_for(&self, storage_key: &[u8]) -> Option<&TransformerChain> {
        self.rules
            .iter()
            .find(|r| storage_key.starts_with(&r.prefix))
            .map(|r| &r.chain)
    }

    /// Encrypts `value` for `storage_key` (passthrough when no rule matches).
    pub fn encrypt_value(&self, storage_key: &[u8], value: &Bytes) -> Result<Bytes, KmsError> {
        match self.chain_for(storage_key) {
            Some(chain) => chain.encrypt(storage_key, value),
            None => {
                check_not_reserved(value)?;
                Ok(value.clone())
            }
        }
    }

    /// Decrypts a stored value for `storage_key` (passthrough when no rule matches).
    pub fn decrypt_value(&self, storage_key: &[u8], stored: &Bytes) -> Result<Decrypted, KmsError> {
        match self.chain_for(storage_key) {
            Some(chain) => chain.decrypt(storage_key, stored),
            None => {
                passthrough_check(stored)?;
                Ok(Decrypted {
                    value: stored.clone(),
                    stale: false,
                })
            }
        }
    }

    /// Same as [`EncryptionConfig::decrypt_value`], bypassing the KMS DEK cache
    /// (`cold`) so the KMS provider's `Decrypt` is always invoked.
    pub fn decrypt_value_cold(
        &self,
        storage_key: &[u8],
        stored: &Bytes,
    ) -> Result<Decrypted, KmsError> {
        match self.chain_for(storage_key) {
            Some(chain) => chain.decrypt_cold(storage_key, stored),
            None => {
                passthrough_check(stored)?;
                Ok(Decrypted {
                    value: stored.clone(),
                    stale: false,
                })
            }
        }
    }

    /// Derives and cold-verifies a zero-user-data canary envelope under the KMS key id
    /// of `sample_stored` (bound to `canary_storage_key`).
    pub fn derive_canary_from_stored(
        &self,
        sample_storage_key: &[u8],
        sample_stored: &[u8],
        canary_storage_key: &[u8],
        canary_plaintext: &[u8],
    ) -> Result<(String, Bytes), KmsError> {
        let Some(chain) = self.chain_for(sample_storage_key) else {
            return Err(err(
                KmsErrorKind::InvalidConfig,
                "no encryption rule covers sample storage key",
            ));
        };
        chain.derive_canary_from_stored(
            sample_storage_key,
            sample_stored,
            canary_storage_key,
            canary_plaintext,
        )
    }

    /// Encrypts and cold-verifies a fresh canary envelope with the write KMS provider
    /// for `canary_storage_key`.
    pub fn encrypt_and_verify_canary_cold(
        &self,
        canary_storage_key: &[u8],
        canary_plaintext: &[u8],
    ) -> Result<(String, Bytes), KmsError> {
        let Some(chain) = self.chain_for(canary_storage_key) else {
            return Err(err(
                KmsErrorKind::InvalidConfig,
                "no encryption rule covers canary storage key",
            ));
        };
        chain.encrypt_and_verify_canary_cold(canary_storage_key, canary_plaintext)
    }

    /// Freshly polls `Status` on the write KMS provider covering `storage_key` and
    /// returns its live `key_id`.
    pub fn active_kms_key_id(&self, storage_key: &[u8]) -> Result<Option<String>, KmsError> {
        match self.chain_for(storage_key) {
            Some(chain) => chain.active_kms_key_id(),
            None => Ok(None),
        }
    }

    /// Extracts the KMS v2 `key_id` from `stored` when `storage_key` is covered by an
    /// encryption rule.
    pub fn stored_kms_key_id(
        &self,
        storage_key: &[u8],
        stored: &[u8],
    ) -> Result<Option<String>, KmsError> {
        if self.chain_for(storage_key).is_none() {
            return Ok(None);
        }
        crate::envelope::extract_kms_v2_key_id(stored)
    }

    /// Replaces `entry.value` with its plaintext when the key is encrypted.
    pub fn decrypt_in_place(&self, entry: &mut KvEntry) -> Result<(), KmsError> {
        match self.chain_for(&entry.key) {
            Some(chain) => entry.value = chain.decrypt(&entry.key, &entry.value)?.value,
            None => passthrough_check(&entry.value)?,
        }
        Ok(())
    }

    /// Polls `Status` on every KMS provider of every rule.
    pub fn refresh_status(&self) -> Result<(), KmsError> {
        self.refresh_status_keys().map(drop)
    }

    /// [`EncryptionConfig::refresh_status`] returning every KMS provider's healthy
    /// publication witness (rule order, then provider order).
    pub(crate) fn refresh_status_keys(&self) -> Result<Vec<StatusWitness>, KmsError> {
        let mut keys = Vec::new();
        for r in &self.rules {
            r.chain.refresh_status_keys(&mut keys)?;
        }
        Ok(keys)
    }

    /// `true` while every KMS provider still stands by exactly the publication of
    /// [`EncryptionConfig::refresh_status_keys`]: still healthy, the same key epoch —
    /// no revocation (`Encrypt` key-id mismatch, failed poll, cache reset) and no key
    /// switch, not even `A -> B -> A` — and the same key id.
    pub(crate) fn status_keys_current(&self, keys: &[StatusWitness]) -> bool {
        let mut it = keys.iter();
        self.rules
            .iter()
            .all(|r| r.chain.status_keys_current(&mut it))
            && it.next().is_none()
    }

    /// The first rule prefix a rotation of `prefix` would rewrite rows under that no
    /// TTL guard covers (`None` = every rewritten row is TTL-guarded). Rotation rewrites
    /// rows through `KvEntry`, which omits TTLs, so such a rule could hold TTL-bearing
    /// rows written before it was encrypted.
    pub(crate) fn unguarded_rotation_rule(&self, prefix: &[u8]) -> Option<&[u8]> {
        self.rules.iter().find_map(|r| {
            // The rows rotation rewrites lie under the longer of the two prefixes.
            let rewritten: &[u8] = if r.prefix.starts_with(prefix) {
                &r.prefix
            } else if prefix.starts_with(&r.prefix) {
                prefix
            } else {
                return None;
            };
            let guarded = self.ttl_guard.iter().any(|g| rewritten.starts_with(g));
            (!guarded).then_some(&*r.prefix)
        })
    }

    /// Drops every cached DEK seed (as a restart would).
    pub fn clear_dek_caches(&self) {
        for r in &self.rules {
            r.chain.clear_dek_caches();
        }
    }

    /// Startup / reload gate: health-checks every KMS provider, then round-trips a probe
    /// through every rule's write provider. When that provider is a KMS envelope, the
    /// probe is additionally decrypted **cold** (DEK cache bypassed), so the plugin's
    /// `Decrypt` really unwraps the exact seed, key id and annotations its `Encrypt`
    /// returned: a plugin with working `Status`/`Encrypt` but broken or unauthorized
    /// `Decrypt` fails here instead of after the next restart. A failing configuration
    /// must not be used.
    pub fn self_test(&self) -> Result<(), KmsError> {
        self.refresh_status()?;
        let probe = Bytes::from_static(SELF_TEST_PLAINTEXT);
        for r in &self.rules {
            let mut key = r.prefix.to_vec();
            key.extend_from_slice(b"rk-crypto-kms-self-test");
            let stored = r.chain.encrypt(&key, &probe)?;
            let back = r.chain.decrypt(&key, &stored)?;
            if back.value != probe || back.stale {
                return Err(err(
                    KmsErrorKind::InvalidConfig,
                    "self-test round trip mismatch",
                ));
            }
            if let Some(kms) = r.chain.write_transformer().as_kms() {
                kms.self_test_cold(&key, SELF_TEST_PLAINTEXT)?;
            }
        }
        Ok(())
    }
}
