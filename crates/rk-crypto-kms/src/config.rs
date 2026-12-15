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

    /// Checks or decrypts `stored` for `storage_key` without mutating it.
    ///
    /// Returns `Ok(None)` when `stored` is already valid plaintext (either no rule
    /// matches and it has no reserved prefix, or a matching chain accepted it via
    /// `identity`), and `Ok(Some(plain))` when ciphertext was decrypted.
    pub(crate) fn decrypt_if_needed(
        &self,
        storage_key: &[u8],
        stored: &[u8],
    ) -> Result<Option<Bytes>, KmsError> {
        match self.chain_for(storage_key) {
            Some(chain) => chain.decrypt_if_encrypted(storage_key, stored),
            None => {
                passthrough_check(stored)?;
                Ok(None)
            }
        }
    }

    /// Replaces `entry.value` with its plaintext when the key is encrypted.
    pub fn decrypt_in_place(&self, entry: &mut KvEntry) -> Result<(), KmsError> {
        if let Some(plain) = self.decrypt_if_needed(&entry.key, &entry.value)? {
            entry.value = plain;
        }
        Ok(())
    }

    /// Decrypts every entry returned by a `list_page` over `prefix`.
    ///
    /// Short-circuits per-entry `chain_for` prefix matching when `prefix` cannot overlap
    /// any encryption rule (retaining the fail-closed `k8s:enc:` check on every value),
    /// and resolves the rule once when `prefix` is uniformly covered by a single rule
    /// with no more-specific nested sub-rules.
    pub(crate) fn decrypt_page_in_place(
        &self,
        prefix: &[u8],
        entries: &mut [KvEntry],
    ) -> Result<(), KmsError> {
        if entries.is_empty() {
            return Ok(());
        }
        // Rules are sorted longest-prefix first. Check if any rule is strictly deeper
        // under `prefix` (so keys within `prefix` may route to different rules).
        let has_nested_rule = self
            .rules
            .iter()
            .any(|r| r.prefix.len() > prefix.len() && r.prefix.starts_with(prefix));
        if !has_nested_rule {
            match self.chain_for(prefix) {
                None => {
                    for e in entries {
                        debug_assert!(e.key.starts_with(prefix));
                        passthrough_check(&e.value)?;
                    }
                    return Ok(());
                }
                Some(chain) => {
                    for e in entries {
                        debug_assert!(e.key.starts_with(prefix));
                        if let Some(plain) = chain.decrypt_if_encrypted(&e.key, &e.value)? {
                            e.value = plain;
                        }
                    }
                    return Ok(());
                }
            }
        }
        for e in entries {
            self.decrypt_in_place(e)?;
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

#[cfg(test)]
mod tests {
    use super::*;

    /// A lone `/` would put every storage key under one rule: it is rejected
    /// like any prefix that does not start and end with `/`.
    #[test]
    fn resource_prefix_needs_a_slash_at_both_ends_and_a_body() {
        for bad in [&b""[..], b"/", b"a/", b"/a"] {
            assert_eq!(
                check_resource_prefix(bad).map_err(|e| e.kind()),
                Err(KmsErrorKind::InvalidConfig),
                "{bad:?}"
            );
        }
        for ok in [&b"//"[..], b"/registry/secrets/"] {
            assert!(check_resource_prefix(ok).is_ok(), "{ok:?}");
        }
    }
}
