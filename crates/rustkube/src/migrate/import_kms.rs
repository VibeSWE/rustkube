//! RC16FA-05: Secrets encryption at rest for `migrate import-snapshot`.
//!
//! The importer used to write every Secret as a plaintext storage protobuf,
//! whatever the target's KMS configuration: a standalone server started with
//! `--kms-*` then failed every read of an imported Secret (its store is a
//! KMS-only chain), an HA voter refused the plaintext at admission, and the
//! initial checkpoint already held the plaintext either way.
//!
//! * **Seal before the checkpoint is encoded.** With the target's own KMS
//!   flags (`--kms-key-file` / `--kms-config` / `--kms-socket`, plus
//!   `--kms-provider-name` / `--kms-key-id`, parsed exactly like the
//!   server's), every `/registry/secrets/` value is encrypted with
//!   `rustkube_server_single::store::build_encryption_config` (the same
//!   self-tested chain the server builds, AAD = storage key), then decrypted
//!   back and compared byte for byte (and required non-stale) before it
//!   replaces the plaintext. No plaintext Secret reaches the checkpoint.
//! * **Bind the marker.** The durable cluster encryption marker
//!   (`KEY_SECRETS_ENCRYPTION_MARKER`) is written into the checkpoint: the
//!   KMS canary sealed under the same key, or the plaintext marker when no
//!   KMS is given. Every HA voter verifies it at admission, `restore
//!   --ha-seed` verifies it, and a standalone server verifies it at startup
//!   (`verify_single_encryption_marker`): a server whose KMS configuration
//!   differs from the import's refuses to start instead of serving
//!   undecryptable or mixed-format Secrets.
//! * Source `k8s:enc:` envelopes are mandatory rejects in the planner (never
//!   dropped by `--skip-rejects`): this importer does not hold the source's
//!   keys.

use std::path::PathBuf;

use bytes::Bytes;
use rk_store_api::{KvEntry, Revision};
use rustkube_server_single::store::{
    DEFAULT_LOCAL_KMS_KEY_ID, DEFAULT_LOCAL_KMS_PROVIDER, ENCRYPTION_MARKER_PLAINTEXT,
    EncryptionConfig, KEY_SECRETS_ENCRYPTION_MARKER, KmsConfig, build_encryption_config,
    encryption_marker_value, parse_kms_config_file,
};

use super::plan::Plan;
use super::{Error, ErrorKind};
use crate::snapshot::Parsed;

/// `/registry/secrets/`: the prefix the server's KMS rule covers.
pub const SECRETS_PREFIX: &[u8] = b"/registry/secrets/";
/// Every at-rest envelope (`rk_crypto_kms::frame::ENC_PREFIX_ROOT`).
pub const ENC_PREFIX: &[u8] = b"k8s:enc:";

/// Raw `--kms-*` CLI flag values.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct KmsFlags<'a> {
    pub(crate) key_file: Option<&'a str>,
    pub(crate) config: Option<&'a str>,
    pub(crate) socket: Option<&'a str>,
    pub(crate) provider_name: Option<&'a str>,
    pub(crate) key_id: Option<&'a str>,
}

/// The target's KMS configuration from the import flags, built like the
/// server's own `--kms-*` flags (same defaults, same exclusivity rules).
///
/// # Errors
/// A usage message.
pub(crate) fn kms_config(p: &Parsed) -> Result<Option<KmsConfig>, String> {
    kms_config_from_flags(KmsFlags {
        key_file: p.get("--kms-key-file"),
        config: p.get("--kms-config"),
        socket: p.get("--kms-socket"),
        provider_name: p.get("--kms-provider-name"),
        key_id: p.get("--kms-key-id"),
    })
}

/// Builds a [`KmsConfig`] from parsed `--kms-*` flag values.
///
/// # Errors
/// A usage message.
pub(crate) fn kms_config_from_flags(f: KmsFlags<'_>) -> Result<Option<KmsConfig>, String> {
    let given = [f.key_file, f.config, f.socket]
        .into_iter()
        .filter(Option::is_some)
        .count();
    if given > 1 {
        return Err("pass at most one of --kms-key-file, --kms-config or --kms-socket".to_owned());
    }
    let name = f.provider_name.map(str::to_owned);
    let key_id = f.key_id.map(str::to_owned);
    let path = |flag: &str, val: Option<&str>| match val {
        Some("") => Err(format!("{flag} must not be empty")),
        v => Ok(v.map(PathBuf::from)),
    };
    if let Some(path) = path("--kms-key-file", f.key_file)? {
        return Ok(Some(KmsConfig::KeyFile {
            path,
            provider_name: name.unwrap_or_else(|| DEFAULT_LOCAL_KMS_PROVIDER.to_owned()),
            key_id: key_id.unwrap_or_else(|| DEFAULT_LOCAL_KMS_KEY_ID.to_owned()),
            previous_keys: Vec::new(),
        }));
    }
    if let Some(socket) = path("--kms-socket", f.socket)? {
        if key_id.is_some() {
            return Err("--kms-key-id only applies to --kms-key-file".to_owned());
        }
        let mut cfg = KmsConfig::unix_socket(socket);
        if let (Some(n), KmsConfig::UnixSocket { provider_name, .. }) = (name, &mut cfg) {
            *provider_name = n;
        }
        return Ok(Some(cfg));
    }
    if let Some(cfg) = path("--kms-config", f.config)? {
        if name.is_some() || key_id.is_some() {
            return Err(
                "--kms-provider-name / --kms-key-id cannot be combined with --kms-config"
                    .to_owned(),
            );
        }
        return parse_kms_config_file(&cfg)
            .map(Some)
            .map_err(|e| format!("--kms-config {}: {e}", cfg.display()));
    }
    if name.is_some() || key_id.is_some() {
        return Err(
            "--kms-provider-name / --kms-key-id require --kms-key-file or --kms-socket".to_owned(),
        );
    }
    Ok(None)
}

/// Builds and self-tests the target's encryption chain.
///
/// # Errors
/// [`ErrorKind::Refused`]: invalid key material or a failed KMS self-test.
pub fn build(kms: Option<&KmsConfig>) -> Result<Option<EncryptionConfig>, Error> {
    kms.map(build_encryption_config).transpose().map_err(|e| {
        Error::new(
            ErrorKind::Refused,
            format!("initialize the target KMS configuration: {e}"),
        )
    })
}

/// What [`seal`] did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Sealed {
    /// The checkpoint stores Secrets as KMS envelopes.
    pub kms: bool,
    /// Secrets encrypted (and verified) by this import.
    pub secrets: u64,
}

impl Sealed {
    /// Stable report name (`kms` / `plaintext`).
    #[must_use]
    pub const fn mode(self) -> &'static str {
        if self.kms { "kms" } else { "plaintext" }
    }
}

#[cold]
#[inline(never)]
fn refused(key: &[u8], what: impl core::fmt::Display) -> Error {
    Error::new(
        ErrorKind::Refused,
        format!(
            "Secret `{}`: {what}; nothing was written",
            String::from_utf8_lossy(key)
        ),
    )
}

/// Encrypts one Secret value with `enc` and proves the envelope decrypts to
/// exactly `plain` under the current write key.
fn seal_one(enc: &EncryptionConfig, key: &[u8], plain: &Bytes) -> Result<Bytes, Error> {
    let sealed = enc
        .encrypt_value(key, plain)
        .map_err(|e| refused(key, format_args!("KMS encrypt failed: {e}")))?;
    if !sealed.starts_with(ENC_PREFIX) || sealed == *plain {
        return Err(refused(key, "the KMS configuration did not encrypt it"));
    }
    let back = enc
        .decrypt_value(key, &sealed)
        .map_err(|e| refused(key, format_args!("KMS round-trip decrypt failed: {e}")))?;
    if back.stale || back.value != *plain {
        return Err(refused(
            key,
            "the KMS envelope does not decrypt to the exact imported bytes",
        ));
    }
    Ok(sealed)
}

/// Seals every Secret of `plan` with `enc` (when given) and writes the
/// durable encryption marker into it (see the module docs).
///
/// # Errors
/// [`ErrorKind::Refused`] when a Secret does not seal and verify, or the
/// marker cannot be built; `plan` is unusable then.
pub fn seal(plan: &mut Plan, enc: Option<&EncryptionConfig>) -> Result<Sealed, Error> {
    let mut out = Sealed {
        kms: enc.is_some(),
        secrets: 0,
    };
    if let Some(enc) = enc {
        for e in &mut plan.entries {
            if !e.key.starts_with(SECRETS_PREFIX) {
                continue;
            }
            if e.value.starts_with(ENC_PREFIX) {
                return Err(refused(&e.key, "already an envelope (never re-wrapped)"));
            }
            e.value = seal_one(enc, &e.key, &e.value)?;
            out.secrets += 1;
        }
    }
    let marker = match enc {
        Some(enc) => encryption_marker_value(Some(enc)).map_err(|e| {
            Error::new(
                ErrorKind::Refused,
                format!("seal the cluster KMS canary: {e}; nothing was written"),
            )
        })?,
        None => ENCRYPTION_MARKER_PLAINTEXT.to_vec(),
    };
    let head = Revision(plan.head_rev);
    let entry = KvEntry {
        key: Bytes::from_static(KEY_SECRETS_ENCRYPTION_MARKER),
        value: Bytes::from(marker),
        create_rev: head,
        mod_rev: head,
        version: 1,
    };
    match plan
        .entries
        .binary_search_by(|e| e.key.as_ref().cmp(KEY_SECRETS_ENCRYPTION_MARKER))
    {
        Ok(i) => {
            if let Some(slot) = plan.entries.get_mut(i) {
                *slot = entry;
            }
        }
        Err(i) => plan.entries.insert(i, entry),
    }
    Ok(out)
}
