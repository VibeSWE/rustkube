//! kubeadm-style bootstrap tokens stored as `kube-system`
//! `bootstrap-token-<id>` Secrets (upstream
//! `plugin/pkg/auth/authenticator/token/bootstrap`).
//!
//! In agent-join mode ([`crate::AgentJoin`]) [`run_bootstrap_token_sync`]
//! keeps ONE store `watch_list` over `/registry/secrets/kube-system/` and,
//! after every completed revision, atomically replaces the bootstrap token
//! authenticator's set with the static `--bootstrap-token` tokens plus every
//! valid token Secret ([`token_from_secret`]). A Secret created by
//! `rustkube token create` therefore authenticates within one watch event,
//! and a deleted one stops authenticating just as fast; `expiration` is
//! enforced by the authenticator on EVERY request, so a cached token that
//! expires between events is still rejected.
//!
//! A Secret is honoured only when it is in `kube-system`, named
//! `bootstrap-token-<token-id>`, of type `bootstrap.kubernetes.io/token`,
//! not being deleted, and has `usage-bootstrap-authentication: "true"`;
//! its groups are `system:bootstrappers` plus the validated
//! `auth-extra-groups` (`system:bootstrappers:*` only). Token secrets are
//! never logged: an invalid Secret is reported by name only.
//!
//! Without agent join no Secret is ever honoured: creating a Secret must
//! not change the server's security mode (multi-node Node authorizer,
//! bootstrap CSR approval), which stays an explicit startup choice
//! (`--enable-agent-join` / `--bootstrap-token`).

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use rk_apiserver::kind::ApiKind;
use rk_apiserver::kind::types::Secret;
use rk_apiserver::registry::SECRETS;
use rk_authn::{BootstrapToken, BootstrapTokenAuthenticator};
use rk_informer::ShutdownSignal;
use rk_store_api::{KvStore, WatchCursor, WatchEvent};

use crate::log;

/// Namespace of bootstrap token Secrets.
pub const BOOTSTRAP_TOKEN_NAMESPACE: &str = "kube-system";
/// Name prefix of bootstrap token Secrets (`bootstrap-token-<token-id>`).
pub const BOOTSTRAP_TOKEN_SECRET_PREFIX: &str = "bootstrap-token-";
/// `type` of bootstrap token Secrets.
pub const BOOTSTRAP_TOKEN_SECRET_TYPE: &str = "bootstrap.kubernetes.io/token";

/// Pause before re-listing after a watch fault.
const RELIST_BACKOFF: Duration = Duration::from_millis(200);

/// The authentication token a stored Secret carries, or `None` when the
/// Secret is not a valid, authentication-enabled bootstrap token Secret
/// (see the module docs). Expiry is NOT checked here: the authenticator
/// checks it per request.
#[must_use]
pub fn token_from_secret(secret: &Secret) -> Option<BootstrapToken> {
    let meta = &secret.metadata;
    if meta.namespace != BOOTSTRAP_TOKEN_NAMESPACE
        || secret.type_ != BOOTSTRAP_TOKEN_SECRET_TYPE
        || meta.deletion_timestamp.is_some()
    {
        return None;
    }
    let name_id = meta.name.strip_prefix(BOOTSTRAP_TOKEN_SECRET_PREFIX)?;
    let mut data = BTreeMap::new();
    for (k, v) in secret.data.iter().flatten() {
        let text = core::str::from_utf8(v.as_deref().unwrap_or_default()).ok()?;
        data.insert(k.clone(), text.to_owned());
    }
    let token = BootstrapToken::from_secret_data(&data).ok()?;
    // Upstream: the Secret name must be `bootstrap-token-<token-id>`.
    (token.id() == name_id && token.usage_authentication()).then_some(token)
}

/// Decodes a stored Secret exactly like the REST read path.
fn decode(raw: &[u8]) -> Option<Secret> {
    let mut s = Secret::decode_from_storage(raw, &rk_wire::DecodeOptions::default()).ok()?;
    s.apply_defaults();
    s.normalize_stored();
    Some(s)
}

/// Storage prefix of the bootstrap token Secrets.
fn prefix() -> String {
    format!("{}{BOOTSTRAP_TOKEN_NAMESPACE}/", SECRETS.prefix)
}

/// Installs `static_tokens` plus every token in `by_key` into `authn`.
fn install(
    authn: &BootstrapTokenAuthenticator,
    static_tokens: &[BootstrapToken],
    by_key: &BTreeMap<Bytes, BootstrapToken>,
) {
    let mut all = static_tokens.to_vec();
    all.extend(by_key.values().cloned());
    authn.reload(all);
}

/// Keeps `authn` equal to `static_tokens` plus the valid bootstrap token
/// Secrets in `store` until `shutdown` (see the module docs). `ready`
/// (if any) is signalled after the first complete snapshot is installed.
pub async fn run_bootstrap_token_sync<S: KvStore>(
    store: S,
    authn: Arc<BootstrapTokenAuthenticator>,
    static_tokens: Vec<BootstrapToken>,
    mut ready: Option<tokio::sync::oneshot::Sender<()>>,
    mut shutdown: ShutdownSignal,
) {
    let prefix = prefix();
    loop {
        if let Ok(mut cursor) = store.watch_list(prefix.as_bytes()) {
            let mut by_key: BTreeMap<Bytes, BootstrapToken> = BTreeMap::new();
            let (mut synced, mut dirty) = (false, false);
            loop {
                let ev = tokio::select! {
                    () = shutdown.cancelled() => return,
                    ev = cursor.next_event() => ev,
                };
                let Ok(ev) = ev else { break };
                match &ev {
                    WatchEvent::Added { entry } | WatchEvent::Modified { entry, .. } => {
                        if !entry.key.starts_with(prefix.as_bytes()) {
                            continue;
                        }
                        match decode(&entry.value).as_ref().and_then(token_from_secret) {
                            Some(t) => {
                                by_key.insert(entry.key.clone(), t);
                            }
                            None => {
                                by_key.remove(&entry.key);
                                let name = String::from_utf8_lossy(&entry.key);
                                let name = name.rsplit('/').next().unwrap_or_default();
                                if name.starts_with(BOOTSTRAP_TOKEN_SECRET_PREFIX) {
                                    log::warn(
                                        "bootstrap-tokens",
                                        "ignored",
                                        format!(
                                            "Secret kube-system/{name} is not a valid \
                                             authentication bootstrap token"
                                        ),
                                    );
                                }
                            }
                        }
                        dirty = true;
                    }
                    WatchEvent::Deleted { prev, .. } => {
                        dirty |= by_key.remove(&prev.key).is_some();
                    }
                    WatchEvent::Bookmark {
                        initial_events_end, ..
                    } => {
                        if *initial_events_end && !synced {
                            synced = true;
                            dirty = true;
                        }
                    }
                }
                if synced && dirty && !cursor.rev_has_more() {
                    install(&authn, &static_tokens, &by_key);
                    dirty = false;
                    if let Some(tx) = ready.take() {
                        let _sent = tx.send(());
                    }
                }
            }
        }
        // On a fault the installed set stays in force until the relist
        // completes (expiry is still enforced per request).
        tokio::select! {
            () = shutdown.cancelled() => return,
            () = tokio::time::sleep(RELIST_BACKOFF) => {}
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use rk_api_meta::{ObjectMeta, Time};
    use rk_authn::FixedClock;
    use rk_informer::ShutdownController;
    use rk_mvcc_cacher::MvccCacher;
    use rk_store_api::{BatchOp, BatchTxnRequest};

    use super::*;

    const ID: &str = "abc123";
    const SECRET: &str = "0123456789abcdef";

    fn token_secret(name: &str, pairs: &[(&str, &str)]) -> Secret {
        Secret {
            metadata: ObjectMeta {
                name: name.to_owned(),
                namespace: BOOTSTRAP_TOKEN_NAMESPACE.to_owned(),
                ..ObjectMeta::default()
            },
            type_: BOOTSTRAP_TOKEN_SECRET_TYPE.to_owned(),
            data: Some(
                pairs
                    .iter()
                    .map(|(k, v)| ((*k).to_owned(), Some(v.as_bytes().to_vec())))
                    .collect(),
            ),
            ..Secret::default()
        }
    }

    fn valid(extra: &[(&str, &str)]) -> Secret {
        let mut pairs = vec![
            ("token-id", ID),
            ("token-secret", SECRET),
            ("usage-bootstrap-authentication", "true"),
        ];
        pairs.extend_from_slice(extra);
        token_secret(&format!("bootstrap-token-{ID}"), &pairs)
    }

    fn full() -> String {
        format!("{ID}.{SECRET}")
    }

    fn authn_of(s: &Secret) -> BootstrapTokenAuthenticator {
        BootstrapTokenAuthenticator::new(token_from_secret(s).into_iter().collect())
    }

    #[test]
    fn valid_secret_authenticates_with_bootstrapper_and_extra_groups() {
        let s = valid(&[("auth-extra-groups", "system:bootstrappers:rk:workers")]);
        let id = authn_of(&s)
            .authenticate(&full(), &FixedClock::new(0))
            .unwrap();
        assert_eq!(id.username, format!("system:bootstrap:{ID}"));
        for g in ["system:bootstrappers", "system:bootstrappers:rk:workers"] {
            assert!(id.groups.iter().any(|x| x == g), "{g}: {id:?}");
        }
    }

    #[test]
    fn wrong_usage_namespace_type_name_or_deleting_secrets_are_ignored() {
        // usage-bootstrap-authentication missing / false: signing-only token.
        let no_usage = token_secret(
            &format!("bootstrap-token-{ID}"),
            &[("token-id", ID), ("token-secret", SECRET)],
        );
        assert!(token_from_secret(&no_usage).is_none());
        assert!(
            token_from_secret(&valid(&[("usage-bootstrap-authentication", "false")])).is_none()
        );
        let mut other_ns = valid(&[]);
        other_ns.metadata.namespace = "default".to_owned();
        assert!(token_from_secret(&other_ns).is_none());
        let mut opaque = valid(&[]);
        opaque.type_ = "Opaque".to_owned();
        assert!(token_from_secret(&opaque).is_none());
        let mut renamed = valid(&[]);
        renamed.metadata.name = "bootstrap-token-zzz999".to_owned();
        assert!(token_from_secret(&renamed).is_none());
        let mut deleting = valid(&[]);
        deleting.metadata.deletion_timestamp = Some(Time::from_unix_seconds(1));
        assert!(token_from_secret(&deleting).is_none());
        // A privileged extra group is never granted.
        assert!(token_from_secret(&valid(&[("auth-extra-groups", "system:masters")])).is_none());
        assert!(token_from_secret(&valid(&[])).is_some());
    }

    #[test]
    fn expired_secret_token_is_rejected() {
        let s = valid(&[("expiration", "2026-01-01T00:00:00Z")]);
        let a = authn_of(&s);
        let exp = Time::parse("2026-01-01T00:00:00Z").unwrap().unix_seconds();
        assert!(a.authenticate(&full(), &FixedClock::new(exp - 1)).is_ok());
        assert!(a.authenticate(&full(), &FixedClock::new(exp)).is_err());
        assert!(
            a.authenticate(&full(), &FixedClock::new(exp + 3600))
                .is_err()
        );
    }

    #[test]
    fn debug_never_shows_the_secret() {
        let t = token_from_secret(&valid(&[])).unwrap();
        assert!(!format!("{t:?}").contains(SECRET));
    }

    fn put(s: &mut Secret) -> BatchOp {
        let mut raw = Vec::new();
        s.stamp_type_meta();
        s.encode_for_storage(&mut raw).unwrap();
        BatchOp::put(
            Secret::DEF.key(BOOTSTRAP_TOKEN_NAMESPACE, &s.metadata.name),
            raw,
        )
    }

    async fn until(f: impl Fn() -> bool) {
        for _ in 0..1000 {
            if f() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("condition never held");
    }

    /// A created Secret authenticates without a restart, a deleted one stops,
    /// and static tokens survive every reload.
    #[tokio::test(flavor = "current_thread")]
    async fn live_secrets_are_picked_up_and_removed() {
        let store = MvccCacher::new();
        let authn = Arc::new(BootstrapTokenAuthenticator::default());
        let fixed = BootstrapToken::parse("zzzzzz.zzzzzzzzzzzzzzzz").unwrap();
        let ctl = ShutdownController::new();
        let (tx, rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(run_bootstrap_token_sync(
            store.clone(),
            Arc::clone(&authn),
            vec![fixed.clone()],
            Some(tx),
            ctl.signal(),
        ));
        rx.await.unwrap();
        let clock = FixedClock::new(0);
        let ok = |t: &str| authn.authenticate(t, &clock).is_ok();
        assert!(ok(fixed.as_token_str()) && !ok(&full()));
        let mut s = valid(&[]);
        store
            .batch_txn(BatchTxnRequest::new(vec![put(&mut s)]))
            .await
            .unwrap();
        until(|| ok(&full())).await;
        store
            .batch_txn(BatchTxnRequest::new(vec![BatchOp::delete(
                Secret::DEF.key(BOOTSTRAP_TOKEN_NAMESPACE, &s.metadata.name),
            )]))
            .await
            .unwrap();
        until(|| !ok(&full())).await;
        assert!(ok(fixed.as_token_str()));
        ctl.shutdown();
        task.await.unwrap();
    }
}
