//! Store-fed live dynamic admission: the stored
//! `admissionregistration.k8s.io/v1` objects (`ValidatingAdmissionPolicy`
//! (+ bindings), `MutatingAdmissionPolicy` (+ bindings),
//! `ValidatingWebhookConfiguration`, `MutatingWebhookConfiguration`) are
//! compiled and installed into the serving [`ApiPipeline`]'s admission
//! chain.
//!
//! * [`load_admission_config`] reads every stored object once (before the
//!   HTTPS listener opens), so the first request is already admitted under
//!   the persisted configuration.
//! * [`run_admission_config_sync`] then runs ONE `watch_list` over the six
//!   key prefixes and re-installs the whole configuration after every
//!   completed store revision (never mid-batch) in one atomic swap
//!   ([`ApiPipeline::install_stored_admission_config`]); unchanged policies
//!   are never recompiled (the pipeline's `uid` / `resourceVersion` cache).
//!   A cursor fault (compaction, overflow) relists; the installed
//!   configuration stays in force until the relist completes, so a fault
//!   never silently disables admission.
//!
//! Webhook transport trust is unchanged: each webhook trusts ONLY its
//! `caBundle` (never system roots, never skip-verify), and loopback /
//! link-local / metadata destinations are refused.

use core::sync::atomic::{AtomicBool, Ordering};
use std::collections::BTreeMap;
use std::io::Write as _;
use std::sync::Arc;
use std::time::Duration;

use crate::config::DynamicAdmissionMask;
use bytes::Bytes;
use rk_apiserver::kind::ApiKind;
use rk_apiserver::registry::{
    ADMISSION_CONFIGURATION, MUTATINGADMISSIONPOLICIES, MUTATINGADMISSIONPOLICYBINDINGS,
    MUTATINGWEBHOOKCONFIGURATIONS, VALIDATINGADMISSIONPOLICIES, VALIDATINGADMISSIONPOLICYBINDINGS,
    VALIDATINGWEBHOOKCONFIGURATIONS,
};
use rk_apiserver::{ApiPipeline, StoredAdmissionConfig};
use rk_informer::ShutdownSignal;
use rk_store_api::{KvEntry, KvStore, Revision, StoreError, WatchCursor, WatchEvent};
use tokio::sync::oneshot;

/// Pause between relist attempts after a cursor fault or decode failure.
const RELIST_BACKOFF: Duration = Duration::from_millis(100);
/// Page size of [`load_admission_config`].
const LIST_PAGE: usize = 256;
/// Max compaction retries while reading a single-revision startup snapshot.
const SNAPSHOT_RETRIES: usize = 4;

/// Outcome of the startup admission configuration load.
#[derive(Debug, PartialEq, Eq)]
pub enum AdmissionLoadOutcome {
    /// Every stored admissionregistration object decoded cleanly and the
    /// complete snapshot was installed.
    Loaded,
    /// One or more stored admissionregistration objects failed to decode; no
    /// partial snapshot was published, and startup must stay unready until
    /// live sync decodes a complete usable snapshot.
    Corrupt(Vec<String>),
}

/// The stored objects by storage key (name order within each kind).
#[derive(Debug, Default)]
struct State {
    objects: BTreeMap<Bytes, Stored>,
}

/// One decoded stored object.
#[derive(Debug)]
enum Stored {
    Mwc(rk_apiserver::kind::types::MutatingWebhookConfiguration),
    Vwc(rk_apiserver::kind::types::ValidatingWebhookConfiguration),
    Vap(rk_apiserver::kind::types::ValidatingAdmissionPolicy),
    Vapb(rk_apiserver::kind::types::ValidatingAdmissionPolicyBinding),
    Map(rk_apiserver::kind::types::MutatingAdmissionPolicy),
    Mapb(rk_apiserver::kind::types::MutatingAdmissionPolicyBinding),
}

/// Decodes a stored object exactly like the REST read path (storage
/// decode, then scheme defaulting and stored-object normalization).
fn decode<K: ApiKind>(raw: &[u8]) -> Option<K> {
    let mut obj = K::decode_from_storage(raw, &rk_wire::DecodeOptions::default()).ok()?;
    obj.apply_defaults();
    obj.normalize_stored();
    Some(obj)
}

fn has_prefix(key: &[u8], prefix: &str) -> bool {
    key.starts_with(prefix.as_bytes())
}

/// Decodes the value stored at `key` exactly as the syncer does: `None` for a
/// key outside the admission configuration prefixes, `Some(None)` for an
/// undecodable admission configuration entry.
fn decode_entry(key: &[u8], raw: &[u8]) -> Option<Option<Stored>> {
    Some(if has_prefix(key, MUTATINGWEBHOOKCONFIGURATIONS.prefix) {
        decode(raw).map(Stored::Mwc)
    } else if has_prefix(key, VALIDATINGWEBHOOKCONFIGURATIONS.prefix) {
        decode(raw).map(Stored::Vwc)
    } else if has_prefix(key, VALIDATINGADMISSIONPOLICIES.prefix) {
        decode(raw).map(Stored::Vap)
    } else if has_prefix(key, VALIDATINGADMISSIONPOLICYBINDINGS.prefix) {
        decode(raw).map(Stored::Vapb)
    } else if has_prefix(key, MUTATINGADMISSIONPOLICIES.prefix) {
        decode(raw).map(Stored::Map)
    } else if has_prefix(key, MUTATINGADMISSIONPOLICYBINDINGS.prefix) {
        decode(raw).map(Stored::Mapb)
    } else {
        return None;
    })
}

/// Whether `raw`, stored at `key`, is an admission configuration entry the
/// syncer cannot decode — i.e. one that keeps the dynamic admission snapshot
/// degraded. The HTTPS mutation gate (F-045) serves a break-glass `DELETE`
/// only for such an entry.
pub(crate) fn is_undecodable_entry(key: &[u8], raw: &[u8]) -> bool {
    matches!(decode_entry(key, raw), Some(None))
}

impl State {
    /// Applies one upsert; an undecodable value is reported and rejected
    /// WITHOUT removing any previously decoded last-good object for `key`
    /// (removal is reserved strictly for a real store `Deleted` event).
    fn upsert(&mut self, entry: &KvEntry) -> Result<(), String> {
        let key = entry.key.as_ref();
        let Some(obj) = decode_entry(key, entry.value.as_ref()) else {
            return Ok(());
        };
        match obj {
            Some(o) => {
                self.objects.insert(entry.key.clone(), o);
                Ok(())
            }
            None => {
                let msg = format!(
                    "undecodable admission configuration {:?}: retaining last-good configuration",
                    String::from_utf8_lossy(key)
                );
                report(core::slice::from_ref(&msg));
                Err(msg)
            }
        }
    }

    fn delete(&mut self, key: &Bytes) {
        self.objects.remove(key);
    }

    /// The configuration to install, filtered by `mask`.
    fn snapshot(&self, mask: DynamicAdmissionMask) -> StoredAdmissionConfig {
        let mut c = StoredAdmissionConfig::default();
        for o in self.objects.values() {
            match o {
                Stored::Mwc(x) if mask.mutating_webhooks => c.mutating_webhooks.push(x.clone()),
                Stored::Vwc(x) if mask.validating_webhooks => c.validating_webhooks.push(x.clone()),
                Stored::Vap(x) if mask.validating_policies => c.validating_policies.push(x.clone()),
                Stored::Vapb(x) if mask.validating_policies => {
                    c.validating_bindings.push(x.clone());
                }
                Stored::Map(x) if mask.mutating_policies => c.mutating_policies.push(x.clone()),
                Stored::Mapb(x) if mask.mutating_policies => c.mutating_bindings.push(x.clone()),
                _ => {}
            }
        }
        c
    }

    fn install<P: KvStore>(&self, pipeline: &ApiPipeline<P>, mask: DynamicAdmissionMask) {
        report(&pipeline.install_stored_admission_config(&self.snapshot(mask)));
    }
}

/// Reports skipped objects or decode errors on stderr (the server's diagnostic stream).
fn report(skipped: &[String]) {
    if skipped.is_empty() {
        return;
    }
    let mut err = std::io::stderr().lock();
    for s in skipped {
        let _ignored = writeln!(err, "warning: dynamic admission: {s}");
    }
}

fn prefixes() -> [&'static [u8]; 6] {
    ADMISSION_CONFIGURATION.map(|d| d.prefix.as_bytes())
}

/// Reads every stored admission configuration object at one consistent
/// revision and installs it into `pipeline` (startup, before external requests
/// are served). If ANY stored object fails to decode, NO partial snapshot is
/// published and [`AdmissionLoadOutcome::Corrupt`] is returned so startup
/// stays unready until a complete usable snapshot decodes cleanly.
///
/// # Errors
/// A store read failure.
pub async fn load_admission_config<S: KvStore, P: KvStore>(
    store: &S,
    pipeline: &ApiPipeline<P>,
) -> Result<AdmissionLoadOutcome, StoreError> {
    load_admission_config_with_mask(store, pipeline, DynamicAdmissionMask::all_enabled()).await
}

/// [`load_admission_config`] applying `mask` to suppress disabled dynamic
/// admission plugins (`--disable-admission-plugins`).
///
/// # Errors
/// A store read failure.
pub async fn load_admission_config_with_mask<S: KvStore, P: KvStore>(
    store: &S,
    pipeline: &ApiPipeline<P>,
    mask: DynamicAdmissionMask,
) -> Result<AdmissionLoadOutcome, StoreError> {
    'retry: for attempt in 0..SNAPSHOT_RETRIES {
        let mut state = State::default();
        let mut decode_errors = Vec::new();
        let mut pinned: Option<Revision> = None;
        for prefix in prefixes() {
            let mut start_after = None::<Bytes>;
            loop {
                let page = match store
                    .list_page(prefix, start_after.as_deref(), LIST_PAGE, pinned)
                    .await
                {
                    Ok(p) => p,
                    Err(StoreError::Compacted { .. }) if attempt + 1 < SNAPSHOT_RETRIES => {
                        continue 'retry;
                    }
                    Err(e) => return Err(e),
                };
                if pinned.is_none() && page.rev.get() > 0 {
                    pinned = Some(page.rev);
                }
                for e in &page.entries {
                    if let Err(msg) = state.upsert(e) {
                        decode_errors.push(msg);
                    }
                }
                let Some(next) = page.continue_after else {
                    break;
                };
                start_after = Some(next);
            }
        }
        if !decode_errors.is_empty() {
            return Ok(AdmissionLoadOutcome::Corrupt(decode_errors));
        }
        state.install(pipeline, mask);
        return Ok(AdmissionLoadOutcome::Loaded);
    }
    Err(StoreError::Transient(
        "admission configuration startup snapshot compacted on every retry",
    ))
}

/// Keeps `pipeline`'s dynamic admission configuration in sync with `store`
/// until `shutdown` fires.
///
/// On any decode failure (during initial list, relist, or live watch), the
/// last complete installed configuration in `pipeline` is RETAINED untouched,
/// `healthy` is dropped to `false`, and the syncer retries after backoff until
/// a complete usable snapshot decodes cleanly. Removal from `pipeline` happens
/// strictly on a real store `Deleted` event (or a clean relist where the key
/// no longer exists).
pub async fn run_admission_config_sync<S: KvStore, P: KvStore>(
    store: S,
    pipeline: Arc<ApiPipeline<P>>,
    healthy: Arc<AtomicBool>,
    ready_tx: Option<oneshot::Sender<bool>>,
    shutdown: ShutdownSignal,
) {
    run_admission_config_sync_with_mask(
        store,
        pipeline,
        healthy,
        ready_tx,
        shutdown,
        DynamicAdmissionMask::all_enabled(),
    )
    .await;
}

/// [`run_admission_config_sync`] applying `mask` to suppress disabled dynamic
/// admission plugins (`--disable-admission-plugins`).
pub async fn run_admission_config_sync_with_mask<S: KvStore, P: KvStore>(
    store: S,
    pipeline: Arc<ApiPipeline<P>>,
    healthy: Arc<AtomicBool>,
    mut ready_tx: Option<oneshot::Sender<bool>>,
    mut shutdown: ShutdownSignal,
    mask: DynamicAdmissionMask,
) {
    let prefixes = prefixes();
    loop {
        if let Ok(mut cursor) = store.watch_list_prefixes(&prefixes) {
            let mut state = State::default();
            let (mut synced, mut dirty) = (false, false);
            loop {
                let ev = tokio::select! {
                    () = shutdown.cancelled() => return,
                    ev = cursor.next_event() => ev,
                };
                let Ok(ev) = ev else { break };
                match &ev {
                    WatchEvent::Added { entry } | WatchEvent::Modified { entry, .. } => {
                        if state.upsert(entry).is_err() {
                            healthy.store(false, Ordering::Release);
                            // Never publish a partial snapshot or drop the
                            // last-good installed config; retry from a fresh
                            // list after backoff.
                            break;
                        }
                        dirty = true;
                    }
                    WatchEvent::Deleted { prev, .. } => {
                        state.delete(&prev.key);
                        dirty = true;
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
                    state.install(pipeline.as_ref(), mask);
                    healthy.store(true, Ordering::Release);
                    if let Some(tx) = ready_tx.take() {
                        let _ignored = tx.send(true);
                    }
                    dirty = false;
                }
            }
        }
        tokio::select! {
            () = shutdown.cancelled() => return,
            () = tokio::time::sleep(RELIST_BACKOFF) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use rk_api_meta::ObjectMeta;
    use rk_apiserver::kind::types::{ValidatingAdmissionPolicy, ValidatingAdmissionPolicyBinding};
    use rk_informer::ShutdownController;
    use rk_mvcc_cacher::MvccCacher;
    use rk_store_api::{BatchOp, BatchTxnRequest};

    use super::*;

    fn put<K: ApiKind>(obj: &mut K) -> BatchOp {
        let mut raw = Vec::new();
        obj.stamp_type_meta();
        obj.encode_for_storage(&mut raw).unwrap();
        BatchOp::put(K::DEF.key("", &obj.meta().name), raw)
    }

    fn vap(name: &str) -> (ValidatingAdmissionPolicy, ValidatingAdmissionPolicyBinding) {
        let mut p = ValidatingAdmissionPolicy {
            metadata: ObjectMeta {
                name: name.to_owned(),
                ..ObjectMeta::default()
            },
            ..ValidatingAdmissionPolicy::default()
        };
        p.spec.failure_policy = Some("Fail".to_owned());
        p.spec
            .validations
            .push(rk_api_admissionregistration::Validation {
                expression: "true".to_owned(),
                ..Default::default()
            });
        let mut b = ValidatingAdmissionPolicyBinding {
            metadata: ObjectMeta {
                name: format!("{name}-binding"),
                ..ObjectMeta::default()
            },
            ..ValidatingAdmissionPolicyBinding::default()
        };
        b.spec.policy_name = name.to_owned();
        b.spec.validation_actions = vec!["Deny".to_owned()];
        (p, b)
    }

    async fn write(store: &MvccCacher, ops: Vec<BatchOp>) {
        store.batch_txn(BatchTxnRequest::new(ops)).await.unwrap();
    }

    async fn until(f: impl Fn() -> bool) {
        for _ in 0..500 {
            if f() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("condition never held");
    }

    /// Stored objects are installed at startup, live writes are picked up
    /// by the watch, and deleting the last one deactivates dynamic
    /// admission again.
    #[tokio::test(flavor = "current_thread")]
    async fn stored_configuration_is_installed_and_tracked_live() {
        let store = MvccCacher::new();
        let pipeline = Arc::new(ApiPipeline::new(MvccCacher::new()));
        let (mut p, mut b) = vap("one");
        write(&store, vec![put(&mut p), put(&mut b)]).await;

        assert_eq!(
            load_admission_config(&store, pipeline.as_ref())
                .await
                .unwrap(),
            AdmissionLoadOutcome::Loaded
        );
        assert!(pipeline.admission_hooks().active(), "startup load installs");
        let compiles = pipeline.admission_hooks().policy_compilations();

        let healthy = Arc::new(AtomicBool::new(true));
        let (ready_tx, ready_rx) = oneshot::channel();
        let ctl = ShutdownController::new();
        let task = tokio::spawn(run_admission_config_sync(
            store.clone(),
            Arc::clone(&pipeline),
            Arc::clone(&healthy),
            Some(ready_tx),
            ctl.signal(),
        ));
        assert!(ready_rx.await.unwrap());
        assert!(pipeline.admission_hooks().active());
        assert_eq!(
            pipeline.admission_hooks().policy_compilations(),
            compiles,
            "an unchanged policy is never recompiled"
        );

        // Live delete of both objects: dynamic admission becomes inactive.
        write(
            &store,
            vec![
                BatchOp::delete(VALIDATINGADMISSIONPOLICIES.key("", "one")),
                BatchOp::delete(VALIDATINGADMISSIONPOLICYBINDINGS.key("", "one-binding")),
            ],
        )
        .await;
        let hooks = Arc::clone(&pipeline);
        until(move || !hooks.admission_hooks().active()).await;

        // Live create again.
        let (mut p, mut b) = vap("two");
        write(&store, vec![put(&mut p), put(&mut b)]).await;
        let hooks = Arc::clone(&pipeline);
        until(move || hooks.admission_hooks().active()).await;

        ctl.shutdown();
        task.await.unwrap();
    }

    /// P1-6 regression: a live corrupt update NEVER removes or disables the
    /// last-good installed policy; it retains the last complete configuration,
    /// drops `healthy` to `false`, and recovers only once the corrupt entry is
    /// repaired or deleted by a real store `Deleted` event.
    #[tokio::test(flavor = "current_thread")]
    async fn live_corrupt_update_retains_last_good_configuration() {
        let store = MvccCacher::new();
        let pipeline = Arc::new(ApiPipeline::new(MvccCacher::new()));
        let (mut p, mut b) = vap("keep");
        write(&store, vec![put(&mut p), put(&mut b)]).await;

        assert_eq!(
            load_admission_config(&store, pipeline.as_ref())
                .await
                .unwrap(),
            AdmissionLoadOutcome::Loaded
        );
        assert!(pipeline.admission_hooks().active());

        let healthy = Arc::new(AtomicBool::new(true));
        let (ready_tx, ready_rx) = oneshot::channel();
        let ctl = ShutdownController::new();
        let task = tokio::spawn(run_admission_config_sync(
            store.clone(),
            Arc::clone(&pipeline),
            Arc::clone(&healthy),
            Some(ready_tx),
            ctl.signal(),
        ));
        assert!(ready_rx.await.unwrap());

        // Overwrite the stored policy with corrupt bytes: live sync must NOT
        // disable or remove the last-good installed policy.
        write(
            &store,
            vec![BatchOp::put(
                VALIDATINGADMISSIONPOLICIES.key("", "keep"),
                b"\xff\xff not protobuf".to_vec(),
            )],
        )
        .await;
        let h = Arc::clone(&healthy);
        until(move || !h.load(Ordering::Acquire)).await;
        tokio::time::sleep(Duration::from_millis(250)).await;
        assert!(
            pipeline.admission_hooks().active(),
            "corrupt live update must never disable installed admission"
        );

        // Real store Delete of both objects removes them and restores health.
        write(
            &store,
            vec![
                BatchOp::delete(VALIDATINGADMISSIONPOLICIES.key("", "keep")),
                BatchOp::delete(VALIDATINGADMISSIONPOLICYBINDINGS.key("", "keep-binding")),
            ],
        )
        .await;
        let h = Arc::clone(&healthy);
        until(move || h.load(Ordering::Acquire)).await;
        let hooks = Arc::clone(&pipeline);
        until(move || !hooks.admission_hooks().active()).await;

        ctl.shutdown();
        task.await.unwrap();
    }

    /// P1-6 regression: a corrupt stored admission object at startup prevents
    /// publishing a partial snapshot and keeps readiness unsignaled until the
    /// corrupt entry is repaired or removed.
    #[tokio::test(flavor = "current_thread")]
    async fn startup_corrupt_object_stays_unready_without_partial_snapshot() {
        let store = MvccCacher::new();
        let pipeline = Arc::new(ApiPipeline::new(MvccCacher::new()));
        let (mut p, mut b) = vap("good");
        write(
            &store,
            vec![
                put(&mut p),
                put(&mut b),
                BatchOp::put(
                    VALIDATINGADMISSIONPOLICIES.key("", "corrupt"),
                    b"\xff\xff not protobuf".to_vec(),
                ),
            ],
        )
        .await;

        let outcome = load_admission_config(&store, pipeline.as_ref())
            .await
            .unwrap();
        assert!(
            matches!(outcome, AdmissionLoadOutcome::Corrupt(ref errs) if !errs.is_empty()),
            "expected Corrupt startup outcome, got {outcome:?}"
        );
        assert!(
            !pipeline.admission_hooks().active(),
            "corrupt startup must NOT publish a partial snapshot"
        );

        let healthy = Arc::new(AtomicBool::new(false));
        let (ready_tx, mut ready_rx) = oneshot::channel();
        let ctl = ShutdownController::new();
        let task = tokio::spawn(run_admission_config_sync(
            store.clone(),
            Arc::clone(&pipeline),
            Arc::clone(&healthy),
            Some(ready_tx),
            ctl.signal(),
        ));
        tokio::time::sleep(Duration::from_millis(250)).await;
        assert!(
            ready_rx.try_recv().is_err(),
            "syncer must stay unready while corrupt object remains"
        );
        assert!(!healthy.load(Ordering::Acquire));
        assert!(!pipeline.admission_hooks().active());

        // Repair by deleting the corrupt entry: complete snapshot installs and
        // readiness fires.
        write(
            &store,
            vec![BatchOp::delete(
                VALIDATINGADMISSIONPOLICIES.key("", "corrupt"),
            )],
        )
        .await;
        assert!(
            tokio::time::timeout(Duration::from_secs(5), ready_rx)
                .await
                .unwrap()
                .unwrap()
        );
        assert!(healthy.load(Ordering::Acquire));
        assert!(pipeline.admission_hooks().active());

        ctl.shutdown();
        task.await.unwrap();
    }

    #[test]
    fn undecodable_upsert_preserves_existing_entry() {
        let mut s = State::default();
        let (mut p, _) = vap("x");
        let mut raw = Vec::new();
        p.stamp_type_meta();
        p.encode_for_storage(&mut raw).unwrap();
        let key = Bytes::from(VALIDATINGADMISSIONPOLICIES.key("", "x"));
        s.upsert(&KvEntry {
            key: key.clone(),
            value: Bytes::from(raw),
            create_rev: Revision(1),
            mod_rev: Revision(1),
            version: 1,
        })
        .unwrap();
        assert_eq!(
            s.snapshot(DynamicAdmissionMask::all_enabled())
                .validating_policies
                .len(),
            1
        );

        assert!(
            s.upsert(&KvEntry {
                key: key.clone(),
                value: Bytes::from_static(b"\xff\xff not protobuf"),
                create_rev: Revision(1),
                mod_rev: Revision(2),
                version: 2,
            })
            .is_err()
        );
        assert_eq!(
            s.snapshot(DynamicAdmissionMask::all_enabled())
                .validating_policies
                .len(),
            1,
            "corrupt upsert must retain last-good entry"
        );
        s.delete(&key);
        assert!(s.objects.is_empty());
    }

    /// F-045: only an admission configuration entry the syncer cannot decode is
    /// a break-glass repair target; decodable entries and other keys are not.
    #[test]
    fn undecodable_entry_matches_the_syncer_decode() {
        let (mut p, _) = vap("x");
        let mut raw = Vec::new();
        p.stamp_type_meta();
        p.encode_for_storage(&mut raw).unwrap();
        let garbage = b"\xff\xff not protobuf".as_slice();
        for def in ADMISSION_CONFIGURATION {
            let key = def.key("", "x");
            assert!(is_undecodable_entry(key.as_bytes(), garbage), "{key}");
        }
        let vap_key = VALIDATINGADMISSIONPOLICIES.key("", "x");
        assert!(!is_undecodable_entry(vap_key.as_bytes(), &raw));
        assert!(!is_undecodable_entry(
            b"/registry/configmaps/default/x",
            garbage
        ));
    }
}
