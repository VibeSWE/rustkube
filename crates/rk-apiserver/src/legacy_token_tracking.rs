//! Upstream `legacy_token_tracking_controller` (v1.37.3
//! `pkg/controlplane/controller/legacytokentracking/controller.go`, run by
//! the `start-legacy-token-tracking-controller` post-start hook): records in
//! `kube-system/kube-apiserver-legacy-service-account-token-tracking` the UTC
//! date (`since: YYYY-MM-DD`) from which this cluster stamps legacy
//! ServiceAccount token use ([`crate::auth::legacy_last_used_due`]), so a
//! reader of the `kubernetes.io/legacy-token-last-used` labels knows how far
//! back "never used" reaches.
//!
//! * **Created when absent** (`controller.go:170-191`) with today's UTC date
//!   (`ConfigMapDataKey = "since"`, `dateFormat = "2006-01-02"`,
//!   `controller.go:41-43`). `AlreadyExists` is done: in HA every server
//!   runs this create-only, so the first writer wins and its date stands
//!   (upstream `controller.go:183-185`).
//! * **A valid date is never overwritten.** Like upstream
//!   (`controller.go:192-204`), only a `since` that does not parse as
//!   `2006-01-02` ([`is_tracking_date`]; missing key or `data` included) is
//!   rewritten to today, keeping every other key; the update carries the
//!   read `resourceVersion`, so a concurrent writer wins and `Conflict` /
//!   `NotFound` is done.
//! * **Never blocks startup**: [`ApiPipeline::run_legacy_token_tracking`]
//!   runs in the background, retries a failed attempt with backoff
//!   ([`RETRY_FIRST`] doubling to [`RETRY_MAX`], like upstream's
//!   rate-limited requeue), and re-checks every [`RECHECK_INTERVAL`] so a
//!   deleted ConfigMap is recreated (upstream recreates at most once per
//!   30 minutes, `controller.go:72`).

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use rk_api_core::ConfigMap;
use rk_client_api::Identity;
use rk_store_api::KvStore;
use tokio::sync::watch;
use tokio::time::Instant;

use crate::error::ApiResult;
use crate::pipeline::{ApiPipeline, UpdateMode, WriteOpts};

/// Namespace of the tracking ConfigMap (upstream `metav1.NamespaceSystem`).
pub const LEGACY_TOKEN_TRACKING_NAMESPACE: &str = "kube-system";
/// Upstream `ConfigMapName` (`controller.go:41`).
pub const LEGACY_TOKEN_TRACKING_CONFIGMAP: &str =
    "kube-apiserver-legacy-service-account-token-tracking";
/// Upstream `ConfigMapDataKey` (`controller.go:42`): the UTC date
/// (`YYYY-MM-DD`, upstream `dateFormat = "2006-01-02"`) tracking began.
pub const LEGACY_TOKEN_TRACKING_SINCE_KEY: &str = "since";
/// Re-check after a successful pass (upstream's creation rate limit,
/// `rate.Every(30*time.Minute)`, `controller.go:72`).
pub const RECHECK_INTERVAL: Duration = Duration::from_secs(30 * 60);
/// First retry delay after a failed pass.
pub const RETRY_FIRST: Duration = Duration::from_secs(1);
/// Retry delay cap.
pub const RETRY_MAX: Duration = Duration::from_secs(30);

/// What [`ApiPipeline::ensure_legacy_token_tracking`] found or did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LegacyTokenTracking {
    /// The ConfigMap was absent and is now created with this `since` date.
    Created(String),
    /// The ConfigMap held no valid `since` date; it is now set to this one
    /// (other keys kept).
    Repaired(String),
    /// The ConfigMap already exists with a valid date (possibly just
    /// created or repaired by another server); nothing was written.
    Present,
}

/// Whether `s` parses as upstream's `time.Parse("2006-01-02", s)`
/// (`controller.go:192`): exactly `YYYY-MM-DD`, a month `01`..=`12` and a
/// day that exists in that month (leap years included).
#[must_use]
pub fn is_tracking_date(s: &str) -> bool {
    let [y0, y1, y2, y3, b'-', m0, m1, b'-', d0, d1] = *s.as_bytes() else {
        return false;
    };
    if ![y0, y1, y2, y3, m0, m1, d0, d1]
        .iter()
        .all(u8::is_ascii_digit)
    {
        return false;
    }
    let n = |hi: u8, lo: u8| u32::from(hi - b'0') * 10 + u32::from(lo - b'0');
    let year = n(y0, y1) * 100 + n(y2, y3);
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = match n(m0, m1) {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    (1..=days).contains(&n(d0, d1))
}

fn controller_identity() -> Identity {
    Identity::new(crate::flowcontrol::CONTROLLER_USER).with_group("system:masters")
}

impl<S: KvStore> ApiPipeline<S> {
    /// One pass: creates the tracking ConfigMap with `now`'s UTC date when
    /// it is absent and repairs a `since` that is not a valid date; a valid
    /// one (or a lost create race, `AlreadyExists`) is left untouched.
    ///
    /// # Errors
    /// The lookup or create failed (e.g. `kube-system` does not exist
    /// yet); the caller retries.
    pub async fn ensure_legacy_token_tracking(
        &self,
        now: SystemTime,
    ) -> ApiResult<LegacyTokenTracking> {
        let Some(cm) = self
            .lookup::<ConfigMap>(
                LEGACY_TOKEN_TRACKING_NAMESPACE,
                LEGACY_TOKEN_TRACKING_CONFIGMAP,
            )
            .await?
        else {
            return Box::pin(self.create_legacy_token_tracking(now)).await;
        };
        let valid = cm
            .data
            .as_ref()
            .and_then(|d| d.get(LEGACY_TOKEN_TRACKING_SINCE_KEY))
            .is_some_and(|s| is_tracking_date(s));
        if valid {
            return Ok(LegacyTokenTracking::Present);
        }
        Box::pin(self.repair_legacy_token_tracking(cm, now)).await
    }

    /// The repair step of [`Self::ensure_legacy_token_tracking`]: sets
    /// `since` of the read `cm` to `now`'s UTC date, keeping its other keys
    /// and its `resourceVersion` as a precondition. `Conflict` (another
    /// writer got there first) and `NotFound` (deleted meanwhile; the next
    /// pass recreates it) are [`LegacyTokenTracking::Present`], like
    /// upstream `controller.go:199-201`.
    async fn repair_legacy_token_tracking(
        &self,
        mut cm: ConfigMap,
        now: SystemTime,
    ) -> ApiResult<LegacyTokenTracking> {
        let since = crate::auth::utc_date(now);
        cm.data
            .get_or_insert_with(BTreeMap::new)
            .insert(LEGACY_TOKEN_TRACKING_SINCE_KEY.to_owned(), since.clone());
        let id = controller_identity();
        let w = WriteOpts::new(&id, false);
        match Box::pin(self.update::<ConfigMap>(
            LEGACY_TOKEN_TRACKING_NAMESPACE,
            LEGACY_TOKEN_TRACKING_CONFIGMAP,
            cm,
            UpdateMode::Main,
            &w,
        ))
        .await
        {
            Ok(_) => Ok(LegacyTokenTracking::Repaired(since)),
            Err(e) if matches!(e.code(), 404 | 409) => Ok(LegacyTokenTracking::Present),
            Err(e) => Err(e),
        }
    }

    /// The create step of [`Self::ensure_legacy_token_tracking`] after a
    /// lookup found nothing: `AlreadyExists` (another server created it in
    /// between) is [`LegacyTokenTracking::Present`].
    async fn create_legacy_token_tracking(
        &self,
        now: SystemTime,
    ) -> ApiResult<LegacyTokenTracking> {
        let since = crate::auth::utc_date(now);
        let mut cm = ConfigMap::default();
        LEGACY_TOKEN_TRACKING_CONFIGMAP.clone_into(&mut cm.metadata.name);
        LEGACY_TOKEN_TRACKING_NAMESPACE.clone_into(&mut cm.metadata.namespace);
        cm.data = Some(BTreeMap::from([(
            LEGACY_TOKEN_TRACKING_SINCE_KEY.to_owned(),
            since.clone(),
        )]));
        let id = controller_identity();
        let w = WriteOpts::new(&id, false);
        match Box::pin(self.create::<ConfigMap>(LEGACY_TOKEN_TRACKING_NAMESPACE, cm, &w)).await {
            Ok(_) => Ok(LegacyTokenTracking::Created(since)),
            Err(e) if e.code() == 409 => Ok(LegacyTokenTracking::Present),
            Err(e) => Err(e),
        }
    }

    /// The background controller: [`Self::ensure_legacy_token_tracking`] at
    /// once, retried with backoff on failure, then every
    /// [`RECHECK_INTERVAL`], until `stop` carries a shutdown deadline (or
    /// its sender is dropped). Never awaited by startup.
    pub async fn run_legacy_token_tracking(
        self: Arc<Self>,
        mut stop: watch::Receiver<Option<Instant>>,
    ) {
        let mut backoff = RETRY_FIRST;
        loop {
            let wait = match Box::pin(self.ensure_legacy_token_tracking(SystemTime::now())).await {
                Ok(_) => {
                    backoff = RETRY_FIRST;
                    RECHECK_INTERVAL
                }
                Err(_) => {
                    let wait = backoff;
                    backoff = backoff.saturating_mul(2).min(RETRY_MAX);
                    wait
                }
            };
            tokio::select! {
                () = tokio::time::sleep(wait) => {}
                _stopped = stop.wait_for(Option::is_some) => return,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use rk_api_core::Namespace;
    use rk_mvcc_cacher::MvccCacher;

    use super::*;

    /// 2026-12-10T23:59:59Z: late in the UTC day, so a local-time date
    /// east of UTC would read 2026-12-11.
    const LATE_UTC: Duration = Duration::from_secs(1_796_947_199);

    fn admin() -> Identity {
        Identity::new("admin").with_group("system:masters")
    }

    /// A pipeline whose admission rejects creates in a missing namespace
    /// (`NamespaceLifecycle`, as served).
    fn lifecycle_pipeline() -> ApiPipeline<MvccCacher> {
        use rk_admission::{AdmissionChain, AdmissionConfig, BuiltinPlugin};

        ApiPipeline::new(MvccCacher::new()).with_config(crate::pipeline::PipelineConfig {
            elide_noop_updates: true,
            admission: Some(AdmissionChain::with_config(
                AdmissionConfig::none().with_plugin(BuiltinPlugin::NamespaceLifecycle, true),
            )),
        })
    }

    async fn pipeline_with_kube_system() -> ApiPipeline<MvccCacher> {
        let p = lifecycle_pipeline();
        create_kube_system(&p).await;
        p
    }

    async fn create_kube_system(p: &ApiPipeline<MvccCacher>) {
        let mut ns = Namespace::default();
        LEGACY_TOKEN_TRACKING_NAMESPACE.clone_into(&mut ns.metadata.name);
        let id = admin();
        Box::pin(p.create::<Namespace>("", ns, &WriteOpts::new(&id, false)))
            .await
            .expect("kube-system");
    }

    async fn tracking(p: &ApiPipeline<MvccCacher>) -> Option<ConfigMap> {
        p.lookup::<ConfigMap>(
            LEGACY_TOKEN_TRACKING_NAMESPACE,
            LEGACY_TOKEN_TRACKING_CONFIGMAP,
        )
        .await
        .expect("lookup")
    }

    /// Absent: created with exactly `{since: <UTC date of now>}`; a second
    /// pass writes nothing.
    #[tokio::test]
    async fn absent_tracking_configmap_is_created_with_the_utc_date() {
        let p = pipeline_with_kube_system().await;
        let now = SystemTime::UNIX_EPOCH + LATE_UTC;
        let r = Box::pin(p.ensure_legacy_token_tracking(now))
            .await
            .expect("ensure");
        let cm = tracking(&p).await;
        assert_eq!(
            cm.as_ref().and_then(|c| c.data.clone()),
            Some(BTreeMap::from([(
                LEGACY_TOKEN_TRACKING_SINCE_KEY.to_owned(),
                "2026-12-10".to_owned()
            )])),
            "an absent tracking ConfigMap must be created with since = today's UTC date \
             (pass: {r:?})"
        );
        assert_eq!(r, LegacyTokenTracking::Created("2026-12-10".to_owned()));
        let rv = cm.map(|c| c.metadata.resource_version);
        let later = now + Duration::from_secs(86_400 * 3);
        let again = Box::pin(p.ensure_legacy_token_tracking(later))
            .await
            .expect("ensure again");
        assert_eq!(again, LegacyTokenTracking::Present);
        assert_eq!(tracking(&p).await.map(|c| c.metadata.resource_version), rv);
    }

    /// Creates the tracking ConfigMap as an admin with `data`.
    async fn seed(
        p: &ApiPipeline<MvccCacher>,
        data: Option<BTreeMap<String, String>>,
    ) -> ConfigMap {
        let mut cm = ConfigMap::default();
        LEGACY_TOKEN_TRACKING_CONFIGMAP.clone_into(&mut cm.metadata.name);
        LEGACY_TOKEN_TRACKING_NAMESPACE.clone_into(&mut cm.metadata.namespace);
        cm.data = data;
        let id = admin();
        Box::pin(p.create::<ConfigMap>(
            LEGACY_TOKEN_TRACKING_NAMESPACE,
            cm,
            &WriteOpts::new(&id, false),
        ))
        .await
        .expect("pre-existing")
    }

    fn since_and_note(since: &str) -> Option<BTreeMap<String, String>> {
        Some(BTreeMap::from([
            (LEGACY_TOKEN_TRACKING_SINCE_KEY.to_owned(), since.to_owned()),
            ("operator-note".to_owned(), "keep".to_owned()),
        ]))
    }

    /// Present with a valid date (older, a leap day; extra keys): never
    /// written.
    #[tokio::test]
    async fn present_tracking_configmap_is_never_touched() {
        for since in ["2024-01-02", "2028-02-29"] {
            let p = pipeline_with_kube_system().await;
            let before = seed(&p, since_and_note(since)).await;
            let r = Box::pin(p.ensure_legacy_token_tracking(SystemTime::UNIX_EPOCH + LATE_UTC))
                .await
                .expect("ensure");
            assert_eq!(r, LegacyTokenTracking::Present, "since {since:?}");
            let after = tracking(&p).await.expect("still there");
            assert_eq!(
                (after.data, after.metadata.resource_version),
                (before.data, before.metadata.resource_version),
                "since {since:?}: an existing tracking ConfigMap must never be written"
            );
        }
    }

    /// A lost create race (another server created the ConfigMap between
    /// this server's lookup and its create): `AlreadyExists` is success and
    /// the winner's date stands.
    #[tokio::test]
    async fn lost_create_race_is_success_and_keeps_the_winners_date() {
        let p = pipeline_with_kube_system().await;
        let now = SystemTime::UNIX_EPOCH + LATE_UTC;
        let won = Box::pin(p.ensure_legacy_token_tracking(now))
            .await
            .expect("winner");
        assert_eq!(won, LegacyTokenTracking::Created("2026-12-10".to_owned()));
        let before = tracking(&p)
            .await
            .map(|c| (c.data, c.metadata.resource_version));
        let later = now + Duration::from_secs(86_400);
        let lost = Box::pin(p.create_legacy_token_tracking(later)).await;
        assert!(
            matches!(lost, Ok(LegacyTokenTracking::Present)),
            "a lost create race (AlreadyExists) must be success: {lost:?}"
        );
        let after = tracking(&p)
            .await
            .map(|c| (c.data, c.metadata.resource_version));
        assert_eq!(after, before);
    }

    /// Upstream `time.Parse("2006-01-02", _)` acceptance.
    #[test]
    fn tracking_date_matches_upstream_date_format() {
        for ok in [
            "2026-12-10",
            "2024-02-29",
            "2000-02-29",
            "0001-01-01",
            "9999-12-31",
        ] {
            assert!(is_tracking_date(ok), "{ok:?} must be a valid date");
        }
        for bad in [
            "",
            "not-a-date",
            "2026-12-1",
            "2026-1-10",
            "26-12-10",
            "2026-12-10Z",
            "2026/12/10",
            "2026-13-01",
            "2026-00-10",
            "2026-12-00",
            "2026-04-31",
            "2023-02-29",
            "1900-02-29",
            "+026-12-10",
            "2026-12-10 ",
        ] {
            assert!(!is_tracking_date(bad), "{bad:?} must not be a valid date");
        }
    }

    /// Upstream `controller.go:192-204`: a `since` that is not a valid date
    /// (or missing, or no `data` at all) is rewritten to today's UTC date;
    /// every other key is kept.
    #[tokio::test]
    async fn unparsable_since_is_repaired_to_the_utc_date() {
        let note = || ("operator-note".to_owned(), "keep".to_owned());
        let cases: [(&str, Option<BTreeMap<String, String>>); 5] = [
            ("not-a-date", since_and_note("not-a-date")),
            ("2023-02-29", since_and_note("2023-02-29")),
            ("empty", since_and_note("")),
            ("missing key", Some(BTreeMap::from([note()]))),
            ("no data", None),
        ];
        for (case, data) in cases {
            let p = pipeline_with_kube_system().await;
            let kept_note = data
                .as_ref()
                .is_some_and(|d| d.contains_key("operator-note"));
            seed(&p, data).await;
            let r = Box::pin(p.ensure_legacy_token_tracking(SystemTime::UNIX_EPOCH + LATE_UTC))
                .await
                .expect("ensure");
            let mut want = BTreeMap::from([(
                LEGACY_TOKEN_TRACKING_SINCE_KEY.to_owned(),
                "2026-12-10".to_owned(),
            )]);
            if kept_note {
                want.extend([note()]);
            }
            assert_eq!(
                tracking(&p).await.and_then(|c| c.data),
                Some(want),
                "{case}: an unparsable since must be repaired to today's UTC date (pass: {r:?})"
            );
            assert_eq!(
                r,
                LegacyTokenTracking::Repaired("2026-12-10".to_owned()),
                "{case}"
            );
        }
    }

    /// A repair racing another writer: the stale read loses on its
    /// `resourceVersion` (`Conflict` is success) and the other writer's
    /// date stands.
    #[tokio::test]
    async fn repair_losing_to_a_concurrent_writer_is_success_and_writes_nothing() {
        let p = pipeline_with_kube_system().await;
        let stale = seed(&p, since_and_note("not-a-date")).await;
        let mut fixed = stale.clone();
        fixed.data = since_and_note("2025-06-07");
        let id = admin();
        Box::pin(p.update::<ConfigMap>(
            LEGACY_TOKEN_TRACKING_NAMESPACE,
            LEGACY_TOKEN_TRACKING_CONFIGMAP,
            fixed,
            UpdateMode::Main,
            &WriteOpts::new(&id, false),
        ))
        .await
        .expect("concurrent writer");
        let before = tracking(&p)
            .await
            .map(|c| (c.data, c.metadata.resource_version));
        let r = Box::pin(p.repair_legacy_token_tracking(stale, SystemTime::UNIX_EPOCH + LATE_UTC))
            .await;
        assert!(
            matches!(r, Ok(LegacyTokenTracking::Present)),
            "a repair losing its resourceVersion race (Conflict) must be success: {r:?}"
        );
        assert_eq!(
            tracking(&p)
                .await
                .map(|c| (c.data, c.metadata.resource_version)),
            before
        );
    }

    /// HA: two servers (two pipelines over one replicated store) create
    /// concurrently on different days. Both passes succeed, exactly one
    /// creates, and the stored date is the winner's (upstream
    /// `controller.go:183-185`: create-only, first writer wins).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn two_servers_racing_to_create_store_one_date_without_error() {
        for _ in 0..16 {
            let store = MvccCacher::new();
            let a = Arc::new(ApiPipeline::new(store.clone()));
            let b = Arc::new(ApiPipeline::new(store));
            create_kube_system(&a).await;
            let day1 = SystemTime::UNIX_EPOCH + LATE_UTC;
            let day2 = day1 + Duration::from_secs(86_400);
            let (ra, rb) = tokio::join!(
                tokio::spawn({
                    let a = Arc::clone(&a);
                    async move { Box::pin(a.create_legacy_token_tracking(day1)).await }
                }),
                tokio::spawn({
                    let b = Arc::clone(&b);
                    async move { Box::pin(b.create_legacy_token_tracking(day2)).await }
                }),
            );
            let (ra, rb) = (ra.expect("join a"), rb.expect("join b"));
            let created: Vec<String> = [&ra, &rb]
                .into_iter()
                .filter_map(|r| match r {
                    Ok(LegacyTokenTracking::Created(d)) => Some(d.clone()),
                    _ => None,
                })
                .collect();
            assert!(
                ra.is_ok() && rb.is_ok() && created.len() == 1,
                "two racing creators: both must succeed and exactly one create: {ra:?} {rb:?}"
            );
            for p in [&a, &b] {
                assert_eq!(
                    tracking(p)
                        .await
                        .and_then(|c| c.data)
                        .and_then(|d| d.get(LEGACY_TOKEN_TRACKING_SINCE_KEY).cloned()),
                    created.first().cloned(),
                    "both servers must read the winner's date"
                );
            }
        }
    }

    /// Startup never waits: the controller runs in the background, a pass
    /// failing because `kube-system` is missing is retried, and the
    /// ConfigMap appears (dated today, UTC) once the namespace exists; a
    /// stop ends it at once.
    #[tokio::test]
    async fn controller_retries_until_kube_system_exists_then_creates() {
        let p = Arc::new(lifecycle_pipeline());
        let first = Box::pin(p.ensure_legacy_token_tracking(SystemTime::now())).await;
        assert!(first.is_err(), "no kube-system yet: {first:?}");
        let (stop_tx, stop_rx) = watch::channel(None);
        let ctl = tokio::spawn(Arc::clone(&p).run_legacy_token_tracking(stop_rx));
        let before = crate::auth::utc_date(SystemTime::now());
        create_kube_system(&p).await;
        let deadline = Instant::now() + RETRY_FIRST * 10;
        let cm = loop {
            if let Some(cm) = tracking(&p).await {
                break cm;
            }
            assert!(
                Instant::now() < deadline,
                "the controller must create the tracking ConfigMap once kube-system exists"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        };
        let after = crate::auth::utc_date(SystemTime::now());
        let since = cm
            .data
            .as_ref()
            .and_then(|d| d.get(LEGACY_TOKEN_TRACKING_SINCE_KEY))
            .cloned()
            .unwrap_or_default();
        assert!(since == before || since == after, "{since:?}");
        stop_tx.send_replace(Some(Instant::now()));
        tokio::time::timeout(Duration::from_secs(2), ctl)
            .await
            .expect("stops at once")
            .expect("joins");
    }
}
