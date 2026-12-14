//! F-332 r8 regressions on the informer-wired CronJob controller: real
//! informers over mock clients, the controller's handlers and wake-up timer
//! on a manual clock, and the workers held: each test drains the workqueue
//! itself and runs upstream `sync` per key, so it controls exactly when a
//! worker runs relative to informer events and the clock.

#![allow(clippy::unwrap_used, clippy::too_many_lines)] // test-only module

use std::sync::atomic::{AtomicUsize, Ordering};

use rk_api_batch::JobCondition;
use rk_api_meta::ObjectMeta;
use rk_client_api::mock::{MockClient, MockWatchHandle, MockWatchStream};
use rk_client_api::{
    ClientWatchEvent, ContentFormat, ObjectRef, RawObject, RequestContext, ResourceObject,
    Subresource,
};
use rk_controller_runtime::{LiveWriteSink, ManualRuntimeClock};
use rk_informer::{InformerClock, InformerConfig, ManualClock, ShutdownController};

use super::*;

const NS: &str = "snazzycats";
const NAME: &str = "mycronjob";
const UID: &str = "1a2b3c";
/// 2026-04-01T00:00:00Z.
const D: i64 = 1_775_001_600;

type Ctrl = Arc<Controller<ObjectKey, CronJobController<MockClient, LiveWriteSink<MockClient>>>>;

fn cron(schedule: &str, created: i64) -> CronJob {
    let mut cj = CronJob::default();
    cj.metadata.name = NAME.to_owned();
    cj.metadata.namespace = NS.to_owned();
    cj.metadata.uid = UID.to_owned();
    cj.metadata.creation_timestamp = Time::from_unix_seconds(created);
    cj.spec.schedule = schedule.to_owned();
    cj.spec.concurrency_policy = "Allow".to_owned();
    cj.spec.job_template.spec.template.metadata.labels =
        Some([("foo".to_owned(), "bar".to_owned())].into());
    cj
}

fn owned_job(cj: &CronJob, name: &str) -> Job {
    Job {
        metadata: ObjectMeta {
            namespace: NS.to_owned(),
            name: name.to_owned(),
            uid: format!("{name}-uid"),
            owner_references: vec![new_controller_ref(cj)],
            ..ObjectMeta::default()
        },
        ..Job::default()
    }
}

fn raw<T: ResourceObject>(obj: &T, rv: &str) -> RawObject {
    RawObject::from_body(obj.encode(ContentFormat::Json).unwrap()).with_resource_version(rv)
}

fn seed<T: ResourceObject>(mock: &MockClient, obj: &T) {
    mock.seed_object(&obj.object_ref().unwrap(), raw(obj, "1"))
        .unwrap();
}

/// The controller under test and everything that feeds it.
struct Wired {
    ctrl: Ctrl,
    clock: Arc<ManualRuntimeClock>,
    api: MockClient,
    cj_watch: MockWatchHandle,
    job_watch: MockWatchHandle,
    cj_events: Arc<AtomicUsize>,
    job_events: Arc<AtomicUsize>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
    _guards: (
        rk_informer::SyncHandlerGuard<CronJobObj>,
        rk_informer::SyncHandlerGuard<JobObj>,
    ),
    _shutdown: ShutdownController,
}

impl Wired {
    /// Starts informers holding `cj` and `jobs` with the clock at
    /// `now_secs`, then drops the startup keys unsynced (no wake-up armed).
    async fn start(cj: &CronJob, jobs: &[Job], now_secs: i64) -> Self {
        let clock = ManualRuntimeClock::with_offsets(Duration::ZERO, now_secs);
        let api = MockClient::with_format(ContentFormat::Json);
        let cj_mock = MockClient::with_format(ContentFormat::Json);
        let job_mock = MockClient::with_format(ContentFormat::Json);
        let cj_obj = Kube::new(cj.clone());
        seed(&api, &cj_obj);
        seed(&cj_mock, &cj_obj);
        for j in jobs {
            let j = Kube::new(j.clone());
            seed(&api, &j);
            seed(&job_mock, &j);
        }
        let (cj_watch, cj_stream) = MockWatchStream::pair();
        let (job_watch, job_stream) = MockWatchStream::pair();
        cj_mock.enqueue_watch(cj_stream);
        job_mock.enqueue_watch(job_stream);
        let config =
            || InformerConfig::new().with_clock(InformerClock::Manual(ManualClock::instant()));
        let inf = CronJobInformers {
            cronjobs: SharedIndexInformer::new(config()).unwrap(),
            jobs: SharedIndexInformer::new(config()).unwrap(),
        };
        let ctx = ControllerContext::new(
            api.clone(),
            LiveWriteSink::new(api.clone()),
            RequestContext::default(),
            RuntimeClock::Manual(Arc::clone(&clock)),
        );
        let ctrl = CronJobController::new(ctx, &inf)
            .with_local_zone(Location::utc())
            .into_controller(ControllerConfig::new("cronjob-f332-r8"), &inf)
            .unwrap();
        // Registered after the controller's handlers: a count here means the
        // controller has handled the event.
        let (cj_events, job_events) =
            (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let n = Arc::clone(&cj_events);
        let g1 = inf.cronjobs.add_sync_handler(move |_| {
            n.fetch_add(1, Ordering::SeqCst);
        });
        let n = Arc::clone(&job_events);
        let g2 = inf.jobs.add_sync_handler(move |_| {
            n.fetch_add(1, Ordering::SeqCst);
        });
        let shutdown = ShutdownController::new();
        let mut tasks = Vec::new();
        for (informer_cj, client) in [(true, cj_mock), (false, job_mock)] {
            let sig = shutdown.signal();
            let inf = inf.clone();
            tasks.push(tokio::spawn(async move {
                let _ended = if informer_cj {
                    Box::pin(inf.cronjobs.run(&client, sig)).await
                } else {
                    Box::pin(inf.jobs.run(&client, sig)).await
                };
            }));
        }
        inf.cronjobs.wait_for_sync().await.unwrap();
        inf.jobs.wait_for_sync().await.unwrap();
        let w = Self {
            ctrl,
            clock,
            api,
            cj_watch,
            job_watch,
            cj_events,
            job_events,
            tasks,
            _guards: (g1, g2),
            _shutdown: shutdown,
        };
        w.wait_events(1, jobs.len()).await;
        let queue = w.ctrl.queue();
        while let Some(g) = queue.try_get() {
            g.done();
        }
        w
    }

    /// Waits until the handlers have seen `cj` CronJob and `job` Job events.
    async fn wait_events(&self, cj: usize, job: usize) {
        let ok = tokio::time::timeout(Duration::from_secs(10), async {
            while self.cj_events.load(Ordering::SeqCst) < cj
                || self.job_events.load(Ordering::SeqCst) < job
            {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
        assert!(ok.is_ok(), "informer events not delivered");
    }

    /// Delivers a CronJob event and waits for the controller to handle it.
    async fn modify_cron_job(&self, cj: &CronJob, rv: &str) {
        let seen = self.cj_events.load(Ordering::SeqCst);
        let obj = Kube::new(cj.clone());
        assert!(
            self.cj_watch
                .push_event(ClientWatchEvent::Modified(raw(&obj, rv)))
        );
        self.wait_events(seen + 1, 0).await;
    }

    /// Delivers a Job event and waits for the controller to handle it.
    async fn modify_job(&self, job: &Job, rv: &str) {
        let seen = self.job_events.load(Ordering::SeqCst);
        let obj = Kube::new(job.clone());
        assert!(
            self.job_watch
                .push_event(ClientWatchEvent::Modified(raw(&obj, rv)))
        );
        self.wait_events(0, seen + 1).await;
    }

    /// Waits (real time, bounded) for a key in the workqueue: the timer
    /// task enqueues asynchronously after a clock advance.
    async fn wait_queued(&self) -> bool {
        let queue = self.ctrl.queue();
        tokio::time::timeout(Duration::from_secs(5), async {
            while queue.is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .is_ok()
    }

    /// One held worker pass: every ready key is synced once (no clock
    /// change). Returns how many keys ran.
    async fn drain(&self) -> usize {
        let queue = self.ctrl.queue();
        let mut ran = 0;
        while let Some(g) = queue.try_get() {
            let key = g.key().clone();
            let _action = Box::pin(self.ctrl.reconciler().sync(&key)).await;
            g.done();
            ran += 1;
        }
        ran
    }

    /// The Job named for schedule time `scheduled`, if the controller
    /// created it.
    async fn job_for(&self, scheduled: i64) -> Option<Job> {
        self.api
            .get_typed::<JobObj>(
                &RequestContext::default(),
                NamespaceScope::namespaced(NS),
                &format!("{NAME}-{}", scheduled.div_euclid(60)),
                &GetOptions::default(),
            )
            .await
            .ok()
            .map(|j| j.0)
    }

    /// The last status the controller wrote, if any.
    async fn written_status(&self) -> Option<CronJob> {
        let target = ObjectRef::new(CronJobObj::gvr(), NamespaceScope::namespaced(NS), NAME);
        self.api
            .get_subresource_typed::<CronJobObj>(
                &RequestContext::default(),
                &target,
                &Subresource::Status,
                &GetOptions::default(),
            )
            .await
            .ok()
            .map(|c| c.0)
    }

    fn stop(self) {
        for t in &self.tasks {
            t.abort();
        }
    }
}

/// F-332-R7-2: a binding `startingDeadlineSeconds` with an advancing clock.
/// `* * * 1-4 *` (UTC), created 2025-04-30T23:50:00Z, deadline 28944120 s,
/// now 2026-04-01T00:00:00Z: the lower bound (now − deadline, which moves
/// with every reconcile's clock) is 04-30 23:58:00 plus the clock's
/// fraction. Upstream's estimate is two missed times
/// (`Δ` = 04-30 23:59 → 01-01 00:00), so its walk visits all 129,601
/// matching minutes to now and creates the Job for now. With the clock
/// advancing 1 ms per reconcile, the Job for 2026-04-01T00:00:00Z is
/// created within 300 reconciles (r7's batches restarted on every new
/// clock reading and never finished).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn f332_r7_2_advancing_clock_with_a_binding_deadline_creates_the_job() {
    let mut cj = cron("* * * 1-4 *", 1_746_057_000);
    cj.spec.starting_deadline_seconds = Some(28_944_120);
    let w = Box::pin(Wired::start(&cj, &[], D)).await;
    let mut created = None;
    for _ in 0..300 {
        w.clock.advance(Duration::from_millis(1));
        let key = ObjectKey::namespaced(NS, NAME);
        let _action = Box::pin(w.ctrl.reconciler().sync(&key)).await;
        created = w.job_for(D).await;
        if created.is_some() {
            break;
        }
        assert!(
            w.job_for(D + 60).await.is_none(),
            "a later minute's Job was created instead of now's"
        );
    }
    let created = created
        .expect("no Job for 2026-04-01T00:00:00Z after 300 reconciles with an advancing clock");
    let annotations = created.metadata.annotations.unwrap_or_default();
    assert_eq!(
        annotations
            .get(SCHEDULED_TIMESTAMP_ANNOTATION)
            .map(String::as_str),
        Some("2026-04-01T00:00:00Z")
    );
    w.stop();
}

/// F-332-R7-3: a schedule edit due before the worker runs. `0 0 * * *` last
/// run at midnight, edited at 12:59:59 to `0 * * * *`; the worker is held
/// until 13:00:00.200 and no other event arrives. Upstream's handler
/// computes the wake-up from the event-time clock (13:00:00.100), so the
/// worker that runs at 13:00:00.200 creates the 13:00 Job.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn f332_r7_3_schedule_edit_due_before_the_worker_runs_creates_the_job() {
    const ONE_PM: i64 = D + 13 * 3600;
    let mut cj = cron("0 0 * * *", D - 86_400);
    cj.status.last_schedule_time = Some(Time::from_unix_seconds(D));
    let w = Box::pin(Wired::start(&cj, &[], ONE_PM - 1)).await;
    let mut edited = cj.clone();
    edited.spec.schedule = "0 * * * *".to_owned();
    w.modify_cron_job(&edited, "100").await;
    w.clock.advance(Duration::from_millis(1_200));
    assert!(w.wait_queued().await, "no wake-up for the edited schedule");
    w.drain().await;
    let created = w
        .job_for(ONE_PM)
        .await
        .expect("no 13:00 Job: the schedule edit skipped the first activation");
    assert_eq!(
        created
            .metadata
            .annotations
            .unwrap_or_default()
            .get(SCHEDULED_TIMESTAMP_ANNOTATION)
            .map(String::as_str),
        Some("2026-04-01T13:00:00Z")
    );
    let status = w.written_status().await.expect("status written");
    assert_eq!(
        status.status.last_schedule_time,
        Some(Time::from_unix_seconds(ONE_PM))
    );
    w.stop();
}

/// F-332-R7-4: an owned Job's completion coalesced with a schedule edit (to
/// a time next year), in both orders, with the worker held and the clock
/// fixed. Upstream's `updateJob` enqueues a real sync whatever the
/// schedule handler does, so the one reconcile removes the Job from
/// `status.active` and records `lastSuccessfulTime`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn f332_r7_4_job_completion_coalesced_with_a_schedule_edit_updates_status() {
    const COMPLETED: i64 = D + 1_800;
    let mut failures = Vec::new();
    for job_first in [false, true] {
        let mut cj = cron("0 0 * * *", D - 86_400);
        cj.status.last_schedule_time = Some(Time::from_unix_seconds(D));
        let running = owned_job(&cj, &format!("{NAME}-{}", D / 60));
        cj.status.active = vec![object_ref(&running)];
        let w = Box::pin(Wired::start(&cj, std::slice::from_ref(&running), D + 3_600)).await;
        let mut edited = cj.clone();
        edited.spec.schedule = "0 0 1 1 *".to_owned();
        let mut done = running.clone();
        done.status.completion_time = Some(Time::from_unix_seconds(COMPLETED));
        done.status.conditions = vec![JobCondition {
            type_: "Complete".to_owned(),
            status: "True".to_owned(),
            ..JobCondition::default()
        }];
        if job_first {
            w.modify_job(&done, "100").await;
            w.modify_cron_job(&edited, "101").await;
        } else {
            w.modify_cron_job(&edited, "100").await;
            w.modify_job(&done, "101").await;
        }
        let ran = w.drain().await;
        // Both orders are checked before failing, so either one shows.
        let got = w
            .written_status()
            .await
            .map(|c| (c.status.active, c.status.last_successful_time));
        w.stop();
        if got != Some((Vec::new(), Some(Time::from_unix_seconds(COMPLETED)))) {
            failures.push(format!(
                "job_first={job_first}: after {ran} reconcile(s) the written status is {got:?}"
            ));
        }
    }
    assert!(
        failures.is_empty(),
        "the Job completion was not reconciled: {failures:?}"
    );
}
