//! Ports of the upstream CronJob controller unit tests
//! (`pkg/controller/cronjob/{cronjob_controllerv2,utils}_test.go`,
//! Kubernetes v1.37.3). Every test keeps the upstream test name and every
//! table row keeps the upstream case name.
//!
//! Ported: `TestControllerV2SyncCronJob` (all 74 rows, generated from the
//! Go table), `TestControllerV2CleanupFinishedJobs`,
//! `TestControllerV2JobAlreadyExistsButNotInActiveStatus`,
//! `TestControllerV2JobAlreadyExistsButDifferentOwner`,
//! `TestMostRecentScheduleTime`, `TestNextScheduleTimeDuration`,
//! `TestByJobStartTime`, `TestGetJobFromTemplate2`.
//!
//! Not ported: `TestControllerV2UpdateCronJob` (a fake delaying queue; the
//! handler is covered through the manager suite),
//! `TestControllerV2ProcessNextItemClearFailureRate` (the rate limiter is
//! `rk-controller-runtime`'s) and `TestNextScheduleTime` (its rows are the
//! `includeSDS` rows of `TestMostRecentScheduleTime`).

#![allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::too_many_lines)] // BCE: test-only module; fixture slices are indexed at literal positions

use std::sync::Mutex;

use rk_api_batch::JobCondition;
use rk_api_meta::Status;
use rk_client_api::ClientError;

use super::*;

/// Go's zero `time.Time` as Unix seconds (`0001-01-01T00:00:00Z`).
const GO_ZERO: i64 = -62_135_596_800;
const TOP_OF_THE_HOUR: i64 = 1_463_652_000; // 2016-05-19T10:00:00Z
const JUST_BEFORE_THE_HOUR: i64 = TOP_OF_THE_HOUR - 60;
const JUST_AFTER_THE_PRIOR_HOUR: i64 = TOP_OF_THE_HOUR - 59 * 60;
const JUST_BEFORE_THE_PRIOR_HOUR: i64 = TOP_OF_THE_HOUR - 61 * 60;
const JUST_AFTER_THE_HOUR: i64 = TOP_OF_THE_HOUR + 60;
const DELTA: Duration = Duration::from_millis(100);

fn status_err(code: i32, reason: &str, message: &str) -> ControllerError {
    client_err(ClientError::from_status(Status {
        status: "Failure".to_owned(),
        message: message.to_owned(),
        reason: reason.to_owned(),
        code,
        ..Status::default()
    }))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CreateErr {
    None,
    AlreadyExists,
    NamespaceTerminating,
    Internal,
}

/// `fakeJobControl` + `fakeCJControl`.
struct Fake {
    /// `fakeJobControl.Job`: what every `GetJob` returns.
    job: Option<Job>,
    /// `fakeJobControl.Err`: fails `GetJob` and `DeleteJob`.
    err: bool,
    create_err: CreateErr,
    /// `fakeCJControl.CronJob`.
    real_cj: CronJob,
    created: Mutex<Vec<Job>>,
    deleted: Mutex<Vec<String>>,
    deleted_uids: Mutex<Vec<(String, String, Option<String>)>>,
    /// `(name, resourceVersion precondition)` of every delete attempt.
    delete_rvs: Mutex<Vec<(String, Option<String>)>>,
    /// Jobs whose live object changed after it was observed (orphaned or
    /// reparented under the same UID): a delete pinned to the observed
    /// `resourceVersion` fails with `409 Conflict` and deletes nothing.
    changed: Vec<String>,
}

impl Fake {
    fn new(real_cj: CronJob) -> Self {
        Self {
            job: None,
            err: false,
            create_err: CreateErr::None,
            real_cj,
            created: Mutex::new(Vec::new()),
            deleted: Mutex::new(Vec::new()),
            deleted_uids: Mutex::new(Vec::new()),
            delete_rvs: Mutex::new(Vec::new()),
            changed: Vec::new(),
        }
    }
}

impl JobControl for Fake {
    async fn get_job(&self, _namespace: &str, _name: &str) -> Result<Job, ControllerError> {
        if self.err {
            return Err(status_err(400, "BadRequest", "request is invalid"));
        }
        Ok(self.job.clone().unwrap_or_default())
    }

    async fn create_job(&self, mut job: Job) -> Result<Job, ControllerError> {
        match self.create_err {
            CreateErr::None => {}
            CreateErr::AlreadyExists => {
                return Err(status_err(
                    409,
                    "AlreadyExists",
                    "job.batch \"\" already exists",
                ));
            }
            CreateErr::NamespaceTerminating => {
                let mut status = Status {
                    status: "Failure".to_owned(),
                    reason: "Forbidden".to_owned(),
                    code: 403,
                    ..Status::default()
                };
                let mut details = rk_api_meta::StatusDetails::default();
                details.causes.push(rk_api_meta::StatusCause {
                    reason: "NamespaceTerminating".to_owned(),
                    message: "namespace default is being terminated".to_owned(),
                    field: "metadata.namespace".to_owned(),
                });
                status.details = Some(Box::new(details));
                return Err(client_err(ClientError::from_status(status)));
            }
            CreateErr::Internal => {
                return Err(status_err(
                    500,
                    "InternalError",
                    "quota for # of jobs reached",
                ));
            }
        }
        self.created.lock().unwrap().push(job.clone());
        job.metadata.uid = "test-uid".to_owned();
        Ok(job)
    }

    async fn delete_job(
        &self,
        namespace: &str,
        name: &str,
        uid: Option<&str>,
        resource_version: Option<&str>,
    ) -> Result<(), ControllerError> {
        if self.err {
            return Err(status_err(400, "BadRequest", "request is invalid"));
        }
        self.delete_rvs
            .lock()
            .unwrap()
            .push((name.to_owned(), resource_version.map(str::to_owned)));
        if resource_version.is_some() && self.changed.iter().any(|c| c == name) {
            return Err(status_err(
                409,
                "Conflict",
                "Precondition failed: resourceVersion",
            ));
        }
        self.deleted.lock().unwrap().push(name.to_owned());
        self.deleted_uids.lock().unwrap().push((
            namespace.to_owned(),
            name.to_owned(),
            uid.map(str::to_owned),
        ));
        Ok(())
    }

    async fn get_cron_job(&self, namespace: &str, name: &str) -> Result<CronJob, ControllerError> {
        if name == self.real_cj.metadata.name && namespace == self.real_cj.metadata.namespace {
            Ok(self.real_cj.clone())
        } else {
            Err(status_err(404, "NotFound", "cronjobs not found"))
        }
    }
}

fn block_on<F: Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(f)
}

/// Upstream `cronJob()`.
fn cron_job() -> CronJob {
    let mut cj = CronJob::default();
    cj.metadata.name = "mycronjob".to_owned();
    cj.metadata.namespace = "snazzycats".to_owned();
    cj.metadata.uid = "1a2b3c".to_owned();
    cj.metadata.creation_timestamp = Time::from_unix_seconds(JUST_BEFORE_THE_HOUR);
    cj.spec.schedule = "* * * * ?".to_owned();
    cj.spec.concurrency_policy = "Allow".to_owned();
    cj.spec.job_template.metadata.labels = Some([("a".to_owned(), "b".to_owned())].into());
    cj.spec.job_template.metadata.annotations = Some([("x".to_owned(), "y".to_owned())].into());
    cj.spec.job_template.spec.parallelism = Some(1);
    cj.spec.job_template.spec.completions = Some(1);
    cj.spec.job_template.spec.template.metadata.labels =
        Some([("foo".to_owned(), "bar".to_owned())].into());
    cj
}

fn wall(nanos_since_epoch: Option<i128>) -> Wall {
    match nanos_since_epoch {
        None => Wall::secs(GO_ZERO),
        Some(n) => Wall {
            secs: i64::try_from(n.div_euclid(1_000_000_000)).unwrap(),
            nanos: u32::try_from(n.rem_euclid(1_000_000_000)).unwrap(),
        },
    }
}

fn secs(nanos_since_epoch: Option<i128>) -> i64 {
    wall(nanos_since_epoch).secs
}

#[derive(Clone, Copy)]
struct Case {
    name: &'static str,
    // cj spec
    concurrency_policy: &'static str,
    suspend: bool,
    schedule: &'static str,
    time_zone: Option<&'static str>,
    /// `None` is upstream's `noDead`; the Go zero value is `Some(0)`.
    deadline: Option<i64>,
    successful_jobs_history_limit: Option<i32>,
    // cj status
    ran_previously: bool,
    still_active: bool,
    // environment (nanoseconds since the Unix epoch; `None` = Go zero time)
    cronjob_creation_time: Option<i128>,
    job_creation_time: Option<i128>,
    last_schedule_time: Option<i128>,
    now: Option<i128>,
    job_create_error: CreateErr,
    job_get_err: bool,
    // expectations
    expect_create: bool,
    expect_delete: bool,
    expect_completed: bool,
    /// Never asserted upstream either (the Go test compares against
    /// `cjc.Updates`, which `syncCronJob` never fills); kept for the record.
    #[allow(dead_code)]
    expect_active: usize,
    expected_warnings: usize,
    expect_err: bool,
    /// Expected requeue in nanoseconds.
    expect_requeue_after: Option<u64>,
    expect_update_status: bool,
    job_still_not_found_in_lister: bool,
    job_present_in_cj_active_status: bool,
}

const D: Case = Case {
    name: "",
    concurrency_policy: "",
    suspend: false,
    schedule: "",
    time_zone: None,
    deadline: Some(0),
    successful_jobs_history_limit: None,
    ran_previously: false,
    still_active: false,
    cronjob_creation_time: None,
    job_creation_time: None,
    last_schedule_time: None,
    now: None,
    job_create_error: CreateErr::None,
    job_get_err: false,
    expect_create: false,
    expect_delete: false,
    expect_completed: false,
    expect_active: 0,
    expected_warnings: 0,
    expect_err: false,
    expect_requeue_after: None,
    expect_update_status: false,
    job_still_not_found_in_lister: false,
    job_present_in_cj_active_status: false,
};

/// The `TestControllerV2SyncCronJob` table, row for row.
#[rustfmt::skip]
fn sync_cases() -> Vec<Case> {
    vec![
        Case { name: "never ran, not valid schedule, A", concurrency_policy: "Allow", schedule: "obvious error schedule", deadline: None, job_creation_time: Some(1463648460000000000), now: Some(1463651940000000000), expected_warnings: 1, job_present_in_cj_active_status: true, ..D },
        Case { name: "never ran, not valid schedule, F", concurrency_policy: "Forbid", schedule: "obvious error schedule", deadline: None, job_creation_time: Some(1463648460000000000), now: Some(1463651940000000000), expected_warnings: 1, job_present_in_cj_active_status: true, ..D },
        Case { name: "never ran, not valid schedule, R", concurrency_policy: "Forbid", schedule: "obvious error schedule", deadline: None, job_creation_time: Some(1463648460000000000), now: Some(1463651940000000000), expected_warnings: 1, job_present_in_cj_active_status: true, ..D },
        Case { name: "never ran, not valid time zone", concurrency_policy: "Allow", schedule: "0 * * * ?", time_zone: Some("bad timezone"), deadline: None, job_creation_time: Some(1463648460000000000), now: Some(1463651940000000000), expected_warnings: 1, job_present_in_cj_active_status: true, ..D },
        Case { name: "never ran, not time, A", concurrency_policy: "Allow", schedule: "0 * * * ?", deadline: None, job_creation_time: Some(1463648460000000000), now: Some(1463651940000000000), expect_requeue_after: Some(60100000000), job_present_in_cj_active_status: true, ..D },
        Case { name: "never ran, not time, F", concurrency_policy: "Forbid", schedule: "0 * * * ?", deadline: None, job_creation_time: Some(1463648460000000000), now: Some(1463651940000000000), expect_requeue_after: Some(60100000000), job_present_in_cj_active_status: true, ..D },
        Case { name: "never ran, not time, R", concurrency_policy: "Replace", schedule: "0 * * * ?", deadline: None, job_creation_time: Some(1463648460000000000), now: Some(1463651940000000000), expect_requeue_after: Some(60100000000), job_present_in_cj_active_status: true, ..D },
        Case { name: "never ran, not time in zone", concurrency_policy: "Allow", schedule: "0 * * * ?", time_zone: Some("America/New_York"), deadline: None, job_creation_time: Some(1463648460000000000), now: Some(1463651940000000000), expect_requeue_after: Some(60100000000), job_present_in_cj_active_status: true, ..D },
        Case { name: "never ran, is time, A", concurrency_policy: "Allow", schedule: "0 * * * ?", deadline: None, job_creation_time: Some(1463648460000000000), now: Some(1463652060000000000), expect_create: true, expect_active: 1, expect_requeue_after: Some(3540100000000), expect_update_status: true, job_present_in_cj_active_status: true, ..D },
        Case { name: "never ran, is time, F", concurrency_policy: "Forbid", schedule: "0 * * * ?", deadline: None, job_creation_time: Some(1463648460000000000), now: Some(1463652060000000000), expect_create: true, expect_active: 1, expect_requeue_after: Some(3540100000000), expect_update_status: true, job_present_in_cj_active_status: true, ..D },
        Case { name: "never ran, is time, R", concurrency_policy: "Replace", schedule: "0 * * * ?", deadline: None, job_creation_time: Some(1463648460000000000), now: Some(1463652060000000000), expect_create: true, expect_active: 1, expect_requeue_after: Some(3540100000000), expect_update_status: true, job_present_in_cj_active_status: true, ..D },
        Case { name: "never ran, is time in zone, but time zone disabled", concurrency_policy: "Allow", schedule: "0 * * * ?", time_zone: Some("America/New_York"), deadline: None, job_creation_time: Some(1463648460000000000), now: Some(1463652060000000000), expect_create: true, expect_active: 1, expect_requeue_after: Some(3540100000000), expect_update_status: true, job_present_in_cj_active_status: true, ..D },
        Case { name: "never ran, is time in zone", concurrency_policy: "Allow", schedule: "0 * * * ?", time_zone: Some("America/New_York"), deadline: None, job_creation_time: Some(1463648460000000000), now: Some(1463652060000000000), expect_create: true, expect_active: 1, expect_requeue_after: Some(3540100000000), expect_update_status: true, job_present_in_cj_active_status: true, ..D },
        Case { name: "never ran, is time in zone, but TZ is also set in schedule", concurrency_policy: "Allow", schedule: "TZ=UTC 0 * * * ?", time_zone: Some("America/New_York"), deadline: None, job_creation_time: Some(1463648460000000000), now: Some(1463652060000000000), expect_create: true, expected_warnings: 1, expect_requeue_after: Some(3540100000000), expect_update_status: true, job_present_in_cj_active_status: true, ..D },
        Case { name: "never ran, is time, suspended", concurrency_policy: "Allow", suspend: true, schedule: "0 * * * ?", deadline: None, job_creation_time: Some(1463648460000000000), now: Some(1463652060000000000), job_present_in_cj_active_status: true, ..D },
        Case { name: "never ran, is time, past deadline", concurrency_policy: "Allow", schedule: "0 * * * ?", deadline: Some(10), job_creation_time: Some(1463648460000000000), now: Some(1463652720000000000), expect_requeue_after: Some(2880100000000), job_present_in_cj_active_status: true, ..D },
        Case { name: "never ran, is time, not past deadline", concurrency_policy: "Allow", schedule: "0 * * * ?", deadline: Some(1_000_000), job_creation_time: Some(1463648460000000000), now: Some(1463652060000000000), expect_create: true, expect_active: 1, expect_requeue_after: Some(3540100000000), expect_update_status: true, job_present_in_cj_active_status: true, ..D },
        Case { name: "prev ran but done, not time, A", concurrency_policy: "Allow", schedule: "0 * * * ?", deadline: None, ran_previously: true, job_creation_time: Some(1463648460000000000), now: Some(1463651940000000000), expect_completed: true, expect_requeue_after: Some(60100000000), expect_update_status: true, job_present_in_cj_active_status: true, ..D },
        Case { name: "prev ran but done, not time, F", concurrency_policy: "Forbid", schedule: "0 * * * ?", deadline: None, ran_previously: true, job_creation_time: Some(1463648460000000000), now: Some(1463651940000000000), expect_completed: true, expect_requeue_after: Some(60100000000), expect_update_status: true, job_present_in_cj_active_status: true, ..D },
        Case { name: "prev ran but done, not time, R", concurrency_policy: "Replace", schedule: "0 * * * ?", deadline: None, ran_previously: true, job_creation_time: Some(1463648460000000000), now: Some(1463651940000000000), expect_completed: true, expect_requeue_after: Some(60100000000), expect_update_status: true, job_present_in_cj_active_status: true, ..D },
        Case { name: "prev ran but done, is time, A", concurrency_policy: "Allow", schedule: "0 * * * ?", deadline: None, ran_previously: true, job_creation_time: Some(1463648460000000000), now: Some(1463652060000000000), expect_create: true, expect_completed: true, expect_active: 1, expect_requeue_after: Some(3540100000000), expect_update_status: true, job_present_in_cj_active_status: true, ..D },
        Case { name: "prev ran but done, is time, create job failed, A", concurrency_policy: "Allow", schedule: "0 * * * ?", deadline: None, ran_previously: true, job_creation_time: Some(1463648460000000000), now: Some(1463652060000000000), job_create_error: CreateErr::AlreadyExists, expect_completed: true, expect_update_status: true, job_present_in_cj_active_status: true, ..D },
        Case { name: "prev ran but done, is time, job not present in CJ active status, create job failed, A", concurrency_policy: "Allow", schedule: "0 * * * ?", deadline: None, ran_previously: true, job_creation_time: Some(1463648460000000000), now: Some(1463652060000000000), job_create_error: CreateErr::AlreadyExists, expect_update_status: true, ..D },
        Case { name: "prev ran but done, is time, F", concurrency_policy: "Forbid", schedule: "0 * * * ?", deadline: None, ran_previously: true, job_creation_time: Some(1463648460000000000), now: Some(1463652060000000000), expect_create: true, expect_completed: true, expect_active: 1, expect_requeue_after: Some(3540100000000), expect_update_status: true, job_present_in_cj_active_status: true, ..D },
        Case { name: "prev ran but done, is time, R", concurrency_policy: "Replace", schedule: "0 * * * ?", deadline: None, ran_previously: true, job_creation_time: Some(1463648460000000000), now: Some(1463652060000000000), expect_create: true, expect_completed: true, expect_active: 1, expect_requeue_after: Some(3540100000000), expect_update_status: true, job_present_in_cj_active_status: true, ..D },
        Case { name: "prev ran but done, is time, suspended", concurrency_policy: "Allow", suspend: true, schedule: "0 * * * ?", deadline: None, ran_previously: true, job_creation_time: Some(1463648460000000000), now: Some(1463652060000000000), expect_completed: true, expect_update_status: true, job_present_in_cj_active_status: true, ..D },
        Case { name: "prev ran but done, is time, past deadline", concurrency_policy: "Allow", schedule: "0 * * * ?", deadline: Some(10), ran_previously: true, job_creation_time: Some(1463648460000000000), now: Some(1463652060000000000), expect_completed: true, expect_requeue_after: Some(3540100000000), expect_update_status: true, job_present_in_cj_active_status: true, ..D },
        Case { name: "prev ran but done, is time, not past deadline", concurrency_policy: "Allow", schedule: "0 * * * ?", deadline: Some(1_000_000), ran_previously: true, job_creation_time: Some(1463648460000000000), now: Some(1463652060000000000), expect_create: true, expect_completed: true, expect_active: 1, expect_requeue_after: Some(3540100000000), expect_update_status: true, job_present_in_cj_active_status: true, ..D },
        Case { name: "still active, not time, A", concurrency_policy: "Allow", schedule: "0 * * * ?", deadline: None, ran_previously: true, still_active: true, job_creation_time: Some(1463648460000000000), now: Some(1463651940000000000), expect_active: 1, expect_requeue_after: Some(60100000000), job_present_in_cj_active_status: true, ..D },
        Case { name: "still active, not time, F", concurrency_policy: "Forbid", schedule: "0 * * * ?", deadline: None, ran_previously: true, still_active: true, job_creation_time: Some(1463648460000000000), now: Some(1463651940000000000), expect_active: 1, expect_requeue_after: Some(60100000000), job_present_in_cj_active_status: true, ..D },
        Case { name: "still active, not time, R", concurrency_policy: "Replace", schedule: "0 * * * ?", deadline: None, ran_previously: true, still_active: true, job_creation_time: Some(1463648460000000000), now: Some(1463651940000000000), expect_active: 1, expect_requeue_after: Some(60100000000), job_present_in_cj_active_status: true, ..D },
        Case { name: "still active, is time, A", concurrency_policy: "Allow", schedule: "0 * * * ?", deadline: None, ran_previously: true, still_active: true, job_creation_time: Some(1463648460000000000), now: Some(1463652060000000000), expect_create: true, expect_active: 2, expect_requeue_after: Some(3540100000000), expect_update_status: true, job_present_in_cj_active_status: true, ..D },
        Case { name: "still active, is time, F", concurrency_policy: "Forbid", schedule: "0 * * * ?", deadline: None, ran_previously: true, still_active: true, job_creation_time: Some(1463648460000000000), now: Some(1463652060000000000), expect_active: 1, expect_requeue_after: Some(3540100000000), job_present_in_cj_active_status: true, ..D },
        Case { name: "still active, is time, R", concurrency_policy: "Replace", schedule: "0 * * * ?", deadline: None, ran_previously: true, still_active: true, job_creation_time: Some(1463648460000000000), now: Some(1463652060000000000), expect_create: true, expect_delete: true, expect_active: 1, expect_requeue_after: Some(3540100000000), expect_update_status: true, job_present_in_cj_active_status: true, ..D },
        Case { name: "still active, is time, get job failed, R", concurrency_policy: "Replace", schedule: "0 * * * ?", deadline: None, ran_previously: true, still_active: true, job_creation_time: Some(1463648460000000000), now: Some(1463652060000000000), job_get_err: true, expect_active: 1, expected_warnings: 1, job_present_in_cj_active_status: true, ..D },
        Case { name: "still active, is time, suspended", concurrency_policy: "Allow", suspend: true, schedule: "0 * * * ?", deadline: None, ran_previously: true, still_active: true, job_creation_time: Some(1463648460000000000), now: Some(1463652060000000000), expect_active: 1, job_present_in_cj_active_status: true, ..D },
        Case { name: "still active, is time, past deadline", concurrency_policy: "Allow", schedule: "0 * * * ?", deadline: Some(10), ran_previously: true, still_active: true, job_creation_time: Some(1463648460000000000), now: Some(1463652060000000000), expect_active: 1, expect_requeue_after: Some(3540100000000), job_present_in_cj_active_status: true, ..D },
        Case { name: "still active, is time, not past deadline", concurrency_policy: "Allow", schedule: "0 * * * ?", deadline: Some(1_000_000), ran_previously: true, still_active: true, job_creation_time: Some(1463648460000000000), now: Some(1463652060000000000), expect_create: true, expect_active: 2, expect_requeue_after: Some(3540100000000), expect_update_status: true, job_present_in_cj_active_status: true, ..D },
        Case { name: "prev ran but done, long overdue, not past deadline, A", concurrency_policy: "Allow", schedule: "0 * * * ?", deadline: Some(1_000_000), ran_previously: true, job_creation_time: Some(1463648460000000000), now: Some(1464256800000000000), expect_create: true, expect_completed: true, expect_active: 1, expected_warnings: 1, expect_requeue_after: Some(3600100000000), expect_update_status: true, job_present_in_cj_active_status: true, ..D },
        Case { name: "prev ran but done, long overdue, not past deadline, R", concurrency_policy: "Replace", schedule: "0 * * * ?", deadline: Some(1_000_000), ran_previously: true, job_creation_time: Some(1463648460000000000), now: Some(1464256800000000000), expect_create: true, expect_completed: true, expect_active: 1, expected_warnings: 1, expect_requeue_after: Some(3600100000000), expect_update_status: true, job_present_in_cj_active_status: true, ..D },
        Case { name: "prev ran but done, long overdue, not past deadline, F", concurrency_policy: "Forbid", schedule: "0 * * * ?", deadline: Some(1_000_000), ran_previously: true, job_creation_time: Some(1463648460000000000), now: Some(1464256800000000000), expect_create: true, expect_completed: true, expect_active: 1, expected_warnings: 1, expect_requeue_after: Some(3600100000000), expect_update_status: true, job_present_in_cj_active_status: true, ..D },
        Case { name: "prev ran but done, long overdue, no deadline, A", concurrency_policy: "Allow", schedule: "0 * * * ?", deadline: None, ran_previously: true, job_creation_time: Some(1463648460000000000), now: Some(1464256800000000000), expect_create: true, expect_completed: true, expect_active: 1, expected_warnings: 1, expect_requeue_after: Some(3600100000000), expect_update_status: true, job_present_in_cj_active_status: true, ..D },
        Case { name: "prev ran but done, long overdue, no deadline, R", concurrency_policy: "Replace", schedule: "0 * * * ?", deadline: None, ran_previously: true, job_creation_time: Some(1463648460000000000), now: Some(1464256800000000000), expect_create: true, expect_completed: true, expect_active: 1, expected_warnings: 1, expect_requeue_after: Some(3600100000000), expect_update_status: true, job_present_in_cj_active_status: true, ..D },
        Case { name: "prev ran but done, long overdue, no deadline, F", concurrency_policy: "Forbid", schedule: "0 * * * ?", deadline: None, ran_previously: true, job_creation_time: Some(1463648460000000000), now: Some(1464256800000000000), expect_create: true, expect_completed: true, expect_active: 1, expected_warnings: 1, expect_requeue_after: Some(3600100000000), expect_update_status: true, job_present_in_cj_active_status: true, ..D },
        Case { name: "prev ran but done, long overdue, past medium deadline, A", concurrency_policy: "Allow", schedule: "0 * * * ?", deadline: Some(7200), ran_previously: true, job_creation_time: Some(1463648460000000000), now: Some(1464256800000000000), expect_create: true, expect_completed: true, expect_active: 1, expect_requeue_after: Some(3600100000000), expect_update_status: true, job_present_in_cj_active_status: true, ..D },
        Case { name: "prev ran but done, long overdue, past short deadline, A", concurrency_policy: "Allow", schedule: "0 * * * ?", deadline: Some(10), ran_previously: true, job_creation_time: Some(1463648460000000000), now: Some(1464256800000000000), expect_create: true, expect_completed: true, expect_active: 1, expect_requeue_after: Some(3600100000000), expect_update_status: true, job_present_in_cj_active_status: true, ..D },
        Case { name: "prev ran but done, long overdue, past medium deadline, R", concurrency_policy: "Replace", schedule: "0 * * * ?", deadline: Some(7200), ran_previously: true, job_creation_time: Some(1463648460000000000), now: Some(1464256800000000000), expect_create: true, expect_completed: true, expect_active: 1, expect_requeue_after: Some(3600100000000), expect_update_status: true, job_present_in_cj_active_status: true, ..D },
        Case { name: "prev ran but done, long overdue, past short deadline, R", concurrency_policy: "Replace", schedule: "0 * * * ?", deadline: Some(10), ran_previously: true, job_creation_time: Some(1463648460000000000), now: Some(1464256800000000000), expect_create: true, expect_completed: true, expect_active: 1, expect_requeue_after: Some(3600100000000), expect_update_status: true, job_present_in_cj_active_status: true, ..D },
        Case { name: "prev ran but done, long overdue, past medium deadline, F", concurrency_policy: "Forbid", schedule: "0 * * * ?", deadline: Some(7200), ran_previously: true, job_creation_time: Some(1463648460000000000), now: Some(1464256800000000000), expect_create: true, expect_completed: true, expect_active: 1, expect_requeue_after: Some(3600100000000), expect_update_status: true, job_present_in_cj_active_status: true, ..D },
        Case { name: "prev ran but done, long overdue, past short deadline, F", concurrency_policy: "Forbid", schedule: "0 * * * ?", deadline: Some(10), ran_previously: true, job_creation_time: Some(1463648460000000000), now: Some(1464256800000000000), expect_create: true, expect_completed: true, expect_active: 1, expect_requeue_after: Some(3600100000000), expect_update_status: true, job_present_in_cj_active_status: true, ..D },
        Case { name: "this ran but done, time drifted back, F", concurrency_policy: "Forbid", schedule: "0 * * * ?", deadline: None, ran_previously: true, job_creation_time: Some(1463652060000000000), now: Some(1463651940000000000), job_create_error: CreateErr::AlreadyExists, expect_requeue_after: Some(60100000000), expect_update_status: true, ..D },
        Case { name: "this started but went missing, not past deadline, A", concurrency_policy: "Allow", schedule: "0 * * * ?", deadline: Some(1_000_000), ran_previously: true, still_active: true, job_creation_time: Some(1463652000100000000), now: Some(1463652060100000000), expect_active: 1, expect_requeue_after: Some(3540000000000), job_still_not_found_in_lister: true, job_present_in_cj_active_status: true, ..D },
        Case { name: "this started but went missing, not past deadline, f", concurrency_policy: "Forbid", schedule: "0 * * * ?", deadline: Some(1_000_000), ran_previously: true, still_active: true, job_creation_time: Some(1463652000100000000), now: Some(1463652060100000000), expect_active: 1, expect_requeue_after: Some(3540000000000), job_still_not_found_in_lister: true, job_present_in_cj_active_status: true, ..D },
        Case { name: "this started but went missing, not past deadline, R", concurrency_policy: "Replace", schedule: "0 * * * ?", deadline: Some(1_000_000), ran_previously: true, still_active: true, job_creation_time: Some(1463652000100000000), now: Some(1463652060100000000), expect_active: 1, expect_requeue_after: Some(3540000000000), job_still_not_found_in_lister: true, job_present_in_cj_active_status: true, ..D },
        Case { name: "this started but is not present in cronjob active list, not past deadline, A", concurrency_policy: "Allow", schedule: "0 * * * ?", deadline: Some(1_000_000), ran_previously: true, still_active: true, job_creation_time: Some(1463652000100000000), now: Some(1463652060100000000), expect_active: 1, expect_requeue_after: Some(3540000000000), ..D },
        Case { name: "this started but is not present in cronjob active list, not past deadline, f", concurrency_policy: "Forbid", schedule: "0 * * * ?", deadline: Some(1_000_000), ran_previously: true, still_active: true, job_creation_time: Some(1463652000100000000), now: Some(1463652060100000000), expect_active: 1, expect_requeue_after: Some(3540000000000), ..D },
        Case { name: "this started but is not present in cronjob active list, not past deadline, R", concurrency_policy: "Replace", schedule: "0 * * * ?", deadline: Some(1_000_000), ran_previously: true, still_active: true, job_creation_time: Some(1463652000100000000), now: Some(1463652060100000000), expect_active: 1, expect_requeue_after: Some(3540000000000), ..D },
        Case { name: "with @every schedule, never ran, not time", concurrency_policy: "Allow", schedule: "@every 1h", deadline: None, cronjob_creation_time: Some(1463651940000000000), job_creation_time: Some(1463651940000000000), now: Some(1463652000000000000), expect_requeue_after: Some(3540100000000), job_present_in_cj_active_status: true, ..D },
        Case { name: "with @every schedule, never ran, is time", concurrency_policy: "Allow", schedule: "@every 1h", deadline: None, cronjob_creation_time: Some(1463648340000000000), job_creation_time: Some(1463648340000000000), now: Some(1463651940000000000), expect_create: true, expect_active: 1, expect_requeue_after: Some(3600100000000), expect_update_status: true, job_present_in_cj_active_status: true, ..D },
        Case { name: "with @every schedule, never ran, is time, past deadline", concurrency_policy: "Allow", schedule: "@every 1h", deadline: Some(10), cronjob_creation_time: Some(1463648340000000000), job_creation_time: Some(1463648340000000000), now: Some(1463651951000000000), expect_requeue_after: Some(3589100000000), job_present_in_cj_active_status: true, ..D },
        Case { name: "with @every schedule, never ran, is time, not past deadline", concurrency_policy: "Allow", schedule: "@every 1h", deadline: Some(1_000_000), cronjob_creation_time: Some(1463648340000000000), job_creation_time: Some(1463648340000000000), now: Some(1463651949000000000), expect_create: true, expect_active: 1, expect_requeue_after: Some(3591100000000), expect_update_status: true, job_present_in_cj_active_status: true, ..D },
        Case { name: "with @every schedule, prev ran but done, not time", concurrency_policy: "Allow", schedule: "@every 1h", deadline: None, ran_previously: true, cronjob_creation_time: Some(1463648340000000000), job_creation_time: Some(1463648340000000000), last_schedule_time: Some(1463651940000000000), now: Some(1463652000000000000), expect_completed: true, expect_requeue_after: Some(3540100000000), expect_update_status: true, job_present_in_cj_active_status: true, ..D },
        Case { name: "with @every schedule, prev ran but done, is time", concurrency_policy: "Allow", schedule: "@every 1h", deadline: None, ran_previously: true, cronjob_creation_time: Some(1463648340000000000), job_creation_time: Some(1463648340000000000), last_schedule_time: Some(1463651940000000000), now: Some(1463655600000000000), expect_create: true, expect_completed: true, expect_active: 1, expect_requeue_after: Some(3540100000000), expect_update_status: true, job_present_in_cj_active_status: true, ..D },
        Case { name: "with @every schedule, prev ran but done, is time, past deadline", concurrency_policy: "Allow", schedule: "@every 1h", deadline: Some(10), ran_previously: true, cronjob_creation_time: Some(1463648340000000000), job_creation_time: Some(1463648340000000000), last_schedule_time: Some(1463651940000000000), now: Some(1463655551000000000), expect_completed: true, expect_requeue_after: Some(3589100000000), expect_update_status: true, job_present_in_cj_active_status: true, ..D },
        Case { name: "with @every schedule, still active, not time", concurrency_policy: "Allow", schedule: "@every 1h", deadline: None, ran_previously: true, still_active: true, cronjob_creation_time: Some(1463648340000000000), job_creation_time: Some(1463651940000000000), last_schedule_time: Some(1463651940000000000), now: Some(1463652000000000000), expect_active: 1, expect_requeue_after: Some(3540100000000), job_present_in_cj_active_status: true, ..D },
        Case { name: "with @every schedule, still active, is time", concurrency_policy: "Allow", schedule: "@every 1h", deadline: None, ran_previously: true, still_active: true, cronjob_creation_time: Some(1463648340000000000), job_creation_time: Some(1463648340000000000), last_schedule_time: Some(1463648340000000000), now: Some(1463652060000000000), expect_create: true, expect_active: 2, expect_requeue_after: Some(3480100000000), expect_update_status: true, job_present_in_cj_active_status: true, ..D },
        Case { name: "with @every schedule, still active, is time, past deadline", concurrency_policy: "Allow", schedule: "@every 1h", deadline: Some(10), ran_previously: true, still_active: true, cronjob_creation_time: Some(1463648340000000000), job_creation_time: Some(1463651940000000000), last_schedule_time: Some(1463651940000000000), now: Some(1463655551000000000), expect_active: 1, expect_requeue_after: Some(3589100000000), job_present_in_cj_active_status: true, ..D },
        Case { name: "with @every schedule, still active, is time, not past deadline", concurrency_policy: "Allow", schedule: "@every 1h", deadline: Some(1_000_000), ran_previously: true, still_active: true, cronjob_creation_time: Some(1463648340000000000), job_creation_time: Some(1463651940000000000), last_schedule_time: Some(1463651940000000000), now: Some(1463655549000000000), expect_create: true, expect_active: 2, expect_requeue_after: Some(3591100000000), expect_update_status: true, job_present_in_cj_active_status: true, ..D },
        Case { name: "with @every schedule, prev ran but done, long overdue, no deadline", concurrency_policy: "Allow", schedule: "@every 1h", deadline: None, ran_previously: true, cronjob_creation_time: Some(1463648460000000000), job_creation_time: Some(1463648460000000000), last_schedule_time: Some(1463652060000000000), now: Some(1464256800000000000), expect_create: true, expect_completed: true, expect_active: 1, expected_warnings: 1, expect_requeue_after: Some(60100000000), expect_update_status: true, job_present_in_cj_active_status: true, ..D },
        Case { name: "with @every schedule, prev ran but done, long overdue, past deadline", concurrency_policy: "Allow", schedule: "@every 1h", deadline: Some(10), ran_previously: true, cronjob_creation_time: Some(1463648460000000000), job_creation_time: Some(1463648460000000000), last_schedule_time: Some(1463652060000000000), now: Some(1464256871000000000), expect_completed: true, expect_active: 1, expect_requeue_after: Some(3589100000000), expect_update_status: true, job_present_in_cj_active_status: true, ..D },
        Case { name: "do nothing if the namespace is terminating", concurrency_policy: "Allow", schedule: "0 * * * ?", deadline: None, ran_previously: true, still_active: true, job_creation_time: Some(1463648460000000000), now: Some(1463652060000000000), job_create_error: CreateErr::NamespaceTerminating, expect_err: true, ..D },
        Case { name: "set lastsuccessfultime if successfulJobHistoryLimit is zero", schedule: "0 * * * ?", successful_jobs_history_limit: Some(0), ran_previously: true, expect_completed: true, expect_update_status: true, job_present_in_cj_active_status: true, ..D },
        Case { name: "set lastsuccessfultime if successfulJobHistoryLimit is ten", schedule: "0 * * * ?", successful_jobs_history_limit: Some(10), ran_previously: true, expect_completed: true, expect_update_status: true, job_present_in_cj_active_status: true, ..D },
        Case { name: "set lastsuccessfultime if successfulJobHistoryLimit is nil", schedule: "0 * * * ?", ran_previously: true, expect_completed: true, expect_update_status: true, job_present_in_cj_active_status: true, ..D },
    ]
}

#[test]
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn test_controller_v2_sync_cron_job() {
    let cases = sync_cases();
    assert_eq!(cases.len(), 74);
    let utc = Location::utc();
    for tc in cases {
        let name = tc.name;
        let mut cj = cron_job();
        tc.concurrency_policy
            .clone_into(&mut cj.spec.concurrency_policy);
        cj.spec.suspend = Some(tc.suspend);
        tc.schedule.clone_into(&mut cj.spec.schedule);
        cj.spec.time_zone = tc.time_zone.map(str::to_owned);
        cj.spec.successful_jobs_history_limit = tc.successful_jobs_history_limit;
        cj.spec.starting_deadline_seconds = tc.deadline;

        let mut jobs: Vec<Arc<JobObj>> = Vec::new();
        let mut real_cj = cj.clone();
        let mut job = None;
        if tc.ran_previously {
            cj.metadata.creation_timestamp = Time::from_unix_seconds(
                tc.cronjob_creation_time
                    .map_or(JUST_BEFORE_THE_PRIOR_HOUR, |t| secs(Some(t))),
            );
            cj.status.last_schedule_time = Some(Time::from_unix_seconds(
                tc.last_schedule_time
                    .map_or(JUST_AFTER_THE_PRIOR_HOUR, |t| secs(Some(t))),
            ));
            let created = secs(tc.job_creation_time);
            let mut j = job_from_template(&cj, created)
                .unwrap_or_else(|e| panic!("{name}: job from template: {e}"));
            j.metadata.uid = "1234".to_owned();
            let reference = object_ref(&j);
            if tc.job_present_in_cj_active_status {
                cj.status.active = vec![reference.clone()];
            }
            if tc.still_active {
                real_cj.status.active = vec![reference];
            } else {
                j.status.completion_time = Some(Time::from_unix_seconds(created + 10));
                j.status.conditions.push(JobCondition {
                    type_: "Complete".to_owned(),
                    status: "True".to_owned(),
                    ..JobCondition::default()
                });
            }
            if !tc.job_still_not_found_in_lister {
                jobs.push(Arc::new(Kube::new(j.clone())));
            }
            job = Some(j);
        } else {
            cj.metadata.creation_timestamp = Time::from_unix_seconds(
                tc.cronjob_creation_time
                    .map_or(JUST_BEFORE_THE_HOUR, |t| secs(Some(t))),
            );
            assert!(!tc.still_active, "{name}: test setup error");
        }

        let mut control = Fake::new(real_cj);
        control.job = job;
        control.err = tc.job_get_err;
        control.create_err = tc.job_create_error;
        let mut events = Vec::new();
        let mut copy = cj.clone();
        let outcome = block_on(sync_cron_job(
            &control,
            &mut copy,
            &jobs,
            wall(tc.now),
            &utc,
            &mut events,
            &mut Walker::unbounded(),
        ));

        if tc.expect_err {
            assert!(outcome.error.is_some(), "{name}: expected an error");
        }
        if let Some(want) = tc.expect_requeue_after {
            assert_eq!(
                outcome.requeue_after,
                Some(Duration::from_nanos(want)),
                "{name}: requeueAfter"
            );
        }
        assert_eq!(
            outcome.update_status, tc.expect_update_status,
            "{name}: updateStatus"
        );
        if tc.ran_previously && !tc.still_active {
            let completion = secs(tc.job_creation_time) + 10;
            assert_eq!(
                copy.status.last_successful_time.map(|t| t.unix_seconds()),
                Some(completion),
                "{name}: status.lastSuccessfulTime"
            );
        }
        let created = control.created.lock().unwrap();
        assert_eq!(
            created.len(),
            usize::from(tc.expect_create),
            "{name}: jobs started"
        );
        for j in created.iter() {
            let owner = controller_ref(&j.metadata).unwrap_or_else(|| panic!("{name}: no ref"));
            assert_eq!(owner.api_version, "batch/v1", "{name}");
            assert_eq!(owner.kind, "CronJob", "{name}");
            assert_eq!(owner.name, cj.metadata.name, "{name}");
            assert_eq!(owner.uid, cj.metadata.uid, "{name}");
            assert_eq!(owner.controller, Some(true), "{name}");
        }
        assert_eq!(
            control.deleted.lock().unwrap().len(),
            usize::from(tc.expect_delete),
            "{name}: jobs deleted"
        );

        let mut expected_events = usize::from(tc.expect_create)
            + usize::from(tc.expect_delete)
            + usize::from(tc.expect_completed)
            + tc.expected_warnings;
        if name == "still active, is time, F" {
            // The only case that raises an event for not scheduling.
            expected_events += 1;
        }
        assert_eq!(events.len(), expected_events, "{name}: events {events:?}");
        assert_eq!(
            events.iter().filter(|e| e.warning).count(),
            tc.expected_warnings,
            "{name}: warnings {events:?}"
        );
    }
}

fn finished_job(cj: &CronJob, name: &str, started: i64) -> Arc<JobObj> {
    let mut j = Job::default();
    j.metadata.namespace.clone_from(&cj.metadata.namespace);
    j.metadata.name = name.to_owned();
    j.metadata.uid = name.to_owned();
    j.metadata.owner_references = vec![new_controller_ref(cj)];
    j.status.start_time = Some(Time::from_unix_seconds(started));
    j.status.conditions = vec![JobCondition {
        type_: "Complete".to_owned(),
        status: "True".to_owned(),
        ..JobCondition::default()
    }];
    Arc::new(Kube::new(j))
}

/// One pass of upstream `sync` over the fake control: cleanup, then
/// `syncCronJob`.
fn sync_once(
    control: &Fake,
    cj: &CronJob,
    jobs: &[Arc<JobObj>],
    now: i64,
) -> (CronJob, SyncOutcome) {
    let (copy, outcome, _) = sync_with(control, cj, jobs, now, &mut Walker::unbounded());
    (copy, outcome)
}

/// [`sync_once`] within `walker`'s budget, with the recorded events.
fn sync_with(
    control: &Fake,
    cj: &CronJob,
    jobs: &[Arc<JobObj>],
    now: i64,
    walker: &mut Walker,
) -> (CronJob, SyncOutcome, Vec<CronEvent>) {
    let mut copy = cj.clone();
    let mut events = Vec::new();
    let utc = Location::utc();
    block_on(async {
        cleanup_finished_jobs(control, &mut copy, jobs, &mut events).await;
        let outcome = Box::pin(sync_cron_job(
            control,
            &mut copy,
            jobs,
            Wall::secs(now),
            &utc,
            &mut events,
            walker,
        ))
        .await;
        (copy, outcome, events)
    })
}

#[test]
fn test_controller_v2_cleanup_finished_jobs() {
    let mut cj = CronJob::default();
    cj.metadata.namespace = "foo-ns".to_owned();
    cj.metadata.name = "fooer".to_owned();
    cj.metadata.uid = "fooer-uid".to_owned();
    cj.spec.schedule = "0 * * * ?".to_owned();
    cj.spec.job_template.metadata.labels = Some([("key".to_owned(), "value".to_owned())].into());
    cj.status.last_schedule_time = Some(Time::from_unix_seconds(JUST_AFTER_THE_PRIOR_HOUR));

    // "jobs are still deleted when a cronjob can't create jobs due to jobs
    // quota being reached (avoiding a deadlock)"
    cj.spec.successful_jobs_history_limit = Some(1);
    let jobs = [
        finished_job(
            &cj,
            "finished-job-started-hour-ago",
            JUST_BEFORE_THE_PRIOR_HOUR,
        ),
        finished_job(&cj, "finished-job-started-minute-ago", JUST_BEFORE_THE_HOUR),
    ];
    let mut control = Fake::new(cj.clone());
    control.create_err = CreateErr::Internal;
    let (_, outcome) = sync_once(&control, &cj, &jobs, JUST_AFTER_THE_HOUR);
    assert!(outcome.error.is_some(), "the create still fails");
    assert_eq!(
        *control.deleted.lock().unwrap(),
        ["finished-job-started-hour-ago"]
    );

    // "jobs are not deleted if history limit not reached"
    cj.spec.successful_jobs_history_limit = Some(2);
    let control = Fake::new(cj.clone());
    let (_, _) = sync_once(&control, &cj, &jobs[..1], JUST_BEFORE_THE_HOUR);
    assert!(control.deleted.lock().unwrap().is_empty());
}

/// An already created Job that never made it into `status.active` (the
/// status update failed) is added back on the next sync instead of the
/// controller retrying a create that can only fail.
#[test]
fn test_controller_v2_job_already_exists_but_not_in_active_status() {
    let mut cj = cron_job();
    cj.spec.schedule = "0 * * * *".to_owned();
    cj.status.last_schedule_time = Some(Time::from_unix_seconds(JUST_BEFORE_THE_PRIOR_HOUR));
    let mut existing = job_from_template(&cj, TOP_OF_THE_HOUR).unwrap();
    existing.metadata.uid = "1234".to_owned();
    let mut control = Fake::new(cj.clone());
    control.create_err = CreateErr::AlreadyExists;
    control.job = Some(existing.clone());
    let (got, outcome) = sync_once(&control, &cj, &[], JUST_AFTER_THE_HOUR);
    assert!(outcome.error.is_none());
    assert!(outcome.update_status);
    assert_eq!(got.status.active.len(), 1);
    assert_eq!(got.status.active[0].uid, "1234");
    assert_eq!(got.status.active[0].name, existing.metadata.name);
    assert_eq!(
        got.status.last_schedule_time.map(|t| t.unix_seconds()),
        Some(TOP_OF_THE_HOUR)
    );
}

/// A Job of the same name owned by somebody else is left alone and the
/// active list stays empty.
#[test]
fn test_controller_v2_job_already_exists_but_different_owner() {
    let mut cj = cron_job();
    cj.spec.schedule = "0 * * * *".to_owned();
    cj.status.last_schedule_time = Some(Time::from_unix_seconds(JUST_BEFORE_THE_PRIOR_HOUR));
    let mut existing = job_from_template(&cj, TOP_OF_THE_HOUR).unwrap();
    existing.metadata.uid = "1234".to_owned();
    existing.metadata.owner_references = vec![];
    let mut control = Fake::new(cj.clone());
    control.create_err = CreateErr::AlreadyExists;
    control.job = Some(existing);
    let (got, outcome) = sync_once(&control, &cj, &[], JUST_AFTER_THE_HOUR);
    assert!(outcome.error.is_none());
    assert!(!outcome.update_status);
    assert!(got.status.active.is_empty());
}

fn scheduled_cj(schedule: &str, created: i64, last: Option<i64>, deadline: Option<i64>) -> CronJob {
    let mut cj = CronJob::default();
    cj.metadata.creation_timestamp = Time::from_unix_seconds(created);
    cj.spec.schedule = schedule.to_owned();
    cj.spec.starting_deadline_seconds = deadline;
    cj.status.last_schedule_time = last.map(Time::from_unix_seconds);
    cj
}

#[test]
fn test_most_recent_schedule_time() {
    const T: i64 = TOP_OF_THE_HOUR;
    const MIN: i64 = 60;
    const HOUR: i64 = 3600;
    // (name, cj, includeSDS, now, earliest, recent, missed, wantErr)
    #[allow(clippy::type_complexity)]
    let rows: Vec<(&str, CronJob, bool, i64, i64, Option<i64>, Missed, bool)> = vec![
        (
            "now before next schedule",
            scheduled_cj("0 * * * *", T, None, None),
            false,
            T + 30,
            T,
            None,
            Missed::None,
            false,
        ),
        (
            "now just after next schedule",
            scheduled_cj("0 * * * *", T, None, None),
            false,
            T + 61 * MIN,
            T,
            Some(T + HOUR),
            Missed::None,
            false,
        ),
        (
            "missed 5 schedules",
            scheduled_cj("0 * * * *", T + 10, None, None),
            false,
            T + 301 * MIN,
            T + 10,
            Some(T + 300 * MIN),
            Missed::Few,
            false,
        ),
        (
            "complex schedule",
            scheduled_cj("30 6-16/4 * * 1-5", T, Some(T + 30 * MIN), None),
            false,
            T + 24 * HOUR + 31 * MIN,
            T + 30 * MIN,
            Some(T + 24 * HOUR + 30 * MIN),
            Missed::Few,
            false,
        ),
        (
            "another complex schedule",
            scheduled_cj("30 10,11,12 * * 1-5", T, Some(T + 30 * MIN), None),
            false,
            T + 30 * HOUR + 30 * MIN,
            T + 30 * MIN,
            None,
            Missed::Few,
            false,
        ),
        (
            "complex schedule with longer diff between executions",
            scheduled_cj("30 6-16/4 * * 1-5", T, Some(T + 30 * MIN), None),
            false,
            T + 96 * HOUR + 31 * MIN,
            T + 30 * MIN,
            Some(T + 96 * HOUR + 30 * MIN),
            Missed::Few,
            false,
        ),
        (
            "complex schedule with shorter diff between executions",
            scheduled_cj("30 6-16/4 * * 1-5", T, None, None),
            false,
            T + 24 * HOUR + 31 * MIN,
            T,
            Some(T + 24 * HOUR + 30 * MIN),
            Missed::Few,
            false,
        ),
        (
            "@every schedule",
            scheduled_cj("@every 1h", T - 59 * MIN, Some(T + MIN), Some(10)),
            false,
            T + 7 * 24 * HOUR,
            T + MIN,
            Some(T + 6 * 24 * HOUR + 23 * HOUR + MIN),
            Missed::Many,
            false,
        ),
        (
            "rogue cronjob",
            scheduled_cj("59 23 31 2 *", T + 10, None, None),
            false,
            T + HOUR,
            0,
            None,
            Missed::None,
            true,
        ),
        (
            "earliestTime being CreationTimestamp and LastScheduleTime",
            scheduled_cj("0 * * * *", T, Some(T), None),
            false,
            T + 30,
            T,
            None,
            Missed::None,
            false,
        ),
        (
            "earliestTime being LastScheduleTime",
            scheduled_cj("*/5 * * * *", T, Some(T + 30 * MIN), None),
            false,
            T + 31 * MIN,
            T + 30 * MIN,
            None,
            Missed::None,
            false,
        ),
        (
            "earliestTime being LastScheduleTime (within StartingDeadlineSeconds)",
            scheduled_cj("*/5 * * * *", T, Some(T + 30 * MIN), Some(60)),
            false,
            T + 31 * MIN,
            T + 30 * MIN,
            None,
            Missed::None,
            false,
        ),
        (
            "earliestTime being LastScheduleTime (outside StartingDeadlineSeconds)",
            scheduled_cj("*/5 * * * *", T, Some(T + 30 * MIN), Some(60)),
            true,
            T + 32 * MIN,
            T + 31 * MIN,
            None,
            Missed::None,
            false,
        ),
    ];
    let utc = Location::utc();
    for (name, cj, include_sds, now, earliest, recent, missed, want_err) in rows {
        let schedule = cron::parse_standard(&cj.spec.schedule).unwrap();
        let got = most_recent_schedule_time(&cj, Wall::secs(now), &schedule, &utc, include_sds);
        if want_err {
            assert!(got.is_err(), "{name}: expected an error");
            continue;
        }
        let (got_earliest, got_recent, got_missed) = got.unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(got_earliest, Wall::secs(earliest), "{name}: earliestTime");
        assert_eq!(got_recent, recent, "{name}: recentTime");
        assert_eq!(got_missed, missed, "{name}: missed");
    }
}

/// F-332 (R3-2, R6-2, R6-3): with a fixed clock, a `lastScheduleTime` at
/// either `i64` extreme (protobuf carries any) is an error for `@every` and
/// specs alike, never an overflow. A year-0001 one is caught up: `@every 1s`
/// is computed directly (Go walks ~31 million `Next` calls from
/// `potentialEarliest`, ~292 years back) and `0 0 29 2 *` walks every leap
/// day from year 292, resuming after each of robfig's zero times at the
/// non-leap centuries (where Go's walk restarts from year 1 forever); both
/// return the latest activation, with Go's missed label.
#[test]
fn f332_extreme_last_schedule_times_are_bounded() {
    const NOW: i64 = 1_767_225_600; // 2026-01-01T00:00:00Z
    const YEAR_0001: i64 = -62_135_596_800;
    let utc = Location::utc();
    let run = |spec: &str, last: i64| {
        let cj = scheduled_cj(spec, NOW - 3600, Some(last), None);
        let schedule = cron::parse_standard(spec).unwrap();
        let got = most_recent_schedule_time(&cj, Wall::secs(NOW), &schedule, &utc, true);
        // The requeue path never overflows either.
        let _requeue = next_schedule_time_duration(&cj, Wall::secs(NOW), &schedule, &utc);
        got
    };
    for spec in ["@every 1s", "*/5 * * * *"] {
        for last in [i64::MIN, i64::MIN + 1, i64::MAX, i64::MAX - 1] {
            assert_eq!(run(spec, last), Err(TOO_CLOSE), "{spec} {last}");
        }
    }
    for (spec, latest, missed) in [
        ("@every 1s", NOW, Missed::Many),
        // Estimated from `t1`/`t2` four years apart: 74 missed.
        ("0 0 29 2 *", 1_709_164_800, Missed::Few),
    ] {
        assert_eq!(
            run(spec, YEAR_0001),
            Ok((Wall::secs(YEAR_0001), Some(latest), missed)),
            "{spec}"
        );
    }
}

/// F-332-R6-2 (a): `@every 1s` with `lastScheduleTime` -7457146437 at
/// 2026-01-01T00:00:00Z: `t1` = -7457146436, the elapsed time saturates at
/// 9223372036 s, `potentialEarliest` is 1766225599, exactly 1000001 s
/// before now. Upstream walks 1000001 activations to `now` (Many); this is
/// the same result with no walk. The sync creates the Job for now (with the
/// TooManyMissedTimes warning) and requeues for now + 1 s (+100 ms).
#[test]
fn f332_constant_delay_catch_up_is_exact() {
    const NOW: i64 = 1_767_225_600;
    const LAST: i64 = -7_457_146_437;
    let utc = Location::utc();
    let schedule = cron::parse_standard("@every 1s").unwrap();
    let cj = scheduled_cj("@every 1s", 1_767_222_000, Some(LAST), None);
    let walker = &mut Walker::batch(Vec::new());
    assert_eq!(
        most_recent_schedule_time_in(&cj, Wall::secs(NOW), &schedule, &utc, true, walker),
        Ok(Some((Wall::secs(LAST), Some(NOW), Missed::Many)))
    );
    assert_eq!(walker.calls, 2, "t1 and t2 only");
    assert_eq!(
        go_most_recent(&schedule, LAST, NOW),
        (Some(NOW), 9_223_372_037)
    );

    let mut cj = cron_job();
    cj.spec.schedule = "@every 1s".to_owned();
    cj.status.last_schedule_time = Some(Time::from_unix_seconds(LAST));
    let control = Fake::new(cj.clone());
    let (got, outcome, events) = sync_with(&control, &cj, &[], NOW, &mut Walker::batch(Vec::new()));
    assert!(outcome.error.is_none(), "{:?}", outcome.error);
    let created = control.created.lock().unwrap().clone();
    assert_eq!(created.len(), 1);
    assert_eq!(created[0].metadata.name, "mycronjob-29453760");
    assert!(events.iter().any(|e| e.reason == "TooManyMissedTimes"));
    assert_eq!(
        got.status.last_schedule_time,
        Some(Time::from_unix_seconds(NOW))
    );
    assert_eq!(outcome.requeue_after, Some(Duration::from_millis(1_100)));
}

/// F-332-R6-2 (b) / R6-3: a calendar catch-up upstream finishes is never
/// abandoned, and runs in bounded batches. `* * * * *` with
/// `lastScheduleTime` -7516146480 at 2026-01-01T00:00:00Z: 1000001 due
/// minutes after upstream's jump. Each reconcile makes at most
/// [`WALK_BATCH`] `Next` calls (plus `t1`/`t2`), keeps its cursor and
/// requeues at once; an unrelated due CronJob synced between two batches
/// gets its Job at once. The last batch creates the Job for now with the
/// TooManyMissedTimes warning, as upstream. The worst batch time is
/// printed (and bounded in a release build).
#[test]
#[allow(clippy::print_stderr)]
fn f332_calendar_catch_up_runs_in_batches() {
    const NOW: i64 = 1_767_225_600;
    const LAST: i64 = -7_516_146_480;
    let utc = Location::utc();
    let schedule = cron::parse_standard("* * * * *").unwrap();
    let probe = scheduled_cj("* * * * *", 0, Some(LAST), None);
    let unbounded = &mut Walker::unbounded();
    assert_eq!(
        most_recent_schedule_time_in(&probe, Wall::secs(NOW), &schedule, &utc, true, unbounded),
        Ok(Some((Wall::secs(LAST), Some(NOW), Missed::Many)))
    );
    assert_eq!(
        unbounded.calls,
        2 + 1_000_001 + 1,
        "t1, t2, every due minute, the first after now"
    );

    let mut cj = cron_job();
    cj.spec.schedule = "* * * * *".to_owned();
    cj.status.last_schedule_time = Some(Time::from_unix_seconds(LAST));
    let control = Fake::new(cj.clone());
    let mut other = cron_job();
    other.metadata.name = "other".to_owned();
    other.metadata.uid = "other-uid".to_owned();
    other.spec.schedule = "* * * * *".to_owned();
    other.status.last_schedule_time = Some(Time::from_unix_seconds(NOW - 60));
    let other_control = Fake::new(other.clone());

    let (mut cursors, mut batches, mut worst) = (Vec::new(), 0_u32, Duration::ZERO);
    let (got, outcome, events) = loop {
        let mut walker = Walker::batch(cursors);
        let started = std::time::Instant::now();
        let (got, outcome, events) = sync_with(&control, &cj, &[], NOW, &mut walker);
        worst = worst.max(started.elapsed());
        assert!(
            walker.calls <= u64::from(WALK_BATCH) + 4,
            "batch {batches}: {}",
            walker.calls
        );
        cursors = walker.into_kept();
        batches += 1;
        if outcome.requeue_after != Some(Duration::ZERO) {
            break (got, outcome, events);
        }
        assert!(
            control.created.lock().unwrap().is_empty(),
            "no Job mid-walk"
        );
        assert!(outcome.error.is_none() && events.is_empty());
        if batches == 1 {
            let (_, o, _) = sync_with(
                &other_control,
                &other,
                &[],
                NOW,
                &mut Walker::batch(Vec::new()),
            );
            assert!(o.error.is_none());
            assert_eq!(
                other_control.created.lock().unwrap().len(),
                1,
                "unrelated Job at once"
            );
        }
    };
    eprintln!("f332 batches={batches} worst batch={worst:?} (WALK_BATCH={WALK_BATCH})");
    assert!(batches >= 1_000_001 / WALK_BATCH, "{batches}");
    assert!(outcome.error.is_none(), "{:?}", outcome.error);
    let created = control.created.lock().unwrap().clone();
    assert_eq!(created.len(), 1);
    assert_eq!(created[0].metadata.name, "mycronjob-29453760");
    assert!(events.iter().any(|e| e.reason == "TooManyMissedTimes"));
    assert_eq!(
        got.status.last_schedule_time,
        Some(Time::from_unix_seconds(NOW))
    );
    if !cfg!(debug_assertions) {
        assert!(worst < Duration::from_millis(20), "release batch {worst:?}");
    }
}

/// F-332-R6-3 (c): `0 0 29 2 *` from 0001-01-02 at 2026-01-01: robfig gives
/// up (zero time) at each of the 13 non-leap centuries between year 292
/// and 2024; the walk resumes after the searched span at the first zero.
/// About 436 `Next` calls in all (r6 made 1000001; Go never ends), every
/// input larger than the last, so no cycle. Also a yearly schedule from
/// year 1 (~1734 calls, two batches); worst batch times are printed.
#[test]
#[allow(clippy::print_stderr)]
fn f332_leap_day_walk_resumes_at_the_first_zero() {
    const NOW: i64 = 1_767_225_600;
    const LAST: i64 = -62_135_596_800 + 86_400; // 0001-01-02T00:00:00Z
    let utc = Location::utc();
    for (spec, latest, missed, max_calls) in [
        ("0 0 29 2 *", 1_709_164_800, Missed::Few, 460_u64),
        ("0 0 1 1 *", NOW, Missed::Many, 1_800),
    ] {
        let schedule = cron::parse_standard(spec).unwrap();
        let cj = scheduled_cj(spec, 0, Some(LAST), None);
        let walker = &mut Walker::unbounded();
        assert_eq!(
            most_recent_schedule_time_in(&cj, Wall::secs(NOW), &schedule, &utc, true, walker),
            Ok(Some((Wall::secs(LAST), Some(latest), missed))),
            "{spec}"
        );
        assert!(
            walker.calls <= max_calls,
            "{spec}: {} Next calls",
            walker.calls
        );
        let (mut cursors, mut worst, mut calls) = (Vec::new(), Duration::ZERO, 0);
        let got = loop {
            let mut walker = Walker::batch(cursors);
            let started = std::time::Instant::now();
            let got = most_recent_schedule_time_in(
                &cj,
                Wall::secs(NOW),
                &schedule,
                &utc,
                true,
                &mut walker,
            );
            worst = worst.max(started.elapsed());
            calls += walker.calls;
            cursors = walker.into_kept();
            if got != Ok(None) {
                break got;
            }
        };
        eprintln!("f332 {spec}: {calls} Next calls, worst batch={worst:?}");
        assert_eq!(
            got,
            Ok(Some((Wall::secs(LAST), Some(latest), missed))),
            "{spec}"
        );
    }
}

/// F-332-R6-3: the informer handler does constant work: a schedule change
/// of a CronJob whose catch-up is long only marks and enqueues it, and the
/// next event of another CronJob is handled at once. A later ordinary
/// event clears the mark.
#[test]
fn f332_schedule_change_never_walks_in_the_informer_handler() {
    let rescheduled = Mutex::new(HashSet::new());
    let mut old = cron_job();
    old.status.last_schedule_time = Some(Time::from_unix_seconds(-7_516_146_480));
    let mut new = old.clone();
    new.spec.schedule = "0 0 29 2 *".to_owned();
    let ev = InformerEvent::Modified {
        old: Arc::new(Kube::new(old)),
        new: Arc::new(Kube::new(new.clone())),
    };
    let started = std::time::Instant::now();
    let key = on_cron_job_event(&ev, &rescheduled);
    let mut other = cron_job();
    other.metadata.name = "other".to_owned();
    let other_key = on_cron_job_event(
        &InformerEvent::Added(Arc::new(Kube::new(other))),
        &rescheduled,
    );
    assert!(started.elapsed() < Duration::from_secs(1));
    assert_eq!(key, ObjectKey::namespaced("snazzycats", "mycronjob"));
    assert_eq!(other_key, ObjectKey::namespaced("snazzycats", "other"));
    assert!(rescheduled.lock().unwrap().contains(&key));
    assert!(!rescheduled.lock().unwrap().contains(&other_key));
    let mut touched = new.clone();
    touched.metadata.labels = Some([("l".to_owned(), "v".to_owned())].into());
    let ev = InformerEvent::Modified {
        old: Arc::new(Kube::new(new)),
        new: Arc::new(Kube::new(touched)),
    };
    assert_eq!(on_cron_job_event(&ev, &rescheduled), key);
    assert!(rescheduled.lock().unwrap().is_empty());
}

/// F-332-R6-4: `startingDeadlineSeconds` is applied with Go's signed
/// nanosecond `Duration` on the full instant, both as the lower bound
/// (utils.go:110-116, `now.Add(-time.Second * d)`) and in the too-late
/// check (cronjob_controllerv2.go:568-570). `MaxInt64` wraps negative:
/// the lower bound is now + 1 s, so `* * * * *` created 2 min ago has no
/// due time on a minute boundary (no Job), and any past time is too late.
/// `18446744134` wraps to +60.290448384 s: the bound keeps the fraction.
#[test]
fn f332_starting_deadline_uses_go_duration_arithmetic() {
    const M: i64 = 1_767_225_600; // a UTC minute boundary
    const WRAPS_TO_60_29: i64 = 18_446_744_134;
    let utc = Location::utc();
    let schedule = cron::parse_standard("* * * * *").unwrap();
    let cj = scheduled_cj("* * * * *", M - 120, None, Some(i64::MAX));
    assert_eq!(
        most_recent_schedule_time(&cj, Wall::secs(M), &schedule, &utc, true),
        Ok((Wall::secs(M + 1), None, Missed::None))
    );
    let mut sync_cj = cron_job();
    sync_cj.metadata.creation_timestamp = Time::from_unix_seconds(M - 120);
    sync_cj.spec.schedule = "* * * * *".to_owned();
    sync_cj.spec.starting_deadline_seconds = Some(i64::MAX);
    let control = Fake::new(sync_cj.clone());
    let (_, outcome) = sync_once(&control, &sync_cj, &[], M);
    assert!(outcome.error.is_none(), "{:?}", outcome.error);
    assert!(
        control.created.lock().unwrap().is_empty(),
        "Go finds no due time"
    );

    let cj = scheduled_cj("* * * * *", M - 600, None, Some(WRAPS_TO_60_29));
    let now = Wall {
        secs: M + 30,
        nanos: 500_000_000,
    };
    assert_eq!(
        most_recent_schedule_time(&cj, now, &schedule, &utc, true),
        Ok((
            Wall {
                secs: M - 30,
                nanos: 209_551_616
            },
            Some(M),
            Missed::None
        ))
    );

    let at = |secs: i64, nanos: u32| Wall { secs, nanos };
    assert!(
        too_late(M, Some(i64::MAX), Wall::secs(M)),
        "MaxInt64 s is -1 s"
    );
    assert!(!too_late(M, Some(i64::MAX), Wall::secs(M - 1)));
    assert!(too_late(M, Some(WRAPS_TO_60_29), at(M + 60, 290_448_385)));
    assert!(
        !too_late(M, Some(WRAPS_TO_60_29), at(M + 60, 290_448_384)),
        "strict Before"
    );
    assert!(too_late(M, Some(30), Wall::secs(M + 31)));
    assert!(!too_late(M, Some(30), Wall::secs(M + 30)));
    assert!(!too_late(M, None, Wall::secs(i64::MAX)));
}

/// F-332 (R4-1): a dense, valid seasonal schedule resumed after a long gap
/// is never treated as invalid. Suspended `* * * 1-4 *` (UTC) created
/// 2025-04-30T23:58:00Z, resumed 2026-04-01T00:00:00Z: `t1` = 04-30 23:59,
/// `t2` = 01-01 00:00, 129,601 matching minutes up to now. Upstream
/// (utils.go:135-180) returns `now` and Few (estimated count 2); the sync
/// creates the Job for `now` and requeues for the next minute (+100 ms).
#[test]
fn f332_seasonal_schedule_resumed_after_a_year_creates_the_job() {
    const CREATED: i64 = 1_746_057_480; // 2025-04-30T23:58:00Z
    const NOW: i64 = 1_775_001_600; // 2026-04-01T00:00:00Z
    let mut cj = cron_job();
    cj.metadata.creation_timestamp = Time::from_unix_seconds(CREATED);
    cj.spec.schedule = "* * * 1-4 *".to_owned();
    cj.spec.suspend = Some(false);
    let utc = Location::utc();
    let schedule = cron::parse_standard(&cj.spec.schedule).unwrap();
    assert_eq!(
        most_recent_schedule_time(&cj, Wall::secs(NOW), &schedule, &utc, true),
        Ok((Wall::secs(CREATED), Some(NOW), Missed::Few))
    );
    let control = Fake::new(cj.clone());
    let (got, outcome) = sync_once(&control, &cj, &[], NOW);
    assert!(outcome.error.is_none(), "{:?}", outcome.error);
    let created = control.created.lock().unwrap().clone();
    assert_eq!(created.len(), 1, "exactly the latest Job");
    let annotations = created[0].metadata.annotations.as_ref().unwrap();
    assert_eq!(
        annotations[SCHEDULED_TIMESTAMP_ANNOTATION],
        "2026-04-01T00:00:00Z"
    );
    assert_eq!(
        got.status.last_schedule_time,
        Some(Time::from_unix_seconds(NOW))
    );
    assert_eq!(
        outcome.requeue_after,
        Some(Duration::from_millis(60_100)),
        "next minute + NEXT_SCHEDULE_DELTA"
    );
    // A minute into a long dense run the search stays exact (and bounded).
    assert_eq!(
        most_recent_schedule_time(&cj, Wall::secs(NOW + 59), &schedule, &utc, true)
            .map(|(_, t, _)| t),
        Ok(Some(NOW))
    );
    assert_eq!(
        most_recent_schedule_time(&cj, Wall::secs(NOW + 60), &schedule, &utc, true)
            .map(|(_, t, _)| t),
        Ok(Some(NOW + 60))
    );
}

/// Go's `mostRecentScheduleTime` written out step by step (utils.go:
/// 100-180, no step bound) for comparison: `(mostRecentTime, missed count)`.
fn go_most_recent(schedule: &Schedule, earliest: i64, now: i64) -> (Option<i64>, i64) {
    let utc = Location::utc();
    let next = |t: i64| {
        schedule
            .next(t, 0, &utc)
            .unwrap_or(rk_api_meta::wellknown::GO_ZERO_TIME_SECS)
    };
    let t1 = next(earliest);
    let t2 = next(t1);
    if now < t1 {
        return (None, 0);
    }
    if now < t2 {
        return (Some(t1), 0);
    }
    let between = t2 - t1;
    let missed = (now - t1).min(i64::MAX / 1_000_000_000) / between + 1;
    let mut most_recent = None;
    let mut t = next(t1 + (missed - 2) * between);
    while t <= now {
        most_recent = Some(t);
        t = next(t);
    }
    (most_recent, missed)
}

/// F-332 (R5-2): the most recent time is Go's literal walk, `Next` call for
/// `Next` call. `Next` is not monotone across a half-hour offset change:
/// `TZ=Australia/Lord_Howe 15 0,8 * * *` created 2026-10-02T23:30+10:30,
/// now 2026-10-04T08:15+11:00 (`potentialEarliest` = 10-03 16:15). The walk
/// reaches 10-04 00:15 (1791035100); robfig's next step crosses the
/// 02:00→02:30 jump by whole hours, lands on 08:30, misses minute 15 and
/// moves to the next day, so 10-04 08:15 (= now) is never visited. Also
/// assorted UTC schedules and gaps.
#[test]
fn f332_most_recent_time_is_the_literal_go_walk() {
    const LORD_HOWE: &str = "TZ=Australia/Lord_Howe 15 0,8 * * *";
    let utc = Location::utc();
    let schedule = cron::parse_standard(LORD_HOWE).unwrap();
    let cj = scheduled_cj(LORD_HOWE, 1_790_946_000, None, None);
    assert_eq!(
        most_recent_schedule_time(&cj, Wall::secs(1_791_062_100), &schedule, &utc, true),
        Ok((Wall::secs(1_790_946_000), Some(1_791_035_100), Missed::Few))
    );
    assert_eq!(
        go_most_recent(&schedule, 1_790_946_000, 1_791_062_100),
        (Some(1_791_035_100), 4)
    );

    let base = 1_767_225_600; // 2026-01-01T00:00:00Z
    for spec in [
        LORD_HOWE,
        "* * * * *",
        "*/7 * * * *",
        "30 6-16/4 * * 1-5",
        "59 23 * * 0",
        "* * * 1-4 *",
        "0,1 0 1 1 *",
        "@every 1s",
        "@every 97s",
        "@every 26h",
    ] {
        let schedule = cron::parse_standard(spec).unwrap();
        for (created, span) in [
            (1_790_946_000, 116_100),
            (base, 3_600),
            (base - 17, 86_400 * 9),
            (base + 1_234, 86_400 * 40),
        ] {
            let now = created + span;
            let cj = scheduled_cj(spec, created, None, None);
            let got = most_recent_schedule_time(&cj, Wall::secs(now), &schedule, &utc, true)
                .unwrap_or_else(|e| panic!("{spec} {created} {now}: {e}"));
            assert_eq!(
                got.1,
                go_most_recent(&schedule, created, now).0,
                "{spec} created={created} now={now}"
            );
        }
    }
}

/// F-332 (R5-2): the sync across the Lord Howe offset change creates the Job
/// Go creates — for 10-04 00:15+10:30, not 08:15+11:00 — with its name,
/// scheduled annotation (in the zone) and `lastScheduleTime`, and requeues
/// for robfig's next time after it, 10-05 00:15+11:00 (+100 ms).
#[test]
fn f332_sync_across_a_half_hour_offset_change_matches_the_go_walk() {
    const CREATED: i64 = 1_790_946_000; // 2026-10-02T23:30:00+10:30
    const NOW: i64 = 1_791_062_100; // 2026-10-04T08:15:00+11:00
    const SCHEDULED: i64 = 1_791_035_100; // 2026-10-04T00:15:00+10:30
    const NEXT: i64 = 1_791_119_700; // 2026-10-05T00:15:00+11:00
    let mut cj = cron_job();
    cj.metadata.creation_timestamp = Time::from_unix_seconds(CREATED);
    cj.spec.schedule = "15 0,8 * * *".to_owned();
    cj.spec.time_zone = Some("Australia/Lord_Howe".to_owned());
    cj.spec.suspend = Some(false);
    let control = Fake::new(cj.clone());
    let (got, outcome) = sync_once(&control, &cj, &[], NOW);
    assert!(outcome.error.is_none(), "{:?}", outcome.error);
    let created = control.created.lock().unwrap().clone();
    assert_eq!(created.len(), 1, "exactly the walk's Job");
    assert_eq!(
        created[0].metadata.name,
        format!("mycronjob-{}", SCHEDULED / 60)
    );
    let annotations = created[0].metadata.annotations.as_ref().unwrap();
    assert_eq!(
        annotations[SCHEDULED_TIMESTAMP_ANNOTATION],
        "2026-10-04T00:15:00+10:30"
    );
    assert_eq!(
        got.status.last_schedule_time,
        Some(Time::from_unix_seconds(SCHEDULED))
    );
    assert_eq!(
        outcome.requeue_after,
        Some(Duration::from_millis(57_600_100)),
        "robfig's next after 10-04 00:15 is 10-05 00:15+11:00 ({NEXT})"
    );
}

#[test]
fn test_next_schedule_time_duration() {
    const T: i64 = TOP_OF_THE_HOUR;
    const MIN: u64 = 60;
    const HOUR: u64 = 3600;
    let rows: Vec<(&str, CronJob, i64, u64)> = vec![
        (
            "complex schedule skipping weekend",
            scheduled_cj("30 6-16/4 * * 1-5", T, Some(T + 30 * 60), None),
            T + 24 * 3600 + 31 * 60,
            3 * HOUR + 59 * MIN,
        ),
        (
            "another complex schedule skipping weekend",
            scheduled_cj("30 10,11,12 * * 1-5", T, Some(T + 30 * 60), None),
            T + 30 * 3600 + 30 * 60,
            66 * HOUR,
        ),
        (
            "once a week cronjob, missed two runs",
            scheduled_cj("0 12 * * 4", T, Some(T + 2 * 3600), None),
            T + 19 * 24 * 3600 + 3600 + 30 * 60,
            48 * HOUR + 30 * MIN,
        ),
        (
            "no previous run of a cronjob",
            scheduled_cj("0 12 * * 5", T, None, None),
            T + 6 * 3600,
            20 * HOUR,
        ),
    ];
    let utc = Location::utc();
    for (name, cj, now, want_secs) in rows {
        let schedule = cron::parse_standard(&cj.spec.schedule).unwrap();
        let got = next_schedule_time_duration(&cj, Wall::secs(now), &schedule, &utc);
        assert_eq!(got, Duration::from_secs(want_secs) + DELTA, "{name}");
    }
    // A sub-second `now` shortens the wait by exactly that much.
    let cj = scheduled_cj("0 * * * *", T, None, None);
    let schedule = cron::parse_standard("0 * * * *").unwrap();
    let now = Wall {
        secs: T + 30,
        nanos: 250_000_000,
    };
    assert_eq!(
        next_schedule_time_duration(&cj, now, &schedule, &utc),
        Duration::from_secs(3570) + DELTA - Duration::from_millis(250)
    );
}

#[test]
fn test_by_job_start_time() {
    let job = |name: &str, start: Option<i64>| {
        let mut j = Job::default();
        j.metadata.name = name.to_owned();
        j.status.start_time = start.map(Time::from_unix_seconds);
        j
    };
    let (now, later) = (TOP_OF_THE_HOUR, TOP_OF_THE_HOUR + 3600);
    // Upstream rows, in order: "both have nil start times", "only the
    // first has a nil start time", "only the second has a nil start time",
    // "both have non-nil, equal start time", "both have non-nil, different
    // start time".
    let rows = [
        (vec![job("b", None), job("a", None)], ["a", "b"]),
        (vec![job("a", None), job("b", Some(now))], ["b", "a"]),
        (vec![job("a", Some(now)), job("b", None)], ["a", "b"]),
        (vec![job("b", Some(now)), job("a", Some(now))], ["a", "b"]),
        (vec![job("a", Some(later)), job("b", Some(now))], ["b", "a"]),
    ];
    for (mut jobs, want) in rows {
        jobs.sort_by(by_job_start_time);
        let got: Vec<&str> = jobs.iter().map(|j| j.metadata.name.as_str()).collect();
        assert_eq!(got, want);
    }
}

#[test]
fn test_get_job_from_template2() {
    // 2016-05-19T10:00:00Z: `getJobFromTemplate2()` should set the name,
    // the labels, the annotations (plus the scheduled timestamp in the
    // CronJob's zone), the owner reference and copy the spec.
    let mut cj = cron_job();
    cj.spec.job_template.spec.active_deadline_seconds = Some(5);
    let job = job_from_template(&cj, TOP_OF_THE_HOUR).unwrap();
    assert_eq!(
        job.metadata.name,
        format!("mycronjob-{}", TOP_OF_THE_HOUR / 60)
    );
    assert_eq!(job.metadata.namespace, "snazzycats");
    assert_eq!(job.metadata.labels, cj.spec.job_template.metadata.labels);
    let annotations = job.metadata.annotations.as_ref().unwrap();
    assert_eq!(annotations.len(), 2);
    assert_eq!(annotations["x"], "y");
    assert_eq!(
        annotations[SCHEDULED_TIMESTAMP_ANNOTATION],
        "2016-05-19T10:00:00Z"
    );
    assert_eq!(job.metadata.owner_references.len(), 1);
    assert_eq!(
        job.metadata.owner_references[0].block_owner_deletion,
        Some(true)
    );
    assert_eq!(job.spec, cj.spec.job_template.spec);

    // A fixed-offset rendering and the RFC 1123 event text.
    assert_eq!(
        format_rfc3339(TOP_OF_THE_HOUR, &Location::fixed("EDT", -4 * 3600)),
        "2016-05-19T06:00:00-04:00"
    );
    assert_eq!(
        format_rfc3339(TOP_OF_THE_HOUR, &Location::fixed("IST", 5 * 3600 + 1800)),
        "2016-05-19T15:30:00+05:30"
    );
    assert_eq!(
        format_rfc1123z_utc(TOP_OF_THE_HOUR),
        "Thu, 19 May 2016 10:00:00 +0000"
    );

    // An unknown zone is an error, as in `time.LoadLocation`.
    cj.spec.time_zone = Some("bad timezone".to_owned());
    assert_eq!(
        job_from_template(&cj, TOP_OF_THE_HOUR).unwrap_err(),
        "unknown time zone bad timezone"
    );
}

/// Each `concurrencyPolicy` at a schedule time with the previous run still
/// active (the exit criterion): `Allow` starts a second Job, `Forbid`
/// starts none, `Replace` deletes the running Job and starts a new one.
#[test]
fn concurrency_policies_with_a_running_job() {
    for (policy, creates, deletes, active) in [
        ("Allow", 1, 0, 2),
        ("Forbid", 0, 0, 1),
        ("Replace", 1, 1, 1),
    ] {
        let mut cj = cron_job();
        cj.spec.schedule = "0 * * * ?".to_owned();
        policy.clone_into(&mut cj.spec.concurrency_policy);
        cj.metadata.creation_timestamp = Time::from_unix_seconds(JUST_BEFORE_THE_PRIOR_HOUR);
        cj.status.last_schedule_time = Some(Time::from_unix_seconds(TOP_OF_THE_HOUR - 3600));
        let mut running = job_from_template(&cj, TOP_OF_THE_HOUR - 3600).unwrap();
        running.metadata.uid = "running".to_owned();
        cj.status.active = vec![object_ref(&running)];
        let jobs = [Arc::new(Kube::new(running.clone()))];
        let mut control = Fake::new(cj.clone());
        control.job = Some(running);
        let (got, outcome) = sync_once(&control, &cj, &jobs, JUST_AFTER_THE_HOUR);
        assert!(outcome.error.is_none(), "{policy}");
        assert_eq!(
            control.created.lock().unwrap().len(),
            creates,
            "{policy}: creates"
        );
        assert_eq!(
            control.deleted.lock().unwrap().len(),
            deletes,
            "{policy}: deletes"
        );
        assert_eq!(got.status.active.len(), active, "{policy}: active");
        assert_eq!(
            outcome.requeue_after,
            Some(Duration::from_secs(59 * 60) + DELTA),
            "{policy}: next run"
        );
    }
}

/// R2 P1-2: `Replace` must verify namespace, controller owner, and expected UID
/// before deleting an active Job so a newly created unrelated Job reusing the
/// same name is never deleted.
#[test]
fn r2_p1_2_cronjob_replace_does_not_delete_unrelated_job_with_reused_name() {
    let mut cj = cron_job();
    cj.spec.schedule = "0 * * * ?".to_owned();
    cj.spec.concurrency_policy = "Replace".to_owned();
    cj.metadata.creation_timestamp = Time::from_unix_seconds(JUST_BEFORE_THE_PRIOR_HOUR);
    cj.status.last_schedule_time = Some(Time::from_unix_seconds(TOP_OF_THE_HOUR - 3600));

    // Active status references an earlier Job that disappeared.
    let mut original = job_from_template(&cj, TOP_OF_THE_HOUR - 3600).unwrap();
    original.metadata.uid = "uid-original".to_owned();
    cj.status.active = vec![object_ref(&original)];

    // Before reconciliation, an unrelated Job took the exact same name in the
    // CronJob's namespace (different UID, no controller ownerReference to `cj`).
    let mut unrelated = Job::default();
    unrelated.metadata.name = original.metadata.name.clone();
    unrelated.metadata.namespace = cj.metadata.namespace.clone();
    unrelated.metadata.uid = "uid-unrelated".to_owned();

    let mut control = Fake::new(cj.clone());
    control.job = Some(unrelated);
    let (got, outcome) = sync_once(&control, &cj, &[], JUST_AFTER_THE_HOUR);
    assert!(outcome.error.is_none(), "{:?}", outcome.error);
    assert!(
        control.deleted.lock().unwrap().is_empty(),
        "Replace must NEVER delete an unrelated Job that reused an active Job's name; deleted={:?}",
        *control.deleted.lock().unwrap()
    );
    assert!(
        !in_active_list(&got, "uid-original"),
        "stale active reference must be pruned"
    );
    assert_eq!(control.created.lock().unwrap().len(), 1);

    // History cleanup must pass observed UID precondition and refuse unowned jobs.
    let mut cj_hist = cron_job();
    cj_hist.spec.successful_jobs_history_limit = Some(1);
    let owned_old = finished_job(&cj_hist, "owned-old", JUST_BEFORE_THE_PRIOR_HOUR);
    let owned_new = finished_job(&cj_hist, "owned-new", JUST_BEFORE_THE_HOUR);
    let mut foreign = Job::default();
    foreign.metadata.namespace = cj_hist.metadata.namespace.clone();
    foreign.metadata.name = "foreign-oldest".to_owned();
    foreign.metadata.uid = "uid-foreign".to_owned();
    foreign.status.start_time = Some(Time::from_unix_seconds(JUST_BEFORE_THE_PRIOR_HOUR - 600));
    foreign.status.conditions = vec![JobCondition {
        type_: "Complete".to_owned(),
        status: "True".to_owned(),
        ..JobCondition::default()
    }];
    let hist_control = Fake::new(cj_hist.clone());
    let mut events = Vec::new();
    let mut cj_copy = cj_hist.clone();
    block_on(cleanup_finished_jobs(
        &hist_control,
        &mut cj_copy,
        &[Arc::new(Kube::new(foreign)), owned_old, owned_new],
        &mut events,
    ));
    let deleted = hist_control.deleted_uids.lock().unwrap();
    assert_eq!(
        *deleted,
        vec![(
            cj_hist.metadata.namespace.clone(),
            "owned-old".to_owned(),
            Some("owned-old".to_owned())
        )],
        "history cleanup must pass observed UID precondition and never delete foreign jobs"
    );
}

/// Astra R5 P1-4: history cleanup and `Replace` pin each Job delete to the
/// observed `uid` AND `resourceVersion`; a Job orphaned or reparented after
/// the ownership check (same UID, newer `resourceVersion`) is NOT deleted,
/// and the CronJob is requeued / retried to re-check its controller.
#[test]
fn r6_p1_4_cronjob_never_deletes_job_orphaned_or_reparented_after_check() {
    // History cleanup.
    let mut cj = cron_job();
    cj.spec.successful_jobs_history_limit = Some(1);
    let with_rv = |j: Arc<JobObj>, rv: &str| {
        let mut j = (*j).clone();
        rv.clone_into(&mut j.metadata.resource_version);
        Arc::new(j)
    };
    let oldest = with_rv(
        finished_job(&cj, "orphaned-old", JUST_BEFORE_THE_PRIOR_HOUR),
        "11",
    );
    let newest = with_rv(finished_job(&cj, "kept-new", JUST_BEFORE_THE_HOUR), "12");
    let mut control = Fake::new(cj.clone());
    control.changed = vec!["orphaned-old".to_owned()];
    let mut events = Vec::new();
    let mut copy = cj.clone();
    let cleanup = block_on(cleanup_finished_jobs(
        &control,
        &mut copy,
        &[oldest, newest],
        &mut events,
    ));
    assert_eq!(
        *control.delete_rvs.lock().unwrap(),
        [("orphaned-old".to_owned(), Some("11".to_owned()))],
        "the history delete must carry the observed resourceVersion"
    );
    assert!(
        control.deleted.lock().unwrap().is_empty(),
        "a Job changed since observed must NOT be deleted"
    );
    assert!(cleanup.recheck, "the CronJob must be requeued to re-check");
    assert!(!cleanup.update_status);

    // `Replace`: the active Job is orphaned between the GET and the delete.
    let mut cj = cron_job();
    cj.spec.schedule = "0 * * * ?".to_owned();
    cj.spec.concurrency_policy = "Replace".to_owned();
    cj.metadata.creation_timestamp = Time::from_unix_seconds(JUST_BEFORE_THE_PRIOR_HOUR);
    cj.status.last_schedule_time = Some(Time::from_unix_seconds(TOP_OF_THE_HOUR - 3600));
    let mut running = job_from_template(&cj, TOP_OF_THE_HOUR - 3600).unwrap();
    running.metadata.uid = "running".to_owned();
    running.metadata.resource_version = "41".to_owned();
    cj.status.active = vec![object_ref(&running)];
    let mut control = Fake::new(cj.clone());
    control.changed = vec![running.metadata.name.clone()];
    control.job = Some(running.clone());
    let jobs = [Arc::new(Kube::new(running.clone()))];
    let (got, outcome) = sync_once(&control, &cj, &jobs, JUST_AFTER_THE_HOUR);
    assert_eq!(
        *control.delete_rvs.lock().unwrap(),
        [(running.metadata.name.clone(), Some("41".to_owned()))],
        "Replace must pin the delete to the observed resourceVersion"
    );
    assert!(control.deleted.lock().unwrap().is_empty());
    assert!(
        outcome.error.is_some(),
        "a changed Job fails the sync so it is retried and re-checked"
    );
    assert!(
        control.created.lock().unwrap().is_empty(),
        "no replacement run starts while the old Job's ownership is unresolved"
    );
    assert!(in_active_list(&got, "running"));
}

/// Astra R5 P1-5: a Job in ANOTHER namespace carrying the CronJob's UID as
/// its controller (the cluster-wide controller-UID index returns it) never
/// counts toward the history limits, so local Jobs within
/// `successfulJobsHistoryLimit` are NOT deleted.
#[test]
fn r6_p1_5_foreign_namespace_job_with_same_owner_uid_not_counted() {
    let mut cj = cron_job();
    cj.spec.successful_jobs_history_limit = Some(2);
    let local_old = finished_job(&cj, "local-old", JUST_BEFORE_THE_PRIOR_HOUR);
    let local_new = finished_job(&cj, "local-new", JUST_BEFORE_THE_HOUR);
    let mut foreign = (*finished_job(&cj, "foreign", JUST_BEFORE_THE_PRIOR_HOUR - 600)).clone();
    foreign.metadata.namespace = "elsewhere".to_owned();
    let foreign = Arc::new(foreign);
    let control = Fake::new(cj.clone());
    let mut events = Vec::new();
    let mut copy = cj.clone();
    let cleanup = block_on(cleanup_finished_jobs(
        &control,
        &mut copy,
        &[foreign, local_old, local_new],
        &mut events,
    ));
    assert!(
        control.delete_rvs.lock().unwrap().is_empty(),
        "two local Jobs within successfulJobsHistoryLimit=2 must NOT be deleted; attempted={:?}",
        *control.delete_rvs.lock().unwrap()
    );
    assert_eq!(cleanup, HistoryCleanup::default());
}
