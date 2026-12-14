//! CronJob controller: a port of upstream `pkg/controller/cronjob`
//! (`ControllerV2`, Kubernetes v1.37.3).
//!
//! * [`sync_cron_job`] is upstream `syncCronJob`: it reconciles the
//!   `status.active` list with the Jobs the CronJob controls, then starts
//!   the Job for the most recent unmet schedule time, honouring `suspend`,
//!   `timeZone`, `startingDeadlineSeconds` and the three
//!   `concurrencyPolicy` values (`Allow`, `Forbid`, `Replace`).
//! * [`cleanup_finished_jobs`] is upstream `cleanupFinishedJobs`
//!   (`successfulJobsHistoryLimit` / `failedJobsHistoryLimit`).
//! * Schedule arithmetic ([`most_recent_schedule_time_in`],
//!   [`next_schedule_time_duration_in`]) runs on the wall clock injected
//!   through [`rk_controller_runtime::RuntimeClock`]; the wake-up for the
//!   next schedule time is a [`DeadlineTimer`] entry on the same clock (one
//!   entry per CronJob, so the pending state is bounded by the number of
//!   CronJobs).
//! * Jobs are found through the `jobControllerUID` informer index, never by
//!   listing the cluster.
//!
//! A Job is named `<cronjob>-<scheduled unix minute>`, which makes the
//! create idempotent across controller restarts (`AlreadyExists` is
//! resolved exactly like upstream).
//!
//! Deviation: when the lister shows an unfinished Job missing from
//! `status.active` and the live CronJob already lists it, upstream rebinds
//! its local variable to the live object and loses every later status
//! change of that sync; this port continues with the live object and
//! writes its status.

use core::future::Future;
use core::time::Duration;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, PoisonError, Weak};

use rk_api_batch::cron::{self, Schedule};
use rk_api_batch::tz::{self, Location};
use rk_api_batch::validation::{JOB_COMPLETE, JOB_FAILED, is_job_complete, is_job_finished};
use rk_api_batch::{CronJob, Job};
use rk_api_meta::{DeleteOptions, Time};
use rk_client_api::{CreateOptions, GetOptions, NamespaceScope, RkClient, UpdateOptions};
use rk_controller_runtime::{
    Controller, ControllerConfig, ControllerError, ReconcileAction, ReconcileContext, Reconciler,
    RuntimeClock, WriteSink,
};
use rk_informer::{IndexDef, InformerEvent, Lister, ObjectKey, SharedIndexInformer};

use crate::resource::Kube;
use crate::util::{
    ControllerContext, client_err, controller_ref, is_already_exists, is_conflict,
    is_namespace_terminating, is_not_found, new_controller_ref, object_ref,
};
use crate::workloads::timer::DeadlineTimer;

/// Cached / typed CronJob.
pub type CronJobObj = Kube<CronJob>;
type JobObj = Kube<Job>;

/// Event source component (upstream `cronjob-controller`).
const COMPONENT: &str = "cronjob-controller";
/// Informer index of Jobs by the UID of their controller owner (upstream
/// `jobControllerUIDIndex`).
pub const JOB_CONTROLLER_UID_INDEX: &str = "jobControllerUID";
/// `batchv1.CronJobScheduledTimestampAnnotation`.
pub const SCHEDULED_TIMESTAMP_ANNOTATION: &str = "batch.kubernetes.io/cronjob-scheduled-timestamp";
/// Upstream `nextScheduleDelta`: the wake-up lands just after the schedule
/// time so the sync sees it as met.
const NEXT_SCHEDULE_DELTA_NANOS: i128 = 100_000_000;
const TOO_CLOSE: &str = "time difference between two schedules is less than 1 second";
/// Go `maxDuration` in whole seconds (`time.Duration` is `int64` nanoseconds).
const GO_MAX_DURATION_SECS: i64 = i64::MAX / 1_000_000_000;
/// F-332-R6-2/R6-3: `Next` calls one reconcile spends on a calendar
/// schedule's catch-up walk. A longer (finite) walk keeps its cursor in the
/// controller ([`Walker`]) and continues on an immediate requeue, so other
/// CronJobs are synced in between; a batch is about a millisecond in a
/// release build.
pub(crate) const WALK_BATCH: u32 = 1_024;
/// robfig's `Next` gives up (Go's zero time) after searching to the end of
/// the year five years past its input: no activation lies within this many
/// seconds after an input that got the zero time (five 365-day years never
/// reach past that year end).
const ROBFIG_HORIZON_SECS: i64 = 5 * 365 * 86_400;

/// A wall-clock instant with Go `time.Time` ordering.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Wall {
    secs: i64,
    nanos: u32,
}

impl Wall {
    const fn secs(secs: i64) -> Self {
        Self { secs, nanos: 0 }
    }

    /// Go `Time.Add(d)` for a `time.Duration` of `d` nanoseconds
    /// (saturating at the `i64` second range instead of Go's internal one).
    fn add_go_duration(self, d: i64) -> Self {
        const N: i128 = 1_000_000_000;
        let total = i128::from(self.secs) * N + i128::from(self.nanos) + i128::from(d);
        match i64::try_from(total.div_euclid(N)) {
            Ok(secs) => Self {
                secs,
                nanos: u32::try_from(total.rem_euclid(N)).unwrap_or(0),
            },
            Err(_) if total > 0 => Self {
                secs: i64::MAX,
                nanos: 999_999_999,
            },
            Err(_) => Self::secs(i64::MIN),
        }
    }

    fn of(clock: &RuntimeClock) -> Self {
        let t = clock.now_wall_micro();
        Self {
            secs: t.unix_seconds(),
            nanos: u32::try_from(t.nanos()).unwrap_or(0),
        }
    }
}

/// One Event the sync wants recorded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CronEvent {
    warning: bool,
    reason: &'static str,
    message: String,
}

fn normal(events: &mut Vec<CronEvent>, reason: &'static str, message: String) {
    events.push(CronEvent {
        warning: false,
        reason,
        message,
    });
}

fn warning(events: &mut Vec<CronEvent>, reason: &'static str, message: String) {
    events.push(CronEvent {
        warning: true,
        reason,
        message,
    });
}

/// The API calls the sync makes (upstream `jobControlInterface` plus
/// `cjControlInterface.GetCronJob`); every read is a live GET, never the
/// cache.
pub(crate) trait JobControl: Send + Sync {
    /// `GetJob`.
    fn get_job(
        &self,
        namespace: &str,
        name: &str,
    ) -> impl Future<Output = Result<Job, ControllerError>> + Send;
    /// `CreateJob`.
    fn create_job(&self, job: Job) -> impl Future<Output = Result<Job, ControllerError>> + Send;
    /// `DeleteJob` (background propagation, optional `uid` and
    /// `resourceVersion` preconditions pinning the observed Job).
    fn delete_job(
        &self,
        namespace: &str,
        name: &str,
        uid: Option<&str>,
        resource_version: Option<&str>,
    ) -> impl Future<Output = Result<(), ControllerError>> + Send;
    /// `GetCronJob`.
    fn get_cron_job(
        &self,
        namespace: &str,
        name: &str,
    ) -> impl Future<Output = Result<CronJob, ControllerError>> + Send;
}

// ---------------------------------------------------------------------------
// utils.go
// ---------------------------------------------------------------------------

fn in_active_list(cj: &CronJob, uid: &str) -> bool {
    cj.status.active.iter().any(|j| j.uid == uid)
}

fn delete_from_active_list(cj: &mut CronJob, uid: &str) {
    cj.status.active.retain(|j| j.uid != uid);
}

/// `missedSchedulesType`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Missed {
    None,
    Few,
    Many,
}

/// Identifies one most-recent-time walk: the CronJob, its schedule and the
/// inputs `potentialEarliest` derives from (not `now`: a walk resumed later
/// goes on to the later `now`).
#[derive(Clone, Debug, PartialEq, Eq)]
struct WalkKey {
    uid: String,
    schedule: String,
    earliest: Wall,
    potential_earliest: i64,
}

/// A paused calendar walk: the next `Next` input and the latest activation
/// `<= now` seen so far.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Cursor {
    key: WalkKey,
    input: i64,
    most_recent: Option<i64>,
}

/// F-332-R6-2/R6-3: the `Next`-call budget of one reconcile and the walks of
/// one CronJob, kept by the controller between reconciles. A walk that
/// reached `now` keeps its cursor too (at the last activation `<= now`), so
/// the next reconcile continues it to its own `now` with the same `Next`
/// calls upstream's walk from `potentialEarliest` makes, instead of
/// starting over.
#[derive(Debug, Default)]
pub(crate) struct Walker {
    /// Walks from earlier reconciles.
    cursors: Vec<Cursor>,
    /// Walks this reconcile used: what the controller keeps.
    kept: Vec<Cursor>,
    budget: u32,
    /// `Next` calls made (tests: proves the walk never cycles).
    #[cfg_attr(not(test), allow(dead_code))]
    calls: u64,
}

impl Walker {
    /// A walker that never pauses (tests).
    #[cfg(test)]
    pub(crate) const fn unbounded() -> Self {
        Self {
            cursors: Vec::new(),
            kept: Vec::new(),
            budget: u32::MAX,
            calls: 0,
        }
    }

    /// One reconcile's walker over the paused walks `cursors`.
    const fn batch(cursors: Vec<Cursor>) -> Self {
        Self {
            cursors,
            kept: Vec::new(),
            budget: WALK_BATCH,
            calls: 0,
        }
    }

    /// The walks to keep for the next reconcile.
    fn into_kept(self) -> Vec<Cursor> {
        self.kept
    }

    fn next(&mut self, schedule: &Schedule, t: i64, nanos: u32, local: &Location) -> Option<i64> {
        self.calls += 1;
        schedule.next(t, nanos, local)
    }
}

/// `mostRecentScheduleTime` (`pkg/controller/cronjob/utils.go:100-180`):
/// `(earliestTime, mostRecentTime, missed)`, walked to completion.
#[cfg(test)]
pub(crate) fn most_recent_schedule_time(
    cj: &CronJob,
    now: Wall,
    schedule: &Schedule,
    local: &Location,
    include_starting_deadline_seconds: bool,
) -> Result<(Wall, Option<i64>, Missed), &'static str> {
    let walker = &mut Walker::unbounded();
    most_recent_schedule_time_in(
        cj,
        now,
        schedule,
        local,
        include_starting_deadline_seconds,
        walker,
    )
    .map(|r| r.expect("an unbounded walk completes"))
}

/// `mostRecentScheduleTime` (`pkg/controller/cronjob/utils.go:100-180`):
/// `(earliestTime, mostRecentTime, missed)`, or `Ok(None)` when `walker`'s
/// budget ran out first (the walk is paused in `walker`; call again).
///
/// The number of missed schedules is estimated from the first two schedule
/// times and the walk starts at `potentialEarliest`, as upstream:
/// * `@every d` (robfig `ConstantDelaySchedule`, `Next(t) = t + d`): the walk
///   visits `potentialEarliest + k·d`, so the last one `<= now` is computed
///   directly in wide arithmetic (F-332-R6-2), equal to the walk's result
///   without the walk.
/// * Calendar specs: upstream's walk, `Next` call for `Next` call
///   (F-332-R5-2: `Next` is not monotone across a zone's offset changes, so
///   no shortcut may skip calls), in [`WALK_BATCH`] batches (R6-3). One
///   deliberate divergence: when robfig gives up (Go's zero time, the
///   five-year cutoff, e.g. `0 0 29 2 *` across a non-leap century) Go's
///   walk restarts from year 1 and never ends; this walk resumes after the
///   span robfig searched ([`ROBFIG_HORIZON_SECS`]) and goes on. Every
///   `Next` input is larger than the one before, so the walk never cycles
///   and ends once past `now`.
pub(crate) fn most_recent_schedule_time_in(
    cj: &CronJob,
    now: Wall,
    schedule: &Schedule,
    local: &Location,
    include_starting_deadline_seconds: bool,
    walker: &mut Walker,
) -> Result<Option<(Wall, Option<i64>, Missed)>, &'static str> {
    let mut earliest = Wall::secs(cj.metadata.creation_timestamp.unix_seconds());
    if let Some(last) = cj.status.last_schedule_time {
        earliest = Wall::secs(last.unix_seconds());
    }
    if include_starting_deadline_seconds {
        if let Some(deadline) = cj.spec.starting_deadline_seconds {
            // Controller is not going to schedule anything below this point.
            // F-332-R6-4: `now.Add(-time.Second * time.Duration(deadline))`,
            // Go's wrapping `Duration` on the full instant.
            // DO-NOT-LAND negative control: r6's saturating seconds.
            let scheduling_deadline = Wall {
                secs: now.secs.saturating_sub(deadline),
                nanos: now.nanos,
            };
            if scheduling_deadline > earliest {
                earliest = scheduling_deadline;
            }
        }
    }
    // A schedule that never fires (`0 0 31 2 *`) has no next time: Go
    // returns the zero time, which ends in the same error below.
    let t1 = walker
        .next(schedule, earliest.secs, earliest.nanos, local)
        .ok_or(TOO_CLOSE)?;
    // `now.Before(t)` for a whole-second `t`.
    if now.secs < t1 {
        return Ok(Some((earliest, None, Missed::None)));
    }
    let t2 = walker.next(schedule, t1, 0, local).ok_or(TOO_CLOSE)?;
    if now.secs < t2 {
        return Ok(Some((earliest, Some(t1), Missed::None)));
    }
    // It is possible for cron.ParseStandard("59 23 31 2 *") to return an
    // invalid schedule: the two times then do not advance.
    let between = t2.saturating_sub(t1);
    if between < 1 {
        return Err(TOO_CLOSE);
    }
    // The schedule is assumed to be periodic from here on (utils.go:132-150).
    //
    // F-332: `t1` is in years 0001..=9999 (`Schedule::next` returns `None`
    // outside them) and `now.secs >= t2 > t1`, so `elapsed` is exact and
    // non-negative. Go's `int64(now.Sub(t1).Seconds())` saturates at
    // `maxDuration` (~292 years); both the missed count (and so the
    // `Missed` label, utils.go:136,169-174) and `potentialEarliest`
    // (utils.go:147, whose `Duration` product then never wraps) are Go's.
    let elapsed = now.secs.saturating_sub(t1).min(GO_MAX_DURATION_SECS);
    let missed = elapsed / between + 1;
    let potential_earliest = t1.saturating_add((missed - 2).saturating_mul(between));
    let kind = if missed > 100 {
        Missed::Many
    } else if missed > 0 {
        Missed::Few
    } else {
        Missed::None
    };
    // DO-NOT-LAND negative control: r6 walks `@every` too.
    if false {
        // `Next(t) = t + between` from the whole-second `potentialEarliest`.
        let (pe, d) = (i128::from(potential_earliest), i128::from(between));
        let k = (i128::from(now.secs) - pe).div_euclid(d);
        let most_recent = (k >= 1).then(|| i64::try_from(pe + k * d).ok()).flatten();
        return Ok(Some((earliest, most_recent, kind)));
    }
    let key = WalkKey {
        uid: cj.metadata.uid.clone(),
        schedule: format_schedule(cj).0,
        earliest,
        potential_earliest,
    };
    let _ = key;
    // DO-NOT-LAND negative control: r6's walk, synchronous, step-capped.
    let mut most_recent = None;
    let mut t = walker
        .next(schedule, potential_earliest, 0, local)
        .unwrap_or(rk_api_meta::wellknown::GO_ZERO_TIME_SECS);
    let mut steps = 0_u32;
    while t <= now.secs {
        steps += 1;
        if steps > 1_000_000 {
            return Err("too many schedule times to walk to the most recent one");
        }
        most_recent = Some(t);
        t = walker
            .next(schedule, t, 0, local)
            .unwrap_or(rk_api_meta::wellknown::GO_ZERO_TIME_SECS);
    }
    let most_recent = most_recent.filter(|t| *t != rk_api_meta::wellknown::GO_ZERO_TIME_SECS);
    Ok(Some((earliest, most_recent, kind)))
}

/// utils.go:148-150, `for t := Next(pe); !t.After(now); t = Next(t)`, from
/// `key.potential_earliest` or the CronJob's kept cursor for `key`: the last
/// activation `<= now`, or `None` when the budget ran out first (the
/// cursor is kept). See [`most_recent_schedule_time_in`].
#[allow(dead_code)] // DO-NOT-LAND negative control
fn walk_calendar(
    key: WalkKey,
    now: i64,
    schedule: &Schedule,
    local: &Location,
    walker: &mut Walker,
) -> Option<Option<i64>> {
    let resumed = walker
        .cursors
        .iter()
        .chain(&walker.kept)
        .find(|c| c.key == key)
        .map(|c| (c.input, c.most_recent))
        // A clock that moved back walks again from `potentialEarliest`.
        .filter(|(input, _)| *input <= now);
    let (mut input, mut most_recent) = resumed.unwrap_or((key.potential_earliest, None));
    walker.cursors.retain(|c| c.key != key);
    walker.kept.retain(|c| c.key != key);
    loop {
        if walker.budget == 0 {
            walker.kept.push(Cursor {
                key,
                input,
                most_recent,
            });
            return None;
        }
        match walker.next(schedule, input, 0, local) {
            Some(t) if t <= now => {
                most_recent = Some(t);
                input = t;
            }
            Some(_) => break,
            // Go's zero time: see above. No activation lies in
            // `(input, input + horizon]`.
            None => match input.checked_add(ROBFIG_HORIZON_SECS) {
                Some(resume) if resume < now => input = resume,
                _ => break,
            },
        }
    }
    walker.kept.push(Cursor {
        key,
        input,
        most_recent,
    });
    Some(most_recent)
}

/// `nextScheduleTimeDuration`: how long until the next schedule time (plus
/// [`NEXT_SCHEDULE_DELTA_NANOS`]).
#[cfg(test)]
pub(crate) fn next_schedule_time_duration(
    cj: &CronJob,
    now: Wall,
    schedule: &Schedule,
    local: &Location,
) -> Duration {
    next_schedule_time_duration_in(cj, now, schedule, local, &mut Walker::unbounded())
        .expect("an unbounded walk completes")
}

/// `nextScheduleTimeDuration` within `walker`'s budget: `None` when the
/// walk paused (requeue at once to continue it).
pub(crate) fn next_schedule_time_duration_in(
    cj: &CronJob,
    now: Wall,
    schedule: &Schedule,
    local: &Location,
    walker: &mut Walker,
) -> Option<Duration> {
    let most_recent = match most_recent_schedule_time_in(cj, now, schedule, local, false, walker) {
        Ok(None) => return None,
        Ok(Some((_, Some(t), _))) => Wall::secs(t),
        Ok(Some((earliest, None, Missed::None))) => earliest,
        Ok(Some((_, None, _))) | Err(_) => now,
    };
    let Some(next) = schedule.next(most_recent.secs, most_recent.nanos, local) else {
        // Go subtracts from the zero time and gets a negative duration,
        // which the delaying queue treats as "now".
        return Some(Duration::ZERO);
    };
    let nanos = (i128::from(next) - i128::from(now.secs)) * 1_000_000_000
        + NEXT_SCHEDULE_DELTA_NANOS
        - i128::from(now.nanos);
    // `time.Duration` saturates at ~292 years.
    Some(Duration::from_nanos(
        u64::try_from(nanos.clamp(0, i128::from(i64::MAX))).unwrap_or(0),
    ))
}

/// `nextScheduleTime`: the schedule time the next Job is for, or `None`
/// when no schedule time is unmet.
fn next_schedule_time(
    cj: &CronJob,
    now: Wall,
    schedule: &Schedule,
    local: &Location,
    events: &mut Vec<CronEvent>,
    walker: &mut Walker,
) -> Result<Next, &'static str> {
    let Some((_, most_recent, missed)) =
        most_recent_schedule_time_in(cj, now, schedule, local, true, walker)?
    else {
        return Ok(Next::Paused);
    };
    let Some(t) = most_recent.filter(|t| *t <= now.secs) else {
        return Ok(Next::None);
    };
    if missed == Missed::Many {
        warning(
            events,
            "TooManyMissedTimes",
            "too many missed start times. Set or decrease .spec.startingDeadlineSeconds or check clock skew".to_owned(),
        );
    }
    Ok(Next::At(t))
}

/// [`next_schedule_time`]'s answer.
enum Next {
    /// No unmet schedule time.
    None,
    /// The schedule time the next Job is for.
    At(i64),
    /// The walk paused at the reconcile's budget (F-332-R6-3).
    Paused,
}

/// `scheduledTime.Add(time.Second * time.Duration(deadline)).Before(now)`
/// (cronjob_controllerv2.go:568-570; F-332-R6-4: Go's wrapping `Duration`).
fn too_late(scheduled: i64, deadline: Option<i64>, now: Wall) -> bool {
    // DO-NOT-LAND negative control: r6's saturating seconds.
    deadline.is_some_and(|d| Wall::secs(scheduled.saturating_add(d)) < now)
}

/// Broken-down UTC fields of `unix + offset`.
fn civil(unix: i64, offset: i32) -> (i64, i64, i64, i64, i64, i64, i64) {
    let local = unix.saturating_add(i64::from(offset));
    let days = local.div_euclid(86_400);
    let rem = local.rem_euclid(86_400);
    let (y, m, d) = tz::civil_from_days(days);
    // 1970-01-01 was a Thursday.
    let weekday = (days.rem_euclid(7) + 4) % 7;
    (y, m, d, rem / 3600, rem % 3600 / 60, rem % 60, weekday)
}

/// `t.In(loc).Format(time.RFC3339)`.
fn format_rfc3339(unix: i64, loc: &Location) -> String {
    let offset = loc.offset_at(unix);
    let (y, m, d, hh, mm, ss, _) = civil(unix, offset);
    let zone = if offset == 0 {
        "Z".to_owned()
    } else {
        let abs = offset.unsigned_abs();
        format!(
            "{}{:02}:{:02}",
            if offset < 0 { '-' } else { '+' },
            abs / 3600,
            abs % 3600 / 60
        )
    };
    format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}{zone}")
}

/// `t.UTC().Format(time.RFC1123Z)`.
fn format_rfc1123z_utc(unix: i64) -> String {
    const DAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let (y, m, d, hh, mm, ss, wd) = civil(unix, 0);
    let day = usize::try_from(wd).ok().and_then(|i| DAYS.get(i));
    let month = usize::try_from(m - 1).ok().and_then(|i| MONTHS.get(i));
    format!(
        "{}, {d:02} {} {y:04} {hh:02}:{mm:02}:{ss:02} +0000",
        day.copied().unwrap_or("???"),
        month.copied().unwrap_or("???"),
    )
}

/// `getJobName`: the scheduled minute makes the name a per-run lock.
fn job_name(cj: &CronJob, scheduled: i64) -> String {
    format!("{}-{}", cj.metadata.name, scheduled / 60)
}

/// `getJobFromTemplate2`.
pub(crate) fn job_from_template(cj: &CronJob, scheduled: i64) -> Result<Job, String> {
    let template = &cj.spec.job_template;
    let zone =
        Location::load(cj.spec.time_zone.as_deref().unwrap_or("")).map_err(|e| e.to_string())?;
    let mut annotations = template.metadata.annotations.clone().unwrap_or_default();
    annotations.insert(
        SCHEDULED_TIMESTAMP_ANNOTATION.to_owned(),
        format_rfc3339(scheduled, &zone),
    );
    let mut job = Job::default();
    job.metadata.name = job_name(cj, scheduled);
    job.metadata.namespace.clone_from(&cj.metadata.namespace);
    job.metadata.labels = template.metadata.labels.clone().filter(|l| !l.is_empty());
    job.metadata.annotations = Some(annotations);
    job.metadata.creation_timestamp = Time::from_unix_seconds(scheduled);
    job.metadata.owner_references = vec![new_controller_ref(cj)];
    job.spec = template.spec.clone();
    Ok(job)
}

/// `formatSchedule`: `(schedule, uses the unsupported TZ= prefix)`.
fn format_schedule(cj: &CronJob) -> (String, bool) {
    let schedule = &cj.spec.schedule;
    if schedule.contains("TZ") {
        return (schedule.clone(), true);
    }
    match cj.spec.time_zone.as_deref() {
        Some(zone) if Location::load(zone).is_ok() => (format!("TZ={zone} {schedule}"), false),
        _ => (schedule.clone(), false),
    }
}

/// `getFinishedStatus` / `jobutil.FinishedCondition`: the first `Complete`
/// or `Failed` condition that is `True`.
fn finished_condition(job: &Job) -> Option<&str> {
    job.status
        .conditions
        .iter()
        .find(|c| (c.type_ == JOB_COMPLETE || c.type_ == JOB_FAILED) && c.status == "True")
        .map(|c| c.type_.as_str())
}

// ---------------------------------------------------------------------------
// cronjob_controllerv2.go
// ---------------------------------------------------------------------------

/// `true` when `job` lives in `cj`'s namespace and has `cj` as its controller owner.
fn job_owned_by(job: &Job, cj: &CronJob) -> bool {
    job.metadata.namespace == cj.metadata.namespace
        && !cj.metadata.uid.is_empty()
        && controller_ref(&job.metadata).is_some_and(|r| r.uid == cj.metadata.uid)
}

/// What [`delete_job`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum JobDeletion {
    /// Deleted and removed from the active list.
    Deleted,
    /// Refused (not owned by the CronJob) or failed.
    NotDeleted,
    /// The Job changed since it was observed (`409`: e.g. orphaned or
    /// reparented under the same UID): its controller must be re-checked
    /// against fresh state before any delete.
    Changed,
}

/// Upstream `deleteJob`: verifies ownership/namespace, reaps a Job pinned to
/// exactly the observed object (`uid` AND `resourceVersion` delete
/// preconditions, so a Job orphaned or reparented after the ownership check
/// is never deleted), and removes it from the active list.
async fn delete_job<J: JobControl>(
    control: &J,
    cj: &mut CronJob,
    job: &Job,
    events: &mut Vec<CronEvent>,
) -> JobDeletion {
    if !job_owned_by(job, cj) {
        warning(
            events,
            "FailedDelete",
            format!(
                "Refusing to delete job {}/{} not owned by CronJob {}/{}",
                job.metadata.namespace, job.metadata.name, cj.metadata.namespace, cj.metadata.name
            ),
        );
        return JobDeletion::NotDeleted;
    }
    let (uid, rv) = (&job.metadata.uid, &job.metadata.resource_version);
    match control
        .delete_job(
            &cj.metadata.namespace,
            &job.metadata.name,
            (!uid.is_empty()).then_some(uid.as_str()),
            (!rv.is_empty()).then_some(rv.as_str()),
        )
        .await
    {
        Ok(()) => {}
        Err(e) if is_conflict(&e) => {
            warning(
                events,
                "FailedDelete",
                format!(
                    "Job {}/{} changed since it was observed; re-checking its controller before deleting: {e}",
                    job.metadata.namespace, job.metadata.name
                ),
            );
            return JobDeletion::Changed;
        }
        Err(e) => {
            warning(events, "FailedDelete", format!("Deleted job: {e}"));
            return JobDeletion::NotDeleted;
        }
    }
    delete_from_active_list(cj, &job.metadata.uid);
    normal(
        events,
        "SuccessfulDelete",
        format!("Deleted job {}", job.metadata.name),
    );
    JobDeletion::Deleted
}

/// `byJobStartTime`: started Jobs first, oldest first, then by name.
fn by_job_start_time(a: &Job, b: &Job) -> core::cmp::Ordering {
    use core::cmp::Ordering;
    match (a.status.start_time, b.status.start_time) {
        (None, Some(_)) => Ordering::Greater,
        (Some(_), None) => Ordering::Less,
        (x, y) => x
            .map(|t| t.unix_seconds())
            .cmp(&y.map(|t| t.unix_seconds()))
            .then_with(|| a.metadata.name.cmp(&b.metadata.name)),
    }
}

/// What one history cleanup pass did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct HistoryCleanup {
    /// `status` changed and must be written.
    pub(crate) update_status: bool,
    /// A Job changed between observation and delete (`409`): the CronJob is
    /// requeued so ownership is re-evaluated from fresh state.
    pub(crate) recheck: bool,
}

/// `removeOldestJobs`.
async fn remove_oldest_jobs<J: JobControl>(
    control: &J,
    cj: &mut CronJob,
    mut jobs: Vec<&Job>,
    max_jobs: i32,
    events: &mut Vec<CronEvent>,
) -> HistoryCleanup {
    let mut out = HistoryCleanup::default();
    let keep = usize::try_from(max_jobs).unwrap_or(0);
    let Some(excess) = jobs.len().checked_sub(keep).filter(|n| *n > 0) else {
        return out;
    };
    jobs.sort_by(|a, b| by_job_start_time(a, b));
    for job in jobs.into_iter().take(excess) {
        match delete_job(control, cj, job, events).await {
            JobDeletion::Deleted => out.update_status = true,
            JobDeletion::Changed => out.recheck = true,
            JobDeletion::NotDeleted => {}
        }
    }
    out
}

/// `cleanupFinishedJobs`: enforces the history limits over ONLY the Jobs in
/// `cj`'s namespace that `cj` controls (a foreign-namespace Job carrying the
/// same controller UID never inflates a count).
pub(crate) async fn cleanup_finished_jobs<J: JobControl>(
    control: &J,
    cj: &mut CronJob,
    jobs: &[Arc<JobObj>],
    events: &mut Vec<CronEvent>,
) -> HistoryCleanup {
    let (failed_limit, successful_limit) = (
        cj.spec.failed_jobs_history_limit,
        cj.spec.successful_jobs_history_limit,
    );
    // If neither limit is active there is nothing to do.
    if failed_limit.is_none() && successful_limit.is_none() {
        return HistoryCleanup::default();
    }
    let owned: Vec<&Job> = jobs
        .iter()
        .map(|j| &j.0)
        .filter(|j| job_owned_by(j, cj))
        .collect();
    let of = |type_: &str| -> Vec<&Job> {
        owned
            .iter()
            .copied()
            .filter(|j| finished_condition(j) == Some(type_))
            .collect()
    };
    let (succeeded, failed) = (of(JOB_COMPLETE), of(JOB_FAILED));
    let mut out = HistoryCleanup::default();
    for (limit, finished) in [(successful_limit, succeeded), (failed_limit, failed)] {
        if let Some(limit) = limit {
            let pass = remove_oldest_jobs(control, cj, finished, limit, events).await;
            out.update_status |= pass.update_status;
            out.recheck |= pass.recheck;
        }
    }
    out
}

/// What one [`sync_cron_job`] decided.
#[derive(Debug)]
pub(crate) struct SyncOutcome {
    /// Wake up again after this long (the next schedule time).
    pub(crate) requeue_after: Option<Duration>,
    /// `status` changed and must be written.
    pub(crate) update_status: bool,
    /// The sync failed; retried with backoff unless a requeue is set.
    pub(crate) error: Option<ControllerError>,
}

impl SyncOutcome {
    const fn done(update_status: bool) -> Self {
        Self {
            requeue_after: None,
            update_status,
            error: None,
        }
    }

    const fn failed(update_status: bool, error: ControllerError) -> Self {
        Self {
            requeue_after: None,
            update_status,
            error: Some(error),
        }
    }

    const fn requeue(update_status: bool, after: Duration) -> Self {
        Self {
            requeue_after: Some(after),
            update_status,
            error: None,
        }
    }
}

/// `syncCronJob`: reconciles `cj` with every known Job it controls
/// (`jobs`) at wall time `now`. `local` is the controller's own time zone,
/// used by a schedule without `spec.timeZone`.
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
pub(crate) async fn sync_cron_job<J: JobControl>(
    control: &J,
    cj: &mut CronJob,
    jobs: &[Arc<JobObj>],
    now: Wall,
    local: &Location,
    events: &mut Vec<CronEvent>,
    walker: &mut Walker,
) -> SyncOutcome {
    let mut update_status = false;
    let (ns, name) = (cj.metadata.namespace.clone(), cj.metadata.name.clone());

    let mut children: HashSet<&str> = HashSet::with_capacity(jobs.len());
    for j in jobs {
        let uid = j.metadata.uid.as_str();
        children.insert(uid);
        let found = in_active_list(cj, uid);
        let finished = is_job_finished(j);
        if !found && !finished {
            let live = match control.get_cron_job(&ns, &name).await {
                Ok(live) => live,
                Err(e) => return SyncOutcome::failed(update_status, e),
            };
            if in_active_list(&live, uid) {
                *cj = live;
                continue;
            }
            // An unfinished Job with this CronJob as its parent that is not
            // in the active list: the controller crashed between creating
            // the Job and updating the status, the Job list is newer than
            // the status, or somebody created a Job for adoption.
            warning(
                events,
                "UnexpectedJob",
                format!(
                    "Saw a job that the controller did not create or forgot: {}",
                    j.metadata.name
                ),
            );
        } else if finished {
            if found {
                let condition = finished_condition(j).unwrap_or_default().to_owned();
                delete_from_active_list(cj, uid);
                normal(
                    events,
                    "SawCompletedJob",
                    format!(
                        "Saw completed job: {}, condition: {condition}",
                        j.metadata.name
                    ),
                );
                update_status = true;
            }
            if is_job_complete(j) {
                // A Job does not have to be in the active list: as long as
                // it completed successfully its timestamp counts.
                let completion = j.status.completion_time;
                if cj.status.last_successful_time.is_none() {
                    cj.status.last_successful_time = completion;
                    update_status = true;
                }
                if let (Some(done), Some(last)) = (completion, cj.status.last_successful_time) {
                    if done.unix_seconds() > last.unix_seconds() {
                        cj.status.last_successful_time = completion;
                        update_status = true;
                    }
                }
            }
        }
    }

    // Remove any reference from the active list whose Job is gone (or was
    // replaced by an unrelated Job under the same name), or the CronJob would
    // stay "active" forever. Lookups are always constrained to `cj`'s own
    // namespace.
    for reference in cj.status.active.clone() {
        if children.contains(reference.uid.as_str()) {
            continue;
        }
        if !reference.namespace.is_empty() && reference.namespace != ns {
            normal(
                events,
                "MissingJob",
                format!("Active job went missing: {}", reference.name),
            );
            delete_from_active_list(cj, &reference.uid);
            update_status = true;
            continue;
        }
        match control.get_job(&ns, &reference.name).await {
            Err(e) if is_not_found(&e) => {
                normal(
                    events,
                    "MissingJob",
                    format!("Active job went missing: {}", reference.name),
                );
                delete_from_active_list(cj, &reference.uid);
                update_status = true;
            }
            Err(e) => return SyncOutcome::failed(update_status, e),
            // Missing in the lister but found in the API server: verify it is
            // still the exact same Job owned by this CronJob.
            Ok(job) if job.metadata.uid == reference.uid && job_owned_by(&job, cj) => {}
            Ok(_) => {
                normal(
                    events,
                    "MissingJob",
                    format!("Active job went missing: {}", reference.name),
                );
                delete_from_active_list(cj, &reference.uid);
                update_status = true;
            }
        }
    }

    // A CronJob being deleted only has its status updated.
    if cj.metadata.deletion_timestamp.is_some() {
        return SyncOutcome::done(update_status);
    }

    if let Some(zone) = cj.spec.time_zone.as_deref() {
        if let Err(e) = Location::load(zone) {
            warning(
                events,
                "UnknownTimeZone",
                format!("invalid timeZone: {zone:?}: {e}"),
            );
            return SyncOutcome::done(update_status);
        }
    }

    if cj.spec.suspend == Some(true) {
        return SyncOutcome::done(update_status);
    }

    let (formatted, unsupported_tz) = format_schedule(cj);
    if unsupported_tz {
        warning(
            events,
            "UnsupportedSchedule",
            format!(
                "CRON_TZ or TZ used in schedule {:?} is not officially supported, see https://kubernetes.io/docs/concepts/workloads/controllers/cron-jobs/ for more details",
                cj.spec.schedule
            ),
        );
    }
    let schedule = match cron::parse_standard(&formatted) {
        Ok(s) => s,
        Err(e) => {
            // Most likely a user error in the spec: not reconciled again
            // until the spec changes.
            warning(
                events,
                "UnparseableSchedule",
                format!("unparseable schedule: {:?} : {e}", cj.spec.schedule),
            );
            return SyncOutcome::done(update_status);
        }
    };

    let scheduled = match next_schedule_time(cj, now, &schedule, local, events, walker) {
        // F-332-R6-3: continue the catch-up walk on an immediate requeue.
        Ok(Next::Paused) => return SyncOutcome::requeue(update_status, Duration::ZERO),
        Ok(Next::None) => None,
        Ok(Next::At(t)) => Some(t),
        Err(e) => {
            warning(
                events,
                "InvalidSchedule",
                format!("invalid schedule: {} : {e}", cj.spec.schedule),
            );
            return SyncOutcome::done(update_status);
        }
    };
    let mut requeue = |cj: &CronJob, update_status: bool| {
        SyncOutcome::requeue(
            update_status,
            next_schedule_time_duration_in(cj, now, &schedule, local, walker)
                .unwrap_or(Duration::ZERO),
        )
    };
    let Some(scheduled) = scheduled else {
        // No unmet start time: only happens when the queue is filled after
        // a restart; otherwise the wake-up lands on a schedule time.
        return requeue(cj, update_status);
    };

    if too_late(scheduled, cj.spec.starting_deadline_seconds, now) {
        warning(
            events,
            "MissSchedule",
            format!(
                "Missed scheduled time to start a job: {}",
                format_rfc1123z_utc(scheduled)
            ),
        );
        return requeue(cj, update_status);
    }
    let run_name = job_name(cj, scheduled);
    let already_processed = cj
        .status
        .active
        .iter()
        .any(|j| j.name == run_name && j.namespace == ns)
        || cj
            .status
            .last_schedule_time
            .is_some_and(|t| t.unix_seconds() == scheduled);
    if already_processed {
        return requeue(cj, update_status);
    }
    if cj.spec.concurrency_policy == "Forbid" && !cj.status.active.is_empty() {
        // Whichever source is used for the set of active Jobs, there is
        // some risk of not seeing an active one, so concurrency is
        // theoretically possible with Forbid when runs are close together.
        normal(
            events,
            "JobAlreadyActive",
            "Not starting job because prior execution is running and concurrency policy is Forbid"
                .to_owned(),
        );
        return requeue(cj, update_status);
    }
    if cj.spec.concurrency_policy == "Replace" {
        for reference in cj.status.active.clone() {
            if !reference.namespace.is_empty() && reference.namespace != ns {
                delete_from_active_list(cj, &reference.uid);
                update_status = true;
                continue;
            }
            let job = match control.get_job(&ns, &reference.name).await {
                Ok(job) => job,
                Err(e) if is_not_found(&e) => {
                    delete_from_active_list(cj, &reference.uid);
                    update_status = true;
                    continue;
                }
                Err(e) => {
                    warning(events, "FailedGet", format!("Get job: {e}"));
                    return SyncOutcome::failed(update_status, e);
                }
            };
            if job.metadata.uid != reference.uid || !job_owned_by(&job, cj) {
                delete_from_active_list(cj, &reference.uid);
                update_status = true;
                continue;
            }
            match delete_job(control, cj, &job, events).await {
                JobDeletion::Deleted => update_status = true,
                // Orphaned / reparented / modified since the GET: fail the
                // sync so it is retried, re-reading and re-checking the
                // Job's controller before any delete.
                JobDeletion::Changed => {
                    return SyncOutcome::failed(
                        update_status,
                        ControllerError::reconcile(format!(
                            "job {}/{} changed while replacing it; re-checking its controller",
                            job.metadata.namespace, job.metadata.name
                        )),
                    );
                }
                JobDeletion::NotDeleted => {
                    return SyncOutcome::failed(
                        update_status,
                        ControllerError::reconcile(format!(
                            "could not replace job {}/{}",
                            job.metadata.namespace, job.metadata.name
                        )),
                    );
                }
            }
        }
    }

    let request = match job_from_template(cj, scheduled) {
        Ok(job) => job,
        Err(e) => {
            return SyncOutcome::failed(
                update_status,
                ControllerError::reconcile(format!("unable to make Job from template: {e}")),
            );
        }
    };
    let created = match control.create_job(request).await {
        Ok(job) => {
            normal(
                events,
                "SuccessfulCreate",
                format!("Created job {}", job.metadata.name),
            );
            job
        }
        // The namespace is being terminated: every creation will fail.
        Err(e) if is_namespace_terminating(&e) => return SyncOutcome::failed(update_status, e),
        Err(e) if is_already_exists(&e) => {
            // If another actor created the Job, assume it updates the
            // status. If this controller did, the Job was created before
            // but the active list update failed: add it again.
            let job = match control.get_job(&ns, &run_name).await {
                Ok(job) => job,
                Err(e) => return SyncOutcome::failed(update_status, e),
            };
            let controlled =
                controller_ref(&job.metadata).is_some_and(|r| r.uid == cj.metadata.uid);
            if !controlled || in_active_list(cj, &job.metadata.uid) {
                return SyncOutcome::done(update_status);
            }
            job
        }
        Err(e) => {
            warning(events, "FailedCreate", format!("Error creating job: {e}"));
            return SyncOutcome::failed(update_status, e);
        }
    };

    // If the process restarts here (after posting the Job, before updating
    // the status) the next sync tries to start the same run again; the Job
    // name is the lock that prevents a duplicate.
    cj.status.active.push(object_ref(&created));
    cj.status.last_schedule_time = Some(Time::from_unix_seconds(scheduled));
    requeue(cj, true)
}

// ---------------------------------------------------------------------------
// Controller wiring.
// ---------------------------------------------------------------------------

/// Informers the CronJob controller watches.
#[derive(Clone)]
pub struct CronJobInformers {
    /// CronJobs.
    pub cronjobs: SharedIndexInformer<CronJobObj>,
    /// Jobs (shared with the Job controller).
    pub jobs: SharedIndexInformer<Kube<Job>>,
}

impl core::fmt::Debug for CronJobInformers {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CronJobInformers").finish_non_exhaustive()
    }
}

/// The `cronjob-controller` (keyed `namespace/name`).
pub struct CronJobController<C, S> {
    ctx: ControllerContext<C, S>,
    cronjobs: Lister<CronJobObj>,
    jobs: Lister<JobObj>,
    /// `true` when [`JOB_CONTROLLER_UID_INDEX`] is installed.
    indexed: bool,
    timer: DeadlineTimer<ObjectKey>,
    /// The controller's own time zone (Go `time.Local`).
    local: Location,
    /// F-332-R6-3: each CronJob's most-recent-time walks ([`Walker`]),
    /// carried from one reconcile to the next.
    walks: Mutex<HashMap<ObjectKey, Vec<Cursor>>>,
    /// F-332-R6-3: CronJobs whose schedule changed (`updateCronJob`): the
    /// informer handler only marks and enqueues them; the reconcile moves
    /// the wake-up, in walk batches, without a sync.
    rescheduled: Arc<Mutex<HashSet<ObjectKey>>>,
}

impl<C, S> core::fmt::Debug for CronJobController<C, S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CronJobController").finish_non_exhaustive()
    }
}

/// The CronJob informer handler (`addCronJob` / `updateCronJob` /
/// `deleteCronJob`): the key to enqueue. F-332-R6-3: constant work, never a
/// schedule walk — a schedule (or zone) change only marks the key in
/// `rescheduled` so its reconcile moves the wake-up; any other event clears
/// the mark (that reconcile syncs and re-arms the wake-up itself).
fn on_cron_job_event(
    ev: &InformerEvent<CronJobObj>,
    rescheduled: &Mutex<HashSet<ObjectKey>>,
) -> ObjectKey {
    let cj = ev.object();
    let key = ObjectKey::namespaced(&cj.metadata.namespace, &cj.metadata.name);
    let changed = matches!(ev, InformerEvent::Modified { old, new }
        if old.spec.schedule != new.spec.schedule || old.spec.time_zone != new.spec.time_zone);
    // DO-NOT-LAND negative control: r6 walked here instead of marking.
    let _ = (changed, rescheduled);
    key
}

/// The CronJob a Job's controller reference resolves to
/// (`resolveControllerRef`: by name, then the UID must match).
fn resolve_controller(lister: &Lister<CronJobObj>, job: &JobObj) -> Option<ObjectKey> {
    let owner = controller_ref(&job.metadata)?;
    if owner.kind != "CronJob" {
        return None;
    }
    let ns = &job.metadata.namespace;
    let cj = lister.get(ns, &owner.name)?;
    (cj.metadata.uid == owner.uid).then(|| ObjectKey::namespaced(ns, &owner.name))
}

impl<C, S> CronJobController<C, S>
where
    C: RkClient + Clone + 'static,
    S: WriteSink + Clone + 'static,
{
    /// Creates the reconciler over shared informers, installing the
    /// Job-by-controller-UID index.
    #[must_use]
    pub fn new(ctx: ControllerContext<C, S>, inf: &CronJobInformers) -> Self {
        // A shared Jobs informer may already carry the index (another
        // manager term); any other failure falls back to a namespace scan.
        let indexed = match IndexDef::new(JOB_CONTROLLER_UID_INDEX, |j: &JobObj, out| {
            if let Some(owner) = controller_ref(&j.metadata) {
                out.push(owner.uid.clone());
            }
        }) {
            Ok(def) => {
                inf.jobs.add_index(def).is_ok()
                    || inf
                        .jobs
                        .lister()
                        .by_index(JOB_CONTROLLER_UID_INDEX, "")
                        .is_ok()
            }
            Err(_) => false,
        };
        let timer = DeadlineTimer::new(ctx.clock.clone());
        Self {
            ctx,
            cronjobs: inf.cronjobs.lister(),
            jobs: inf.jobs.lister(),
            indexed,
            timer,
            local: Location::local(),
            walks: Mutex::new(HashMap::new()),
            rescheduled: Arc::new(Mutex::new(HashSet::new())),
        }
    }

    /// Overrides the controller's own time zone (tests).
    #[must_use]
    pub fn with_local_zone(mut self, local: Location) -> Self {
        self.local = local;
        self
    }

    /// Builds the informer-wired [`Controller`].
    pub fn into_controller(
        self,
        config: ControllerConfig,
        inf: &CronJobInformers,
    ) -> Result<Arc<Controller<ObjectKey, Self>>, ControllerError> {
        let lister = self.cronjobs.clone();
        let rescheduled = Arc::clone(&self.rescheduled);
        let wake = self.timer.clone();
        let ctrl = Arc::new(Controller::new(self, config)?);
        // `updateCronJob`: a schedule change moves the wake-up to the new
        // next schedule time (in the reconcile, see `rescheduled`); any
        // other change syncs now.
        ctrl.watch_informer_many(&inf.cronjobs, move |ev: &InformerEvent<CronJobObj>| {
            Some(on_cron_job_event(ev, &rescheduled))
        });
        // `addJob` / `updateJob` / `deleteJob`: wake the controlling
        // CronJob (and the previous one when the controller ref changed).
        ctrl.watch_informer_many(&inf.jobs, move |ev: &InformerEvent<JobObj>| {
            let mut keys: Vec<ObjectKey> = Vec::with_capacity(2);
            match ev {
                InformerEvent::Resync(_) => {}
                InformerEvent::Modified { old, new } => {
                    let (was, is) = (controller_ref(&old.metadata), controller_ref(&new.metadata));
                    if was != is {
                        keys.extend(resolve_controller(&lister, old));
                    }
                    keys.extend(resolve_controller(&lister, new));
                }
                InformerEvent::Added(job) | InformerEvent::Deleted(job) => {
                    keys.extend(resolve_controller(&lister, job));
                }
            }
            keys
        });
        let weak: Weak<Controller<ObjectKey, Self>> = Arc::downgrade(&ctrl);
        wake.spawn(move |k| {
            if let Some(c) = weak.upgrade() {
                c.enqueue(k);
            }
        });
        Ok(ctrl)
    }

    /// `getCronJobJobsByIndexer`: the Jobs in `cj`'s namespace whose
    /// controller is `cj`. The cluster-wide controller-UID index can return
    /// Jobs from every namespace (a foreign Job may carry the same owner
    /// UID), so every candidate is filtered by namespace AND controller.
    fn jobs_of(&self, cj: &CronJobObj) -> Vec<Arc<JobObj>> {
        let indexed = if self.indexed {
            self.jobs
                .by_index(JOB_CONTROLLER_UID_INDEX, &cj.metadata.uid)
                .ok()
        } else {
            None
        };
        indexed
            .unwrap_or_else(|| self.jobs.list_namespace(&cj.metadata.namespace))
            .into_iter()
            .filter(|j| job_owned_by(j, cj))
            .collect()
    }

    fn lock_walks(&self) -> std::sync::MutexGuard<'_, HashMap<ObjectKey, Vec<Cursor>>> {
        self.walks.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn lock_rescheduled(&self) -> std::sync::MutexGuard<'_, HashSet<ObjectKey>> {
        self.rescheduled
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn keep_walks(&self, key: &ObjectKey, walker: Walker) {
        let kept = walker.into_kept();
        if !kept.is_empty() {
            self.lock_walks().insert(key.clone(), kept);
        }
    }

    /// `updateCronJob` for a schedule change: the wake-up moves to the new
    /// next schedule time and nothing else happens (no sync). A walk that
    /// pauses keeps the mark and continues on an immediate requeue.
    fn reschedule(&self, key: &ObjectKey, cj: &CronJobObj, walker: &mut Walker) -> ReconcileAction {
        match cron::parse_standard(&format_schedule(cj).0) {
            Ok(schedule) => {
                let now = Wall::of(&self.ctx.clock);
                match next_schedule_time_duration_in(cj, now, &schedule, &self.local, walker) {
                    Some(after) => self.timer.schedule_after_ref(key, after),
                    None => {
                        self.lock_rescheduled().insert(key.clone());
                        self.timer.schedule_after_ref(key, Duration::ZERO);
                    }
                }
            }
            Err(_) => self.ctx.emit_event(
                COMPONENT,
                object_ref(&cj.0),
                "Warning",
                "UnParseableCronJobSchedule",
                format!("unparseable schedule for cronjob: {}", cj.spec.schedule),
            ),
        }
        ReconcileAction::Done
    }

    /// Upstream `sync`.
    async fn sync(&self, key: &ObjectKey) -> Result<ReconcileAction, ControllerError> {
        let Some(cached) = self.cronjobs.get(key.namespace(), key.name()) else {
            // Deleted: nothing to requeue.
            self.timer.forget(key);
            self.lock_walks().remove(key);
            self.lock_rescheduled().remove(key);
            return Ok(ReconcileAction::Done);
        };
        let cursors = self.lock_walks().remove(key).unwrap_or_default();
        let mut walker = Walker::batch(cursors);
        if self.lock_rescheduled().remove(key) {
            let action = self.reschedule(key, &cached, &mut walker);
            self.keep_walks(key, walker);
            return Ok(action);
        }
        let jobs = self.jobs_of(&cached);
        // One copy collects every status change; it is written once.
        let mut cj = cached.0.clone();
        let mut events = Vec::new();
        let cleanup = cleanup_finished_jobs(self, &mut cj, &jobs, &mut events).await;
        let now = Wall::of(&self.ctx.clock);
        let outcome = sync_cron_job(
            self,
            &mut cj,
            &jobs,
            now,
            &self.local,
            &mut events,
            &mut walker,
        )
        .await;
        self.keep_walks(key, walker);
        let involved = object_ref(&cached.0);
        for e in events {
            let type_ = if e.warning { "Warning" } else { "Normal" };
            self.ctx
                .emit_event(COMPONENT, involved.clone(), type_, e.reason, e.message);
        }
        if cleanup.update_status || outcome.update_status {
            self.ctx
                .sink
                .update_status(&self.ctx.request, &Kube::new(cj), &UpdateOptions::default())
                .await?;
        }
        // A history Job changed between observation and delete: re-evaluate
        // its ownership from fresh state.
        let settled = if cleanup.recheck {
            ReconcileAction::Requeue
        } else {
            ReconcileAction::Done
        };
        match (outcome.requeue_after, outcome.error) {
            (Some(after), _) => {
                self.timer.schedule_after_ref(key, after);
                Ok(settled)
            }
            // Suspended, or an invalid schedule: done until the spec changes.
            (None, None) => Ok(settled),
            (None, Some(e)) => Err(e),
        }
    }
}

impl<C, S> JobControl for CronJobController<C, S>
where
    C: RkClient + Clone + 'static,
    S: WriteSink + Clone + 'static,
{
    async fn get_job(&self, namespace: &str, name: &str) -> Result<Job, ControllerError> {
        self.ctx
            .client
            .get_typed::<JobObj>(
                &self.ctx.request,
                NamespaceScope::namespaced(namespace),
                name,
                &GetOptions::default(),
            )
            .await
            .map(|j| j.0)
            .map_err(client_err)
    }

    async fn create_job(&self, job: Job) -> Result<Job, ControllerError> {
        self.ctx
            .sink
            .create_typed(
                &self.ctx.request,
                &Kube::new(job),
                &CreateOptions::default(),
            )
            .await
            .map(|j| j.0)
    }

    async fn delete_job(
        &self,
        namespace: &str,
        name: &str,
        uid: Option<&str>,
        resource_version: Option<&str>,
    ) -> Result<(), ControllerError> {
        let known = |v: Option<&str>| v.filter(|v| !v.is_empty()).map(str::to_owned);
        let (uid, resource_version) = (known(uid), known(resource_version));
        let preconditions = (uid.is_some() || resource_version.is_some()).then(|| {
            Box::new(rk_api_meta::Preconditions {
                uid,
                resource_version,
            })
        });
        let opts = DeleteOptions {
            propagation_policy: Some("Background".to_owned()),
            preconditions,
            ..DeleteOptions::default()
        };
        self.ctx
            .sink
            .delete_typed::<JobObj>(
                &self.ctx.request,
                NamespaceScope::namespaced(namespace),
                name,
                &opts,
            )
            .await
            .map(|_| ())
    }

    async fn get_cron_job(&self, namespace: &str, name: &str) -> Result<CronJob, ControllerError> {
        self.ctx
            .client
            .get_typed::<CronJobObj>(
                &self.ctx.request,
                NamespaceScope::namespaced(namespace),
                name,
                &GetOptions::default(),
            )
            .await
            .map(|c| c.0)
            .map_err(client_err)
    }
}

impl<C, S> Reconciler<ObjectKey> for CronJobController<C, S>
where
    C: RkClient + Clone + 'static,
    S: WriteSink + Clone + 'static,
{
    async fn reconcile(
        &self,
        key: ObjectKey,
        _ctx: &ReconcileContext,
    ) -> Result<ReconcileAction, ControllerError> {
        Box::pin(self.sync(&key)).await
    }
}

#[cfg(test)]
#[path = "cronjob_tests.rs"]
mod tests;
