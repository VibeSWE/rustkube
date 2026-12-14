//! The request deadline: upstream v1.37.3's request context, ported as one
//! task-scoped deadline per request.
//!
//! * `filters/request_deadline.go:69-99` gives every request that is not
//!   long-running (`filters/longrunning.go:28-41` with the kube-apiserver
//!   sets, `controlplane/apiserver/config.go:198-201`: the `watch` and
//!   `proxy` verbs, the `attach`, `exec`, `proxy`, `log` and `portforward`
//!   subresources, `/debug/pprof/`) a deadline anchored when it is
//!   received: the `timeout` query parameter when it is positive and below
//!   `--request-timeout` (60 s), else 60 s. A malformed, nonempty `timeout`
//!   is `400` before dispatch ([`Bound::start`]).
//! * The create, update, patch and delete handlers bound their context
//!   further by `requestTimeoutUpperBound`, 34 s
//!   (`handlers/rest.go:54`, `create.go:77-80`, `update.go`, `patch.go`,
//!   `delete.go:72-74`); a collection DELETE keeps the request deadline
//!   (`delete.go:225-226`).
//! * Everything the request does runs under that deadline
//!   ([`Started::run`]):
//!   reads, list pages, conversion and admission webhooks (each call
//!   bounded by the remaining budget, [`bound`]), quota and storage. Until
//!   the request starts its first storage mutation, reaching the deadline
//!   abandons it at once and answers `504 Timeout`
//!   (`handlers/finisher/finisher.go:124-146`,
//!   `server/filters/timeout.go:38-62`).
//! * No mutation STARTS after the deadline ([`begin_write`]; every store
//!   write of the pipeline and of custom resources goes through it). One
//!   that started before it is never abandoned midway: its atomic batch,
//!   the quota recount and any synchronous reconciliation that follow it
//!   complete, later mutations are refused, and a request that finishes
//!   after its deadline answers `504 Timeout` whatever it did, like
//!   upstream's finisher. So a write that commits just before expiry
//!   stays committed, and its client sees `504` if the request completes
//!   after the deadline (upstream answers `504` at the deadline while the
//!   handler goroutine finishes; here the `504` is sent when the request's
//!   in-flight work has finished).
//!
//! The scope is task-local (`tokio::task_local!`), like Go's context it is
//! inherited by everything the request awaits on its own task and by
//! nothing it spawns.

use core::future::Future;
use core::task::Poll;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use rk_wire::{RequestInfo, Verb};
use tokio::time::Instant;

use crate::error::{ApiError, ApiResult};

/// `--request-timeout`'s default (`pkg/server/config.go:453`).
pub(crate) const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
/// `requestTimeoutUpperBound` (`endpoints/handlers/rest.go:54`).
pub(crate) const UPPER_BOUND: Duration = Duration::from_secs(34);

#[derive(Debug)]
struct Scope {
    deadline: Instant,
    /// A storage mutation started: the request is no longer abandoned at
    /// its deadline.
    writing: AtomicBool,
}

tokio::task_local! {
    static SCOPE: Scope;
}

/// How a request is bounded, from its request info.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Bound {
    /// Long-running: no deadline, `timeout` not read.
    LongRunning,
    /// A deadline; `finisher`: a create / update / patch / delete handler
    /// (its timeout message), `upper`: further bounded by
    /// [`UPPER_BOUND`].
    Deadline { finisher: bool, upper: bool },
}

/// A request's started deadline ([`Bound::start`]).
#[derive(Clone, Copy, Debug)]
pub(crate) struct Started {
    deadline: Option<(Instant, bool)>,
}

impl Bound {
    /// `filters/longrunning.go:28-41` with the kube-apiserver sets.
    pub(crate) fn of(info: &RequestInfo<'_>) -> Self {
        let long = matches!(info.verb, Verb::Watch | Verb::Proxy)
            || (info.is_resource_request()
                && matches!(
                    info.subresource,
                    "attach" | "exec" | "proxy" | "log" | "portforward"
                ))
            || (!info.is_resource_request() && info.path.starts_with("/debug/pprof/"));
        if long {
            return Self::LongRunning;
        }
        let (finisher, upper) = match info.verb {
            Verb::Create | Verb::Update | Verb::Patch | Verb::Delete => (true, true),
            Verb::DeleteCollection => (true, false),
            _ => (false, false),
        };
        Self::Deadline { finisher, upper }
    }

    /// The deadline of a request received now with `timeout` (the raw
    /// query parameter).
    ///
    /// # Errors
    /// `400` for a malformed, nonempty `timeout`
    /// (`filters/request_deadline.go:69-79,151-166`).
    pub(crate) fn start(self, timeout: &str) -> ApiResult<Started> {
        let Self::Deadline { finisher, upper } = self else {
            return Ok(Started { deadline: None });
        };
        let mut t = request_timeout(timeout)?;
        if upper {
            t = t.min(UPPER_BOUND);
        }
        Ok(Started {
            deadline: Some((Instant::now() + t, finisher)),
        })
    }
}

impl Started {
    /// Runs the request's handler, built by `make`, under its deadline
    /// ([`scoped`]). The handler future is built in place, inside the one
    /// slot that polls it: it is held once, not copied through each layer.
    pub(crate) async fn run<T, F, M>(self, make: M) -> ApiResult<T>
    where
        M: FnOnce() -> F,
        F: Future<Output = ApiResult<T>>,
    {
        match self.deadline {
            None => make().await,
            Some((deadline, finisher)) => scoped(deadline, finisher, make).await,
        }
    }
}

/// The request timeout: `timeout` when positive and below
/// [`REQUEST_TIMEOUT`], else that default.
fn request_timeout(raw: &str) -> ApiResult<Duration> {
    if raw.is_empty() {
        return Ok(REQUEST_TIMEOUT);
    }
    let d = rk_api_meta::Duration::parse(raw).map_err(|e| {
        ApiError::bad_request(format!(
            "invalid timeout specified in the request URL - {e}"
        ))
    })?;
    Ok(d.to_std()
        .filter(|d| !d.is_zero() && *d < REQUEST_TIMEOUT)
        .unwrap_or(REQUEST_TIMEOUT))
}

/// [`scoped`] of a built future (tests).
#[cfg(test)]
pub(crate) async fn run<T, F>(deadline: Instant, finisher: bool, fut: F) -> ApiResult<T>
where
    F: Future<Output = ApiResult<T>>,
{
    scoped(deadline, finisher, || fut).await
}

/// Runs the handler `make` builds with `deadline` as the request deadline
/// of everything it does on this task (see the module docs).
/// Allocation-free: the scope is held by the task-local, the handler and
/// the timer are pinned in place.
async fn scoped<T, F, M>(deadline: Instant, finisher: bool, make: M) -> ApiResult<T>
where
    M: FnOnce() -> F,
    F: Future<Output = ApiResult<T>>,
{
    let scope = Scope {
        deadline,
        writing: AtomicBool::new(false),
    };
    SCOPE.scope(scope, race(deadline, finisher, make)).await
}

/// [`scoped`] inside the scope: the handler against `deadline`.
async fn race<T, F, M>(deadline: Instant, finisher: bool, make: M) -> ApiResult<T>
where
    M: FnOnce() -> F,
    F: Future<Output = ApiResult<T>>,
{
    let mut fut = core::pin::pin!(make());
    // Without a runtime timer (a test's polling executor) the deadline is
    // checked whenever the request yields.
    let timer = tokio::runtime::Handle::try_current()
        .ok()
        .map(|_| tokio::time::sleep_until(deadline));
    let mut timer = core::pin::pin!(timer);
    let first = core::future::poll_fn(|cx| {
        if let Poll::Ready(out) = fut.as_mut().poll(cx) {
            return Poll::Ready(Some(out));
        }
        let due = match timer.as_mut().as_pin_mut() {
            Some(t) => t.poll(cx).is_ready(),
            None => Instant::now() >= deadline,
        };
        if due {
            Poll::Ready(None)
        } else {
            Poll::Pending
        }
    })
    .await;
    match first {
        Some(out) if Instant::now() < deadline => out,
        Some(_) => Err(timed_out(finisher)),
        None if !writing() => Err(timed_out(finisher)),
        None => {
            // A mutation started before the deadline: it completes, with
            // every later one refused ([`begin_write`]).
            drop(fut.await);
            Err(timed_out(finisher))
        }
    }
}

/// Whether the current request started a storage mutation.
fn writing() -> bool {
    SCOPE
        .try_with(|s| s.writing.load(Ordering::Acquire))
        .unwrap_or(false)
}

fn timed_out(finisher: bool) -> ApiError {
    if finisher {
        ApiError::patch_retry_timeout()
    } else {
        ApiError::allotted_timeout()
    }
}

/// The current request's deadline (`None` outside a request: internal
/// callers).
pub(crate) fn deadline() -> Option<Instant> {
    SCOPE.try_with(|s| s.deadline).ok()
}

/// Whether the current request's deadline has passed.
pub(crate) fn expired() -> bool {
    deadline().is_some_and(|d| Instant::now() >= d)
}

/// `Err(504 Timeout)` once the current request's deadline has passed: a
/// step that would start new work (a collection's next item) stops.
pub(crate) fn check() -> ApiResult<()> {
    if expired() {
        return Err(ApiError::patch_retry_timeout());
    }
    Ok(())
}

/// Called right before a storage mutation starts: `Err(504 Timeout)` (and
/// nothing proposed) once the request's deadline has passed; otherwise the
/// request is marked as writing, so its deadline no longer abandons it
/// midway.
pub(crate) fn begin_write() -> ApiResult<()> {
    SCOPE
        .try_with(|scope| {
            if Instant::now() >= scope.deadline {
                return Err(ApiError::patch_retry_timeout());
            }
            scope.writing.store(true, Ordering::Release);
            Ok(())
        })
        .unwrap_or(Ok(()))
}

/// `own` (a call's own deadline, e.g. a webhook's `timeoutSeconds`)
/// bounded by the request's: upstream derives each call's context from the
/// request's (`admission/plugin/webhook/mutating/dispatcher.go:275-297`).
pub(crate) fn bound(own: Instant) -> Instant {
    deadline().map_or(own, |d| own.min(d))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    #[test]
    fn the_request_timeout_is_the_query_parameter_below_the_maximum() {
        let t = |raw| request_timeout(raw).unwrap();
        assert_eq!(t(""), REQUEST_TIMEOUT);
        assert_eq!(t("1.5s"), Duration::from_millis(1500));
        assert_eq!(t("0s"), REQUEST_TIMEOUT, "0: no user timeout");
        assert_eq!(t("-1s"), REQUEST_TIMEOUT);
        assert_eq!(t("2m"), REQUEST_TIMEOUT, "above the maximum");
        let e = request_timeout("x").unwrap_err();
        assert_eq!(e.code(), 400);
        assert!(
            e.to_string()
                .contains("invalid timeout specified in the request URL - time: invalid duration"),
            "{e}"
        );
    }

    #[tokio::test]
    async fn the_deadline_abandons_a_request_that_wrote_nothing() {
        let started = Instant::now();
        let out: ApiResult<()> = run(started + Duration::from_millis(50), true, async {
            tokio::time::sleep(Duration::from_secs(30)).await;
            Ok(())
        })
        .await;
        assert_eq!(out.unwrap_err().code(), 504);
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[tokio::test]
    async fn a_started_mutation_completes_and_later_ones_are_refused() {
        let done = Arc::new(AtomicBool::new(false));
        let d = Arc::clone(&done);
        let out: ApiResult<()> = run(
            Instant::now() + Duration::from_millis(50),
            true,
            async move {
                begin_write()?;
                tokio::time::sleep(Duration::from_millis(200)).await;
                d.store(true, Ordering::SeqCst);
                assert!(expired());
                assert_eq!(begin_write().unwrap_err().code(), 504, "no later write");
                Ok(())
            },
        )
        .await;
        assert!(
            done.load(Ordering::SeqCst),
            "the started work ran to its end"
        );
        assert_eq!(out.unwrap_err().code(), 504);
    }

    #[tokio::test]
    async fn calls_are_bounded_by_the_request_deadline() {
        let far = Instant::now() + Duration::from_secs(600);
        assert_eq!(bound(far), far, "outside a request");
        let near = Instant::now() + Duration::from_secs(5);
        let out = run(near, false, async move { Ok(bound(far)) }).await;
        assert_eq!(out.unwrap(), near);
        assert!(deadline().is_none() && begin_write().is_ok() && check().is_ok());
    }
}
