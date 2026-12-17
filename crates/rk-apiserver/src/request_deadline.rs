//! The request deadline: upstream v1.37.3's request context, ported as one
//! task-scoped deadline per request.
//!
//! * `filters/request_deadline.go:64-99` gives every request that is not
//!   long-running (`filters/longrunning.go:28-41` with the kube-apiserver
//!   sets, `controlplane/apiserver/config.go:198-201`: the `watch` and
//!   `proxy` verbs, the `attach`, `exec`, `proxy`, `log` and `portforward`
//!   subresources, `/debug/pprof/`) a deadline anchored at the request's
//!   RECEIPT (`config.go:1048-1111`): the `timeout` query parameter when it
//!   is positive and below `--request-timeout` (60 s), else 60 s. A
//!   malformed, nonempty `timeout` is `400` at once, with Go's
//!   `time.ParseDuration` diagnostic. The HTTP listeners start it when a
//!   request arrives ([`Received`]), so authentication, priority-and-
//!   fairness queueing, the body read, routing and an aggregated API's
//!   remote response all spend the one budget. Direct pipeline calls start
//!   it when the pipeline receives them ([`Bound::start`]).
//! * The create, update, patch and delete handlers bound their context
//!   further by `requestTimeoutUpperBound`, 34 s from entering the handler
//!   (`handlers/rest.go:54`, `create.go:77-80`, `update.go`, `patch.go`,
//!   `delete.go:72-74`); a collection DELETE keeps the request deadline
//!   (`delete.go:225-226`).
//! * At the deadline the client is answered `504 Timeout`, independently
//!   of the handler (`server/filters/timeout.go:96-147`,
//!   `handlers/finisher/finisher.go:124-146`). The handler itself:
//!   - with no mutation in flight and nothing owed, is dropped there;
//!   - otherwise keeps running until the submitted commit settled and the
//!     follow-ups it owes ran ([`owed`], e.g. the quota recount of a
//!     committed Pod change, whose writes start even after the deadline),
//!     then the rest of it is dropped. Where the listener owns the request
//!     it runs detached from the response ([`Received::serve_detached`]:
//!     boxed, spawned only at the deadline, so a request that finishes in
//!     time allocates nothing for it); a direct pipeline call (borrowed)
//!     answers once that work settled.
//!
//!   Every NEW mutation is refused once the deadline passed
//!   ([`begin_write`]); the client contract is the `504` at the deadline,
//!   GET and watch show whatever committed.
//! * Storage writes submitted from a spawned task (RBAC, `APIService`)
//!   check the deadline again at the actual submission
//!   ([`submit_deadline`]).
//!
//! The scope is task-local (`tokio::task_local!`), like Go's context it is
//! inherited by everything the request awaits on its own task and by
//! nothing it spawns.

use core::cell::Cell;
use core::future::Future;
use core::pin::Pin;
use core::task::Poll;
use std::time::Duration;

use rk_wire::{Method, RequestInfo, UrlScratch, Verb};
use tokio::time::Instant;

use crate::error::{ApiError, ApiResult};

/// `--request-timeout`'s default (`pkg/server/config.go:453`).
pub(crate) const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
/// `requestTimeoutUpperBound` (`endpoints/handlers/rest.go:54`).
pub(crate) const UPPER_BOUND: Duration = Duration::from_secs(34);

/// One request's deadline state (only ever touched by its own task).
#[derive(Debug)]
struct Scope {
    /// Tightened (never extended) by a handler's own bound.
    deadline: Cell<Instant>,
    /// A create / update / patch / delete handler: its timeout message.
    finisher: bool,
    /// Apply the write cap once routed to a local handler.
    upper: bool,
    /// Mutations submitted and not settled, plus owed follow-ups running.
    busy: Cell<u32>,
    /// Owed follow-ups running: their writes start after the deadline.
    exempt: Cell<u32>,
}

impl Scope {
    const fn new(deadline: Instant, finisher: bool, upper: bool) -> Self {
        Self {
            deadline: Cell::new(deadline),
            finisher,
            upper,
            busy: Cell::new(0),
            exempt: Cell::new(0),
        }
    }

    /// The same state, for the task a timed-out handler moves to.
    fn copy(&self) -> Self {
        Self {
            deadline: Cell::new(self.deadline.get()),
            finisher: self.finisher,
            upper: self.upper,
            busy: Cell::new(self.busy.get()),
            exempt: Cell::new(self.exempt.get()),
        }
    }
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
    /// Classify before reading the timeout. A deferred option error
    /// cannot replace an invalid first timeout with the default budget.
    pub(crate) fn of(info: &RequestInfo<'_>) -> ApiResult<Self> {
        if info.is_long_running() {
            return Ok(Self::LongRunning);
        }
        if info.query.timeout_invalid_utf8() {
            return Err(ApiError::bad_request(
                "invalid timeout specified in the request URL - query value is not valid UTF-8",
            ));
        }
        let (finisher, upper) = match info.verb {
            Verb::Create | Verb::Update | Verb::Patch | Verb::Delete => (true, true),
            Verb::DeleteCollection => (true, false),
            _ => (false, false),
        };
        Ok(Self::Deadline { finisher, upper })
    }

    /// The deadline of a request entering its handler now with `timeout`
    /// (the raw query parameter). Inside a request a listener received
    /// ([`Received`]) the receipt deadline stands, tightened by the
    /// handler bound ([`Started::run`]).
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
    /// Runs the request's handler, built by `make`, under its deadline.
    /// Inside a listener's request scope the handler bound only tightens
    /// that scope (the listener answers at the deadline); a direct
    /// pipeline call gets its own scope ([`scoped`]). The handler future is
    /// built in place, inside the one slot that polls it.
    pub(crate) async fn run<T, F, M>(self, make: M) -> ApiResult<T>
    where
        M: FnOnce() -> F,
        F: Future<Output = ApiResult<T>>,
    {
        let Some((deadline, finisher)) = self.deadline else {
            return make().await;
        };
        let inside = SCOPE
            .try_with(|s| s.deadline.set(s.deadline.get().min(deadline)))
            .is_ok();
        if inside {
            make().await
        } else {
            scoped(deadline, finisher, make).await
        }
    }
}

/// A request's deadline, started by an HTTP listener when the request is
/// received (`filters/request_deadline.go:64-99`).
#[derive(Clone, Copy, Debug)]
pub struct Received {
    deadline: Option<(Instant, bool, bool)>,
}

impl Received {
    /// The deadline of a request received now: classified as the pipeline
    /// classifies it ([`Bound::of`]), from its method and target alone
    /// (before any header, queue or body work).
    ///
    /// # Errors
    /// `400` for a malformed, nonempty `timeout` query parameter.
    pub fn at(method: Method, target: &str) -> ApiResult<Self> {
        let mut scratch = UrlScratch::new();
        let parsed = rk_wire::parse_request_with_body_allow_dots_lenient(
            method,
            target,
            false,
            &mut scratch,
        );
        Self::from_parsed(parsed.as_ref())
    }

    /// Like [`Self::at`], reusing an already-parsed URL result so the HTTP
    /// ingress parses the request target once across deadline, APF, and REST.
    ///
    /// # Errors
    /// `400` for a malformed, nonempty `timeout` query parameter.
    pub(crate) fn from_parsed(
        parsed: Result<&(RequestInfo<'_>, Option<rk_wire::WireError>), &rk_wire::WireError>,
    ) -> ApiResult<Self> {
        let (bound, timeout) = match parsed {
            Ok((info, _)) => (Bound::of(info)?, info.query.timeout),
            // An unroutable target is refused by the handler: bounded like
            // any ordinary request meanwhile.
            Err(_) => (
                Bound::Deadline {
                    finisher: false,
                    upper: false,
                },
                "",
            ),
        };
        let deadline = match bound {
            Bound::LongRunning => None,
            Bound::Deadline { finisher, upper } => {
                Some((Instant::now() + request_timeout(timeout)?, finisher, upper))
            }
        };
        Ok(Self { deadline })
    }

    /// Whether the request has a deadline (it is not long-running).
    #[must_use]
    pub const fn is_bounded(&self) -> bool {
        self.deadline.is_some()
    }

    /// Whether the request is a mutating verb (`create` / `update` / `patch` /
    /// `delete` / `deletecollection`) that may leave storage commits or owed
    /// quota work in flight past its deadline and therefore requires detached
    /// settling ([`Self::serve_detached`]).
    #[must_use]
    pub(crate) const fn is_mutating(&self) -> bool {
        matches!(self.deadline, Some((_, true, _)))
    }

    /// Enters the local handler after routing and queueing, before reading
    /// its body. The write cap starts here (v1.37.3 handlers/create.go:77,
    /// update.go:65, patch.go:98, delete.go:72). REST can only shorten it.
    pub fn enter_local_handler() {
        let _outside = SCOPE.try_with(|s| {
            if s.upper {
                s.deadline
                    .set(s.deadline.get().min(Instant::now() + UPPER_BOUND));
            }
        });
    }

    /// Stop after authentication if a bookkeeping write settled late.
    ///
    /// # Errors
    /// Returns the request's timeout error when its deadline has passed.
    pub fn check_active() -> ApiResult<()> {
        if expired() { Err(timed_out()) } else { Ok(()) }
    }

    /// Serves the request `fut` under its deadline: at the deadline
    /// `on_timeout` answers (`504`) and `fut` is dropped — once the work in
    /// flight settled when it is busy (see the module docs).
    pub async fn serve<T, F>(self, fut: F, on_timeout: impl FnOnce(ApiError) -> T) -> T
    where
        F: Future<Output = T>,
    {
        let Some((deadline, finisher, upper)) = self.deadline else {
            return fut.await;
        };
        let fut = core::pin::pin!(fut);
        let raced = race_in_place(fut, on_timeout);
        SCOPE
            .scope(Scope::new(deadline, finisher, upper), raced)
            .await
    }

    /// [`Self::serve`] answering `504` AT the deadline even while work is
    /// in flight: the busy handler moves to a task of its own until it
    /// settled (boxed here, spawned only at the deadline).
    pub async fn serve_detached<T, F>(self, fut: F, on_timeout: impl FnOnce(ApiError) -> T) -> T
    where
        F: Future<Output = T> + Send + 'static,
    {
        let Some((deadline, finisher, upper)) = self.deadline else {
            return fut.await;
        };
        let raced = race_detached(Box::pin(fut), on_timeout);
        SCOPE
            .scope(Scope::new(deadline, finisher, upper), raced)
            .await
    }
}

/// The request timeout: `timeout` when positive and below
/// [`REQUEST_TIMEOUT`], else that default.
fn request_timeout(raw: &str) -> ApiResult<Duration> {
    if raw.is_empty() {
        return Ok(REQUEST_TIMEOUT);
    }
    let Ok(d) = rk_api_meta::Duration::parse(raw) else {
        return Err(ApiError::bad_request(format!(
            "invalid timeout specified in the request URL - {}",
            go_duration_error(raw)
        )));
    };
    Ok(d.to_std()
        .filter(|d| !d.is_zero() && *d < REQUEST_TIMEOUT)
        .unwrap_or(REQUEST_TIMEOUT))
}

/// Go's `time.ParseDuration` error for `orig`, a string it refuses
/// (`time/format.go`): `missing unit`, `unknown unit` or, for anything
/// else (syntax, overflow), `invalid duration` — the first error in
/// Go's order.
fn go_duration_error(orig: &str) -> String {
    let invalid = || format!("time: invalid duration {}", go_quote(orig));
    let mut s = orig.strip_prefix(['-', '+']).unwrap_or(orig);
    if s.is_empty() {
        return invalid();
    }
    let mut total = 0u128;
    while let Some(c) = s.bytes().next() {
        if !(c == b'.' || c.is_ascii_digit()) {
            return invalid();
        }
        let digits = s.bytes().take_while(u8::is_ascii_digit).count();
        // `leadingInt` overflows past 2^63.
        let int = s.get(..digits).unwrap_or_default();
        let Some(v) = int.bytes().try_fold(0u128, |x, d| {
            let y = x * 10 + u128::from(d - b'0');
            (y <= 1 << 63).then_some(y)
        }) else {
            return invalid();
        };
        s = s.get(digits..).unwrap_or_default();
        let (mut frac, mut scale, mut post) = (0u128, 1u128, false);
        if let Some(rest) = s.strip_prefix('.') {
            let n = rest.bytes().take_while(u8::is_ascii_digit).count();
            post = n > 0;
            // `leadingFraction` stops adding precision before overflowing.
            for d in rest.bytes().take(n.min(18)) {
                frac = frac * 10 + u128::from(d - b'0');
                scale *= 10;
            }
            s = rest.get(n..).unwrap_or_default();
        }
        if digits == 0 && !post {
            return invalid();
        }
        let i = s
            .bytes()
            .take_while(|c| !(*c == b'.' || c.is_ascii_digit()))
            .count();
        if i == 0 {
            return format!("time: missing unit in duration {}", go_quote(orig));
        }
        let u = s.get(..i).unwrap_or_default();
        let Some(unit) = go_unit(u) else {
            return format!(
                "time: unknown unit {} in duration {}",
                go_quote(u),
                go_quote(orig)
            );
        };
        if v > (1u128 << 63) / unit {
            return invalid();
        }
        total += v * unit + frac * unit / scale;
        if total > 1 << 63 {
            return invalid();
        }
        s = s.get(i..).unwrap_or_default();
    }
    invalid()
}

/// Nanoseconds of a Go duration unit (`time.unitMap`).
fn go_unit(u: &str) -> Option<u128> {
    Some(match u {
        "ns" => 1,
        "us" | "\u{b5}s" | "\u{3bc}s" => 1_000,
        "ms" => 1_000_000,
        "s" => 1_000_000_000,
        "m" => 60_000_000_000,
        "h" => 3_600_000_000_000,
        _ => return None,
    })
}

/// Go's `time.quote`: `"`-quoted, `"` and `\` escaped, every byte of a
/// non-ASCII character or of a control character below space as `\xNN`.
fn go_quote(s: &str) -> String {
    use core::fmt::Write as _;
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        if c.is_ascii() && c >= ' ' {
            if c == '"' || c == '\\' {
                out.push('\\');
            }
            out.push(c);
        } else {
            let mut buf = [0u8; 4];
            for b in c.encode_utf8(&mut buf).bytes() {
                let _infallible = write!(out, "\\x{b:02x}");
            }
        }
    }
    out.push('"');
    out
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
    let fut = core::pin::pin!(make());
    let raced = race_in_place(fut, Err);
    SCOPE
        .scope(Scope::new(deadline, finisher, false), raced)
        .await
}

/// The handler `fut` against the scope's deadline (inside the scope); a
/// handler busy at the deadline is driven here until it settled.
async fn race_in_place<F: Future>(
    mut fut: Pin<&mut F>,
    on_timeout: impl FnOnce(ApiError) -> F::Output,
) -> F::Output {
    let first = until_deadline(fut.as_mut()).await;
    match first {
        Some(out) if !past_deadline() => return out,
        Some(_) => {}
        None => settle(fut).await,
    }
    on_timeout(timed_out())
}

/// [`race_in_place`] of an owned handler: one busy at the deadline moves
/// to a task of its own (spawned only then) and the timeout answers now.
async fn race_detached<F>(
    mut fut: Pin<Box<F>>,
    on_timeout: impl FnOnce(ApiError) -> F::Output,
) -> F::Output
where
    F: Future + Send + 'static,
{
    let first = until_deadline(fut.as_mut()).await;
    match first {
        Some(out) if !past_deadline() => return out,
        Some(_) => {}
        None if busy() == 0 => {}
        None if tokio::runtime::Handle::try_current().is_ok() => {
            let scope = SCOPE.with(Scope::copy);
            drop(tokio::spawn(SCOPE.scope(scope, async move {
                settle(fut.as_mut()).await;
            })));
        }
        None => settle(fut.as_mut()).await,
    }
    on_timeout(timed_out())
}

/// `Some(output)` of `fut`, or `None` once the scope's deadline passed
/// first. Without a runtime timer (a test's polling executor) the deadline
/// is checked whenever the request yields.
async fn until_deadline<F: Future + ?Sized>(mut fut: Pin<&mut F>) -> Option<F::Output> {
    let mut armed = SCOPE.with(|s| s.deadline.get());
    let timer = tokio::runtime::Handle::try_current()
        .ok()
        .map(|_| tokio::time::sleep_until(armed));
    let mut timer = core::pin::pin!(timer);
    core::future::poll_fn(|cx| {
        if let Poll::Ready(out) = fut.as_mut().poll(cx) {
            return Poll::Ready(Some(out));
        }
        // The handler bound may have tightened the deadline meanwhile.
        let deadline = SCOPE.with(|s| s.deadline.get());
        let due = match timer.as_mut().as_pin_mut() {
            Some(mut t) => {
                if deadline < armed {
                    armed = deadline;
                    t.as_mut().reset(deadline);
                }
                t.poll(cx).is_ready()
            }
            None => Instant::now() >= deadline,
        };
        if due {
            Poll::Ready(None)
        } else {
            Poll::Pending
        }
    })
    .await
}

/// Drives a timed-out handler while it has work in flight or owed; the
/// rest of it is dropped.
async fn settle<F: Future + ?Sized>(mut fut: Pin<&mut F>) {
    core::future::poll_fn(|cx| {
        if busy() == 0 || fut.as_mut().poll(cx).is_ready() || busy() == 0 {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    })
    .await;
}

fn past_deadline() -> bool {
    SCOPE.with(|s| Instant::now() >= s.deadline.get())
}

/// Mutations in flight plus owed follow-ups running in this request.
fn busy() -> u32 {
    SCOPE.try_with(|s| s.busy.get()).unwrap_or(0)
}

/// The scope's `504` (inside the scope).
fn timed_out() -> ApiError {
    if SCOPE.with(|s| s.finisher) {
        ApiError::patch_retry_timeout()
    } else {
        ApiError::allotted_timeout()
    }
}

/// The current request's deadline (`None` outside a request: internal
/// callers).
pub(crate) fn deadline() -> Option<Instant> {
    SCOPE.try_with(|s| s.deadline.get()).ok()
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

/// A storage mutation in flight ([`begin_write`]): hold it until the store
/// answered.
#[derive(Debug)]
#[must_use = "the mutation is in flight while this is held"]
pub(crate) struct Submitting(bool);

impl Drop for Submitting {
    fn drop(&mut self) {
        if self.0 {
            let _outside = SCOPE.try_with(|s| s.busy.set(s.busy.get().saturating_sub(1)));
        }
    }
}

/// Called right before a storage mutation is submitted: `Err(504
/// Timeout)` (and nothing proposed) once the request's deadline has
/// passed, unless an owed follow-up submits it ([`owed`]). While the
/// returned guard is held the request is not dropped at its deadline.
pub(crate) fn begin_write() -> ApiResult<Submitting> {
    SCOPE
        .try_with(|s| {
            if s.exempt.get() == 0 && Instant::now() >= s.deadline.get() {
                return Err(ApiError::patch_retry_timeout());
            }
            s.busy.set(s.busy.get() + 1);
            Ok(Submitting(true))
        })
        .unwrap_or(Ok(Submitting(false)))
}

/// The deadline a storage write submitted from a spawned task checks right
/// before submitting (`None`: outside a request, or an owed follow-up).
pub(crate) fn submit_deadline() -> Option<Instant> {
    SCOPE
        .try_with(|s| (s.exempt.get() == 0).then(|| s.deadline.get()))
        .ok()
        .flatten()
}

/// Whether `deadline` ([`submit_deadline`]) has passed: the spawned write
/// settles as definitely unsubmitted.
pub(crate) fn passed(deadline: Option<Instant>) -> bool {
    deadline.is_some_and(|d| Instant::now() >= d)
}

/// An owed follow-up running ([`owed`]).
struct Owed(bool);

impl Owed {
    fn enter() -> Self {
        Self(
            SCOPE
                .try_with(|s| {
                    s.busy.set(s.busy.get() + 1);
                    s.exempt.set(s.exempt.get() + 1);
                })
                .is_ok(),
        )
    }
}

impl Drop for Owed {
    fn drop(&mut self) {
        if self.0 {
            let _outside = SCOPE.try_with(|s| {
                s.busy.set(s.busy.get().saturating_sub(1));
                s.exempt.set(s.exempt.get().saturating_sub(1));
            });
        }
    }
}

/// Runs `fut`, a follow-up a committed mutation owes (the quota recount of
/// a committed Pod change): a timed-out request keeps running until it
/// finished, and its own writes start even after the deadline. Enter it
/// in the poll the commit returned in (no `.await` in between).
pub(crate) async fn owed<F: Future>(fut: F) -> F::Output {
    let _owed = Owed::enter();
    fut.await
}

/// `own` (a call's own deadline, e.g. a webhook's `timeoutSeconds`)
/// bounded by the request's: upstream derives each call's context from the
/// request's (`admission/plugin/webhook/mutating/dispatcher.go:275-297`).
pub(crate) fn bound(own: Instant) -> Instant {
    deadline().map_or(own, |d| own.min(d))
}

/// Zero-allocation header snapshot for timeout error formatting (`HeaderValue`
/// clones are `Bytes`-backed atomic refcounts; only multi-header `Accept`
/// allocates a comma-joined `String`).
enum TimeoutHeader {
    Empty,
    Single(http::HeaderValue),
    Multi(String),
}

impl TimeoutHeader {
    fn from_single(headers: &http::HeaderMap, name: http::header::HeaderName) -> Self {
        headers.get(name).cloned().map_or(Self::Empty, Self::Single)
    }

    fn from_list(headers: &http::HeaderMap, name: &http::header::HeaderName) -> Self {
        let mut iter = headers.get_all(name).iter();
        let Some(first) = iter.next() else {
            return Self::Empty;
        };
        if iter.next().is_none() {
            return Self::Single(first.clone());
        }
        let mut joined = String::new();
        for v in headers.get_all(name) {
            let Ok(s) = v.to_str() else { continue };
            if !joined.is_empty() {
                joined.push_str(", ");
            }
            joined.push_str(s);
        }
        Self::Multi(joined)
    }

    fn as_str(&self) -> &str {
        match self {
            Self::Empty => "",
            Self::Single(v) => v.to_str().unwrap_or(""),
            Self::Multi(s) => s.as_str(),
        }
    }
}

/// Snapshot of the minimal request metadata needed to render a `504` timeout
/// error response without eagerly allocating `String`s on the hot path.
pub(crate) struct TimeoutMeta {
    uri: http::Uri,
    accept: TimeoutHeader,
    user_agent: TimeoutHeader,
}

impl TimeoutMeta {
    pub(crate) fn from_parts(parts: &http::request::Parts) -> Self {
        Self {
            uri: parts.uri.clone(),
            accept: TimeoutHeader::from_list(&parts.headers, &http::header::ACCEPT),
            user_agent: TimeoutHeader::from_single(&parts.headers, http::header::USER_AGENT),
        }
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn error_response(&self, e: &ApiError) -> crate::rest::RestResponse {
        let target = self
            .uri
            .path_and_query()
            .map_or("/", http::uri::PathAndQuery::as_str);
        crate::rest::error_response_for_request(
            self.accept.as_str(),
            target,
            self.user_agent.as_str(),
            e,
        )
    }
}

#[cfg(test)]
#[path = "request_deadline_tests.rs"]
mod tests;
