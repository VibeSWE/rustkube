//! Pipeline deferred stops on one dedicated SOCK_SEQPACKET connection per
//! burst. The supervisor records a waiter per request and can reply in any
//! order. Acknowledgement includes journal and cgroup cleanup, so an exit
//! event by itself must never release a hold or complete a stop.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rk_kubelet::Result;
use rk_kubelet::runtime::TeardownHold;
use rustkube_rt::api::{self, Frame, Request, Response};
use rustkube_rt::{client, transport};
use tokio::io::{Interest, unix::AsyncFd};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot};
use tokio::time::{Instant, sleep_until, timeout};

use super::{
    Inner, REQUEST_TIMEOUT, STOP_SLACK, cid, connect_err, grace_ms, lock, pod_uid, rt_err,
};

// Enough for every live container in the anchor's default 1024-slot
// table. Above this bound (e.g. duplicate stops), a caller waits up to
// REQUEST_TIMEOUT for admission, then gets a retryable error. No stop
// can be sent later on behalf of a caller whose admission timed out.
const MAX_IN_FLIGHT: usize = 1024;

#[derive(Debug)]
pub(super) struct Stops {
    sender: Mutex<Option<mpsc::Sender<Call>>>,
    slots: Arc<Semaphore>,
}

impl Default for Stops {
    fn default() -> Self {
        Self {
            sender: Mutex::new(None),
            slots: Arc::new(Semaphore::new(MAX_IN_FLIGHT)),
        }
    }
}

struct Call {
    req: Request,
    send_by: Instant,
    timeout: Duration,
    reply: Reply,
}

struct Reply {
    done: oneshot::Sender<io::Result<()>>,
    // One permit from admission through completion bounds queued and sent
    // requests together, including calls whose callers have gone away.
    _slot: OwnedSemaphorePermit,
    // Owned by the queue, then the outstanding request, even if the caller
    // abandons its oneshot. Do not skip an accepted stop on cancellation.
    hold: Option<TeardownHold>,
}

impl Reply {
    fn finish(self, result: io::Result<()>) {
        drop(self.hold);
        // A cancelled caller no longer needs the result.
        self.done.send(result).ok();
    }
}

impl Inner {
    pub(super) async fn stop_sandbox(
        &self,
        pod: &str,
        grace: Duration,
        hold: Option<TeardownHold>,
    ) -> Result<()> {
        let req = Request::StopSandbox {
            pod_uid: pod_uid(pod)?,
            grace_ms: grace_ms(grace),
        };
        self.stop_request(req, grace, hold, "stop sandbox").await
    }

    pub(super) async fn stop_container(
        &self,
        id: &str,
        grace: Duration,
        hold: Option<TeardownHold>,
    ) -> Result<()> {
        let req = Request::StopContainer {
            id: cid(id)?,
            grace_ms: grace_ms(grace),
        };
        self.stop_request(req, grace, hold, "stop container").await
    }

    async fn stop_request(
        &self,
        req: Request,
        grace: Duration,
        hold: Option<TeardownHold>,
        what: &'static str,
    ) -> Result<()> {
        let stopped = || rt_err(what, &io::Error::from(io::ErrorKind::BrokenPipe));
        let permit = timeout(
            REQUEST_TIMEOUT,
            Arc::clone(&self.stops.slots).acquire_owned(),
        )
        .await
        .map_err(|_elapsed| rt_err(what, &io::Error::from(io::ErrorKind::TimedOut)))?
        .map_err(|_closed| stopped())?;
        let sender = {
            let mut slot = lock(&self.stops.sender);
            if let Some(tx) = slot.as_ref().filter(|tx| !tx.is_closed()) {
                tx.clone()
            } else {
                let (tx, rx) = mpsc::channel(MAX_IN_FLIGHT);
                // No Arc<Inner> cycle. Dropping the last sender drains accepted
                // calls and then ends the task.
                drop(tokio::spawn(dispatch(self.cfg.socket.clone(), rx)));
                *slot = Some(tx.clone());
                tx
            }
        };
        let (done, result) = oneshot::channel();
        let call = Call {
            req,
            send_by: Instant::now() + REQUEST_TIMEOUT,
            // Match the wire's saturating grace even for Duration::MAX.
            timeout: Duration::from_millis(u64::from(grace_ms(grace))) + STOP_SLACK,
            reply: Reply {
                done,
                hold,
                _slot: permit,
            },
        };
        sender.send(call).await.map_err(|_closed| stopped())?;
        let result = result.await.map_err(|_closed| stopped())?;
        result.map_err(|e| rt_err(what, &e))
    }
}

// Keep the nonblocking socket throughout, including when all blocking
// workers are busy with launches or exec probes. As in transport::connect,
// a full AF_UNIX listener returns EAGAIN and needs a fresh socket.
async fn connect(path: &Path) -> io::Result<AsyncFd<OwnedFd>> {
    use rustix::io::Errno;
    use rustix::net::{SocketAddrUnix, sockopt};

    let attempt = async {
        let addr = SocketAddrUnix::new(path)?;
        let mut backoff = Duration::from_millis(10);
        loop {
            let fd = transport::seqpacket(true)?;
            match rustix::net::connect(&fd, &addr) {
                Ok(()) => return register(fd),
                Err(Errno::AGAIN | Errno::INTR) => {
                    tokio::time::sleep(backoff).await;
                    backoff = (backoff * 2).min(Duration::from_millis(250));
                }
                Err(Errno::INPROGRESS) => {
                    let fd = register(fd)?;
                    let ready = fd.writable().await?;
                    sockopt::socket_error(fd.get_ref())??;
                    drop(ready);
                    return Ok(fd);
                }
                Err(e) => return Err(e.into()),
            }
        }
    };
    timeout(transport::CONNECT_TIMEOUT, attempt)
        .await
        .unwrap_or_else(|_elapsed| Err(io::Error::from(io::ErrorKind::TimedOut)))
        .map_err(|e| connect_err(path, &e))
}

fn register(fd: OwnedFd) -> io::Result<AsyncFd<OwnedFd>> {
    // OwnedFd exclusively owns the descriptor throughout registration.
    // Tokio's replacement requires unsafe even for this owned case.
    #[allow(deprecated)]
    AsyncFd::new(fd)
}

async fn dispatch(path: PathBuf, mut calls: mpsc::Receiver<Call>) {
    while let Some(first) = calls.recv().await {
        let fd = match connect(&path).await {
            Ok(fd) => fd,
            Err(e) => {
                // A stalled listener gets one bounded connection attempt
                // for the burst, not one full timeout per queued call.
                for _ in 0..calls.len() {
                    if let Ok(call) = calls.try_recv() {
                        call.reply
                            .finish(Err(io::Error::new(e.kind(), e.to_string())));
                    }
                }
                first.reply.finish(Err(e));
                continue;
            }
        };
        let mut batch = Batch::default();
        if let Err(e) = batch.drive(&fd, &mut calls, first).await {
            // Never replay an ambiguous stop on a new connection. Normal
            // pod reconciliation decides when to retry.
            for (_, reply) in batch.pending.into_values() {
                reply.finish(Err(io::Error::new(e.kind(), e.to_string())));
            }
        }
    }
}

#[derive(Default)]
struct Batch {
    pending: BTreeMap<u32, (Instant, Reply)>,
    // Grace periods vary. Avoid a scan of every outstanding stop on each
    // packet and remove the deadline immediately when its reply arrives.
    deadlines: BTreeSet<(Instant, u32)>,
    last_id: u32,
    // At most one unsent packet. Its send deadline becomes the individual
    // grace + slack deadline only once sendmsg accepts the whole packet.
    sending: Option<(u32, Duration)>,
    output: Vec<u8>,
}

impl Batch {
    fn stage(&mut self, call: Call) {
        if Instant::now() >= call.send_by {
            call.reply.finish(Err(io::ErrorKind::TimedOut.into()));
            return;
        }
        // Do not reuse an ID on this socket, even after a timeout.
        let Some(req_id) = self.last_id.checked_add(1) else {
            call.reply
                .finish(Err(io::Error::other("stop request IDs exhausted")));
            return;
        };
        let frame = Frame::Request {
            req_id,
            req: call.req,
        };
        if !api::encode_frame_version(&mut self.output, api::API_VERSION_V1, &frame) {
            call.reply.finish(Err(io::ErrorKind::InvalidInput.into()));
            return;
        }
        self.last_id = req_id;
        self.sending = Some((req_id, call.timeout));
        self.pending.insert(req_id, (call.send_by, call.reply));
        self.deadlines.insert((call.send_by, req_id));
    }

    fn sent(&mut self) {
        if let Some((id, grace_timeout)) = self.sending.take() {
            if let Some((until, _)) = self.pending.get_mut(&id) {
                self.deadlines.remove(&(*until, id));
                *until = Instant::now() + grace_timeout;
                self.deadlines.insert((*until, id));
            }
        }
    }

    fn finish(&mut self, id: u32, result: io::Result<()>) {
        if let Some((until, reply)) = self.pending.remove(&id) {
            self.deadlines.remove(&(until, id));
            reply.finish(result);
        }
    }

    fn received(&mut self, bytes: &[u8]) -> io::Result<()> {
        let frame =
            api::decode_frame(bytes).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let Frame::Response { req_id, resp } = frame else {
            return Err(io::Error::from(io::ErrorKind::InvalidData));
        };
        if req_id == 0 || req_id > self.last_id || self.sending.is_some_and(|(id, _)| req_id == id)
        {
            return Err(io::Error::from(io::ErrorKind::InvalidData));
        }
        // Late responses to expired requests cannot complete a newer stop.
        let result = match resp {
            Response::Ok
            | Response::Error {
                code: api::ErrorCode::NotFound,
                ..
            } => Ok(()),
            Response::Error { code, message } => Err(client::api_error(code, &message)),
            _ => Err(io::Error::from(io::ErrorKind::InvalidData)),
        };
        self.finish(req_id, result);
        Ok(())
    }

    async fn drive(
        &mut self,
        fd: &AsyncFd<OwnedFd>,
        calls: &mut mpsc::Receiver<Call>,
        first: Call,
    ) -> io::Result<()> {
        self.stage(first);
        let mut input = Vec::new();
        while let Some(&(deadline, id)) = self.deadlines.first() {
            tokio::select! {
                biased;
                () = sleep_until(deadline) => {
                    if self.sending.is_some_and(|(req_id, _)| id == req_id) {
                        self.sending = None;
                    }
                    self.finish(id, Err(io::ErrorKind::TimedOut.into()));
                }
                sent = fd.async_io(Interest::WRITABLE, |sock| transport::send_frame(sock, &self.output, &[])), if self.sending.is_some() => {
                    sent?;
                    self.sent();
                }
                received = fd.async_io(Interest::READABLE, |sock| transport::recv_frame(sock, &mut input)) => {
                    let (len, fds) = received?.ok_or(io::ErrorKind::UnexpectedEof)?;
                    if !fds.is_empty() {
                        return Err(io::Error::from(io::ErrorKind::InvalidData));
                    }
                    self.received(input.get(..len).unwrap_or_default())?;
                }
                Some(call) = calls.recv(), if self.sending.is_none() => {
                    self.stage(call);
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{RtPodRuntime, RtRuntimeConfig};
    use rk_kubelet::ErrorKind;
    use rk_kubelet::runtime::PodRuntime;
    use rustkube_rt::api::ErrorCode;

    struct Peer {
        dir: PathBuf,
        listener: AsyncFd<OwnedFd>,
    }

    impl Drop for Peer {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.dir).ok();
        }
    }

    impl Peer {
        fn start(name: &str) -> (Self, Arc<RtPodRuntime>) {
            let dir = std::env::temp_dir().join(format!("rk-stop-{name}-{}", std::process::id()));
            std::fs::create_dir(&dir).expect("new temp dir");
            let socket = dir.join("rt.sock");
            let listener = register(transport::listen(&socket).expect("listen")).expect("register");
            let rt = RtPodRuntime::new(RtRuntimeConfig {
                socket,
                state_dir: dir.clone(),
                ..RtRuntimeConfig::default()
            });
            (Self { dir, listener }, Arc::new(rt))
        }

        async fn accept(&self) -> AsyncFd<OwnedFd> {
            use rustix::net::{SocketFlags, accept_with};
            let conn = self
                .listener
                .async_io(Interest::READABLE, |sock| {
                    Ok(accept_with(
                        sock,
                        SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
                    )?)
                })
                .await
                .expect("accept");
            register(conn).expect("register")
        }
    }

    async fn request(fd: &AsyncFd<OwnedFd>) -> (u32, Request) {
        let mut buf = Vec::new();
        let (n, fds) = fd
            .async_io(Interest::READABLE, |sock| {
                transport::recv_frame(sock, &mut buf)
            })
            .await
            .expect("read")
            .expect("request before EOF");
        assert!(fds.is_empty());
        let (version, frame) = api::decode_frame_version(&buf[..n]).expect("frame");
        assert_eq!(version, api::API_VERSION_V1);
        let Frame::Request { req_id, req } = frame else {
            panic!("expected request")
        };
        assert_ne!(req_id, 0);
        (req_id, req)
    }

    async fn answer(fd: &AsyncFd<OwnedFd>, req_id: u32, resp: Response) {
        let mut buf = Vec::new();
        assert!(api::encode_frame_version(
            &mut buf,
            api::API_VERSION_V1,
            &Frame::Response { req_id, resp }
        ));
        fd.async_io(Interest::WRITABLE, |sock| {
            transport::send_frame(sock, &buf, &[])
        })
        .await
        .expect("reply");
    }

    #[test]
    fn stops_share_one_connection_without_occupying_the_blocking_pool() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .max_blocking_threads(1)
            .enable_all()
            .build()
            .expect("runtime");
        runtime.block_on(async {
            timeout(Duration::from_secs(10), async {
                let (server, rt) = Peer::start("burst");
                // Occupy the only blocking thread before even connecting.
                let (release, wait) = std::sync::mpsc::sync_channel(1);
                let (started, parked) = oneshot::channel();
                let blocker = tokio::task::spawn_blocking(move || {
                    started.send(()).ok();
                    wait.recv().ok();
                });
                parked.await.expect("worker parked");
                let mut tasks = Vec::new();
                // More calls than the supervisor's entire connection budget.
                for i in 0..96 {
                    let rt = Arc::clone(&rt);
                    tasks.push(tokio::spawn(async move {
                        rt.stop_container(&format!("ctr-{i}"), Duration::from_secs(30))
                            .await
                    }));
                }
                let conn = server.accept().await;
                let mut replies = Vec::new();
                // Withhold *every* response until all stops have been issued.
                for _ in 0..tasks.len() {
                    let (req_id, req) = request(&conn).await;
                    let Request::StopContainer { id, grace_ms } = req else {
                        panic!("expected stop")
                    };
                    assert_eq!(grace_ms, 30_000);
                    let response = match id.as_str() {
                        "ctr-15" => Response::Error {
                            code: ErrorCode::Internal,
                            message: "cleanup failed".into(),
                        },
                        "ctr-73" => Response::Error {
                            code: ErrorCode::NotFound,
                            message: "gone".into(),
                        },
                        _ => Response::Ok,
                    };
                    replies.push((req_id, response));
                }
                release.send(()).expect("release");
                blocker.await.expect("worker finished");
                tokio::task::spawn_blocking(|| ())
                    .await
                    .expect("unrelated work");
                assert!(tasks.iter().all(|task| !task.is_finished()));
                for (id, reply) in replies.into_iter().rev() {
                    answer(&conn, id, reply).await;
                }
                for (i, task) in tasks.into_iter().enumerate() {
                    let result = task.await.expect("stop task");
                    if i == 15 {
                        assert!(result.unwrap_err().to_string().contains("cleanup failed"));
                    } else {
                        result.expect("acknowledged or already gone");
                    }
                }
            })
            .await
            .expect("all 96 stops should overlap");
        });
    }

    #[tokio::test]
    async fn cancelled_container_stop_keeps_hold_until_ack_and_disconnect_is_retryable() {
        timeout(Duration::from_secs(10), async {
            let (server, rt) = Peer::start("cancel");
            let (hold, mut released) = oneshot::channel::<()>();
            let caller = {
                let held: TeardownHold = Arc::new(hold);
                let rt = Arc::clone(&rt);
                tokio::spawn(async move {
                    rt.stop_container_held("ctr", Duration::from_secs(17), held)
                        .await
                })
            };
            let conn = server.accept().await;
            let (id, req) = request(&conn).await;
            assert!(matches!(
                req,
                Request::StopContainer {
                    grace_ms: 17_000,
                    ..
                }
            ));
            caller.abort();
            assert!(caller.await.unwrap_err().is_cancelled());
            assert_eq!(
                released.try_recv(),
                Err(oneshot::error::TryRecvError::Empty)
            );

            let other = {
                let rt = Arc::clone(&rt);
                tokio::spawn(async move { rt.stop_sandbox("pod-1", Duration::ZERO).await })
            };
            let (_, req) = request(&conn).await;
            assert!(matches!(req, Request::StopSandbox { grace_ms: 0, .. }));
            assert_eq!(
                released.try_recv(),
                Err(oneshot::error::TryRecvError::Empty)
            );
            answer(&conn, id, Response::Ok).await;
            released.await.expect_err("hold dropped after its own ack");
            assert!(!other.is_finished());
            drop(conn);
            assert_eq!(
                other.await.expect("task").unwrap_err().kind(),
                ErrorKind::Runtime
            );

            let (result, ()) = tokio::join!(rt.stop_sandbox("pod-1", Duration::ZERO), async {
                let conn = server.accept().await;
                let (id, _) = request(&conn).await;
                answer(&conn, id, Response::Ok).await;
            });
            result.expect("fresh connection");
        })
        .await
        .expect("cancel and reconnect");
    }

    #[tokio::test]
    async fn timed_out_stop_and_late_reply_do_not_disturb_a_longer_grace() {
        let (server, rt) = Peer::start("timeout");
        let stop = |id: &'static str, grace| {
            let rt = Arc::clone(&rt);
            tokio::spawn(async move { rt.stop_container(id, grace).await })
        };
        let short = stop("short", Duration::ZERO);
        let conn = timeout(Duration::from_secs(5), server.accept())
            .await
            .expect("connect");
        let (a, _) = timeout(Duration::from_secs(5), request(&conn))
            .await
            .expect("first stop");
        let long = stop("long", Duration::from_secs(60));
        let (b, _) = timeout(Duration::from_secs(5), request(&conn))
            .await
            .expect("second stop");
        tokio::time::pause();
        tokio::time::advance(STOP_SLACK + Duration::from_secs(1)).await;
        tokio::time::resume();
        let expired = timeout(Duration::from_secs(5), short)
            .await
            .expect("short stop deadline");
        assert_eq!(
            expired.expect("task").unwrap_err().kind(),
            ErrorKind::Timeout
        );
        assert!(!long.is_finished());
        answer(
            &conn,
            a,
            Response::Error {
                code: ErrorCode::Internal,
                message: "too late".into(),
            },
        )
        .await;
        answer(&conn, b, Response::Ok).await;
        timeout(Duration::from_secs(5), long)
            .await
            .expect("long stop reply")
            .expect("task")
            .expect("own ack");
    }

    #[tokio::test]
    async fn full_stop_budget_times_out_admission_and_disconnect_releases_all_slots() {
        timeout(Duration::from_secs(60), async {
            let (server, rt) = Peer::start("capacity");
            let mut stops = tokio::task::JoinSet::new();
            for i in 0..MAX_IN_FLIGHT {
                let rt = Arc::clone(&rt);
                stops.spawn(async move {
                    rt.stop_container(&format!("ctr-{i}"), Duration::from_secs(60))
                        .await
                });
            }
            let conn = server.accept().await;
            for _ in 0..MAX_IN_FLIGHT {
                let _request = request(&conn).await;
            }
            assert_eq!(rt.inner.stops.slots.available_permits(), 0);
            tokio::time::pause();
            let overflow = rt.stop_container("overflow", Duration::ZERO).await;
            tokio::time::resume();
            assert_eq!(overflow.expect_err("queue full").kind(), ErrorKind::Timeout);
            assert_eq!(rt.inner.stops.slots.available_permits(), 0);
            drop(conn);
            while let Some(result) = stops.join_next().await {
                assert_eq!(
                    result.expect("task").unwrap_err().kind(),
                    ErrorKind::Runtime
                );
            }
            assert_eq!(rt.inner.stops.slots.available_permits(), MAX_IN_FLIGHT);
        })
        .await
        .expect("bounded admission and teardown");
    }

    #[tokio::test]
    async fn missing_supervisor_is_not_a_successful_stop() {
        let (server, rt) = Peer::start("missing");
        drop(server);
        assert_eq!(
            rt.stop_container("ctr", Duration::ZERO)
                .await
                .unwrap_err()
                .kind(),
            ErrorKind::Runtime
        );
    }
}
