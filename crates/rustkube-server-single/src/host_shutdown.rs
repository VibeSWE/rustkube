//! The host's shutdown announcements, observable after the kubelet stopped.
//!
//! F-179 (Savant S-21): with a managed runtime the server stops for good once
//! the kubelet drained the node (`entry.rs`): kubelet, pods and runtime are
//! stopped, then the logind delay lock is released. The kubelet's
//! node-shutdown manager owns the [`ShutdownSource`] and is aborted with the
//! kubelet, so a later `PrepareForShutdown(false)` (a cancelled shutdown, a
//! failed shutdown transaction) used to reach nobody and the node stayed down.
//!
//! [`tee`] keeps the real source in a task of its own: the manager gets a
//! forwarding source (same `inhibit` / `next` contract), and every
//! announcement also updates a [`HostShutdownWatch`] that outlives the
//! kubelet. `entry.rs` waits on it after the drained stop and exits non-zero
//! on a cancel, so `Restart=always` brings a fresh server (and runtime) back.

use rk_kubelet::node_shutdown::{BoxFuture, InhibitLock, ShutdownSource};
use tokio::sync::{mpsc, oneshot, watch};

/// What the host last announced through its shutdown source.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum HostShutdown {
    /// Nothing announced yet.
    #[default]
    Quiet,
    /// `PrepareForShutdown(true)`: the host is going down.
    Announced,
    /// `PrepareForShutdown(false)` after an announcement: the shutdown was
    /// called off.
    Cancelled,
}

impl HostShutdown {
    /// The state after one `PrepareForShutdown(prepare)`.
    #[must_use]
    pub const fn after(self, prepare: bool) -> Self {
        match (prepare, self) {
            (true, _) => Self::Announced,
            (false, Self::Announced | Self::Cancelled) => Self::Cancelled,
            (false, Self::Quiet) => Self::Quiet,
        }
    }
}

/// Watches the host's shutdown announcements independently of the kubelet
/// (cheap to clone).
#[derive(Clone, Debug)]
pub struct HostShutdownWatch {
    rx: watch::Receiver<HostShutdown>,
}

impl HostShutdownWatch {
    /// The latest state.
    #[must_use]
    pub fn state(&self) -> HostShutdown {
        *self.rx.borrow()
    }

    /// Resolves once the latest announcement is a cancel (never when the
    /// source ends first).
    pub async fn cancelled(&mut self) {
        loop {
            if *self.rx.borrow_and_update() == HostShutdown::Cancelled {
                return;
            }
            if self.rx.changed().await.is_err() {
                std::future::pending::<()>().await;
            }
        }
    }
}

/// One `inhibit` call forwarded to the task that owns the real source.
type InhibitReq = (InhibitLock, oneshot::Sender<Result<String, String>>);

/// The source handed to the kubelet's node-shutdown manager.
struct Forwarded {
    inhibit: mpsc::Sender<InhibitReq>,
    events: mpsc::Receiver<bool>,
}

impl ShutdownSource for Forwarded {
    fn inhibit<'a>(&'a mut self, lock: &'a InhibitLock) -> BoxFuture<'a, Result<String, String>> {
        Box::pin(async move {
            let (reply, answer) = oneshot::channel();
            self.inhibit
                .send((lock.clone(), reply))
                .await
                .map_err(|e| format!("host shutdown watcher stopped: {e}"))?;
            answer
                .await
                .map_err(|e| format!("host shutdown watcher stopped: {e}"))?
        })
    }

    fn next(&mut self) -> BoxFuture<'_, Option<bool>> {
        Box::pin(self.events.recv())
    }
}

/// Splits `inner` into a source for the kubelet's node-shutdown manager and
/// a [`HostShutdownWatch`] that keeps observing `inner` after that manager
/// is gone. Spawns the task that owns `inner` (call inside a Tokio runtime);
/// it ends with `inner`, or once neither side is listening any more.
#[must_use]
pub fn tee(inner: Box<dyn ShutdownSource>) -> (Box<dyn ShutdownSource>, HostShutdownWatch) {
    let (inhibit_tx, inhibit_rx) = mpsc::channel(1);
    let (events_tx, events_rx) = mpsc::channel(8);
    let (state_tx, state_rx) = watch::channel(HostShutdown::Quiet);
    drop(tokio::spawn(pump(inner, inhibit_rx, events_tx, state_tx)));
    (
        Box::new(Forwarded {
            inhibit: inhibit_tx,
            events: events_rx,
        }),
        HostShutdownWatch { rx: state_rx },
    )
}

/// What the pump does next.
enum Step {
    Inhibit(Option<InhibitReq>),
    Event(Option<bool>),
}

/// Owns the real source: serves the manager's `inhibit` calls, forwards
/// every announcement to it while it listens and records each one in the
/// watch. Polls `next` only once armed (logind subscribes on its first
/// successful `inhibit`).
async fn pump(
    mut inner: Box<dyn ShutdownSource>,
    mut reqs: mpsc::Receiver<InhibitReq>,
    events: mpsc::Sender<bool>,
    state: watch::Sender<HostShutdown>,
) {
    let mut armed = false;
    let mut reqs_open = true;
    loop {
        let step = match (armed, reqs_open) {
            (true, true) => tokio::select! {
                r = reqs.recv() => Step::Inhibit(r),
                ev = inner.next() => Step::Event(ev),
            },
            (true, false) => Step::Event(inner.next().await),
            (false, true) => Step::Inhibit(reqs.recv().await),
            (false, false) => return,
        };
        match step {
            Step::Inhibit(None) => reqs_open = false,
            Step::Inhibit(Some((lock, reply))) => {
                let res = inner.inhibit(&lock).await;
                armed |= res.is_ok();
                let _gone = reply.send(res);
            }
            // The source ended: dropping `events` tells the manager.
            Step::Event(None) => return,
            Step::Event(Some(prepare)) => {
                let now = state.borrow().after(prepare);
                state.send_replace(now);
                // The manager may be gone (kubelet stopped): keep watching.
                let _gone = events.send(prepare).await;
                if state.is_closed() && events.is_closed() {
                    return;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use rk_kubelet::node_shutdown::ChannelShutdownSource;

    use super::*;

    async fn until_state(w: &HostShutdownWatch, want: HostShutdown) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while w.state() != want {
            assert!(tokio::time::Instant::now() < deadline, "never {want:?}");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    #[test]
    fn a_cancel_counts_only_after_an_announcement() {
        use HostShutdown::{Announced, Cancelled, Quiet};
        assert_eq!(Quiet.after(false), Quiet);
        assert_eq!(Quiet.after(true), Announced);
        assert_eq!(Announced.after(false), Cancelled);
        assert_eq!(Cancelled.after(false), Cancelled);
        assert_eq!(Cancelled.after(true), Announced);
    }

    /// The manager sees the same contract as the real source (inhibit holds
    /// the lock, announcements arrive in order, the end of the source is
    /// `None`), and the watch keeps observing after the manager is gone.
    #[tokio::test]
    async fn tee_forwards_to_the_manager_and_outlives_it() {
        let (source, tx) = ChannelShutdownSource::pair();
        let inhibits = source.inhibit_count();
        let (mut fwd, mut host) = tee(Box::new(source));
        let lock = InhibitLock::default();
        assert_eq!(fwd.inhibit(&lock).await.unwrap(), "channel");
        assert!(lock.is_held());
        assert_eq!(inhibits.load(std::sync::atomic::Ordering::SeqCst), 1);
        tx.send(true).await.unwrap();
        assert_eq!(fwd.next().await, Some(true));
        assert_eq!(host.state(), HostShutdown::Announced);
        drop(fwd);
        tx.send(false).await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), host.cancelled())
            .await
            .expect("a cancel after the manager stopped is still observed");
        tx.send(true).await.unwrap();
        until_state(&host, HostShutdown::Announced).await;

        // The end of the source reaches the manager as `None`.
        let (source, tx) = ChannelShutdownSource::pair();
        let (mut fwd, _host) = tee(Box::new(source));
        fwd.inhibit(&InhibitLock::default()).await.unwrap();
        drop(tx);
        assert_eq!(fwd.next().await, None);
    }

    /// A source that cannot be armed turns the feature off as before.
    #[tokio::test]
    async fn an_unavailable_source_still_fails_inhibit() {
        let (mut fwd, host) = tee(Box::new(ChannelShutdownSource::unavailable("no logind")));
        let lock = InhibitLock::default();
        assert_eq!(
            fwd.inhibit(&lock).await.unwrap_err(),
            "no logind".to_owned()
        );
        assert!(!lock.is_held());
        assert_eq!(host.state(), HostShutdown::Quiet);
    }
}
