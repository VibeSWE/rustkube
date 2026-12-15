//! The transport / clock seam and [`HaDriver`], the one event-loop body shared by the
//! deterministic simulation and the threaded production store.
//!
//! ```text
//!               ┌──────────── HaDriver<T: RaftTransport, K: RaftClock> ───────────┐
//!  submit ────▶ │ Replica (RaftNode + MvccCacher + pre-evaluation + reads + snaps)│
//!  on_message ▶ │   poll(): clock ticks → advance() → messages → T::send          │──▶ peers
//!  on_persisted▶│           returns persist job / snapshot task / WAL floor       │
//!               └─────────────────────────────────────────────────────────────────┘
//!                   │ PersistJob                       │ SnapshotTask
//!          rk-wal writer (thread | simulated disk)   checkpoint thread | inline
//! ```
//!
//! `rk-dst` drives it with `SimNetwork` (a [`RaftTransport`]) and `SimClock` (a
//! [`RaftClock`] through `rk_store_api::Clock`); [`crate::ha::HaRaftStore`] drives it on
//! a dedicated OS thread with [`crate::ha::tls::TlsTransport`] and [`MonotonicClock`].

use std::net::SocketAddr;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use crate::checkpoint::CheckpointStore;
use crate::error::Result;
use crate::ha::conf::NodeId;
use crate::ha::msg::Message;
use crate::ha::persist::{PersistDone, PersistFailure};
use crate::ha::replica::{
    HaReady, Replica, ReqId, Request, SnapshotInstallResult, SnapshotLoadResult,
};
use crate::ha::snapshot::SnapshotRun;

/// Fire-and-forget peer message delivery (best effort: Raft tolerates loss,
/// duplication and reordering).
pub trait RaftTransport: Send + Sync {
    /// Sends `msg` to `msg.to`.
    fn send(&self, msg: Message);

    /// Adds or re-addresses peer `id` (an address change drops the old connection at
    /// once). Default: the transport has no addresses (simulation).
    fn set_peer(&self, id: NodeId, addr: SocketAddr) {
        let _unused = (id, addr);
    }

    /// Stops sending to peer `id`. Default: nothing to do.
    fn remove_peer(&self, id: NodeId) {
        let _unused = id;
    }

    /// `true` when peer `id` advertised that it persists WAL format-v3 segments (log
    /// entries over [`rk_wal::LEGACY_MAX_FRAME_BYTES`]) on its current connection
    /// ([`crate::ha::tls::ALPN_RAFT_FWD_WAL3`]). Default: `true` (simulated peers run this
    /// release).
    fn peer_wal_v3(&self, id: NodeId) -> bool {
        let _unused = id;
        true
    }

    /// Monotonic generation bumped whenever any peer's WAL v3 capability or peer set
    /// changes (`0`: unknown / always refresh on every poll, e.g. mock transports).
    fn wal_v3_generation(&self) -> u64 {
        0
    }
}

impl<T: RaftTransport + ?Sized> RaftTransport for std::sync::Arc<T> {
    fn send(&self, msg: Message) {
        (**self).send(msg);
    }

    fn set_peer(&self, id: NodeId, addr: SocketAddr) {
        (**self).set_peer(id, addr);
    }

    fn remove_peer(&self, id: NodeId) {
        (**self).remove_peer(id);
    }

    fn peer_wal_v3(&self, id: NodeId) -> bool {
        (**self).peer_wal_v3(id)
    }

    fn wal_v3_generation(&self) -> u64 {
        (**self).wal_v3_generation()
    }
}

/// Monotonic milliseconds for Raft timers.
pub trait RaftClock: Send + Sync {
    /// Milliseconds on a clock that never goes backwards.
    fn now_ms(&self) -> u64;
}

impl<C: rk_store_api::Clock + ?Sized> RaftClock for C {
    fn now_ms(&self) -> u64 {
        self.now_monotonic_ns() / 1_000_000
    }
}

/// Production clock (`Instant`-based monotonic time).
#[derive(Clone, Copy, Debug)]
pub struct MonotonicClock {
    start: Instant,
}

impl Default for MonotonicClock {
    fn default() -> Self {
        MonotonicClock {
            start: Instant::now(),
        }
    }
}

impl rk_store_api::Clock for MonotonicClock {
    fn now_monotonic_ns(&self) -> u64 {
        u64::try_from(self.start.elapsed().as_nanos()).unwrap_or(u64::MAX)
    }

    fn now_wall_ns(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
    }
}

/// What the caller must execute after [`HaDriver::poll`].
#[derive(Debug, Default)]
pub struct DriverOutput {
    /// The ready set (messages were already sent through the transport).
    pub ready: HaReady,
}

/// One replica's event-loop body (see the module docs).
#[derive(Debug)]
pub struct HaDriver<T: RaftTransport, K: RaftClock> {
    replica: Replica,
    transport: T,
    clock: K,
    tick_ms: u64,
    next_tick: u64,
    last_wal_v3_gen: u64,
    last_membership_gen: u64,
}

impl<T: RaftTransport, K: RaftClock> HaDriver<T, K> {
    /// Wraps an opened replica; ticks every `tick_ms` of `clock`.
    pub fn new(mut replica: Replica, transport: T, clock: K, tick_ms: u64) -> Self {
        let now = clock.now_ms();
        let tick_ms = tick_ms.max(1);
        replica.set_tick_ms(tick_ms);
        replica.set_now_ms(now);
        let next_tick = now + tick_ms;
        HaDriver {
            replica,
            transport,
            clock,
            tick_ms,
            next_tick,
            last_wal_v3_gen: 0,
            last_membership_gen: 0,
        }
    }

    /// The replica.
    #[must_use]
    pub fn replica(&self) -> &Replica {
        &self.replica
    }

    /// The replica, mutably (fault injection / tests).
    pub fn replica_mut(&mut self) -> &mut Replica {
        &mut self.replica
    }

    /// The transport.
    #[must_use]
    pub fn transport(&self) -> &T {
        &self.transport
    }

    /// Milliseconds until the next tick is due.
    #[must_use]
    pub fn until_next_tick_ms(&self) -> u64 {
        self.next_tick.saturating_sub(self.clock.now_ms())
    }

    /// Refreshes the replica's monotonic clock and fires any overdue election /
    /// heartbeat ticks BEFORE stepping client requests or inbound peer messages,
    /// ensuring neither stale clock reads nor post-heartbeat overdue tick bursts
    /// can violate opt-in leader lease bounds.
    fn advance_clock_and_due_ticks(&mut self) {
        let now = self.clock.now_ms();
        self.replica.set_now_ms(now);
        if now >= self.next_tick {
            let behind = (now - self.next_tick) / self.tick_ms + 1;
            // After a long stall, fire a bounded burst instead of hundreds of ticks.
            for _ in 0..behind.min(4) {
                self.replica.tick();
            }
            self.next_tick = now + self.tick_ms;
        }
    }

    /// A client request.
    pub fn submit(&mut self, id: ReqId, req: Request) {
        self.advance_clock_and_due_ticks();
        // Reads never need WAL v3 capability; writes check the lock-free transport
        // generation so `TlsTransport.inner.peers` is never locked on steady-state submits.
        if !matches!(req, Request::Read) {
            self.maybe_refresh_wal_v3();
        }
        self.replica.submit(id, req);
    }

    /// Hands the transport's per-peer WAL v3 advertisements to the replica (F-022),
    /// skipping the scan completely when neither transport capabilities nor membership
    /// changed since the last refresh.
    fn maybe_refresh_wal_v3(&mut self) {
        let t_gen = self.transport.wal_v3_generation();
        let m_gen = self.replica.node().membership_gen();
        if t_gen != 0 && t_gen == self.last_wal_v3_gen && m_gen == self.last_membership_gen {
            return;
        }
        let t = &self.transport;
        self.replica.set_wal_v3_capable(|id| t.peer_wal_v3(id));
        self.last_wal_v3_gen = t_gen;
        self.last_membership_gen = m_gen;
    }

    /// One inbound peer message.
    pub fn on_message(&mut self, m: Message) {
        self.advance_clock_and_due_ticks();
        self.replica.step(m);
    }

    /// The WAL writer's answer to a job.
    pub fn on_persisted(&mut self, r: core::result::Result<PersistDone, PersistFailure>) {
        match r {
            Ok(done) => self.replica.on_persisted(done),
            Err(PersistFailure::RingFull) => self.replica.on_ring_full(),
            Err(PersistFailure::Fatal(e)) => {
                self.replica.poison_with(format!("WAL write failed: {e}"));
            }
        }
    }

    /// A snapshot task finished.
    pub fn on_snapshot_done(&mut self, r: Result<SnapshotRun>) {
        self.replica.on_snapshot_done(r);
    }

    /// An off-loop leader snapshot wire load finished.
    pub fn on_snapshot_loaded(&mut self, r: SnapshotLoadResult) {
        self.replica.on_snapshot_loaded(r);
    }

    /// An off-loop follower snapshot install finished.
    pub fn on_snapshot_installed(&mut self, r: SnapshotInstallResult) {
        self.replica.on_snapshot_installed(r);
    }

    /// Runs due ticks, advances the replica, sends its messages; returns the rest.
    pub fn poll(&mut self, ckpts: &mut dyn CheckpointStore) -> DriverOutput {
        self.advance_clock_and_due_ticks();
        self.maybe_refresh_wal_v3();
        let mut ready = self.replica.advance(ckpts);
        for m in ready.messages.drain(..) {
            self.transport.send(m);
        }
        DriverOutput { ready }
    }
}
