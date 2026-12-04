//! `SimNetwork`: deterministic message passing between simulated nodes.
//!
//! * Each message gets a seeded delivery delay in `[min_delay, max_delay]` ticks, so
//!   messages naturally reorder; `PacketReorder` adds a large extra delay.
//! * `PacketDrop` silently drops a message.
//! * Partitions are **directional** (`from -> to`), so asymmetric partitions (A can
//!   reach B but not vice versa) are first-class. `NetworkPartition` faults install a
//!   timed partition; [`SimNetwork::heal_all`] removes all.
//! * A message is dropped if its link is partitioned at send *or* delivery time.
//! * Time advances only through [`SimNetwork::tick`] (wire it to a scheduler hook).

use std::collections::{BTreeSet, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard};

use crate::faults::{Fault, FaultPlan, FaultPoint};
use crate::rng::DstRng;
use crate::trace::Trace;

/// Node index.
pub type NodeId = usize;

#[derive(Debug)]
struct InFlight<M> {
    from: NodeId,
    to: NodeId,
    deliver_at: u64,
    seq: u64,
    msg: M,
}

#[derive(Debug)]
struct NetInner<M> {
    nodes: usize,
    now: u64,
    seq: u64,
    min_delay: u64,
    max_delay: u64,
    in_flight: Vec<InFlight<M>>,
    inbox: Vec<VecDeque<(NodeId, M)>>,
    blocked: BTreeSet<(NodeId, NodeId)>,
    timed_heals: Vec<(u64, NodeId, NodeId)>,
    rng: DstRng,
    faults: FaultPlan,
    trace: Trace,
}

/// Simulated network. Clones share state.
#[derive(Debug)]
pub struct SimNetwork<M> {
    inner: Arc<Mutex<NetInner<M>>>,
}

impl<M> Clone for SimNetwork<M> {
    fn clone(&self) -> Self {
        SimNetwork {
            inner: self.inner.clone(),
        }
    }
}

impl<M: std::fmt::Debug> SimNetwork<M> {
    /// Network of `nodes` endpoints with delays in `[min_delay, max_delay]` ticks.
    pub fn new(
        nodes: usize,
        min_delay: u64,
        max_delay: u64,
        rng: DstRng,
        trace: Trace,
        faults: FaultPlan,
    ) -> Self {
        assert!(
            min_delay >= 1 && min_delay <= max_delay,
            "delays must satisfy 1 <= min <= max"
        );
        SimNetwork {
            inner: Arc::new(Mutex::new(NetInner {
                nodes,
                now: 0,
                seq: 0,
                min_delay,
                max_delay,
                in_flight: Vec::new(),
                inbox: (0..nodes).map(|_| VecDeque::new()).collect(),
                blocked: BTreeSet::new(),
                timed_heals: Vec::new(),
                rng,
                faults,
                trace,
            })),
        }
    }

    fn lock(&self) -> MutexGuard<'_, NetInner<M>> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Current network time.
    pub fn now(&self) -> u64 {
        self.lock().now
    }

    /// Send `msg` from `from` to `to` (fire and forget; the sender never learns about drops).
    pub fn send(&self, from: NodeId, to: NodeId, msg: M) {
        let mut guard = self.lock();
        let g = &mut *guard;
        assert!(from < g.nodes && to < g.nodes, "node out of range");
        let mut extra = 0;
        match g.faults.take(FaultPoint::Send, None, &mut g.rng) {
            Some(Fault::PacketDrop) => {
                g.trace.count("packet_drop");
                g.trace.push(format!("net {from}->{to} DROP {msg:?}"));
                return;
            }
            Some(Fault::PacketReorder) => {
                extra = g.max_delay * 2;
                g.trace.count("packet_reorder");
            }
            Some(Fault::NetworkPartition {
                from: a,
                to: b,
                ticks,
            }) => {
                g.blocked.insert((a, b));
                let until = g.now + u64::from(ticks);
                g.timed_heals.push((until, a, b));
                g.trace.count("network_partition");
                g.trace
                    .push(format!("FAULT partition {a}->{b} for {ticks} ticks"));
            }
            _ => {}
        }
        if g.blocked.contains(&(from, to)) {
            g.trace.count("partition_drops");
            g.trace
                .push(format!("net {from}->{to} PARTITIONED {msg:?}"));
            return;
        }
        let delay = g.rng.gen_range(g.min_delay..g.max_delay + 1) + extra;
        g.seq += 1;
        let (seq, deliver_at) = (g.seq, g.now + delay);
        g.trace
            .push(format!("net {from}->{to} send #{seq} eta={delay} {msg:?}"));
        g.in_flight.push(InFlight {
            from,
            to,
            deliver_at,
            seq,
            msg,
        });
    }

    /// Advance one tick: expire timed partitions and deliver due messages in
    /// `(deliver_at, seq)` order.
    pub fn tick(&self) {
        let mut guard = self.lock();
        let g = &mut *guard;
        g.now += 1;
        let now = g.now;
        let blocked = &mut g.blocked;
        g.timed_heals.retain(|&(until, a, b)| {
            if until <= now {
                blocked.remove(&(a, b));
                false
            } else {
                true
            }
        });
        let mut due = Vec::new();
        let mut i = 0;
        while i < g.in_flight.len() {
            if g.in_flight[i].deliver_at <= now {
                due.push(g.in_flight.swap_remove(i));
            } else {
                i += 1;
            }
        }
        due.sort_by_key(|m| (m.deliver_at, m.seq));
        for m in due {
            if g.blocked.contains(&(m.from, m.to)) {
                g.trace.count("partition_drops");
                continue;
            }
            g.inbox[m.to].push_back((m.from, m.msg));
        }
    }

    /// Pop the next delivered message for `node`.
    pub fn recv(&self, node: NodeId) -> Option<(NodeId, M)> {
        self.lock().inbox[node].pop_front()
    }

    /// Block `from -> to` (one direction).
    pub fn partition(&self, from: NodeId, to: NodeId) {
        let mut g = self.lock();
        g.blocked.insert((from, to));
        g.trace.push(format!("partition {from}->{to}"));
    }

    /// Block all traffic to and from `node`.
    pub fn isolate(&self, node: NodeId) {
        let mut g = self.lock();
        for other in 0..g.nodes {
            if other != node {
                g.blocked.insert((node, other));
                g.blocked.insert((other, node));
            }
        }
        g.trace.push(format!("isolate {node}"));
    }

    /// Unblock `from -> to`.
    pub fn heal(&self, from: NodeId, to: NodeId) {
        self.lock().blocked.remove(&(from, to));
    }

    /// Remove every partition.
    pub fn heal_all(&self) {
        let mut g = self.lock();
        g.blocked.clear();
        g.timed_heals.clear();
        g.trace.push("heal all");
    }

    /// Whether `from -> to` is currently blocked.
    pub fn is_blocked(&self, from: NodeId, to: NodeId) -> bool {
        self.lock().blocked.contains(&(from, to))
    }

    /// Messages still on the wire.
    pub fn in_flight(&self) -> usize {
        self.lock().in_flight.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delivery_partition_and_reorder() {
        let net: SimNetwork<u32> =
            SimNetwork::new(3, 1, 4, DstRng::new(5), Trace::new(), FaultPlan::none());
        net.partition(0, 1);
        net.send(0, 1, 1);
        net.send(1, 0, 2);
        net.send(0, 2, 3);
        for _ in 0..5 {
            net.tick();
        }
        assert_eq!(net.recv(1), None, "0->1 is partitioned");
        assert_eq!(net.recv(0), Some((1, 2)), "1->0 still works (asymmetric)");
        assert_eq!(net.recv(2), Some((0, 3)));
        net.heal_all();
        let mut reordered = false;
        for round in 0..50u32 {
            net.send(0, 1, round * 2);
            net.send(0, 1, round * 2 + 1);
            for _ in 0..5 {
                net.tick();
            }
            let a = net.recv(1).unwrap().1;
            let b = net.recv(1).unwrap().1;
            reordered |= a > b;
        }
        assert!(reordered, "seeded delays reorder messages");
    }
}
