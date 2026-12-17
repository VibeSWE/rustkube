//! 3-node `coordination.k8s.io/v1` Lease leader election with fencing.
//!
//! Topology: candidates `0..3` and the API server endpoint `3` exchange messages over
//! a [`SimNetwork`] with seeded delays, reordering, drops, symmetric isolation and
//! **asymmetric** partitions (server → leader blocked: renewals commit but the leader
//! never learns). The Lease lives in a [`SimKvStore`] that injects
//! `CommittedThenError` (ambiguous writes) and `TransientRead`. Every node has its
//! own [`SimClock`] whose *wall* clock suffers NTP steps.
//!
//! Protocol (client-go `leaderelection` + RustKube fencing):
//! * Expiry is judged on the **local monotonic clock** from when a record change was
//!   *observed* (never from the record's wall-clock `renewTime`).
//! * Acquire/renew is a CAS on the Lease `resourceVersion`. On success the leader's
//!   write gate stays open until `send_time + leaseDuration - margin` (monotonic).
//!   Ambiguous outcomes are resolved by re-reading for the request's nonce.
//! * Each acquisition increments `leaseTransitions`, which is the **fencing token**.
//!   The server accepts a fenced write only if its token is the current one.
//!
//! Properties: leadership tenures never overlap in global time (no split brain),
//! fenced writes are only issued inside the issuer's tenure (leaders may then stall
//! in a stop-the-world pause before the write leaves), accepted tokens never go
//! backwards, one holder per token — plus `sometimes` coverage proving that
//! leadership changes, gate step-downs, stale-write fencing, ambiguous-write
//! resolution and dangerous NTP jumps all actually happened.

#![allow(clippy::cast_possible_truncation)]
#![allow(clippy::panic, clippy::too_many_lines)]

use std::cell::{Cell, RefCell};

use rk_dst::oracle::Tenure;
use rk_dst::{
    DstCtx, DstRng, Fault, FaultPlan, LeaseModel, SimClock, SimKvStore, SimNetwork, Sweep, TICK_NS,
    Trace, dst_always, dst_sometimes, yield_now, yield_ticks,
};
use rk_store_api::{Clock, KvStore, Revision, StoreError, TxnOutcome, TxnRequest};
use serde::{Deserialize, Serialize};

const NODES: usize = 3;
const SERVER: usize = 3;
const LEASE_KEY: &str = "/registry/leases/kube-system/kube-controller-manager";
const LEASE_TICKS: u64 = 30;
const MARGIN_TICKS: u64 = 2;
const RETRY_TICKS: u64 = 5;
const RPC_TIMEOUT_TICKS: u64 = 12;
const END_TICK: u64 = 420;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct LeaseRecord {
    holder: usize,
    lease_duration_ticks: u64,
    renew_wall_ns: u64,
    lease_transitions: u64,
    nonce: u64,
}

#[derive(Clone, Debug)]
enum CasResult {
    Committed(Revision),
    Conflict,
    Uncertain,
    Unavailable,
}

#[derive(Clone, Debug)]
enum Msg {
    GetLease {
        req: u64,
    },
    CasLease {
        req: u64,
        expect: Option<Revision>,
        record: LeaseRecord,
    },
    FencedWrite {
        req: u64,
        token: u64,
        holder: usize,
    },
    LeaseResp {
        req: u64,
        lease: Option<Option<(LeaseRecord, Revision)>>,
    },
    CasResp {
        req: u64,
        result: CasResult,
    },
    WriteResp {
        req: u64,
        accepted: bool,
    },
}

impl Msg {
    fn req(&self) -> u64 {
        match self {
            Msg::GetLease { req }
            | Msg::CasLease { req, .. }
            | Msg::FencedWrite { req, .. }
            | Msg::LeaseResp { req, .. }
            | Msg::CasResp { req, .. }
            | Msg::WriteResp { req, .. } => *req,
        }
    }
}

struct World {
    store: SimKvStore,
    net: SimNetwork<Msg>,
    clocks: Vec<SimClock>,
    mono_offset: Vec<u64>,
    global: Cell<u64>,
    model: RefCell<LeaseModel>,
    accepted: RefCell<Vec<(u64, usize)>>,
    next_req: Cell<u64>,
    trace: Trace,
}

impl World {
    fn req_id(&self) -> u64 {
        self.next_req.set(self.next_req.get() + 1);
        self.next_req.get()
    }

    fn mono_ticks(&self, node: usize) -> u64 {
        self.clocks[node].now_monotonic_ns() / TICK_NS
    }

    fn to_global(&self, node: usize, mono_ticks: u64) -> u64 {
        mono_ticks - self.mono_offset[node]
    }
}

fn decode(raw: &[u8]) -> LeaseRecord {
    serde_json::from_slice(raw).expect("lease json")
}

async fn server(w: &World) {
    loop {
        while let Some((from, msg)) = w.net.recv(SERVER) {
            let reply = match msg {
                Msg::GetLease { req } => {
                    let lease = match w.store.get(LEASE_KEY.as_bytes(), None).await {
                        Ok((e, _)) => Some(e.map(|e| (decode(&e.value), e.mod_rev))),
                        Err(_) => None,
                    };
                    Msg::LeaseResp { req, lease }
                }
                Msg::CasLease {
                    req,
                    expect,
                    record,
                } => {
                    let value = serde_json::to_vec(&record).expect("json");
                    let txn = match expect {
                        None => TxnRequest::create(LEASE_KEY, value),
                        Some(rev) => TxnRequest::update(LEASE_KEY, rev, value),
                    };
                    let result = match w.store.txn(txn).await {
                        Ok(TxnOutcome::Committed { rev, .. }) => CasResult::Committed(rev),
                        Ok(TxnOutcome::Conflict { .. }) => CasResult::Conflict,
                        Err(StoreError::UncertainWrite) => CasResult::Uncertain,
                        Err(_) => CasResult::Unavailable,
                    };
                    Msg::CasResp { req, result }
                }
                Msg::FencedWrite { req, token, holder } => {
                    // Atomic with lease CAS: the single server actor serialises both.
                    let accepted = match w.store.get(LEASE_KEY.as_bytes(), None).await {
                        Ok((Some(e), _)) => {
                            let rec = decode(&e.value);
                            let ok = rec.lease_transitions == token && rec.holder == holder;
                            dst_sometimes!(
                                !ok && token < rec.lease_transitions,
                                "stale leader write rejected by fencing token"
                            );
                            ok
                        }
                        _ => false,
                    };
                    if accepted {
                        let mut acc = w.accepted.borrow_mut();
                        let max = acc.iter().map(|a| a.0).max().unwrap_or(0);
                        dst_always!(
                            token >= max,
                            "accepted fencing tokens never go backwards",
                            "{token} < {max}"
                        );
                        let same: Vec<usize> =
                            acc.iter().filter(|a| a.0 == token).map(|a| a.1).collect();
                        dst_always!(
                            same.iter().all(|h| *h == holder),
                            "one holder per fencing token"
                        );
                        acc.push((token, holder));
                    }
                    Msg::WriteResp { req, accepted }
                }
                other => panic!("server got a response message {other:?}"),
            };
            w.net.send(SERVER, from, reply);
        }
        yield_now().await;
    }
}

/// Send a request and wait for the matching response (or a monotonic timeout).
async fn rpc(w: &World, me: usize, msg: Msg) -> Option<Msg> {
    let id = msg.req();
    let deadline = w.mono_ticks(me) + RPC_TIMEOUT_TICKS;
    w.net.send(me, SERVER, msg);
    loop {
        while let Some((_, m)) = w.net.recv(me) {
            if m.req() == id {
                return Some(m);
            }
            if let Msg::WriteResp { accepted: true, .. } = m {
                w.trace.count("fenced_write_acks");
            }
        }
        if w.mono_ticks(me) >= deadline {
            dst_sometimes!(true, "lease rpc timed out");
            return None;
        }
        yield_now().await;
    }
}

async fn get_lease(w: &World, me: usize) -> Option<Option<(LeaseRecord, Revision)>> {
    let id = w.req_id();
    match rpc(w, me, Msg::GetLease { req: id }).await? {
        Msg::LeaseResp { lease, .. } => lease,
        other => panic!("unexpected {other:?}"),
    }
}

async fn candidate(w: &World, me: usize, mut rng: DstRng) {
    // (record, rev, local monotonic tick when this rev was first observed)
    let mut observed: Option<(LeaseRecord, Revision, u64)> = None;
    // (token, monotonic tick at which the write gate closes)
    let mut leading: Option<(u64, u64)> = None;
    let mut next_try = 0u64;
    loop {
        let now = w.mono_ticks(me);
        if let Some((token, until)) = leading {
            if now >= until {
                dst_sometimes!(true, "leader stepped down via monotonic gate");
                leading = None;
            } else if rng.chance(1, 2) {
                let at = w.global.get();
                let check = w.model.borrow().check_write(me, token, at);
                dst_always!(
                    check.is_ok(),
                    "fenced write issued only inside tenure",
                    "{check:?}"
                );
                // Stop-the-world pause (GC, CPU starvation, VM steal) *after* the gate
                // check and before the write leaves: exactly the hazard that only a
                // fencing token — not a clock check — can neutralise.
                if rng.chance(1, 6) {
                    let pause = rng.gen_range(LEASE_TICKS / 2..3 * LEASE_TICKS) as u32;
                    w.trace.count("process_pause");
                    w.trace.push(format!(
                        "node{me} paused {pause} ticks holding token {token}"
                    ));
                    yield_ticks(pause).await;
                }
                let id = w.req_id();
                w.net.send(
                    me,
                    SERVER,
                    Msg::FencedWrite {
                        req: id,
                        token,
                        holder: me,
                    },
                );
            }
        }
        if now < next_try {
            yield_now().await;
            continue;
        }
        next_try = now + RETRY_TICKS;

        let Some(current) = get_lease(w, me).await else {
            continue;
        };
        let now = w.mono_ticks(me);
        if let Some((rec, rev)) = &current {
            if observed.as_ref().is_none_or(|o| o.1 != *rev) {
                observed = Some((rec.clone(), *rev, now));
            }
            let mono_expired = now >= observed.as_ref().expect("set").2 + rec.lease_duration_ticks;
            let wall_expired =
                w.clocks[me].now_wall_ns() > rec.renew_wall_ns + rec.lease_duration_ticks * TICK_NS;
            dst_sometimes!(
                rec.holder != me && wall_expired && !mono_expired,
                "NTP jump would have caused wall-clock split brain"
            );
        }
        let renewing = matches!((&current, leading), (Some((rec, _)), Some((token, _))) if rec.holder == me && rec.lease_transitions == token);
        let (expect, transitions) = match &current {
            None => (None, 1),
            Some((rec, rev)) if renewing => (Some(*rev), rec.lease_transitions),
            Some((rec, rev)) => {
                let seen_at = observed.as_ref().expect("set").2;
                if rec.holder != me && now < seen_at + rec.lease_duration_ticks {
                    continue; // held by someone else and not expired on OUR monotonic clock
                }
                (Some(*rev), rec.lease_transitions + 1)
            }
        };
        let record = LeaseRecord {
            holder: me,
            lease_duration_ticks: LEASE_TICKS,
            renew_wall_ns: w.clocks[me].now_wall_ns(),
            lease_transitions: transitions,
            nonce: rng.gen_u64(),
        };
        let sent_at = w.mono_ticks(me);
        let id = w.req_id();
        let outcome = rpc(
            w,
            me,
            Msg::CasLease {
                req: id,
                expect,
                record: record.clone(),
            },
        )
        .await;
        let committed = match outcome {
            Some(Msg::CasResp {
                result: CasResult::Committed(rev),
                ..
            }) => Some(rev),
            Some(Msg::CasResp {
                result: CasResult::Conflict,
                ..
            }) => {
                dst_sometimes!(true, "lease CAS conflict (409)");
                None
            }
            Some(Msg::CasResp {
                result: CasResult::Unavailable,
                ..
            }) => None,
            Some(Msg::CasResp {
                result: CasResult::Uncertain,
                ..
            })
            | None => {
                // Ambiguous: the CAS may have committed. Resolve by re-reading our nonce.
                dst_sometimes!(true, "ambiguous lease write");
                match get_lease(w, me).await {
                    Some(Some((rec, rev))) if rec.nonce == record.nonce => {
                        dst_sometimes!(true, "ambiguous lease write resolved by re-read");
                        Some(rev)
                    }
                    _ => None,
                }
            }
            Some(other) => panic!("unexpected {other:?}"),
        };
        let Some(rev) = committed else { continue };
        let now = w.mono_ticks(me);
        observed = Some((record.clone(), rev, now));
        let until = sent_at + LEASE_TICKS - MARGIN_TICKS;
        if now >= until {
            continue; // too late to use this term at all
        }
        let end = w.to_global(me, until);
        if renewing {
            let r = w.model.borrow_mut().extend(me, transitions, end);
            dst_always!(
                r.is_ok(),
                "no split brain: leadership tenures never overlap",
                "{r:?}"
            );
        } else {
            let r = w.model.borrow_mut().begin(Tenure {
                holder: me,
                token: transitions,
                start: w.global.get(),
                end,
            });
            dst_always!(
                r.is_ok(),
                "no split brain: leadership tenures never overlap",
                "{r:?}"
            );
        }
        leading = Some((transitions, until));
    }
}

fn scenario(ctx: &mut DstCtx) -> Result<(), String> {
    let store = SimKvStore::new(
        ctx.fork_rng(1),
        ctx.trace.clone(),
        FaultPlan::none()
            .rate(Fault::CommittedThenError, 1, 6)
            .rate(Fault::TransientRead, 1, 12),
    );
    let net = SimNetwork::new(
        NODES + 1,
        1,
        4,
        ctx.fork_rng(2),
        ctx.trace.clone(),
        FaultPlan::none()
            .rate(Fault::PacketReorder, 1, 12)
            .rate(Fault::PacketDrop, 1, 40),
    );
    let mono_offset: Vec<u64> = (0..NODES)
        .map(|_| ctx.rng.gen_range(1_000..100_000))
        .collect();
    let clocks: Vec<SimClock> = mono_offset
        .iter()
        .map(|&o| SimClock::new(o * TICK_NS, 1_800_000_000_000_000_000 + o * 7_919 * TICK_NS))
        .collect();
    let world = World {
        store,
        net,
        clocks,
        mono_offset,
        global: Cell::new(0),
        model: RefCell::new(LeaseModel::new()),
        accepted: RefCell::new(Vec::new()),
        next_req: Cell::new(0),
        trace: ctx.trace.clone(),
    };
    let w = &world;
    let mut chaos = ctx.fork_rng(3);
    let mut sched = ctx.scheduler();
    sched.on_tick(move |round| {
        w.global.set(round);
        if round > 0 {
            for c in &w.clocks {
                c.advance_ticks(1);
            }
            w.net.tick();
        }
        // NTP steps of up to ±2 lease durations on a random node.
        if chaos.chance(1, 25) {
            let node = chaos.gen_index(NODES);
            let mag = chaos.gen_range(10..2 * LEASE_TICKS).cast_signed() * TICK_NS.cast_signed();
            let signed = if chaos.gen_bool() { mag } else { -mag };
            w.clocks[node].jump_wall(signed);
            w.trace.count("ntp_jumps");
            w.trace.push(format!(
                "NTP step node{node} wall {:+}ms",
                signed / 1_000_000
            ));
        }
        // Partition schedule: every 60 ticks pick a disruption.
        if round % 60 == 20 {
            w.net.heal_all();
            let victim = chaos.gen_index(NODES);
            match chaos.gen_index(4) {
                0 => w.net.isolate(victim),
                1 => w.net.partition(SERVER, victim), // asymmetric: requests land, responses lost
                2 => w.net.partition(victim, SERVER),
                _ => {}
            }
        }
        if round % 60 == 50 {
            w.net.heal_all();
        }
    });
    sched.spawn("apiserver", server(w));
    for n in 0..NODES {
        sched.spawn(
            format!("node{n}"),
            candidate(w, n, ctx.rng.fork(100 + n as u64)),
        );
    }
    sched.run_for(END_TICK);

    let tenures = world.model.borrow().tenures().to_vec();
    let holders: std::collections::BTreeSet<usize> = tenures.iter().map(|t| t.holder).collect();
    dst_sometimes!(holders.len() >= 2, "leadership changed hands");
    dst_sometimes!(!tenures.is_empty(), "a leader was elected");
    let accepted = world.accepted.borrow().len();
    ctx.trace.add("fenced_writes_accepted", accepted as u64);
    ctx.trace.add("lease_tenures", tenures.len() as u64);
    Ok(())
}

#[test]
fn dst_lease_fencing() {
    Sweep::new("dst_lease_fencing")
        .expect_sometimes(&[
            "a leader was elected",
            "leadership changed hands",
            "leader stepped down via monotonic gate",
            "stale leader write rejected by fencing token",
            "ambiguous lease write",
            "ambiguous lease write resolved by re-read",
            "lease CAS conflict (409)",
            "lease rpc timed out",
            "NTP jump would have caused wall-clock split brain",
        ])
        .expect_always(&[
            "no split brain: leadership tenures never overlap",
            "fenced write issued only inside tenure",
            "accepted fencing tokens never go backwards",
            "one holder per fencing token",
        ])
        .run(scenario);
}
