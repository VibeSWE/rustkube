//! Single-threaded deterministic actor executor.
//!
//! Each round the scheduler polls every unfinished actor exactly once, in a
//! permutation drawn from a seeded [`DstRng`]. Simulated operations yield for a
//! seeded number of *logical ticks* ([`yield_ticks`]), so interleavings depend only on
//! the seed — never on OS thread scheduling, real time or wakers. Tick hooks run at
//! the start of every round to advance simulated clocks and networks.

use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll, Waker};

use crate::rng::DstRng;
use crate::trace::Trace;

/// Boxed actor future.
pub type Actor<'a> = Pin<Box<dyn Future<Output = ()> + 'a>>;

/// Future that returns `Pending` a fixed number of times.
#[derive(Debug)]
#[must_use = "futures do nothing unless awaited"]
pub struct YieldTicks {
    remaining: u32,
}

impl Future for YieldTicks {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
        if self.remaining == 0 {
            Poll::Ready(())
        } else {
            self.remaining -= 1;
            Poll::Pending
        }
    }
}

/// Yield to the scheduler for `ticks` rounds.
pub fn yield_ticks(ticks: u32) -> YieldTicks {
    YieldTicks { remaining: ticks }
}

/// Yield for exactly one round.
pub fn yield_now() -> YieldTicks {
    yield_ticks(1)
}

/// Statistics of one scheduler run.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct SchedStats {
    /// Rounds executed.
    pub rounds: u64,
    /// Rounds whose poll order was a non-identity permutation of ≥ 2 live actors.
    pub reordered_rounds: u64,
    /// Total actor polls.
    pub polls: u64,
    /// Actors that ran to completion.
    pub finished: usize,
    /// Actors still pending when the run stopped.
    pub unfinished: usize,
}

/// Error returned by [`ActorScheduler::run`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Livelock {
    /// Stats at the point the round budget ran out.
    pub stats: SchedStats,
    /// Names of actors that never finished.
    pub stuck: Vec<String>,
}

type Hook<'a> = Box<dyn FnMut(u64) + 'a>;

/// Seeded permutation-polling executor.
pub struct ActorScheduler<'a> {
    rng: DstRng,
    actors: Vec<(String, Option<Actor<'a>>)>,
    hooks: Vec<Hook<'a>>,
    trace: Option<Trace>,
    max_rounds: u64,
}

impl std::fmt::Debug for ActorScheduler<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ActorScheduler")
            .field("actors", &self.actors.len())
            .field("max_rounds", &self.max_rounds)
            .finish()
    }
}

impl<'a> ActorScheduler<'a> {
    /// New scheduler (default round budget 100 000).
    pub fn new(rng: DstRng) -> Self {
        ActorScheduler {
            rng,
            actors: Vec::new(),
            hooks: Vec::new(),
            trace: None,
            max_rounds: 100_000,
        }
    }

    /// Record `rounds` / `reordered_rounds` counters and ticks into `trace`.
    pub fn with_trace(mut self, trace: Trace) -> Self {
        self.trace = Some(trace);
        self
    }

    /// Livelock budget for [`run`](Self::run).
    pub fn max_rounds(mut self, rounds: u64) -> Self {
        self.max_rounds = rounds;
        self
    }

    /// Add an actor.
    pub fn spawn(&mut self, name: impl Into<String>, fut: impl Future<Output = ()> + 'a) {
        self.actors.push((name.into(), Some(Box::pin(fut))));
    }

    /// Run `hook(round)` at the start of every round (advance clocks, networks, …).
    pub fn on_tick(&mut self, hook: impl FnMut(u64) + 'a) {
        self.hooks.push(Box::new(hook));
    }

    fn round(&mut self, round: u64, stats: &mut SchedStats) {
        if let Some(t) = &self.trace {
            t.set_tick(round);
        }
        for h in &mut self.hooks {
            h(round);
        }
        let live: Vec<usize> = (0..self.actors.len())
            .filter(|&i| self.actors[i].1.is_some())
            .collect();
        let mut order = live.clone();
        self.rng.shuffle(&mut order);
        if order.len() > 1 && order != live {
            stats.reordered_rounds += 1;
        }
        let mut cx = Context::from_waker(Waker::noop());
        for i in order {
            let slot = &mut self.actors[i].1;
            if let Some(fut) = slot.as_mut() {
                stats.polls += 1;
                if fut.as_mut().poll(&mut cx).is_ready() {
                    *slot = None;
                }
            }
        }
        stats.rounds += 1;
    }

    fn finish(&self, mut stats: SchedStats) -> SchedStats {
        stats.unfinished = self.actors.iter().filter(|a| a.1.is_some()).count();
        stats.finished = self.actors.len() - stats.unfinished;
        if let Some(t) = &self.trace {
            t.add("rounds", stats.rounds);
            t.add("reordered_rounds", stats.reordered_rounds);
        }
        stats
    }

    /// Run until every actor finishes; `Err(Livelock)` if the round budget runs out.
    pub fn run(mut self) -> Result<SchedStats, Livelock> {
        let mut stats = SchedStats::default();
        while self.actors.iter().any(|a| a.1.is_some()) {
            if stats.rounds >= self.max_rounds {
                let stuck = self
                    .actors
                    .iter()
                    .filter(|a| a.1.is_some())
                    .map(|a| a.0.clone())
                    .collect();
                return Err(Livelock {
                    stats: self.finish(stats),
                    stuck,
                });
            }
            let r = stats.rounds;
            self.round(r, &mut stats);
        }
        Ok(self.finish(stats))
    }

    /// Run exactly `rounds` rounds (or until all actors finish), then drop the
    /// remaining actors — e.g. to model a power cut at a seeded instant.
    pub fn run_for(mut self, rounds: u64) -> SchedStats {
        let mut stats = SchedStats::default();
        while stats.rounds < rounds && self.actors.iter().any(|a| a.1.is_some()) {
            let r = stats.rounds;
            self.round(r, &mut stats);
        }
        self.finish(stats)
    }
}

/// Drive a single future to completion with a no-op waker (for simulated
/// operations outside a scheduler, e.g. golden-transcript replays).
#[allow(clippy::panic)]
pub fn block_on<F: Future>(fut: F) -> F::Output {
    let mut fut = core::pin::pin!(fut);
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..10_000_000u64 {
        if let Poll::Ready(v) = fut.as_mut().poll(&mut cx) {
            return v;
        }
    }
    panic!("block_on: future did not complete within 10M polls (simulated deadlock)");
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    fn run_order(seed: u64) -> (Vec<u32>, SchedStats) {
        let log = RefCell::new(Vec::new());
        let mut s = ActorScheduler::new(DstRng::new(seed));
        for id in 0..3u32 {
            let log = &log;
            s.spawn(format!("a{id}"), async move {
                for _ in 0..4 {
                    log.borrow_mut().push(id);
                    yield_now().await;
                }
            });
        }
        let stats = s.run().unwrap();
        (log.into_inner(), stats)
    }

    #[test]
    fn same_seed_same_interleaving() {
        let (a, sa) = run_order(9);
        let (b, sb) = run_order(9);
        assert_eq!(a, b);
        assert_eq!(sa, sb);
        assert_eq!(sa.rounds, 5);
        assert!(
            (0..64).any(|s| run_order(s).0 != a),
            "different seeds explore different orders"
        );
        assert!((0..64).any(|s| run_order(s).1.reordered_rounds > 0));
    }

    #[test]
    fn livelock_detected() {
        let mut s = ActorScheduler::new(DstRng::new(1)).max_rounds(10);
        s.spawn("spin", async {
            loop {
                yield_now().await;
            }
        });
        assert_eq!(s.run().unwrap_err().stuck, vec!["spin".to_string()]);
    }
}
