//! Raft-level invariants, checked after every message delivery, disk completion and poll
//! of the simulated cluster (the client-visible checks of [`crate::dst`] only see their
//! consequences):
//!
//! * **log matching** — two logs that agree on `(index, term)` agree on everything up to it;
//! * **leader append-only** — a leader never rewrites or drops an entry of its own log;
//! * **commit safety** — every replica commits the same entry at every index, and a leader
//!   commits an entry only once a majority of its configuration holds it durably;
//! * **leader completeness** — a leader's log contains every entry committed under an
//!   earlier term, whether it was committed before or after the election;
//! * **durable votes** — a replica never grants two candidates its vote in one term, across
//!   crashes included.
//!
//! With `traced`, the audit also writes the run as a sequence of model actions (`bump`,
//! `vote`, `elect`, `append`, `accept`, `cut`, `flush`, `crash`, `commit`, `learn`, and
//! for snapshots `checkpoint`, `publish`, `install`) with the observed state after each
//! group (`obs`). The formal Raft model replays such a trace and rejects any step its
//! proven-safe transition relation does not allow.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use rk_raft_store::ha::node::{RaftNode, Role};
use rk_raft_store::ha::{Message, MsgBody, Replica};

/// `(term, digest of this entry and everything below it)`.
type Pos = (u64, u64);

const MAX_VIOLATIONS: usize = 8;

#[derive(Clone, Debug, Default)]
struct View {
    alive: bool,
    term: u64,
    vote: u64,
    leader: bool,
    /// The whole log from index 1 (compacted prefixes included).
    log: Vec<Pos>,
    persisted: u64,
    commit: u64,
    /// Highest index compared with the committed sequence since the last (re)start.
    checked: usize,
}

#[derive(Debug)]
pub struct Audit {
    views: BTreeMap<u64, View>,
    committed: Vec<Pos>,
    /// Digest of every `(index, term)` any log ever held.
    seen: BTreeMap<(usize, u64), u64>,
    /// Vote granted per `(voter, term)`.
    votes: BTreeMap<(u64, u64), u64>,
    pub violations: Vec<String>,
    pub trace: Option<String>,
    pub commits: u64,
}

fn digest(prev: u64, raw: &[u8]) -> u64 {
    let mut h = prev ^ 0xcbf2_9ce4_8422_2325;
    for &b in raw {
        h = (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3);
    }
    // 48 bits: keeps the trace short, collisions stay out of reach.
    h & 0xffff_ffff_ffff
}

fn at(i: u64) -> usize {
    usize::try_from(i).unwrap()
}

impl Audit {
    pub fn new(ids: &[u64], traced: bool) -> Self {
        let trace = traced.then(|| {
            let ids: Vec<String> = ids.iter().map(u64::to_string).collect();
            format!("voters {}\n", ids.join(" "))
        });
        Audit {
            views: ids.iter().map(|&id| (id, View::default())).collect(),
            committed: Vec::new(),
            seen: BTreeMap::new(),
            votes: BTreeMap::new(),
            violations: Vec::new(),
            trace,
            commits: 0,
        }
    }

    fn fail(&mut self, msg: String) {
        if self.violations.len() < MAX_VIOLATIONS {
            self.violations.push(msg);
        }
    }

    fn emit(&mut self, line: std::fmt::Arguments<'_>) {
        if let Some(t) = self.trace.as_mut() {
            t.write_fmt(line).unwrap();
            t.push('\n');
        }
    }

    /// Entry digests of `nd`'s log, reusing the unchanged prefix of `log`. Returns the
    /// new log and the first changed index (`None`: unchanged).
    fn sync(&mut self, id: u64, nd: &RaftNode, mut log: Vec<Pos>) -> (Vec<Pos>, Option<usize>) {
        let l = nd.log();
        let (snap, last) = (at(l.snapshot_index()), at(l.last_index()));
        let old = log.len();
        log.truncate(last);
        let mut from = None;
        if log.len() < snap || (snap > 0 && log[snap - 1].0 != l.snapshot_term()) {
            // An installed snapshot: its prefix is what the cluster committed.
            if self.committed.len() < snap || self.committed[snap - 1].0 != l.snapshot_term() {
                self.fail(format!(
                    "replica {id} holds a snapshot at {snap} (term {}) that was never committed",
                    l.snapshot_term()
                ));
                log.resize(snap, (l.snapshot_term(), 0));
            } else {
                let same = log
                    .iter()
                    .zip(&self.committed[..snap])
                    .take_while(|(a, b)| a == b)
                    .count();
                from = Some(same + 1);
                log = self.committed[..snap].to_vec();
            }
        }
        let mut i = last;
        while i > snap && (i > log.len() || Some(log[i - 1].0) != l.term(i as u64)) {
            i -= 1;
        }
        if i < last {
            log.truncate(i);
            from = Some(from.map_or(i + 1, |f: usize| f.min(i + 1)));
        } else if from.is_none() && last < old {
            from = Some(last + 1);
        }
        for idx in i + 1..=last {
            let Some(e) = l.entry(idx as u64) else {
                self.fail(format!("replica {id} has no entry {idx} inside its log"));
                break;
            };
            let prev = log.last().map_or(0, |p| p.1);
            let d = digest(prev, &e.raw);
            match self.seen.get(&(idx, e.term)) {
                Some(&have) if have != d => self.fail(format!(
                    "log matching: replica {id} holds another entry (or prefix) at index {idx} term {}",
                    e.term
                )),
                Some(_) => {}
                None => {
                    self.seen.insert((idx, e.term), d);
                }
            }
            log.push((e.term, d));
        }
        (log, from)
    }

    /// Replica `id` (re)opened: its recovered state is the starting point.
    pub fn started(&mut self, id: u64, r: &Replica) {
        let nd = r.node();
        let hs = nd.hard_state();
        let (log, _) = self.sync(id, nd, Vec::new());
        let v = View {
            alive: true,
            term: hs.term,
            vote: hs.vote,
            leader: false,
            log,
            persisted: nd.persisted(),
            commit: 0,
            checked: 0,
        };
        self.views.insert(id, v);
        self.emit_obs(id);
        self.observe(id, r);
    }

    /// Replica `id` lost power: only its durable log prefix is left.
    pub fn crashed(&mut self, id: u64) {
        self.emit(format_args!("crash {id}"));
        if let Some(v) = self.views.get_mut(&id) {
            v.alive = false;
            v.leader = false;
            v.log.truncate(at(v.persisted));
        }
    }

    /// `jobs` persist jobs were handed to the disk.
    pub fn cut(&mut self, id: u64, jobs: usize) {
        for _ in 0..jobs {
            self.emit(format_args!("cut {id}"));
        }
    }

    /// The oldest outstanding persist job completed.
    pub fn flushed(&mut self, id: u64) {
        self.emit(format_args!("flush {id}"));
    }

    /// A snapshot reset marker made the `n` oldest outstanding jobs irrelevant.
    pub fn superseded(&mut self, id: u64, n: usize) {
        for _ in 0..n {
            self.emit(format_args!("flush {id}"));
        }
    }

    /// A snapshot of the first `index` entries became durable. One that voids the WAL
    /// (`voids_wal`: a leader's, or the fenced reset of a full ring) is followed by its
    /// installation, unless the replica stopped in between.
    pub fn published(&mut self, id: u64, index: u64, voids_wal: bool, r: &Replica) {
        if !voids_wal {
            self.emit(format_args!("checkpoint {id} {index}"));
            return;
        }
        self.emit(format_args!("publish {id} {index}"));
        let l = r.node().log();
        if r.is_poisoned() || l.snapshot_index() < index {
            return;
        }
        self.emit(format_args!("install {id}"));
        // `sync` reports a snapshot that was never committed.
        let known = self.committed.get(..at(index)).map(<[Pos]>::to_vec);
        if let (Some(known), Some(v)) = (known, self.views.get_mut(&id)) {
            if v.log.get(at(index) - 1) != known.last() {
                v.log = known;
            }
        }
    }

    /// `m` is about to be delivered.
    pub fn delivered(&mut self, m: &Message) {
        if let MsgBody::VoteResp {
            pre: false,
            granted: true,
        } = m.body
        {
            let to = *self.votes.entry((m.from, m.term)).or_insert(m.to);
            if to != m.to {
                self.fail(format!(
                    "double vote: replica {} granted term {} to both {to} and {}",
                    m.from, m.term, m.to
                ));
            }
        }
    }

    fn emit_obs(&mut self, id: u64) {
        if self.trace.is_none() {
            return;
        }
        let v = &self.views[&id];
        let last = v.log.last().copied().unwrap_or_default();
        let line = format!(
            "obs {id} {} {} {} {}:{:x}",
            v.term,
            v.vote,
            v.log.len(),
            last.0,
            last.1
        );
        self.emit(format_args!("{line}"));
    }

    fn emit_append(&mut self, id: u64, entries: &[Pos]) {
        if self.trace.is_none() {
            return;
        }
        let mut line = format!("append {id}");
        for (t, d) in entries {
            write!(line, " {t}:{d:x}").unwrap();
        }
        self.emit(format_args!("{line}"));
    }

    /// Compares replica `id`'s state with the last observation and checks every change.
    pub fn observe(&mut self, id: u64, r: &Replica) {
        let nd = r.node();
        let hs = nd.hard_state();
        let leads = nd.role() == Role::Leader;
        let mut v = core::mem::take(self.views.get_mut(&id).unwrap());
        let (was_leader, old_term, old_len) = (v.leader, v.term, v.log.len());
        let l = nd.log();
        let unchanged = l.last_index() as usize == old_len
            && v.log.last().map_or(0, |p| p.0) == l.term(l.last_index()).unwrap_or(0);
        let mut from = None;
        if !unchanged {
            let (log, f) = self.sync(id, nd, core::mem::take(&mut v.log));
            v.log = log;
            from = f;
        }
        let quiet = hs.term == v.term
            && hs.vote == v.vote
            && leads == was_leader
            && from.is_none()
            && nd.commit() == v.commit;
        if quiet {
            v.persisted = nd.persisted();
            self.views.insert(id, v);
            return;
        }
        // Entries a leader appended right before the same message deposed it.
        let mut appended = old_len;
        if let Some(f) = from.filter(|_| was_leader) {
            // Deposed by this message, it may drop what it never committed.
            if f <= old_len && hs.term == old_term {
                self.fail(format!(
                    "leader append-only: replica {id} rewrote index {f} of its log ({old_len} entries) while leading term {old_term}"
                ));
            }
            let own = v
                .log
                .get(old_len..)
                .filter(|_| f > old_len)
                .map_or(0, |new| new.iter().take_while(|p| p.0 == old_term).count());
            if own > 0 {
                let new: Vec<Pos> = v.log[old_len..old_len + own].to_vec();
                self.emit_append(id, &new);
                appended += own;
            }
        }
        if hs.term < v.term {
            self.fail(format!(
                "replica {id} went back from term {} to {}",
                v.term, hs.term
            ));
        }
        if hs.term != v.term {
            self.emit(format_args!("bump {id} {}", hs.term));
            v.vote = 0;
            v.term = hs.term;
            v.leader = false;
        }
        if hs.vote != v.vote {
            if v.vote != 0 {
                self.fail(format!(
                    "replica {id} changed its term-{} vote from {} to {}",
                    v.term, v.vote, hs.vote
                ));
            }
            self.emit(format_args!("vote {id} {}", hs.vote));
            v.vote = hs.vote;
        }
        let elected = leads && !v.leader;
        if elected {
            self.emit(format_args!("elect {id}"));
        }
        v.leader = leads;
        if from.is_some() && v.log.len() != appended || from.is_some_and(|f| f <= appended) {
            if leads {
                let new: Vec<Pos> = v.log[appended.min(v.log.len())..].to_vec();
                self.emit_append(id, &new);
            } else {
                self.emit(format_args!("accept {id} {}", v.log.len()));
            }
        }
        v.persisted = nd.persisted();
        let commit = nd.commit();
        let advanced = commit > v.commit;
        v.commit = commit;
        let term = v.term;
        self.views.insert(id, v);
        if elected {
            self.check_complete(id, term);
        }
        if advanced {
            self.commit(id, leads, nd);
        }
        self.emit_obs(id);
    }

    /// Leader completeness for a replica that just won `term`.
    fn check_complete(&mut self, id: u64, term: u64) {
        let log = &self.views[&id].log;
        let missing = self
            .committed
            .iter()
            .enumerate()
            .find(|(i, p)| p.0 < term && log.get(*i) != Some(*p));
        if let Some((i, p)) = missing {
            let msg = format!(
                "leader completeness: replica {id} leads term {term} without committed entry {} (term {})",
                i + 1,
                p.0
            );
            self.fail(msg);
        }
    }

    fn commit(&mut self, id: u64, leads: bool, nd: &RaftNode) {
        let v = &self.views[&id];
        let (commit, term) = (at(v.commit), v.term);
        if commit > v.log.len() {
            let msg = format!(
                "replica {id} commits {commit}, its log ends at {}",
                v.log.len()
            );
            return self.fail(msg);
        }
        if leads {
            self.emit(format_args!("commit {id} {commit}"));
        }
        self.emit(format_args!("learn {id} {commit}"));
        let v = &self.views[&id];
        let known = commit.min(self.committed.len());
        let checked = v.checked.min(known);
        let differs = (checked..known).find(|&i| v.log[i] != self.committed[i]);
        let new: Vec<Pos> = v.log[known..commit].to_vec();
        if let Some(i) = differs {
            self.fail(format!(
                "commit safety: replica {id} commits another entry at index {} than the cluster did",
                i + 1
            ));
        }
        self.views.get_mut(&id).unwrap().checked = commit;
        if new.is_empty() {
            return;
        }
        self.commits += new.len() as u64;
        self.committed.extend_from_slice(&new);
        let last = self.committed.last().copied();
        if leads {
            let voters = nd.membership().voters();
            let holders = voters
                .iter()
                .filter(|w| {
                    self.views.get(*w).is_some_and(|w| {
                        at(w.persisted) >= commit && w.log.get(commit - 1).copied() == last
                    })
                })
                .count();
            if holders < nd.membership().quorum() {
                self.fail(format!(
                    "commit safety: replica {id} (term {term}) commits {commit} with {holders} durable copies among voters {voters:?}"
                ));
            }
        }
        // Committed under an old term after a newer leader was already elected.
        let behind = self
            .views
            .iter()
            .find(|(_, w)| w.leader && w.term > term && w.log.get(commit - 1).copied() != last);
        if let Some((w, view)) = behind {
            let msg = format!(
                "leader completeness: replica {w} leads term {} without entry {commit} committed by {id} in term {term}",
                view.term
            );
            self.fail(msg);
        }
    }
}
