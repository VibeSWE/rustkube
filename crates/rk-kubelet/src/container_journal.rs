//! F-340: the durable per-attempt container journal, one [`Entry`] per
//! container of a pod, stored as the [`crate::prior_checkpoint::HISTORY`]
//! section of `container_history_state`.
//!
//! One invariant replaces every precedence rule between the kubelet's own
//! record, the runtime's records and the published status: an entry holds
//! the **highest attempt** of its container and that attempt's state, and
//! only **advances**:
//!
//! * the attempt number never decreases;
//! * only a runtime record advances an entry, and only with positive
//!   evidence: a newer attempt ([`Entry::observe`]), or a later state of the
//!   same attempt and container id (intent → running → exited, or a real
//!   exit replacing the recovery guess). Older or equal evidence never
//!   replaces it. A published API status is never evidence (F-340 r5): it
//!   is a rendering input, and seeds only a [`Entry::held`] entry while the
//!   pod has no journal (see `PodWorker::seed_uninitialized`);
//! * log file counts are never evidence (only a floor for the next attempt
//!   number, decided by the caller);
//! * on recovery, a missing intent with proof of nonissuance is retried.
//!   Any other missing intent or running attempt is exited `255` / `Unknown`
//!   ([`Entry::recover_lost`]).
//!
//! The kubelet writes (and `fsync`s) the journal before every start
//! ([`Entry::intend`]) and before every stop or teardown
//! ([`Entry::mark_replace`]); a stopped running attempt keeps its
//! replacement obligation when its real exit is merged.
//!
//! **Simplification on file (post-rc17; coordinator ruling r5 (3)):**
//! rustkube-rt already keeps its container records in a durable event
//! journal with a boot-id rule, but in its run directory, which a reboot
//! clears — the only reason this journal must stand in for the runtime's
//! records. Keeping those container records (not sandbox pins) in rt's
//! persistent state directory, with containerd's boot rule (a running
//! container of an earlier boot reads exited `255` / `Unknown`, completed
//! exits kept), would let the kubelet decide from the runtime listing as
//! upstream does, and most of this journal (held seeds, the inventory
//! marker, recovery) would go, leaving intent-before-create. Not in rc17.
//!
//! **Rollback contract (F340-R3-14):** the journal can be the only record
//! that a container completed, and a kubelet older than rc17 ignores it: an
//! in-place downgrade is unsupported while any pod on the node is
//! nonterminal (see [`crate::prior_checkpoint`]'s rollback contract). A
//! journal written by a newer kubelet is uncertain history here: set aside,
//! never rewritten (F340-R2-5).
//!
//! Line format (fields escaped, tab-joined; opaque to the section store):
//!
//! ```text
//! @2 name kind flags  attempt id phase started code signal finished synth reason  [last: 9 fields | -]
//! ```
//!
//! An `@3` line inserts the escaped spec image after the flags. It
//! belongs only to the current attempt and is saved before Create so
//! adoption works even if no status write succeeded. Older records
//! without image evidence still use `@2`. Older readers reject `@3`.
//!
//! `kind`: `i` init, `a` app, `e` ephemeral. `flags`: any of `r` (replace),
//! `f` (forced replace), `h` (held), `u` (definitely unstarted intent,
//! F340-R4-8), `c` (continuity of an ephemeral container's unissued first
//! preparations, F340-R10-2), `d` (a final decision on the current attempt, F340-R5-6),
//! `p` (the current attempt is a published-status hint, F340-R5-7); an `s`
//! written by an unreleased r4 build is read and dropped. A flag a line
//! does not carry is unset: a journal of an earlier build (r5, or rc16's
//! legacy records) reads with `d` and `p` clear. A line carrying a flag this
//! build does not know is not decoded (the pod's journal is uncertain
//! history: [`crate::prior_checkpoint`], F340-R2-5), so an older kubelet
//! never acts on a decision it cannot read; rc16 ignores the journal
//! altogether (the rollback contract above). `phase`: `i`
//! intent, `r` running, `x` exited, `u` unknown. A legacy line (the r2
//! container record: name, id, attempt, started, code, signal, finished,
//! killed, held, reason) reads as an exited app attempt.

use crate::eviction_checkpoint::{escape_field, unescape_field};
use crate::runtime::{ContainerExit, ContainerInfo, ContainerRunState};

/// Exit code of an attempt lost with the runtime's records (containerd's
/// restart recovery).
pub const LOST_EXIT_CODE: i32 = 255;
/// Reason of an attempt lost with the runtime's records.
pub const LOST_REASON: &str = "Unknown";
/// Bytes of an exit reason kept.
pub const MAX_REASON: usize = 256;
/// Line format marker (never a container name: not a DNS label).
const FORMAT: &str = "@2";
const IMAGE_FORMAT: &str = "@3";

/// Which list of the pod spec a container is in.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Kind {
    /// `initContainers`.
    Init,
    /// `containers`.
    #[default]
    App,
    /// `ephemeralContainers`.
    Ephemeral,
}

/// The state of an attempt.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, PartialOrd, Ord)]
pub enum Phase {
    /// Its start is about to be (or was) issued; not confirmed.
    #[default]
    Intent,
    /// Observed running.
    Running,
    /// The runtime cannot tell (it may still run; never a success).
    Unknown,
    /// Exited (a real exit, or the recovery guess: see [`Attempt::synthetic`]).
    Exited,
}

/// One attempt of a container.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Attempt {
    /// Attempt number (`restartCount`).
    pub attempt: u32,
    /// Container id.
    pub id: String,
    /// State.
    pub phase: Phase,
    /// Start time (ns since the epoch, `0` unknown).
    pub started_ns: u64,
    /// The exit, once [`Phase::Exited`].
    pub exit: Option<ContainerExit>,
    /// The exit is the recovery guess (`255` / `Unknown`): a real exit of
    /// the same attempt and id replaces it.
    pub synthetic: bool,
}

/// A runtime record or a published status of one attempt.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Observed {
    /// Attempt number.
    pub attempt: u32,
    /// Container id.
    pub id: String,
    /// State (a created, never started container is [`Phase::Intent`]).
    pub phase: Phase,
    /// Start time (ns).
    pub started_ns: u64,
    /// Exit, when exited.
    pub exit: Option<ContainerExit>,
}

impl Observed {
    /// A runtime record.
    #[must_use]
    pub fn of(info: &ContainerInfo) -> Self {
        let phase = match info.state {
            ContainerRunState::Created => Phase::Intent,
            ContainerRunState::Running => Phase::Running,
            ContainerRunState::Unknown => Phase::Unknown,
            ContainerRunState::Exited => Phase::Exited,
        };
        Self {
            attempt: info.attempt,
            id: info.id.clone(),
            phase,
            started_ns: info.started_ns,
            exit: info.exit.clone().filter(|_| phase == Phase::Exited),
        }
    }
}

/// The journal of one container.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Entry {
    /// Container name.
    pub name: String,
    /// Spec list.
    pub kind: Kind,
    /// The highest attempt.
    pub current: Attempt,
    /// Spec image of this exact local creation intent, absent on older
    /// records and attempts known only from a runtime or API observation.
    pub image: Option<String>,
    /// The termination before it (`lastState`).
    pub last: Option<Attempt>,
    /// The kubelet stopped this attempt while it ran (a sandbox teardown or
    /// a kill for restart): it needs a replacement unless `Never`, even
    /// after a clean exit on `SIGTERM`.
    pub replace: bool,
    /// F-340 rule 2: the replacement is owed whatever the restart policy
    /// (upstream restarts a container whose spec changed, a
    /// `RestartContainer` resize, a container in the CRI unknown state;
    /// F-303 replaces an unconfined adopted one). Implies [`Self::replace`].
    pub forced: bool,
    /// Seeded from the published status while the pod had no journal (an
    /// earlier release's pod, a damaged journal): its current attempt is
    /// not run again unless the container always restarts, until the
    /// runtime's own record of it, or a newer attempt, replaces the seed.
    pub held: bool,
    /// The worker prepared a new local intent or checkpointed a
    /// definitely unstarted Created retry. The proof survives local
    /// preparation until spent before Start, or superseded by observation.
    pub unstarted: bool,
    /// Every earlier debugger preparation was also definitely unissued.
    /// Absent on attempt zero and on higher attempts without this history.
    pub first_chain: bool,
    /// F340-R5-6: the kubelet decided the current attempt's outcome
    /// itself (a CRI-unknown regular init container failed under an
    /// effective `Never`): final over any later runtime exit of the same
    /// attempt, never an exit code evaluated against restart rules. Ends
    /// only with a newer attempt.
    pub decided: bool,
    /// F340-R5-7: the current attempt was taken from the published status
    /// (a pod with no journal, `PodWorker::seed_uninitialized`): a policy
    /// hint, never rendered as observed and never outranking a runtime
    /// record. Ends once the runtime's record of it, or a newer attempt,
    /// replaces it.
    pub hint: bool,
}

/// `s` cut to at most [`MAX_REASON`] bytes on a character boundary.
fn bounded(s: &str) -> String {
    let mut end = s.len().min(MAX_REASON);
    while !s.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    s.get(..end).unwrap_or_default().to_owned()
}

impl Entry {
    /// A new entry from its first evidence.
    #[must_use]
    pub fn first(name: &str, kind: Kind, o: &Observed) -> Self {
        Self {
            name: name.to_owned(),
            kind,
            current: attempt_of(o),
            image: None,
            last: None,
            replace: false,
            forced: false,
            held: false,
            unstarted: false,
            first_chain: false,
            decided: false,
            hint: false,
        }
    }

    /// Advances the entry with a runtime record of one attempt; `true` if
    /// it changed. A newer attempt replaces the current one (which becomes
    /// `last` when it had exited); the same attempt and id advance its state
    /// (intent → running → exited; a real exit replaces the recovery guess,
    /// a running observation revives it). The runtime's record of a
    /// [`Self::held`] seed replaces the seed whole and ends the hold.
    /// Older records and conflicting ids cannot replace the attempt,
    /// but conflicting evidence invalidates a first-launch chain.
    pub fn observe(&mut self, o: &Observed) -> bool {
        let cur = &self.current;
        if o.attempt > cur.attempt {
            // A later never-started debugger cannot undo evidence that
            // this one-shot container already ran (or may still run).
            if self.kind == Kind::Ephemeral
                && cur.phase != Phase::Intent
                && o.phase == Phase::Intent
            {
                return false;
            }
            self.image = None;
            let old = core::mem::replace(&mut self.current, attempt_of(o));
            if old.phase == Phase::Exited {
                self.last = Some(old);
            }
            // F-330 (1) / F340-R4-10: a replacement obligation rides on the
            // replacement's intent until launch (consume_start) or evidence
            // that the replacement already ran.
            self.unstarted = false;
            self.first_chain = false;
            let carry = o.phase == Phase::Intent && self.replace;
            self.replace = carry;
            self.forced &= carry;
            self.held = false;
            self.decided = false;
            self.hint = false;
            return true;
        }
        if o.attempt < cur.attempt || o.id != cur.id {
            // Older records never lower the attempt. Evidence of an
            // earlier execution does contradict a first-launch chain.
            if self.first_chain
                && (o.phase != Phase::Intent || o.started_ns != 0 || o.attempt == cur.attempt)
            {
                self.first_chain = false;
                return true;
            }
            return false;
        }
        if cur.phase == Phase::Intent && o.phase > Phase::Intent {
            self.replace = false;
            self.forced = false;
            self.unstarted = false;
            self.first_chain = false;
        }
        if self.first_chain && o.started_ns != 0 {
            self.first_chain = false;
            return true;
        }
        let seed = core::mem::take(&mut self.held);
        let advance = seed
            || self.hint
            || match (cur.phase, o.phase) {
                (Phase::Exited, Phase::Exited | Phase::Running) => cur.synthetic,
                (Phase::Exited, _) | (Phase::Running, Phase::Unknown) => false,
                (Phase::Unknown, Phase::Running) => true,
                (c, n) => n > c,
            };
        if !advance {
            return false;
        }
        let mut next = attempt_of(o);
        if next.started_ns == 0 {
            next.started_ns = cur.started_ns;
        }
        self.current = next;
        self.hint = false;
        true
    }

    /// A held seed (F-340 r5, `PodWorker::seed_uninitialized`): attempt
    /// `o` of a container the runtime holds no record of, taken from the
    /// published status while the pod had no journal.
    #[must_use]
    pub fn held_seed(name: &str, kind: Kind, o: &Observed) -> Self {
        let mut e = Self::first(name, kind, o);
        e.held = true;
        e
    }

    /// Positive proof that neither this preparation nor a predecessor
    /// could have run. A log floor or an older exit prevents treating an
    /// unissued successor as a first launch when replacing a Never sandbox.
    pub(crate) fn unissued_first(&self) -> bool {
        self.unstarted
            && self.current.phase == Phase::Intent
            && (self.current.attempt == 0 || (self.kind == Kind::Ephemeral && self.first_chain))
            && self.current.started_ns == 0
            && !self.current.synthetic
            && self.last.is_none()
            && !self.held
            && !self.hint
            && !self.decided
            && !self.replace
            && !self.forced
    }

    /// Only a local, consecutive reservation can carry forward proof.
    /// A higher external attempt or a jump to a count floor cannot.
    pub(crate) fn continues_first(&self, attempt: u32) -> bool {
        self.kind == Kind::Ephemeral
            && self.current.attempt.checked_add(1) == Some(attempt)
            && self.unissued_first()
    }

    /// Recovery: the runtime holds no record of the current attempt (nor a
    /// newer one). An attempt intended, running or unknown is exited `255` /
    /// `Unknown`, finished `now_ns`; `true` if it changed.
    pub fn recover_lost(&mut self, now_ns: u64) -> bool {
        if self.current.phase == Phase::Exited
            || (self.current.phase == Phase::Intent && self.unstarted)
        {
            return false;
        }
        self.current.phase = Phase::Exited;
        self.current.exit = Some(ContainerExit {
            code: LOST_EXIT_CODE,
            signal: 0,
            reason: LOST_REASON.to_owned(),
            finished_ns: now_ns,
        });
        self.current.synthetic = true;
        true
    }

    /// The start of `attempt` as `id` is about to be issued: it becomes the
    /// current attempt (intended), the exited one before it `last`. Never
    /// lowers the attempt: `false` (nothing changes) if `attempt` is not
    /// newer than the current one, unless it is the same attempt and id
    /// still only intended (a retried start).
    pub fn intend(&mut self, attempt: u32, id: &str) -> bool {
        let cur = &self.current;
        if attempt == cur.attempt && id == cur.id && cur.phase == Phase::Intent {
            return true;
        }
        if attempt <= cur.attempt {
            return false;
        }
        let o = Observed {
            attempt,
            id: id.to_owned(),
            ..Observed::default()
        };
        // Only this local transition proves that StartContainer has
        // not been issued for the successor. A higher external observation
        // still clears the proof. consume_start spends it before launch.
        let first_chain = self.continues_first(attempt);
        let advanced = self.observe(&o);
        if advanced {
            self.unstarted = true;
            self.first_chain = first_chain;
        }
        advanced
    }

    /// Spend both a retry and any carried replacement before issuing the
    /// start. Return the old entry for rollback if persistence fails.
    pub(crate) fn consume_start(&mut self, id: &str) -> Option<Self> {
        if self.current.id != id
            || self.current.phase != Phase::Intent
            || !(self.unstarted || self.replace)
        {
            return None;
        }
        let before = self.clone();
        self.unstarted = false;
        self.first_chain = false;
        self.replace = false;
        self.forced = false;
        Some(before)
    }

    /// The kubelet is about to stop the current attempt (teardown, kill for
    /// restart): a running (or unknown) one needs a replacement unless
    /// `Never`, or (`forced`) whatever the restart policy; `true` if it
    /// changed. Nothing changes for an attempt that is not live.
    pub fn mark_replace(&mut self, forced: bool) -> bool {
        let live = matches!(self.current.phase, Phase::Running | Phase::Unknown);
        if !live || (self.replace && (self.forced || !forced)) {
            return false;
        }
        self.replace = true;
        self.forced |= forced;
        true
    }

    /// Marks the current attempt (even if already exited) for a forced
    /// replacement, used by `RestartAllContainersOnContainerExits` so every
    /// init and regular container restarts regardless of its restart policy
    /// and survives a kubelet restart mid-reset.
    pub fn mark_forced_restart(&mut self) -> bool {
        if self.replace && self.forced && !self.decided {
            return false;
        }
        self.replace = true;
        self.forced = true;
        self.decided = false;
        true
    }

    /// The current attempt as a runtime-shaped record (decisions and
    /// status).
    #[must_use]
    pub fn info(&self, pod_uid: &str) -> ContainerInfo {
        info_of(&self.current, pod_uid, &self.name)
    }

    /// The `last` attempt as a runtime-shaped record.
    #[must_use]
    pub fn last_info(&self, pod_uid: &str) -> Option<ContainerInfo> {
        self.last.as_ref().map(|a| info_of(a, pod_uid, &self.name))
    }
}

fn attempt_of(o: &Observed) -> Attempt {
    Attempt {
        attempt: o.attempt,
        id: o.id.clone(),
        phase: o.phase,
        started_ns: o.started_ns,
        exit: o
            .exit
            .clone()
            .filter(|_| o.phase == Phase::Exited)
            .map(|e| ContainerExit {
                reason: bounded(&e.reason),
                ..e
            }),
        synthetic: false,
    }
}

fn info_of(a: &Attempt, pod_uid: &str, name: &str) -> ContainerInfo {
    let state = match a.phase {
        Phase::Intent => ContainerRunState::Created,
        Phase::Running => ContainerRunState::Running,
        Phase::Unknown => ContainerRunState::Unknown,
        Phase::Exited => ContainerRunState::Exited,
    };
    ContainerInfo {
        id: a.id.clone(),
        pod_uid: pod_uid.to_owned(),
        name: name.to_owned(),
        attempt: a.attempt,
        state,
        created_ns: 0,
        started_ns: a.started_ns,
        exit: a.exit.clone(),
        logs_drained: Some(true),
    }
}

fn phase_char(p: Phase) -> char {
    match p {
        Phase::Intent => 'i',
        Phase::Running => 'r',
        Phase::Unknown => 'u',
        Phase::Exited => 'x',
    }
}

fn push_attempt(out: &mut Vec<String>, a: &Attempt) {
    let (code, signal, reason, finished) = a.exit.as_ref().map_or((0, 0, "", 0), |e| {
        (e.code, e.signal, e.reason.as_str(), e.finished_ns)
    });
    out.extend([
        a.attempt.to_string(),
        escape_field(&a.id),
        phase_char(a.phase).to_string(),
        a.started_ns.to_string(),
        code.to_string(),
        signal.to_string(),
        finished.to_string(),
        u8::from(a.synthetic).to_string(),
        escape_field(&bounded(reason)),
    ]);
}

/// The entry as one journal line.
#[must_use]
pub fn encode(e: &Entry) -> String {
    let kind = match e.kind {
        Kind::Init => "i",
        Kind::App => "a",
        Kind::Ephemeral => "e",
    };
    let mut flags = String::new();
    for (on, c) in [
        (e.replace, 'r'),
        (e.forced, 'f'),
        (e.held, 'h'),
        (e.unstarted, 'u'),
        (e.first_chain, 'c'),
        (e.decided, 'd'),
        (e.hint, 'p'),
    ] {
        if on {
            flags.push(c);
        }
    }
    let mut f = vec![
        if e.image.is_some() {
            IMAGE_FORMAT
        } else {
            FORMAT
        }
        .to_owned(),
        escape_field(&e.name),
        kind.to_owned(),
        flags,
    ];
    if let Some(image) = &e.image {
        f.push(escape_field(image));
    }
    push_attempt(&mut f, &e.current);
    match &e.last {
        Some(l) => push_attempt(&mut f, l),
        None => f.push("-".to_owned()),
    }
    f.join("\t")
}

fn parse_attempt<'a>(p: &mut impl Iterator<Item = &'a str>) -> Option<Attempt> {
    let attempt = p.next()?.parse().ok()?;
    let id = unescape_field(p.next()?)?;
    let phase = match p.next()? {
        "i" => Phase::Intent,
        "r" => Phase::Running,
        "u" => Phase::Unknown,
        "x" => Phase::Exited,
        _ => return None,
    };
    let started_ns = p.next()?.parse().ok()?;
    let code = p.next()?.parse().ok()?;
    let signal = p.next()?.parse().ok()?;
    let finished_ns = p.next()?.parse().ok()?;
    let synthetic = flag(p.next()?)?;
    let reason = unescape_field(p.next()?)?;
    let exit = (phase == Phase::Exited).then_some(ContainerExit {
        code,
        signal,
        reason,
        finished_ns,
    });
    Some(Attempt {
        attempt,
        id,
        phase,
        started_ns,
        exit,
        synthetic,
    })
}

fn flag(s: &str) -> Option<bool> {
    match s {
        "0" => Some(false),
        "1" => Some(true),
        _ => None,
    }
}

/// The r2 container record: an exited app attempt.
fn decode_legacy(line: &str) -> Option<Entry> {
    let mut p = line.splitn(10, '\t');
    let name = unescape_field(p.next()?)?;
    let id = unescape_field(p.next()?)?;
    let attempt = p.next()?.parse().ok()?;
    let started_ns = p.next()?.parse().ok()?;
    let code = p.next()?.parse().ok()?;
    let signal = p.next()?.parse().ok()?;
    let finished_ns = p.next()?.parse().ok()?;
    let replace = flag(p.next()?)?;
    let held = flag(p.next()?)?;
    let reason = unescape_field(p.next()?)?;
    Some(Entry {
        name,
        kind: Kind::App,
        image: None,
        current: Attempt {
            attempt,
            id,
            phase: Phase::Exited,
            started_ns,
            exit: Some(ContainerExit {
                code,
                signal,
                reason,
                finished_ns,
            }),
            synthetic: false,
        },
        last: None,
        replace,
        forced: false,
        held,
        unstarted: false,
        first_chain: false,
        decided: false,
        hint: false,
    })
}

/// One journal line (or a legacy record).
#[must_use]
pub fn decode(line: &str) -> Option<Entry> {
    let mut p = line.split('\t');
    let format = p.next()?;
    if !matches!(format, FORMAT | IMAGE_FORMAT) {
        return decode_legacy(line);
    }
    let name = unescape_field(p.next()?)?;
    let kind = match p.next()? {
        "i" => Kind::Init,
        "a" => Kind::App,
        "e" => Kind::Ephemeral,
        _ => return None,
    };
    let flags = p.next()?;
    if !flags
        .chars()
        .all(|c| matches!(c, 'r' | 'f' | 'h' | 's' | 'u' | 'c' | 'd' | 'p'))
    {
        return None;
    }
    let image = if format == IMAGE_FORMAT {
        Some(unescape_field(p.next()?)?)
    } else {
        None
    };
    let current = parse_attempt(&mut p)?;
    let rest: Vec<&str> = p.collect();
    let last = match rest.as_slice() {
        ["-"] => None,
        fields if fields.len() == 9 => Some(parse_attempt(&mut fields.iter().copied())?),
        _ => return None,
    };
    let entry = Entry {
        name,
        kind,
        image,
        current,
        last,
        replace: flags.contains('r') || flags.contains('f'),
        forced: flags.contains('f'),
        held: flags.contains('h'),
        unstarted: flags.contains('u'),
        first_chain: flags.contains('c'),
        decided: flags.contains('d'),
        hint: flags.contains('p'),
    };
    if entry.first_chain
        && (!matches!(flags, "uc" | "cu")
            || entry.current.attempt == 0
            || entry.current.id.is_empty()
            || !entry.unissued_first())
    {
        return None;
    }
    (!entry.name.is_empty()).then_some(entry)
}

/// A pod's journal lines; `None` if any is bad or a container repeats.
#[must_use]
pub fn decode_all(lines: &[String]) -> Option<Vec<Entry>> {
    let mut out: Vec<Entry> = Vec::with_capacity(lines.len());
    for line in lines {
        let e = decode(line)?;
        if out.iter().any(|x| x.name == e.name) {
            return None;
        }
        out.push(e);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn obs(attempt: u32, phase: Phase, code: Option<i32>) -> Observed {
        Observed {
            attempt,
            id: format!("k1-a-{attempt}"),
            phase,
            started_ns: 10 + u64::from(attempt),
            exit: code.map(|code| ContainerExit {
                code,
                signal: 0,
                reason: "Completed\twith\nnoise".to_owned(),
                finished_ns: 99,
            }),
        }
    }

    #[test]
    fn f340_r3_6_a_forced_replacement_survives_the_exit_and_a_reload() {
        let mut e = Entry::first("a", Kind::App, &obs(1, Phase::Running, None));
        assert!(e.mark_replace(false));
        assert!(e.mark_replace(true), "forced upgrades a plain replacement");
        assert!(!e.mark_replace(false) && !e.mark_replace(true));
        // A clean exit on the stop keeps it, and so does a reload.
        assert!(e.observe(&obs(1, Phase::Exited, Some(0))));
        let mut back = decode(&encode(&e)).expect("decodes");
        assert!(back.replace && back.forced);
        // An exited attempt is never marked; a new attempt owes nothing.
        let mut done = back.clone();
        done.forced = false;
        done.replace = false;
        assert!(!done.mark_replace(true));
        // F-330 (1): the obligation rides on the replacement's intent (a
        // reload included) while the start has not been issued.
        assert!(back.intend(2, "k1-a-2"));
        assert!(back.replace && back.forced, "carried by the intent");
        let mut back = decode(&encode(&back)).expect("decodes");
        assert!(back.replace && back.forced);
        let mut launched = back.clone();
        assert!(launched.consume_start("k1-a-2").is_some());
        let mut launched = decode(&encode(&launched)).expect("decodes");
        assert!(
            launched.recover_lost(5) && !launched.replace && !launched.forced,
            "loss after launch cannot force a second replacement"
        );
        assert!(
            !back.recover_lost(5) && back.unstarted && back.replace && back.forced,
            "an unissued replacement keeps the same intent"
        );
        // A legacy forced intent has no separate proof of nonissuance.
        back.unstarted = false;
        let mut legacy = decode(&encode(&back)).expect("legacy intent");
        assert!(
            legacy.recover_lost(5) && legacy.replace && legacy.forced,
            "a legacy replacement is still owed"
        );
        let mut fresh = decode(&encode(&done)).expect("decodes");
        assert!(
            fresh.intend(2, "k1-a-2") && !fresh.replace,
            "nothing owed, nothing carried"
        );
        let mut started = decode(&encode(&e)).expect("decodes");
        assert!(started.intend(2, "k1-a-2"));
        assert!(started.observe(&obs(2, Phase::Running, None)));
        assert!(
            !started.replace && !started.forced,
            "discharged once observed"
        );
    }

    fn first_debugger() -> Entry {
        let mut e = Entry::first(
            "debug",
            Kind::Ephemeral,
            &Observed {
                id: "debug-0".to_owned(),
                ..Observed::default()
            },
        );
        e.unstarted = true;
        e
    }

    #[test]
    fn f340_r10_2_chain_round_trip_and_spend() {
        let mut e = first_debugger();
        assert!(e.unissued_first() && !e.first_chain);
        for attempt in 1..=3 {
            assert!(e.intend(attempt, &format!("debug-{attempt}")));
            let line = encode(&e);
            assert!(line.contains("\tuc\t"));
            assert_eq!(decode(&line), Some(e.clone()));
            let mut old = decode(&line.replace("\tuc\t", "\tu\t")).expect("r10");
            assert!(old.unstarted && !old.unissued_first());
            assert!(old.intend(attempt + 1, "higher") && !old.first_chain);
            for flags in ["c", "ucc", "uch", "ucr", "ucp", "ucd", "uz"] {
                assert!(decode(&line.replace("\tuc\t", &format!("\t{flags}\t"))).is_none());
            }
            for mutate in [
                (|x: &mut Entry| x.kind = Kind::App) as fn(&mut Entry),
                |x| x.current.attempt = 0,
                |x| x.current.started_ns = 1,
                |x| x.current.id.clear(),
                |x| x.last = Some(attempt_of(&obs(0, Phase::Exited, Some(1)))),
            ] {
                let mut invalid = e.clone();
                mutate(&mut invalid);
                assert!(decode(&encode(&invalid)).is_none());
            }
            e = decode(&line).expect("reopen");
            assert!(e.unissued_first() && !e.recover_lost(23));
        }
        let before = e.consume_start("debug-3").expect("spend");
        assert!(before.first_chain && before.unissued_first());
        let mut spent = decode(&encode(&e)).expect("after Start");
        assert!(!spent.first_chain && !spent.unstarted && spent.recover_lost(24));
    }

    #[test]
    fn f340_r10_2_higher_or_contradictory_evidence_never_proves_a_chain() {
        let mut floor = first_debugger();
        assert!(floor.intend(5, "debug-5") && !floor.unissued_first());
        let mut external = first_debugger();
        assert!(external.observe(&obs(1, Phase::Intent, None)));
        assert!(!external.first_chain && !external.unstarted);
        for mutate in [
            (|e: &mut Entry| e.held = true) as fn(&mut Entry),
            |e| e.hint = true,
            |e| e.replace = true,
            |e| e.last = Some(attempt_of(&obs(0, Phase::Exited, Some(0)))),
            |e| e.unstarted = false,
        ] {
            let mut e = first_debugger();
            mutate(&mut e);
            assert!(e.intend(1, "debug-1") && !e.first_chain);
        }
        let mut e = first_debugger();
        assert!(e.intend(1, "k1-a-1") && e.first_chain);
        for o in [
            obs(1, Phase::Intent, None),
            obs(1, Phase::Running, None),
            obs(1, Phase::Exited, Some(0)),
            obs(1, Phase::Unknown, None),
            obs(2, Phase::Intent, None),
            obs(0, Phase::Exited, Some(0)),
        ] {
            let mut changed = e.clone();
            assert!(changed.observe(&o) && !changed.first_chain);
            assert!(!changed.unissued_first());
        }
    }

    #[test]
    fn f340_r9_3_only_unissued_first_preparations_allow_a_never_sandbox() {
        let mut first = Entry::first("a", Kind::App, &Observed::default());
        assert!(!first.unissued_first());
        first.unstarted = true;
        assert!(first.unissued_first());
        let mut held = first.clone();
        held.held = true;
        assert!(!held.unissued_first());
        let mut retry = first.clone();
        retry.last = Some(attempt_of(&obs(0, Phase::Exited, Some(0))));
        assert!(!retry.unissued_first());
        assert!(first.intend(1, "k1-a-1"));
        assert!(first.unstarted && !first.unissued_first());
    }

    #[test]
    fn f340_r9_2_only_local_advancement_proves_nonissuance() {
        let mut local = Entry::first("a", Kind::App, &obs(0, Phase::Exited, Some(137)));
        let mut external = local.clone();
        assert!(external.observe(&obs(1, Phase::Intent, None)));
        assert!(!external.unstarted && external.recover_lost(1));
        assert!(local.intend(1, "k1-a-1"));
        let mut next = decode(&encode(&local)).expect("new intent");
        assert!(next.unstarted && !next.recover_lost(1));
        assert_eq!(next.last, external.last);
        assert!(next.consume_start("k1-a-1").is_some());
        let mut spent = decode(&encode(&next)).expect("issued");
        assert!(spent.intend(1, "k1-a-1"));
        assert!(!spent.unstarted && spent.recover_lost(2));
        assert_eq!(spent.last, external.last);
    }

    #[test]
    fn f340_r7_4_local_successor_spends_only_at_launch() {
        let mut e = Entry::first("debugger", Kind::Ephemeral, &obs(0, Phase::Intent, None));
        e.unstarted = true;
        let mut external = e.clone();
        assert!(external.observe(&obs(1, Phase::Intent, None)));
        assert!(!external.unstarted);
        assert!(e.intend(1, "k1-a-1"));
        let mut prepared = decode(&encode(&e)).expect("prepared");
        assert!(
            prepared.unstarted && !prepared.recover_lost(23),
            "successor spent before create"
        );
        assert!(prepared.consume_start("k1-a-1").is_some());
        let mut issued = decode(&encode(&prepared)).expect("issued");
        assert!(!issued.unstarted && issued.recover_lost(23));
        assert!(issued.current.synthetic);
    }

    #[test]
    fn f340_r6_3_created_cannot_reset_a_used_debugger() {
        for phase in [Phase::Running, Phase::Unknown, Phase::Exited] {
            let code = (phase == Phase::Exited).then_some(0);
            let mut e = Entry::first("debug", Kind::Ephemeral, &obs(1, phase, code));
            assert!(!e.observe(&obs(2, Phase::Intent, None)));
            assert_eq!(e.current.phase, phase);
            assert_eq!(e.current.attempt, 1);
        }
    }

    #[test]
    fn only_newer_evidence_advances_and_the_attempt_never_decreases() {
        let mut e = Entry::first("a", Kind::App, &obs(1, Phase::Running, None));
        assert!(e.mark_replace(false));
        // Its real exit after the stop keeps the replacement obligation.
        assert!(e.observe(&obs(1, Phase::Exited, Some(0))));
        assert!(e.replace && e.current.exit.as_ref().unwrap().code == 0);
        // Stale snapshots (older attempt, or the same attempt still running)
        // change nothing.
        assert!(!e.observe(&obs(0, Phase::Exited, Some(1))));
        assert!(!e.observe(&obs(1, Phase::Running, None)));
        assert!(!e.intend(1, "k1-a-1"));
        assert_eq!(e.current.attempt, 1);
        // A proven newer attempt advances; the exited one is `last`.
        assert!(e.intend(2, "k1-a-2"));
        assert!(
            e.replace && e.current.phase == Phase::Intent,
            "carried by the intent"
        );
        assert_eq!(e.last.as_ref().unwrap().attempt, 1);
        assert!(e.observe(&obs(2, Phase::Running, None)));
        assert!(!e.replace, "discharged once observed");
        assert!(!e.observe(&obs(2, Phase::Intent, None)));
    }

    /// F340-R4-8: a `Created` #1 (after #0 exited) is the same attempt's
    /// intent: retried as #1, `last` #0 kept; marked definitely unstarted it
    /// is never recovered as lost (also after a reload), until observed.
    #[test]
    fn f340_r4_8_a_created_retry_is_never_recovered_as_lost() {
        let mut e = Entry::first("a", Kind::App, &obs(0, Phase::Exited, Some(1)));
        assert!(e.observe(&obs(1, Phase::Intent, None)));
        assert_eq!(e.last.as_ref().map(|l| l.attempt), Some(0));
        assert!(e.intend(1, "k1-a-1"), "the same attempt's retry");
        assert!(!e.intend(0, "k1-a-0"), "never an older one");
        e.unstarted = true;
        let mut back = decode(&encode(&e)).expect("decodes");
        assert!(back.unstarted);
        assert!(!back.recover_lost(9), "definitely unstarted");
        assert!(back.observe(&obs(1, Phase::Running, None)));
        assert!(
            !back.unstarted && back.recover_lost(9),
            "observed: lost again"
        );
    }

    #[test]
    fn recovery_is_255_unknown_and_a_real_exit_replaces_it() {
        let mut e = Entry::first("a", Kind::App, &obs(0, Phase::Intent, None));
        assert!(e.recover_lost(7));
        let x = e.current.exit.clone().unwrap();
        assert_eq!(
            (x.code, x.reason.as_str(), x.finished_ns),
            (255, "Unknown", 7)
        );
        assert!(!e.recover_lost(8), "an exit is never recovered again");
        assert!(e.observe(&obs(0, Phase::Exited, Some(1))));
        assert!(!e.current.synthetic && e.current.exit.as_ref().unwrap().code == 1);
        assert!(
            !e.observe(&obs(0, Phase::Exited, Some(2))),
            "real exits are final"
        );
        // F-340 r5: the runtime's record of a held seed replaces it whole
        // (even an earlier state) and ends the hold.
        let mut seed = Entry::held_seed("a", Kind::App, &obs(0, Phase::Exited, Some(0)));
        assert!(seed.held);
        let mut other = obs(0, Phase::Running, None);
        other.id = "other".to_owned();
        assert!(!seed.observe(&other), "another id is no evidence");
        assert!(seed.observe(&obs(0, Phase::Intent, None)));
        assert!(!seed.held && seed.current.phase == Phase::Intent);
    }

    #[test]
    fn lines_round_trip_and_legacy_records_read_as_exited() {
        let mut e = Entry::first("n\tme", Kind::Init, &obs(3, Phase::Exited, Some(2)));
        e.last = Some(attempt_of(&obs(2, Phase::Exited, Some(1))));
        e.replace = true;
        e.held = true;
        e.current.id = "i\\d\n".to_owned();
        let line = encode(&e);
        assert!(!line.contains('\n'));
        assert_eq!(decode(&line), Some(e));
        let mut bare = Entry::first("b", Kind::Ephemeral, &obs(0, Phase::Running, None));
        bare.current.synthetic = true;
        assert_eq!(decode(&encode(&bare)), Some(bare));
        let legacy = decode("a\tid\t3\t5\t1\t0\t9\t1\t0\tError").unwrap();
        assert_eq!(
            (legacy.current.attempt, legacy.current.phase, legacy.replace),
            (3, Phase::Exited, true)
        );
        for bad in [
            "@2\ta\tq\t\t0\tid\tx\t0\t0\t0\t0\t0\tr\t-",
            "@2\ta\ta\tz",
            "a\tb",
        ] {
            assert_eq!(decode(bad), None, "{bad:?}");
        }
        let dup = vec![encode(&bare_entry("x")), encode(&bare_entry("x"))];
        assert_eq!(decode_all(&dup), None);
    }

    /// Coordinator r6 (2): the r6 flags round-trip; an r5 line (no `d` /
    /// `p`) and an rc16 legacy record read with both clear; a flag this
    /// build does not know is never decoded (uncertain history, F340-R2-5).
    #[test]
    fn f340_r6_decision_and_hint_flags_round_trip_and_default_clear() {
        let mut e = Entry::first("i", Kind::Init, &obs(1, Phase::Exited, Some(137)));
        e.decided = true;
        let back = decode(&encode(&e)).expect("decodes");
        assert!(back.decided && !back.hint);
        assert_eq!(back, e);
        let mut h = Entry::first("a", Kind::App, &obs(2, Phase::Exited, Some(1)));
        h.current.synthetic = true;
        h.hint = true;
        assert_eq!(decode(&encode(&h)), Some(h.clone()));
        let r5 = "@2\ta\ta\tru\t1\tk1-a-1\ti\t0\t0\t0\t0\t0\t\t-";
        let old = decode(r5).expect("an r5 line decodes");
        assert!(old.replace && old.unstarted && !old.decided && !old.hint);
        let legacy = decode("a\tid\t3\t5\t1\t0\t9\t1\t0\tError").expect("legacy");
        assert!(!legacy.decided && !legacy.hint);
        assert_eq!(
            decode("@2\ta\ta\tz\t1\tk1-a-1\ti\t0\t0\t0\t0\t0\t\t-"),
            None,
            "an unknown flag is uncertain history"
        );
        // A newer attempt ends both; the runtime's record of a hinted
        // attempt replaces it (even a real exit with the same code).
        let mut d = e.clone();
        assert!(d.observe(&obs(2, Phase::Intent, None)));
        assert!(!d.decided);
        assert!(h.observe(&obs(2, Phase::Exited, Some(1))));
        assert!(!h.hint && !h.current.synthetic);
        // A decision is final over the same attempt's later exit.
        let mut f = e;
        assert!(!f.observe(&obs(1, Phase::Exited, Some(0))));
        assert!(f.decided && f.current.exit.as_ref().is_some_and(|x| x.code == 137));
    }

    #[test]
    fn creation_image_follows_only_its_own_attempt() {
        let mut e = Entry::first("app", Kind::App, &obs(0, Phase::Intent, None));
        let old = encode(&e);
        assert_eq!(decode(&old), Some(e.clone()));
        assert_eq!(decode(&old.replacen("@2", "@3", 1)), None);
        e.image = Some("registry.local/a:1\tline\nnext".to_owned());
        e.unstarted = true;
        let mut back = decode(&encode(&e)).expect("intent");
        assert_eq!(back, e);
        assert!(back.observe(&obs(0, Phase::Running, None)));
        assert_eq!(back.image, e.image);
        assert!(back.observe(&obs(0, Phase::Exited, Some(0))));
        assert_eq!(back.image, e.image);
        assert!(back.intend(1, "new"));
        assert_eq!(back.image, None);
        assert_eq!(decode(&encode(&back)), Some(back));
    }

    fn bare_entry(name: &str) -> Entry {
        Entry::first(name, Kind::App, &obs(0, Phase::Exited, Some(0)))
    }
}
