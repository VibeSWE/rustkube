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
//! * a runtime record or a published status advances an entry only with
//!   positive evidence: a newer attempt ([`Entry::observe`]), or a later
//!   state of the same attempt and container id (intent → running → exited,
//!   or a real exit replacing the recovery guess). Older or equal evidence
//!   never replaces it;
//! * log file counts are never evidence (only a floor for the next attempt
//!   number, decided by the caller);
//! * on recovery, an attempt still recorded as intended or running that the
//!   runtime holds no record of is exited `255` / `Unknown`
//!   ([`Entry::recover_lost`]).
//!
//! The kubelet writes (and `fsync`s) the journal before every start
//! ([`Entry::intend`]) and before every stop or teardown
//! ([`Entry::mark_replace`]); a stopped running attempt keeps its
//! replacement obligation when its real exit is merged.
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
//! @2 name kind flags  attempt id phase started code signal finished synth reason  [last: 9 fields | -]  [img:image]
//! ```
//!
//! `kind`: `i` init, `a` app, `e` ephemeral. `flags`: any of `r` (replace),
//! `f` (forced replace), `h` (held), `s` (current from the published status). `phase`: `i`
//! intent, `r` running, `x` exited, `u` unknown. A legacy line (the r2
//! container record: name, id, attempt, started, code, signal, finished,
//! killed, held, reason) reads as an exited app attempt. The optional
//! trailing `img:` field is [`Entry::image`] (absent when unknown).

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
/// Prefix of the optional trailing [`Entry::image`] field (never an
/// attempt number or `-`).
const IMAGE_TAG: &str = "img:";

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
    /// Its history is uncertain (a damaged journal): not run again unless
    /// `restartPolicy: Always`.
    pub held: bool,
    /// [`Self::current`] rests on the published status alone.
    pub from_status: bool,
    /// F-330: the spec image the kubelet started [`Self::current`] from
    /// (recorded with its intent); empty when unknown (an attempt only
    /// observed). It detects a spec change made while the kubelet was down
    /// for a container whose status never named its image (upstream reads
    /// the container's hash label from the runtime). Bounded by the pod's
    /// own spec, like the names.
    pub image: String,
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
    pub fn first(name: &str, kind: Kind, o: &Observed, from_status: bool) -> Self {
        Self {
            name: name.to_owned(),
            kind,
            current: attempt_of(o),
            last: None,
            replace: false,
            forced: false,
            held: false,
            from_status,
            image: String::new(),
        }
    }

    /// Advances the entry with a runtime record or a published status of
    /// one attempt; `true` if it changed. A newer attempt replaces the
    /// current one (which becomes `last` when it had exited); the same
    /// attempt and id advance its state (intent → running → exited; a real
    /// exit replaces the recovery guess, the runtime's exit replaces one
    /// taken from the published status, a running observation revives it).
    /// Anything older, or another id, changes nothing.
    pub fn observe(&mut self, o: &Observed, from_status: bool) -> bool {
        let cur = &self.current;
        if o.attempt > cur.attempt {
            let old = core::mem::replace(&mut self.current, attempt_of(o));
            if old.phase == Phase::Exited {
                self.last = Some(old);
            }
            self.replace = false;
            self.forced = false;
            self.held = false;
            self.from_status = from_status;
            self.image.clear();
            return true;
        }
        if o.attempt < cur.attempt || o.id != cur.id {
            return false;
        }
        // The runtime's own record of the attempt is positive evidence: a
        // hold that rested on the published status alone ends.
        let unheld = !from_status && core::mem::take(&mut self.held);
        // F340-R3-3: an exit taken from the published status is replaced
        // by the runtime's own record of the same attempt.
        let status_exit = self.from_status && !from_status && o.phase == Phase::Exited;
        let advance = match (cur.phase, o.phase) {
            (Phase::Exited, Phase::Exited | Phase::Running) => cur.synthetic || status_exit,
            (Phase::Exited, _) | (Phase::Running, Phase::Unknown) => false,
            (Phase::Unknown, Phase::Running) => true,
            (c, n) => n > c,
        };
        if !advance {
            return unheld;
        }
        // F-330 (R3-5): a replacement owed by the attempt before is carried
        // by the intent of its successor ([`Self::intend`] callers) until
        // that successor is observed past its intent: then it is discharged.
        if cur.phase == Phase::Intent {
            self.replace = false;
            self.forced = false;
        }
        let mut next = attempt_of(o);
        if next.started_ns == 0 {
            next.started_ns = cur.started_ns;
        }
        self.current = next;
        self.from_status = from_status;
        true
    }

    /// The published `lastState.terminated` of this container, as `last`
    /// when none is known yet; `true` if it changed.
    pub fn observe_last(&mut self, t: &Observed) -> bool {
        if self.last.is_some() || t.phase != Phase::Exited || t.attempt >= self.current.attempt {
            return false;
        }
        self.last = Some(attempt_of(t));
        true
    }

    /// Recovery: the runtime holds no record of the current attempt (nor a
    /// newer one). An attempt intended, running or unknown is exited `255` /
    /// `Unknown`, finished `now_ns`; `true` if it changed.
    pub fn recover_lost(&mut self, now_ns: u64) -> bool {
        if self.current.phase == Phase::Exited {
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
        self.observe(&o, false)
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
        (e.from_status, 's'),
    ] {
        if on {
            flags.push(c);
        }
    }
    let mut f = vec![
        FORMAT.to_owned(),
        escape_field(&e.name),
        kind.to_owned(),
        flags,
    ];
    push_attempt(&mut f, &e.current);
    match &e.last {
        Some(l) => push_attempt(&mut f, l),
        None => f.push("-".to_owned()),
    }
    if !e.image.is_empty() {
        f.push(format!("{IMAGE_TAG}{}", escape_field(&e.image)));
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
        from_status: held,
        image: String::new(),
    })
}

/// One journal line (or a legacy record).
#[must_use]
pub fn decode(line: &str) -> Option<Entry> {
    let mut p = line.split('\t');
    if p.next()? != FORMAT {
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
    if !flags.chars().all(|c| matches!(c, 'r' | 'f' | 'h' | 's')) {
        return None;
    }
    let current = parse_attempt(&mut p)?;
    let mut rest: Vec<&str> = p.collect();
    let image = match rest.last().and_then(|f| f.strip_prefix(IMAGE_TAG)) {
        Some(f) => {
            let image = unescape_field(f)?;
            rest.pop();
            image
        }
        None => String::new(),
    };
    let last = match rest.as_slice() {
        ["-"] => None,
        fields if fields.len() == 9 => Some(parse_attempt(&mut fields.iter().copied())?),
        _ => return None,
    };
    let entry = Entry {
        name,
        kind,
        current,
        last,
        replace: flags.contains('r') || flags.contains('f'),
        forced: flags.contains('f'),
        held: flags.contains('h'),
        from_status: flags.contains('s'),
        image,
    };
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
        let mut e = Entry::first("a", Kind::App, &obs(1, Phase::Running, None), false);
        assert!(e.mark_replace(false));
        assert!(e.mark_replace(true), "forced upgrades a plain replacement");
        assert!(!e.mark_replace(false) && !e.mark_replace(true));
        // A clean exit on the stop keeps it, and so does a reload.
        assert!(e.observe(&obs(1, Phase::Exited, Some(0)), false));
        let mut back = decode(&encode(&e)).expect("decodes");
        assert!(back.replace && back.forced);
        // An exited attempt is never marked; a new attempt owes nothing.
        let mut done = back.clone();
        done.forced = false;
        done.replace = false;
        assert!(!done.mark_replace(true));
        assert!(back.intend(2, "k1-a-2"));
        assert!(!back.replace && !back.forced);
    }

    #[test]
    fn only_newer_evidence_advances_and_the_attempt_never_decreases() {
        let mut e = Entry::first("a", Kind::App, &obs(1, Phase::Running, None), false);
        assert!(e.mark_replace(false));
        // Its real exit after the stop keeps the replacement obligation.
        assert!(e.observe(&obs(1, Phase::Exited, Some(0)), false));
        assert!(e.replace && e.current.exit.as_ref().unwrap().code == 0);
        // Stale snapshots (older attempt, or the same attempt still running)
        // change nothing.
        assert!(!e.observe(&obs(0, Phase::Exited, Some(1)), false));
        assert!(!e.observe(&obs(1, Phase::Running, None), true));
        assert!(!e.intend(1, "k1-a-1"));
        assert_eq!(e.current.attempt, 1);
        // A proven newer attempt advances; the exited one is `last`.
        assert!(e.intend(2, "k1-a-2"));
        assert!(!e.replace && e.current.phase == Phase::Intent);
        assert_eq!(e.last.as_ref().unwrap().attempt, 1);
        assert!(e.observe(&obs(2, Phase::Running, None), false));
        assert!(!e.observe(&obs(2, Phase::Intent, None), false));
    }

    #[test]
    fn recovery_is_255_unknown_and_a_real_exit_replaces_it() {
        let mut e = Entry::first("a", Kind::App, &obs(0, Phase::Intent, None), false);
        assert!(e.recover_lost(7));
        let x = e.current.exit.clone().unwrap();
        assert_eq!(
            (x.code, x.reason.as_str(), x.finished_ns),
            (255, "Unknown", 7)
        );
        assert!(!e.recover_lost(8), "an exit is never recovered again");
        assert!(e.observe(&obs(0, Phase::Exited, Some(0)), true));
        assert!(!e.current.synthetic && e.from_status);
        // F340-R3-3: the runtime's own exit replaces one taken from the
        // published status; after that, real exits are final.
        assert!(e.observe(&obs(0, Phase::Exited, Some(1)), false));
        assert!(!e.from_status && e.current.exit.as_ref().unwrap().code == 1);
        assert!(
            !e.observe(&obs(0, Phase::Exited, Some(2)), false),
            "real exits are final"
        );
    }

    #[test]
    fn lines_round_trip_and_legacy_records_read_as_exited() {
        let mut e = Entry::first("n\tme", Kind::Init, &obs(3, Phase::Exited, Some(2)), true);
        e.last = Some(attempt_of(&obs(2, Phase::Exited, Some(1))));
        e.replace = true;
        e.held = true;
        e.current.id = "i\\d\n".to_owned();
        let line = encode(&e);
        assert!(!line.contains('\n'));
        assert_eq!(decode(&line), Some(e.clone()));
        let mut bare = Entry::first("b", Kind::Ephemeral, &obs(0, Phase::Running, None), false);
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

    #[test]
    fn f330_an_obligation_carried_by_an_intent_ends_once_it_is_observed() {
        let mut e = Entry::first("a", Kind::App, &obs(1, Phase::Intent, None), false);
        e.replace = true;
        e.forced = true;
        // A recovery guess of a never-observed intent keeps it.
        let mut lost = e.clone();
        assert!(lost.recover_lost(5));
        assert!(lost.replace && lost.forced);
        assert!(e.observe(&obs(1, Phase::Running, None), false));
        assert!(!e.replace && !e.forced);
    }

    #[test]
    fn f330_the_started_image_round_trips_and_a_newer_attempt_drops_it() {
        let mut e = Entry::first("a", Kind::App, &obs(1, Phase::Running, None), false);
        e.image = "reg.example/app:v1\twith tab".to_owned();
        let line = encode(&e);
        assert_eq!(decode(&line), Some(e.clone()));
        e.last = Some(attempt_of(&obs(0, Phase::Exited, Some(1))));
        assert_eq!(decode(&encode(&e)), Some(e.clone()));
        // Same attempt advancing keeps it; an observed newer attempt (not
        // started from a known spec) drops it.
        assert!(e.observe(&obs(1, Phase::Exited, Some(0)), false));
        assert_eq!(e.image, "reg.example/app:v1\twith tab");
        assert!(e.observe(&obs(2, Phase::Running, None), false));
        assert!(e.image.is_empty());
        assert!(!encode(&e).contains(IMAGE_TAG));
        assert_eq!(
            decode("@2\ta\ta\t\t0\tid\tr\t0\t0\t0\t0\t0\t\t-\timg:x\ty"),
            None
        );
    }

    fn bare_entry(name: &str) -> Entry {
        Entry::first(name, Kind::App, &obs(0, Phase::Exited, Some(0)), false)
    }
}
