//! Fixed-capacity slot table, epoch-tagged epoll slot tags, `SO_PEERCRED` policy and
//! the rt respawn backoff: the anchor's pure, unit-testable state.

use std::os::fd::OwnedFd;
use std::time::Duration;

use crate::wire::ContainerId;

/// One parked container: the 3 unrecoverable fd classes (plus the optional
/// stdin writer) and reaped status.
#[derive(Debug)]
pub struct Slot {
    /// Container id.
    pub id: ContainerId,
    /// Container pid (anchor's pid namespace).
    pub pid: i32,
    /// `[pidfd, stdout_r, stderr_r]`.
    pub fds: [OwnedFd; 3],
    /// Write end of the container's stdin pipe (`stdin: true` containers whose
    /// stdin is still open): parked so an rt restart can re-adopt it instead of
    /// delivering EOF to the payload. Closed by [`crate::Op::CloseStdin`]
    /// (`stdinOnce` consumed it) and replayed as the 4th `Entry` fd.
    pub stdin: Option<OwnedFd>,
    /// Raw wait status once the anchor reaped it.
    pub status: Option<i32>,
    /// pidfd currently registered in epoll.
    pub polled: bool,
    /// Some rt generation reported a failed CRI log append (`LogError`); replayed as
    /// `Entry.flags` [`crate::wire::flags::LOG_ERROR`] so completeness survives rt crashes.
    pub log_error: bool,
}

/// Bounded-capacity slot table (grows lazily up to `max_slots` on demand so an
/// idle anchor holds zero slot memory, and reuses freed indices in place).
#[derive(Debug)]
pub struct FdTable {
    max_slots: usize,
    slots: Vec<Option<Slot>>,
    /// Bumped on every insert so a stale epoll event for a reused index is ignored.
    epochs: Vec<u32>,
}

/// Error: table full.
#[derive(Debug, Eq, PartialEq)]
pub struct TableFull;

/// Epoch values are 31 bits (bit 63 of a tag marks a slot tag).
pub const EPOCH_MASK: u32 = 0x7FFF_FFFF;
/// Slot tags: `TAG_SLOT_BIT | epoch << 32 | index`.
pub const TAG_SLOT_BIT: u64 = 1 << 63;

impl FdTable {
    /// Creates an empty slot table bounded at `cap` slots (no eager slot allocation).
    #[must_use]
    pub fn with_capacity(cap: usize) -> Self {
        Self {
            max_slots: cap,
            slots: Vec::new(),
            epochs: Vec::new(),
        }
    }

    /// Configured maximum capacity (`--max-slots`).
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.max_slots
    }

    /// Number of backing slot entries allocated so far (`<= capacity()`).
    #[must_use]
    pub fn allocated_len(&self) -> usize {
        self.slots.len()
    }

    /// Occupied slots.
    #[must_use]
    pub fn len(&self) -> usize {
        self.slots.iter().filter(|s| s.is_some()).count()
    }

    /// `len() == 0`.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Index of `id`.
    #[must_use]
    pub fn find(&self, id: &ContainerId) -> Option<usize> {
        self.slots
            .iter()
            .position(|s| s.as_ref().is_some_and(|s| s.id == *id))
    }

    /// Index of the **unreaped** slot holding `pid`.
    ///
    /// Already-reaped slots (`status.is_some()`, still parked while rt drains their
    /// pipes) are skipped: once reaped, their pid may be recycled by a new process, and
    /// that process's exit must never be attributed to the old, draining slot.
    #[must_use]
    pub fn find_pid(&self, pid: i32) -> Option<usize> {
        self.slots.iter().position(|s| {
            s.as_ref()
                .is_some_and(|s| s.pid == pid && s.status.is_none())
        })
    }

    /// Index of the slot holding exactly `(id, pid)` (an incarnation: a later container
    /// reusing `id` has a different pid while both could be parked).
    #[must_use]
    pub fn find_incarnation(&self, id: &ContainerId, pid: i32) -> Option<usize> {
        self.slots
            .iter()
            .position(|s| s.as_ref().is_some_and(|s| s.id == *id && s.pid == pid))
    }

    /// Inserts into the first free slot (the caller removed any same-id slot first).
    ///
    /// # Errors
    /// [`TableFull`] (the passed fds are dropped/closed).
    pub fn insert(&mut self, slot: Slot) -> Result<usize, TableFull> {
        if let Some(i) = self.slots.iter().position(Option::is_none) {
            let (Some(dst), Some(epoch)) = (self.slots.get_mut(i), self.epochs.get_mut(i)) else {
                return Err(TableFull);
            };
            *dst = Some(slot);
            *epoch = epoch.wrapping_add(1) & EPOCH_MASK;
            return Ok(i);
        }
        if self.slots.len() >= self.max_slots {
            return Err(TableFull);
        }
        if self.slots.try_reserve(1).is_err() || self.epochs.try_reserve(1).is_err() {
            return Err(TableFull);
        }
        let i = self.slots.len();
        self.slots.push(Some(slot));
        self.epochs.push(1);
        Ok(i)
    }

    /// Puts `slot` back into the **empty** index `i` (transactional rollback of a
    /// replaced slot), bumping its epoch.
    ///
    /// # Errors
    /// Gives `slot` back if `i` is out of range or occupied.
    pub fn put(&mut self, i: usize, slot: Slot) -> Result<(), Slot> {
        match (self.slots.get_mut(i), self.epochs.get_mut(i)) {
            (Some(dst @ None), Some(epoch)) => {
                *dst = Some(slot);
                *epoch = epoch.wrapping_add(1) & EPOCH_MASK;
                Ok(())
            }
            _ => Err(slot),
        }
    }

    /// Removes slot `i`.
    pub fn take(&mut self, i: usize) -> Option<Slot> {
        self.slots.get_mut(i).and_then(Option::take)
    }

    /// Slot `i`.
    #[must_use]
    pub fn get(&self, i: usize) -> Option<&Slot> {
        self.slots.get(i).and_then(Option::as_ref)
    }

    /// Slot `i`, mutably.
    pub fn get_mut(&mut self, i: usize) -> Option<&mut Slot> {
        self.slots.get_mut(i).and_then(Option::as_mut)
    }

    /// Current insert epoch of slot `i`.
    #[must_use]
    pub fn epoch(&self, i: usize) -> Option<u32> {
        self.epochs.get(i).copied()
    }

    /// Occupied slots in index order.
    pub fn iter(&self) -> impl Iterator<Item = &Slot> {
        self.slots.iter().flatten()
    }
}

/// epoll tag for slot `i` at insert `epoch`.
#[must_use]
pub fn slot_tag(i: usize, epoch: u32) -> u64 {
    let idx = u64::from(u32::try_from(i).unwrap_or(u32::MAX));
    TAG_SLOT_BIT | (u64::from(epoch & EPOCH_MASK) << 32) | idx
}

/// Inverse of [`slot_tag`]: `(index, epoch)`.
#[must_use]
pub fn decode_slot_tag(tag: u64) -> Option<(usize, u32)> {
    if tag & TAG_SLOT_BIT == 0 {
        return None;
    }
    let idx = u32::try_from(tag & 0xFFFF_FFFF).ok()?;
    let epoch = u32::try_from((tag >> 32) & u64::from(EPOCH_MASK)).ok()?;
    Some((usize::try_from(idx).ok()?, epoch))
}

/// Why a connecting peer was refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PeerReject {
    /// Different uid than the anchor.
    Uid,
    /// Not the rt process this anchor spawned (or no rt is alive).
    Pid,
}

/// `SO_PEERCRED` policy: the peer must run as our uid **and** be exactly `rt_pid`.
///
/// The control socket is a privilege boundary: any connected peer could otherwise
/// steal every container's pidfd and stdio through replay.
///
/// # Errors
/// The reason the peer is refused.
pub fn authorize(
    peer_pid: i32,
    peer_uid: u32,
    my_uid: u32,
    rt_pid: Option<i32>,
) -> Result<(), PeerReject> {
    if peer_uid != my_uid {
        return Err(PeerReject::Uid);
    }
    if rt_pid != Some(peer_pid) {
        return Err(PeerReject::Pid);
    }
    Ok(())
}

/// Exponential rt respawn backoff: `base`, doubling per consecutive crash up to `max`,
/// reset to `base` once an rt generation stayed up for `stable_after`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Backoff {
    base: Duration,
    max: Duration,
    stable_after: Duration,
    next: Duration,
}

impl Backoff {
    /// New backoff (`max` is clamped to at least `base`).
    #[must_use]
    pub fn new(base: Duration, max: Duration, stable_after: Duration) -> Self {
        Self {
            base,
            max: max.max(base),
            stable_after,
            next: base,
        }
    }

    /// rt exited after running for `uptime`: returns the delay before the next spawn.
    pub fn on_exit(&mut self, uptime: Duration) -> Duration {
        if uptime >= self.stable_after {
            self.next = self.base;
        }
        let d = self.next;
        self.next = self.next.saturating_mul(2).min(self.max);
        d
    }

    /// A spawn attempt itself failed: same escalation as a crash with zero uptime.
    pub fn on_spawn_failure(&mut self) -> Duration {
        self.on_exit(Duration::ZERO)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn slot(id: &str, pid: i32) -> Slot {
        let p = || {
            rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC)
                .unwrap()
                .0
        };
        Slot {
            id: ContainerId::new(id).unwrap(),
            pid,
            fds: [p(), p(), p()],
            stdin: None,
            status: None,
            polled: false,
            log_error: false,
        }
    }

    #[test]
    fn table_allocates_lazily_and_enforces_capacity() {
        let mut t = FdTable::with_capacity(1024);
        assert_eq!(t.capacity(), 1024);
        assert_eq!(t.allocated_len(), 0);
        assert_eq!(t.slots.capacity(), 0);
        assert_eq!(t.epochs.capacity(), 0);
        assert!(t.is_empty());

        assert_eq!(t.insert(slot("a", 10)), Ok(0));
        assert_eq!(t.insert(slot("b", 11)), Ok(1));
        assert_eq!(t.insert(slot("c", 12)), Ok(2));
        assert_eq!(t.allocated_len(), 3);
        let e1 = t.epoch(1).unwrap();
        assert!(t.take(1).is_some());
        assert_eq!(t.insert(slot("d", 13)), Ok(1));
        assert_eq!(t.allocated_len(), 3, "reused freed index in place");
        assert_ne!(t.epoch(1), Some(e1), "epoch bumped on reuse");
    }

    #[test]
    fn table_is_bounded_and_reuses_slots() {
        let mut t = FdTable::with_capacity(2);
        assert!(t.is_empty());
        assert_eq!(t.insert(slot("a", 10)), Ok(0));
        assert_eq!(t.insert(slot("b", 11)), Ok(1));
        assert_eq!(t.insert(slot("c", 12)), Err(TableFull));
        assert_eq!(t.len(), 2);
        assert_eq!(t.find(&ContainerId::new("b").unwrap()), Some(1));
        assert_eq!(t.find_pid(10), Some(0));
        let e0 = t.epoch(0).unwrap();
        let a = t.take(0).unwrap();
        assert_eq!(t.insert(slot("c", 12)), Ok(0));
        assert_ne!(t.epoch(0), Some(e0), "reuse bumps the epoch");
        assert!(t.put(0, a).is_err(), "occupied index refuses put");
        let ids: Vec<_> = t.iter().map(|s| s.id.as_str().to_owned()).collect();
        assert_eq!(ids, ["c", "b"]);
        t.get_mut(1).unwrap().status = Some(42 << 8);
        assert_eq!(t.get(1).unwrap().status, Some(42 << 8));
    }

    /// A reaped (draining) slot never matches its old pid again: a recycled pid's exit
    /// belongs to the new process, not the old slot.
    #[test]
    fn find_pid_skips_reaped_slots() {
        let mut t = FdTable::with_capacity(4);
        t.insert(slot("old", 77)).unwrap();
        assert_eq!(t.find_pid(77), Some(0));
        t.get_mut(0).unwrap().status = Some(0);
        assert_eq!(t.find_pid(77), None, "reaped slot skipped");
        t.insert(slot("new", 77)).unwrap();
        assert_eq!(
            t.find_pid(77),
            Some(1),
            "the live process with the recycled pid"
        );
        let old = ContainerId::new("old").unwrap();
        assert_eq!(t.find_incarnation(&old, 77), Some(0));
        assert_eq!(t.find_incarnation(&old, 78), None);
    }

    #[test]
    fn slot_tags_carry_epoch() {
        for (i, e) in [(0, 1), (255, 7), (4096, EPOCH_MASK)] {
            let t = slot_tag(i, e);
            assert!(t & TAG_SLOT_BIT != 0);
            assert_eq!(decode_slot_tag(t), Some((i, e)));
        }
        assert_eq!(decode_slot_tag(1), None);
        assert_ne!(
            slot_tag(3, 1),
            slot_tag(3, 2),
            "stale event for reused slot"
        );
    }

    #[test]
    fn peer_authorization() {
        assert_eq!(authorize(100, 0, 0, Some(100)), Ok(()));
        assert_eq!(authorize(101, 0, 0, Some(100)), Err(PeerReject::Pid));
        assert_eq!(authorize(100, 1000, 0, Some(100)), Err(PeerReject::Uid));
        assert_eq!(authorize(100, 0, 0, None), Err(PeerReject::Pid));
    }

    #[test]
    fn backoff_doubles_caps_and_resets_when_stable() {
        let ms = Duration::from_millis;
        let mut b = Backoff::new(ms(100), ms(1000), Duration::from_secs(30));
        let seq: Vec<_> = (0..6).map(|_| b.on_exit(ms(5)).as_millis()).collect();
        assert_eq!(seq, [100, 200, 400, 800, 1000, 1000]);
        assert_eq!(
            b.on_exit(Duration::from_secs(31)),
            ms(100),
            "stable run resets"
        );
        assert_eq!(b.on_spawn_failure(), ms(200));
        let mut tiny = Backoff::new(ms(50), ms(10), Duration::ZERO);
        assert_eq!(tiny.on_exit(Duration::ZERO), ms(50), "max clamped to base");
    }
}
