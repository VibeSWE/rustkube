//! Fault catalogue and seeded fault plans.
//!
//! A [`FaultPlan`] is consulted at every *fault point* (store read, store write,
//! WAL fsync, crash, network send). One-shot faults fire on the first matching
//! operation after `after_ops`; rate faults fire with a seeded probability. A
//! queued fault is never counted as fired — components count a fault in the
//! [`crate::Trace`] only when they actually apply it.

use bytes::Bytes;

use crate::rng::DstRng;

/// Injectable faults.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Fault {
    /// A read (`get`/`list`/`read_index`) fails transiently without side effects.
    TransientRead,
    /// A write fails before commit (definitely not applied).
    WriteNotCommitted,
    /// A write commits, then the caller receives an error (ambiguous outcome).
    CommittedThenError,
    /// An `fdatasync` stalls for `ticks` (DRAM-less consumer NVMe behaviour).
    FsyncStall {
        /// Stall length in logical ticks.
        ticks: u32,
    },
    /// The compaction floor jumps to the current revision just before an operation.
    CompactionJump,
    /// On power loss, the surviving un-fsynced tail is additionally corrupted.
    TornWrite,
    /// One-way partition `from -> to` for `ticks`.
    NetworkPartition {
        /// Sender side.
        from: usize,
        /// Receiver side.
        to: usize,
        /// Duration in ticks.
        ticks: u32,
    },
    /// A message is silently dropped.
    PacketDrop,
    /// A message is delayed so that later messages overtake it.
    PacketReorder,
}

/// Where a fault can be injected.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum FaultPoint {
    /// Store read.
    Read,
    /// Store write.
    Write,
    /// Disk flush.
    Fsync,
    /// Power loss.
    Crash,
    /// Network send.
    Send,
}

impl Fault {
    /// Coverage counter name.
    pub fn name(&self) -> &'static str {
        match self {
            Fault::TransientRead => "transient_read",
            Fault::WriteNotCommitted => "write_not_committed",
            Fault::CommittedThenError => "committed_then_error",
            Fault::FsyncStall { .. } => "fsync_stall",
            Fault::CompactionJump => "compaction_jump",
            Fault::TornWrite => "torn_write",
            Fault::NetworkPartition { .. } => "network_partition",
            Fault::PacketDrop => "packet_drop",
            Fault::PacketReorder => "packet_reorder",
        }
    }

    /// Whether this fault applies at `point`.
    pub fn applies_at(&self, point: FaultPoint) -> bool {
        match self {
            Fault::TransientRead => point == FaultPoint::Read,
            Fault::WriteNotCommitted | Fault::CommittedThenError => point == FaultPoint::Write,
            Fault::CompactionJump => matches!(point, FaultPoint::Read | FaultPoint::Write),
            Fault::FsyncStall { .. } => point == FaultPoint::Fsync,
            Fault::TornWrite => point == FaultPoint::Crash,
            Fault::NetworkPartition { .. } | Fault::PacketDrop | Fault::PacketReorder => {
                point == FaultPoint::Send
            }
        }
    }
}

#[derive(Clone, Debug)]
enum Trigger {
    Once { after_ops: u64, done: bool },
    Rate { numerator: u64, denominator: u64 },
}

#[derive(Clone, Debug)]
struct Planned {
    fault: Fault,
    trigger: Trigger,
    key_prefix: Option<Bytes>,
}

/// An ordered set of planned faults.
#[derive(Clone, Debug, Default)]
pub struct FaultPlan {
    entries: Vec<Planned>,
    ops: u64,
}

impl FaultPlan {
    /// No faults.
    pub fn none() -> Self {
        Self::default()
    }

    /// Fire `fault` once, at the first applicable operation numbered `>= after_ops`.
    pub fn once(mut self, fault: Fault, after_ops: u64) -> Self {
        self.entries.push(Planned {
            fault,
            trigger: Trigger::Once {
                after_ops,
                done: false,
            },
            key_prefix: None,
        });
        self
    }

    /// Like [`once`](Self::once) but only for keys starting with `prefix`.
    pub fn once_on(mut self, fault: Fault, after_ops: u64, prefix: impl Into<Bytes>) -> Self {
        self.entries.push(Planned {
            fault,
            trigger: Trigger::Once {
                after_ops,
                done: false,
            },
            key_prefix: Some(prefix.into()),
        });
        self
    }

    /// Fire `fault` on each applicable operation with probability `numerator/denominator`.
    pub fn rate(mut self, fault: Fault, numerator: u64, denominator: u64) -> Self {
        self.entries.push(Planned {
            fault,
            trigger: Trigger::Rate {
                numerator,
                denominator,
            },
            key_prefix: None,
        });
        self
    }

    /// `true` when nothing is planned.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Consult the plan at `point` for an operation on `key`. Returns the fault to apply.
    pub fn take(
        &mut self,
        point: FaultPoint,
        key: Option<&[u8]>,
        rng: &mut DstRng,
    ) -> Option<Fault> {
        self.ops += 1;
        let ops = self.ops;
        for p in &mut self.entries {
            if !p.fault.applies_at(point) {
                continue;
            }
            if let Some(prefix) = &p.key_prefix {
                if !key.is_some_and(|k| k.starts_with(prefix)) {
                    continue;
                }
            }
            let fire = match &mut p.trigger {
                Trigger::Once { after_ops, done } => {
                    if !*done && ops >= *after_ops {
                        *done = true;
                        true
                    } else {
                        false
                    }
                }
                Trigger::Rate {
                    numerator,
                    denominator,
                } => rng.chance(*numerator, *denominator),
            };
            if fire {
                return Some(p.fault.clone());
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn once_fires_exactly_once_on_matching_point() {
        let mut rng = DstRng::new(0);
        let mut plan = FaultPlan::none()
            .once(Fault::CommittedThenError, 3)
            .once_on(Fault::TransientRead, 0, "/a/");
        assert_eq!(plan.take(FaultPoint::Read, Some(b"/b/x"), &mut rng), None);
        assert_eq!(
            plan.take(FaultPoint::Read, Some(b"/a/x"), &mut rng),
            Some(Fault::TransientRead)
        );
        assert_eq!(
            plan.take(FaultPoint::Write, Some(b"/a/x"), &mut rng),
            Some(Fault::CommittedThenError)
        );
        assert_eq!(plan.take(FaultPoint::Write, Some(b"/a/x"), &mut rng), None);
        assert_eq!(plan.take(FaultPoint::Read, Some(b"/a/x"), &mut rng), None);
    }
}
