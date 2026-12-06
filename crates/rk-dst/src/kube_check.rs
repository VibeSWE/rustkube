//! Joint Kubernetes history checker: ONE Wing–Gong–Lowe linearizability search
//! fed by both the HTTP CRUD history and the watch streams.
//!
//! 1. [`WatchValidator::analyze`] matches every live watch event 1-to-1 to its
//!    originating mutation and exports [`ObservedCommit`] evidence.
//! 2. [`reconcile_history`] rewrites the history the WGL search sees:
//!    * a watch receipt at `t_recv` proves the write committed no later than
//!      `t_recv`, so the write's return deadline tightens to `t_recv`;
//!    * an ambiguous (`Unknown`) write that a watch observed DID commit, at the
//!      observed revision, so it becomes a definite write returning at its
//!      first receipt (a late commit after the client gave up stays valid);
//!    * an ambiguous write never observed keeps both outcomes and an unbounded
//!      return horizon (it may commit after the client deadline, up to the
//!      end of the history).
//! 3. Historical reads before the modeled epoch are excluded and reported as
//!    inconclusive instead of a false `Illegal`.
//! 4. [`Verdict`] ranks outcomes: any proven violation (WGL `Illegal` or a
//!    watch violation) beats an inconclusive result, which beats a pass.
//!
//! The original client timestamps are preserved in the caller's history for
//! diagnostics; only the returned [`JointOutcome::checked_operations`] differ.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::kv_model::{KvInput, KvModel, KvOutput, LiveEntry};
use crate::porcupine::{CheckConfig, CheckResult, Operation, UnknownReason, check_operations};
use crate::watch_validator::{
    ObservedCommit, WatchAnalysis, WatchCheckSpec, WatchFence, WatchReport, WatchStreamRecord,
    WatchValidator, WatchValidatorConfig, WatchViolation,
};

/// Overall outcome of a joint check.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Verdict {
    /// Linearizable, all watch invariants hold, every stream covered the fence.
    Pass,
    /// A violation was PROVEN (WGL `Illegal` and/or a watch violation).
    Violation,
    /// Nothing proven wrong, but coverage or checker budget was insufficient.
    Inconclusive,
}

impl Verdict {
    /// CLI exit code: `0` pass, `1` proven violation, `2` inconclusive.
    #[must_use]
    pub const fn exit_code(self) -> i32 {
        match self {
            Self::Pass => 0,
            Self::Violation => 1,
            Self::Inconclusive => 2,
        }
    }

    /// Combines verdicts; a proven violation always takes precedence.
    #[must_use]
    pub const fn and(self, other: Self) -> Self {
        match (self, other) {
            (Self::Violation, _) | (_, Self::Violation) => Self::Violation,
            (Self::Inconclusive, _) | (_, Self::Inconclusive) => Self::Inconclusive,
            (Self::Pass, Self::Pass) => Self::Pass,
        }
    }
}

/// Inputs to [`check_joint`].
#[derive(Clone, Debug)]
pub struct JointCheckInput<'a> {
    /// Recorded CRUD/List history (real client timestamps).
    pub ops: &'a [Operation<KvInput, KvOutput>],
    /// Recorded watch streams.
    pub watches: &'a [WatchStreamRecord],
    /// First revision of the modeled epoch.
    pub epoch_rv: u64,
    /// Scoped state at `epoch_rv`.
    pub epoch_live: &'a BTreeMap<String, LiveEntry>,
    /// Scoped state at the watches' starting baseline.
    pub baseline_live: &'a BTreeMap<String, LiveEntry>,
    /// Drain fence every watch must cover.
    pub fence: Option<&'a WatchFence>,
    /// Final quorum List (legacy convergence when `fence` is `None`).
    pub final_rv: u64,
    /// Final quorum List items.
    pub final_live: &'a BTreeMap<String, LiveEntry>,
    /// Porcupine budgets.
    pub check_config: &'a CheckConfig,
    /// Watch validator configuration.
    pub watch_config: &'a WatchValidatorConfig,
}

/// Output of [`check_joint`].
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct JointOutcome {
    /// Overall verdict.
    pub verdict: Verdict,
    /// WGL result over [`Self::checked_operations`].
    pub porcupine: CheckResult<KvInput, KvOutput>,
    /// Watch validator result.
    pub watch_validation: Result<WatchReport, Vec<WatchViolation>>,
    /// Watch ids that never covered the fence (EOF / error / timeout).
    pub incomplete_watches: Vec<usize>,
    /// Ambiguous writes proven committed by a watch event.
    pub watch_confirmed_unknown_writes: usize,
    /// Operation ids excluded as unverifiable pre-epoch historical reads.
    pub unverifiable_op_ids: Vec<usize>,
    /// The history the WGL search actually checked (reconciled timestamps/outputs).
    pub checked_operations: Vec<Operation<KvInput, KvOutput>>,
}

/// Rewrites `ops` with watch commit evidence (see the module docs).
///
/// Returns the reconciled history and the number of `Unknown` writes that the
/// evidence proved committed.
#[must_use]
pub fn reconcile_history(
    ops: &[Operation<KvInput, KvOutput>],
    commits: &[ObservedCommit],
) -> (Vec<Operation<KvInput, KvOutput>>, usize) {
    let by_op: BTreeMap<usize, &ObservedCommit> = commits.iter().map(|c| (c.op_index, c)).collect();
    let mut confirmed = 0usize;
    let out = ops
        .iter()
        .enumerate()
        .map(|(i, op)| {
            let mut op = op.clone();
            let ambiguous = matches!(op.output, KvOutput::Unknown { .. });
            match by_op.get(&i) {
                Some(c) => {
                    if ambiguous {
                        confirmed += 1;
                        op.output = match &op.input {
                            KvInput::Create { .. } => KvOutput::Created { rv: c.rv },
                            KvInput::Update { .. } => KvOutput::Updated { rv: c.rv },
                            _ => KvOutput::Deleted {
                                prev_rv: c.pred.as_ref().map(|p| p.rv),
                                prev_value: c.pred.as_ref().map(|p| p.value.clone()),
                            },
                        };
                        // The client deadline says nothing about when the write
                        // committed: its first watch receipt bounds it.
                        op.return_ = if c.first_recv_ns > 0 {
                            c.first_recv_ns.max(op.call)
                        } else {
                            u64::MAX
                        };
                    } else if c.first_recv_ns > 0 {
                        op.return_ = op.return_.min(c.first_recv_ns).max(op.call);
                    }
                }
                None => {
                    if ambiguous && op.input.is_write() {
                        op.return_ = u64::MAX;
                    }
                }
            }
            op
        })
        .collect();
    (out, confirmed)
}

/// Runs the watch analysis and the joint WGL check (see the module docs).
#[must_use]
pub fn check_joint(input: &JointCheckInput<'_>) -> JointOutcome {
    let validator = WatchValidator::new(input.watch_config.clone());
    let WatchAnalysis {
        result: watch_validation,
        commits,
        incomplete_streams,
    } = validator.analyze(
        input.watches,
        input.ops,
        &WatchCheckSpec {
            initial_live: input.baseline_live,
            fence: input.fence,
            final_rv: input.final_rv,
            final_live: input.final_live,
        },
    );

    let (reconciled, watch_confirmed_unknown_writes) = reconcile_history(input.ops, &commits);
    let model = KvModel::with_initial(input.epoch_rv, input.epoch_live.clone())
        .with_history_hints(&reconciled, input.watches);
    let pre_epoch = model.pre_epoch_ops(&reconciled);
    let unverifiable_op_ids: Vec<usize> = pre_epoch
        .iter()
        .filter_map(|&i| reconciled.get(i).map(|op| op.id))
        .collect();
    let checked_operations: Vec<Operation<KvInput, KvOutput>> = reconciled
        .into_iter()
        .enumerate()
        .filter(|(i, _)| !pre_epoch.contains(i))
        .map(|(_, op)| op)
        .collect();

    let mut porcupine = check_operations(&model, &checked_operations, input.check_config);
    if !unverifiable_op_ids.is_empty() {
        if let CheckResult::Linearizable {
            steps, cache_hits, ..
        } = porcupine
        {
            porcupine = CheckResult::Unknown {
                reason: UnknownReason::UnverifiablePreEpochRead,
                steps,
                cache_hits,
            };
        }
    }

    let wgl_verdict = match &porcupine {
        CheckResult::Linearizable { .. } => Verdict::Pass,
        CheckResult::Illegal(_) => Verdict::Violation,
        CheckResult::Unknown { .. } => Verdict::Inconclusive,
    };
    let watch_verdict = if watch_validation.is_err() {
        Verdict::Violation
    } else if incomplete_streams.is_empty() {
        Verdict::Pass
    } else {
        Verdict::Inconclusive
    };

    JointOutcome {
        verdict: wgl_verdict.and(watch_verdict),
        porcupine,
        watch_validation,
        incomplete_watches: incomplete_streams,
        watch_confirmed_unknown_writes,
        unverifiable_op_ids,
        checked_operations,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kv_model::{GetRvMode, ListRvMode};
    use crate::watch_validator::{RecordedWatchEvent, WatchEventKind};

    fn op(
        id: usize,
        input: KvInput,
        call: u64,
        output: KvOutput,
        ret: u64,
    ) -> Operation<KvInput, KvOutput> {
        Operation {
            id,
            client_id: id,
            input,
            call,
            output,
            return_: ret,
        }
    }

    fn get_quorum(key: &str) -> KvInput {
        KvInput::Get {
            key: key.to_owned(),
            mode: GetRvMode::Quorum,
        }
    }

    fn watch(events: Vec<RecordedWatchEvent>) -> WatchStreamRecord {
        WatchStreamRecord {
            watch_id: 0,
            label: "w0".to_owned(),
            start_rv: 1,
            send_initial_events: false,
            allow_bookmarks: true,
            wire_format: "json".to_owned(),
            initial_state: Some(BTreeMap::new()),
            events,
            completed_cleanly: true,
        }
    }

    fn added(key: &str, value: &str, rv: u64, recv_ns: u64) -> RecordedWatchEvent {
        RecordedWatchEvent {
            kind: WatchEventKind::Added,
            key: Some(key.to_owned()),
            value: Some(value.to_owned()),
            rv,
            initial_events_end: false,
            recv_ns,
        }
    }

    fn run(
        ops: &[Operation<KvInput, KvOutput>],
        watches: &[WatchStreamRecord],
        final_live: &BTreeMap<String, LiveEntry>,
        final_rv: u64,
    ) -> JointOutcome {
        let empty = BTreeMap::new();
        check_joint(&JointCheckInput {
            ops,
            watches,
            epoch_rv: 1,
            epoch_live: &empty,
            baseline_live: &empty,
            fence: None,
            final_rv,
            final_live,
            check_config: &CheckConfig::default(),
            watch_config: &WatchValidatorConfig::default(),
        })
    }

    fn one(key: &str, value: &str, rv: u64) -> BTreeMap<String, LiveEntry> {
        let mut m = BTreeMap::new();
        m.insert(
            key.to_owned(),
            LiveEntry {
                value: value.to_owned(),
                rv,
            },
        );
        m
    }

    /// Astra R1 P1-3: `Create` runs `t=1..10`, its `ADDED` is received on a watch
    /// at `t=3`, then a quorum `Get` at `t=4..5` returns `NotFound`. WGL alone
    /// ordered the `Get` before the `Create`; with the watch receipt bounding
    /// the commit, the joint check must reject it as `Illegal`.
    #[test]
    fn astra_p1_3_watch_receipt_bounds_commit_in_wgl() {
        let ops = vec![
            op(
                0,
                KvInput::Create {
                    key: "k".to_owned(),
                    value: "v".to_owned(),
                },
                1,
                KvOutput::Created { rv: 2 },
                10,
            ),
            op(1, get_quorum("k"), 4, KvOutput::NotFound, 5),
        ];
        let w = watch(vec![added("k", "v", 2, 3)]);
        let final_live = one("k", "v", 2);

        // Without the watch the history is (correctly) linearizable on its own.
        let alone = run(&ops, &[], &final_live, 2);
        assert!(alone.porcupine.is_linearizable(), "{:?}", alone.porcupine);

        let joint = run(&ops, std::slice::from_ref(&w), &final_live, 2);
        assert!(
            joint.watch_validation.is_ok(),
            "{:?}",
            joint.watch_validation
        );
        assert!(joint.porcupine.is_illegal(), "{:?}", joint.porcupine);
        assert_eq!(joint.verdict, Verdict::Violation);
        assert_eq!(joint.checked_operations[0].return_, 3);
        // Diagnostics keep the real client return timestamp.
        assert_eq!(ops[0].return_, 10);

        // Same shape with an ambiguous (timed-out) Create: the watch proves it
        // committed by t=3, so the NotFound at t=4..5 is still Illegal.
        let mut amb = ops.clone();
        amb[0].output = KvOutput::Unknown {
            detail: "timeout".to_owned(),
        };
        let joint = run(&amb, &[w], &final_live, 2);
        assert_eq!(joint.watch_confirmed_unknown_writes, 1);
        assert!(joint.porcupine.is_illegal(), "{:?}", joint.porcupine);
    }

    /// Astra R1 P1-7: a timed-out `Create` commits AFTER the client deadline; a
    /// quorum `Get` after the timeout sees `NotFound`, a later `Get` sees the
    /// object. This is a valid late commit and must pass.
    #[test]
    fn astra_p1_7_late_committing_timed_out_write_passes() {
        let ops = vec![
            op(
                0,
                KvInput::Create {
                    key: "k".to_owned(),
                    value: "v".to_owned(),
                },
                1,
                KvOutput::Unknown {
                    detail: "client timeout".to_owned(),
                },
                10,
            ),
            op(1, get_quorum("k"), 11, KvOutput::NotFound, 12),
            op(
                2,
                get_quorum("k"),
                20,
                KvOutput::Found {
                    value: "v".to_owned(),
                    rv: 5,
                },
                21,
            ),
            op(
                3,
                KvInput::List {
                    mode: ListRvMode::Quorum,
                },
                30,
                KvOutput::ListOk {
                    list_rv: 5,
                    items: one("k", "v", 5),
                },
                31,
            ),
        ];
        let final_live = one("k", "v", 5);
        let res = run(&ops, &[], &final_live, 5);
        assert!(res.porcupine.is_linearizable(), "{:?}", res.porcupine);
        assert_eq!(res.verdict, Verdict::Pass);
        assert_eq!(res.checked_operations[0].return_, u64::MAX);

        // With a watch that saw the late ADDED at t=15 it is also valid.
        let w = watch(vec![added("k", "v", 5, 15)]);
        let res = run(&ops, &[w], &final_live, 5);
        assert!(res.porcupine.is_linearizable(), "{:?}", res.porcupine);
        assert!(res.watch_validation.is_ok(), "{:?}", res.watch_validation);
        assert_eq!(res.checked_operations[0].return_, 15);
        assert_eq!(res.verdict, Verdict::Pass);
    }

    #[test]
    fn violation_takes_precedence_over_inconclusive() {
        assert_eq!(
            Verdict::Inconclusive.and(Verdict::Violation),
            Verdict::Violation
        );
        assert_eq!(
            Verdict::Pass.and(Verdict::Inconclusive),
            Verdict::Inconclusive
        );
        assert_eq!(Verdict::Violation.exit_code(), 1);
        assert_eq!(Verdict::Inconclusive.exit_code(), 2);
    }
}
