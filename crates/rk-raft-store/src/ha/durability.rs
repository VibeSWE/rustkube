//! # HA durability ledger, the watermark-batching safety argument and its crash tests
//!
//! This module holds no runtime code. It records exactly what the HA path makes durable,
//! in which order, and what each acknowledgement waits for. It argues the replacement of
//! the per-batch hard-state sidecar republish (crate-perf HANDOFF §2 item 2) by design C
//! (§4), which `persist.rs` (`WalWriter`) and `checkpoint.rs` (mark slots) implement. The
//! `tests` below are the crash proof: in-process fault injection at every durable step
//! (§5), plus three `#[ignore = "gboat crash harness"]` tests for the real kill -9 /
//! power-loss / cluster runs that only a disposable VM can do (`crash_rig`, driven by
//! `tools/raft-crash-rig/run.sh`).
//!
//! ## 1. What is durable
//!
//! Two durable stores are involved:
//!
//! * **The HA WAL** (`rk-wal`, `persist::WalWriter`). One `PersistJob` is one group
//!   commit of `["HM" reset marker]? ["RE"/"RC" entry]* "HS"(term, vote, commit)`, written
//!   by `WalEngine::commit` as one or more CRC32C frames. Each frame is one durable write
//!   in the probe-selected mode: `O_DIRECT` with `RWF_DSYNC` (FUA), `O_DSYNC`, or
//!   `fdatasync`. Rotating to a recycled slot first writes a durable 4 KiB segment header.
//!   HA replicas open the WAL with `ChainBreakPolicy::TruncateToPrefix` (the `HaConfig`
//!   default). A chain break or a corrupt header therefore **keeps the valid prefix and
//!   scrubs the rest**, so durable, already acknowledged records can disappear at open.
//! * **The snapshot store** (`CheckpointStore`), which holds two hard-state artifacts:
//!   * the sidecar at `HARD_STATE_INDEX` (`checkpoint-18446744073709551615.chk`), a
//!     46-byte CRC32C record `(term, vote, mark_term, mark_index, lineage_id)` under the
//!     magic `"HL"` or `"HK"`. It is published by `DirCheckpointStore::publish` in 4
//!     durable steps: `openat(O_CREAT|O_EXCL)` plus `write` of a `.tmp`, `sync_all`,
//!     `renameat` over the old file, `fsync(dir)`;
//!   * the mark file `hard-state.marks` (`checkpoint::MARK_FILE_NAME`, design C): 8 KiB,
//!     two 4 KiB slots, created once zero-filled with the same tmp + `fsync` + `rename` +
//!     `fsync(dir)` steps, then only ever rewritten **in place** (`pwrite` +
//!     `fdatasync`), one slot per write. It is not a listed checkpoint.
//!
//! **The watermark is not the commit index.** It is a `LogMark` `(term, index)`: the
//! highest log end this replica made durable, and therefore may have acknowledged. The
//! commit index exists durably only as the `"HS"` record's `commit` *hint* in the WAL
//! (`min(commit, written)`). Neither hard-state artifact holds it.
//!
//! ### Per-batch durable ops, in order (writer thread `ha::store::wal_loop` / `drain_jobs`)
//!
//! The writer drains every queued `WalCmd` into one batch. For each job in the batch:
//!
//! 1. If `(term, vote, lineage)` changed (`WalWriter::needs_hard_state`),
//!    `persist_hard_state` publishes the sidecar with the new `(term, vote, lineage)` and
//!    the watermark of jobs **already written** (`written_mark`), under the snapshot-store
//!    mutex. That is 4 durable steps, and happens only around elections and lineage
//!    adoption. On a store with mark slots, the very first such publish is preceded by one
//!    mark write (generation 1), so the mark file exists before an `"HK"` requires it.
//! 2. `WalWriter::write`, which is one `WalEngine::commit`: one or more frame writes,
//!    plus a header write on rotation. `written_mark` is raised to `job.watermark`.
//!
//! Once per batch, if any job raised the watermark:
//!
//! 3. `WalWriter::sync_watermark` makes `written_mark` durable, still under the
//!    snapshot-store mutex. With mark slots (design C) that is **one** in-place mark-slot
//!    write. On the first one of an `"HL"` store it is followed once by the `"HK"`
//!    publish. Without mark slots (a store or wrapper that does not implement them) it is
//!    the 4-step sidecar republish every batch paid before design C.
//! 4. Every `PersistDone` is reported (`Cmd::Persisted`). Only then does
//!    `RaftNode::on_persisted` move `done_seq` / `persisted` and release deferred replies.
//!
//! ### What each ack, vote and commit waits for
//!
//! * **Granted vote / candidate `Vote` request** (`handle_vote`, `campaign` →
//!   `send_after_persist`): waits for the sidecar holding the new `(term, vote)`, then the
//!   WAL job carrying `"HS"(term, vote)`. A vote-only job raises no watermark, so step 3
//!   writes nothing for it.
//! * **Follower `AppendResp` / `SnapshotResp`** (`send_after_persist`,
//!   `ack_durable_prefix`): waits for the WAL job holding the entries (or reset marker),
//!   then the mark write covering them (step 3).
//! * **Leader commit advance** (`maybe_commit`): the leader's own match index is
//!   `persisted`, which only moves in `on_persisted`, after step 3. Followers' match
//!   indexes come from acks gated as above. So an index counts toward the quorum only
//!   where it is both WAL-durable and watermark-durable.
//! * **Apply** (`Replica::apply_committed`): only up to `commit`. A follower may apply a
//!   committed entry before its *own* WAL holds it. That is standard Raft: the entry is
//!   already durable on a quorum. The state machine (`MvccCacher`) is volatile. It is
//!   durable only through snapshots, which are published only at an applied index.
//!
//! ### What recovery reads and how it resolves disagreement (`Replica::open`)
//!
//! 1. `load_hard_state` reads the sidecar (missing: all zero) and both mark slots, and
//!    takes `watermark = max(sidecar mark, newest valid slot)`. Any decode or read error,
//!    and every fail-closed rule of §4, is fatal: the replica refuses to start.
//! 2. `scan_snapshots` picks the newest valid snapshot, then `CheckpointStore::sync`
//!    re-fsyncs the directory. A rename that was visible but not yet durable (kill -9
//!    between `renameat` and `fsync(dir)`) becomes durable before anything acts on it.
//! 3. `WalWriter::open` replays the WAL above the snapshot. The last `"HS"` wins. Then
//!    `merge_sidecar` resolves `(term, vote)`:
//!    * the higher term wins;
//!    * in the same term, a nonzero vote fills a zero one;
//!    * two different nonzero votes in one term are a fatal `Replay` error;
//!    * the lineage comes from the sidecar.
//! 4. `WalWriter::adopt_recovered_tip` sets the watermark to
//!    `max(recovered watermark, recovered log end)` and makes it durable (one mark write)
//!    before `open` returns.
//! 5. `RaftNode::new` sets `term = max(hs.term, log.last_term())` (without a vote when
//!    the log's term is the higher one: `hs.vote` belongs to the lower) and
//!    `commit = hs.commit.clamp(snapshot, log end)`. `Replica::assemble` re-applies
//!    `snapshot+1 ..= commit` from the WAL. Every later commit advance comes from the
//!    leader, and heartbeats are bounded by `verified`.
//!
//! ## 2. Why "fold the watermark into the WAL" (design A) is unsafe
//!
//! The watermark exists for exactly one fault: **the WAL losing durable, acknowledged
//! records at open** (`TruncateToPrefix` after a torn or corrupted frame or header behind
//! the acknowledged tail; regression `regress_r2::p1_2_*`). A watermark record inside the
//! WAL sits *after* the records it protects, so the same truncation drops it. Recovery
//! would then grant a vote to a candidate missing an entry this replica helped commit:
//! a lost acknowledged write. Under honest `fsync` (crash-only faults) the WAL never loses
//! an acknowledged record, and the WAL tip already gives the watermark
//! (`adopt_recovered_tip`). So A buys nothing over deleting the publish outright.
//!
//! ## 3. Why plain lazy / batched publishing (design B) is unsafe
//!
//! A stale *commit hint* is harmless and already tolerated: `"HS".commit` is a lower
//! bound, and Raft re-derives commit from the leader. A stale *watermark* is not
//! harmless. Suppose the durable watermark lags the acknowledgements already sent, and
//! a truncating open then drops the lagging suffix. The replica forgets an ack it gave:
//! it then votes for a candidate behind it. Concretely, take voters `{1, 2, 3}`. Entry `e`
//! is committed by `{1, 2}`. Then 1 crashes, and 2 loses `e` to truncation with a stale
//! watermark. 2 votes for 3, which lacks `e`, and `e` is gone. Any lag window reopens
//! `p1_2`.
//!
//! **Consequence for the crash proof:** kill -9 plus torn *in-flight* writes alone
//! cannot tell B (or deleting the watermark) apart from a correct design. Every
//! acknowledged frame was durable before the ack, so it survives. The proof must also
//! inject **post-ack loss of durable WAL frames** followed by a `TruncateToPrefix` open,
//! as `acked_wal_frames_lost_then_truncating_reopen_loses_no_vote_and_no_acked_write`
//! does after every batch.
//!
//! ## 4. Design C (implemented): two-slot in-place mark file, sidecar only on change
//!
//! * **`(term, vote, lineage)` stay exactly as before.** The sidecar is published with
//!   tmp + `fsync` + `rename` + `fsync(dir)` **before** the WAL job carrying a changed
//!   value. Its mark field is still filled: a lower bound, the `max` of what it held and
//!   `written_mark`.
//! * **The per-batch watermark moves to the mark file.** Slot `g % 2` holds generation
//!   `g` as the 40-byte record `"WM" | version u16 (1) | g | mark_term | mark_index |
//!   lineage_id | crc32c`, zero-padded to 4 KiB. One watermark advance is **one**
//!   in-place `pwrite` + `fdatasync`: no `rename`, no directory `fsync`, no size change,
//!   so no filesystem-journal commit on a preallocated file.
//! * **Write order per batch (unchanged contract):** optional sidecar (only on change),
//!   then the WAL commit, then the mark write of generation `g + 1` into slot
//!   `(g + 1) % 2`, then the report. A mark write is issued only after the WAL commit
//!   returns, and a batch is reported only after its mark write returns.
//! * **Slot rule:** a writer never overwrites the slot holding the newest valid
//!   generation. At open, `g` = the newest valid generation, and the next write goes to
//!   the other slot: the older one, or the one torn by the crash.
//! * **Detecting a deleted or lost mark file: the `"HK"` sidecar magic.** `"HK"` carries
//!   the `"HL"` fields and means "the mark file exists and is required". It is published
//!   only after a mark slot is durable: `persist_hard_state` writes generation 1 before
//!   its first publish, and `publish_mark` writes the slot before the one-time `"HK"`
//!   upgrade of an `"HL"` store. From then on the store is in one of two states. Either
//!   the sidecar is `"HL"` and the mark file is optional (a missing file is "never
//!   written"), or it is `"HK"` and the mark file must decode. No migration is needed: an
//!   `"HL"` store upgrades itself on its first watermark advance. A binary that predates
//!   `"HK"` refuses it as `CheckpointCorrupt` instead of silently ignoring the marks.
//! * **Recovery (`load_hard_state` → `load_marks`).** Both slots are decoded:
//!   * the newest CRC-valid slot wins, and `watermark = max(sidecar mark, slot mark)`;
//!   * one valid slot plus one torn or zero slot is a normal crash;
//!   * without `"HK"`, two zero slots or one zero plus one torn slot means no mark
//!     (only the first write could have been in flight, and no ack depended on it);
//!   * it **fails closed** (refuses to start, never guesses) when:
//!     * the sidecar is `"HK"` but the mark file is missing, or the snapshot store cannot
//!       hold mark slots: `CheckpointCorrupt`;
//!     * the sidecar is `"HK"` but no slot is valid: `CheckpointCorrupt`;
//!     * both slots are CRC-invalid and non-zero: `CheckpointCorrupt`. One write in
//!       flight can never tear both;
//!     * the file has the wrong length: `CheckpointCorrupt`;
//!     * a slot holds the other slot's generation parity, or a nonzero lineage other than
//!       the sidecar's: `CheckpointCorrupt`;
//!     * a slot carries `"WM"` with a nonzero version other than 1:
//!       `UnsupportedFormat`. This is checked before the CRC: a torn write of this
//!       build's record only mixes it with zeros or an older record of the same version.
//!
//!   Then `adopt_recovered_tip` raises the watermark to the recovered log end with one
//!   mark write.
//! * **Stores without mark slots** (the trait default; for example the `ha_suite`
//!   `SimCkpts` and other wrappers that do not forward the three mark methods) keep the
//!   pre-C sidecar republish, byte-for-byte, and only ever write `"HL"`.
//!
//! ### Invariants
//!
//! * **I1 — one vote per term across restarts.** A vote leaves only after the sidecar
//!   holds it (rename-atomic, fsynced, unchanged) and after the WAL `"HS"` holds it.
//!   `merge_sidecar` takes the higher term and fills a zero vote. It never replaces a
//!   nonzero vote of the same term. A mark slot never carries or alters `(term, vote)`.
//! * **I2 — `currentTerm` never regresses.** Recovery uses
//!   `max(sidecar term, last "HS" term, last entry term)`. The sidecar is replaced only
//!   by `rename`, so its old contents stay intact until the new contents are durable.
//!   Mark slots never lower anything: every input is combined with `max`.
//! * **I3 — no ack beyond durability.** An `AppendResp`, `SnapshotResp` or leader
//!   self-match at `(t, i)` is released only after (a) the WAL frames holding `i` are
//!   durable and (b) a mark slot holding a mark `>= (t, i)` is durable. So every quorum
//!   counted for commit is a quorum of replicas that can each prove the entry after any
//!   crash, including a truncating open.
//! * **I4 — applied never exceeds durable, and is never a different history.** Apply
//!   waits for commit (I3 quorum). Re-apply after restart replays only `<= HS.commit`
//!   (clamped to the recovered log) on top of a snapshot published at an applied index.
//!   The in-memory state machine may restart at a *lower* index than before the crash.
//!   It is re-derived, never rolled onto another history: committed entries are never
//!   overwritten (`handle_append` refuses to rewrite at or below `commit`).
//! * **I5 — the watermark never decreases.** The generation is strictly increasing, the
//!   newest valid slot is never overwritten, and recovery takes the `max` of all sources.
//!
//! ### Crash points, in write order (kill -9 or power loss; "torn" = any prefix of the write)
//!
//! | # | crash point | recovery sees | why the invariants hold |
//! | :--- | :--- | :--- | :--- |
//! | H1 | during the sidecar tmp create / write (torn tmp) | old sidecar; `.tmp` swept at open | new `(term, vote)` never left the node |
//! | H2 | after tmp `fsync`, before `rename` | old sidecar + complete `.tmp` (swept, never read) | same as H1 |
//! | H3 | after `rename`, before `fsync(dir)` | power loss: old or new sidecar, never mixed; kill -9: new (made durable by the open's `sync`) | adopting the new term / vote is only conservative; nothing was sent |
//! | H4 | after the sidecar, before / during the WAL commit | new sidecar, WAL without the job | I1: the vote is remembered, never re-granted to another; I2: term from the sidecar |
//! | U1 | between the first mark write and the `"HK"` publish | `"HL"` (or none) + one valid slot | the slot is read anyway; nothing requires it yet |
//! | W1 | torn rotation header | WAL ends at the previous segment | the job was never reported |
//! | W2 | torn frame k of an n-frame job | prefix ending at frame k-1 | not reported; a recovered partial job raises the mark via `adopt_recovered_tip` before any RPC |
//! | W3 | after the WAL commit, before / during the mark write | full job in the WAL; slot `(g+1)%2` torn or old, slot `g%2` valid | slot `g` covers every released ack (I3); the tip covers the rest |
//! | M1 | after the mark write, before the report | mark ahead of every released ack | conservative: at worst a replica refuses a vote until re-replicated (liveness only) |
//! | R1 | after the report | everything acknowledged is in the WAL and a mark slot | I3 |
//! | X1 | any of the above, then a later truncating open drops acked frames | mark slot (or sidecar) mark `>=` every released ack | votes behind it are refused (`handle_vote`); no campaign while `behind_watermark` |
//! | O1 | during the open's own tip-adoption mark write | old valid slot + recovered tip | the next open recomputes the same `max` |
//!
//! ### Durable ops per watermark-advancing batch (steady state, no term change)
//!
//! Measured by `persist::tests::durable_ops_per_batch_probe` (budget
//! `DURABLE_OPS_PER_BATCH_BUDGET` counts storage operations, independent of device timing):
//!
//! | | WAL | watermark | durable ops | flush barriers | fs-journal commits |
//! | :--- | :--- | :--- | :--- | :--- | :--- |
//! | before | 1 frame | sidecar: create + write, `sync_all`, `rename`, `fsync(dir)` | 5 | 3 | 2 |
//! | after | 1 frame | 1 in-place mark-slot `pwrite` + `fdatasync` | 2 | 2 | 0 |
//!
//! Batches that change `(term, vote, lineage)` add the unchanged 4-step sidecar publish
//! before the WAL write.
//!
//! **Still open:** the mark write is still issued under the snapshot-store mutex
//! (`drain_jobs` locks `ckpts` for `sync_watermark`), and the snapshot thread holds that
//! mutex for a whole snapshot publish. So an ack can still queue behind a large snapshot
//! write, just for one `pwrite` + `fdatasync` instead of four steps. Moving the mark file
//! handle out of the mutex is the next step. Pipelining batch `k`'s mark write with batch
//! `k + 1`'s WAL commit is also possible, because the two are independent. The report of
//! `k` must still wait for its own mark write.
//!
//! ### Rejected refinements
//!
//! * Skipping mark writes for learners is unsafe. A learner's acknowledged `matched`
//!   survives its promotion to voter and counts toward commit at once.
//! * Writing the mark concurrently with (not after) the WAL commit can make the mark
//!   overtake the log. That is not a safety violation. It is a liveness hazard: a
//!   replica stuck behind its own watermark can neither campaign nor vote for an equal
//!   log. So it is rejected.
//!
//! ### Known limits
//!
//! * Corruption of only the newest slot is indistinguishable from a torn in-flight write.
//!   Recovery then falls back to the previous generation, and the recovered tip and the
//!   sidecar mark still apply. Losing an ack this way needs two independent media faults:
//!   that slot, plus a truncated WAL tail.
//! * A backup or tool that copies only the listed checkpoint files drops
//!   `hard-state.marks`. An `"HK"` replica restored from it fails closed instead of
//!   starting without its watermark. Cold backup / restore therefore goes through
//!   `ha::backup::copy_snapshot_store`, whose file list is
//!   `checkpoint::durable_file_names` (mark file first, sidecar last); the HA store
//!   gate `tools/server-ha` checks the same rule.
//!
//! ## 5. Test map
//!
//! | crash point / rule | in-process test (below) |
//! | :--- | :--- |
//! | H1, H2 (real files), deleted / resized mark file (real files) | `dir_store_sidecar_tmp_crash_keeps_the_vote_and_a_lost_mark_file_fails_closed` |
//! | H3 (kill -9 shape), H4, U1, W1, W2, W3, M1, R1, O1: atomic and torn, fresh and upgraded `"HL"` stores | `kill_before_or_during_every_durable_step_loses_no_vote_and_no_acked_write` |
//! | W3 at every tear offset | `torn_mark_slot_write_keeps_the_previous_generation` |
//! | slot rule over writes, tears and reopens | `mark_slot_selection_never_overwrites_the_newest_valid_generation` |
//! | both slots corrupt; one corrupt slot | `both_mark_slots_corrupt_fails_closed_and_touches_nothing` |
//! | unknown version | `unknown_mark_slot_version_refuses_to_start` |
//! | deleted / resized / zeroed mark file, store without slots | `lost_mark_file_under_hk_fails_closed` |
//! | first write torn, foreign lineage, wrong parity | `first_write_torn_is_no_mark_but_foreign_or_misplaced_slots_fail_closed` |
//! | `max(sidecar, slot, tip)` | `recovered_mark_is_the_max_of_sidecar_mark_slot_and_tip` |
//! | write order (I1, I3) | `sidecar_precedes_the_wal_commit_and_the_mark_write_follows_it` |
//! | X1 after every batch | `acked_wal_frames_lost_then_truncating_reopen_loses_no_vote_and_no_acked_write` |
//! | real kill -9 at every durable op / syscall, then WAL rot, mark file deleted / slot flipped / unknown version on the crashed dirs | `kill9_at_every_durable_syscall_of_a_real_replica_loses_no_vote_and_no_acked_write` (VM, `crash_rig`) |
//! | power loss at every flush prefix, torn 512 B writes (dm-log-writes) | `power_loss_at_every_flush_prefix_loses_no_vote_and_no_acked_write` (VM, `crash_rig`) |
//! | 3 real voters, kill -9 + post-ack WAL loss, linearizable reads, one leader per term | `three_voter_kill9_soak_with_post_ack_wal_loss_never_loses_a_committed_write` (VM, `crash_rig`) |

// Test-only: the file is `#![cfg(test)]` (so `cargo xtask perf-lint` skips it too).
mod crash_rig;

#[cfg(test)]
mod tests {
    //! Crash and fault-injection proof of design C (module docs §4, §5). Every test runs
    //! the real `WalWriter` over `rk-wal`'s `MemStore` and a `MemCheckpointStore` (or a
    //! real `DirCheckpointStore`), restarts through the same recovery `Replica::open`
    //! runs, and asserts **no lost vote** (the recovered `(term, vote)` covers every vote
    //! sent, and a `RaftNode` built from it refuses a competing candidate), **no term
    //! regression** and **no lost acknowledged write** (the recovered log, and the
    //! recovered watermark, cover every reported job).
    #![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

    use std::cell::{Cell, RefCell};
    use std::fs;
    use std::io;
    use std::rc::Rc;

    use rk_wal::{BlockStore, ChainBreakPolicy, Geometry, MemStore};

    use crate::checkpoint::{
        CheckpointStore, DirCheckpointOptions, DirCheckpointStore, MARK_FILE_NAME, MARK_SLOT_LEN,
        MemCheckpointStore, checkpoint_file_name,
    };
    use crate::codec::EntryKind;
    use crate::error::{ErrorKind, Result};
    use crate::ha::conf::{Membership, NodeId};
    use crate::ha::log::HaEntry;
    use crate::ha::msg::{Message, MsgBody};
    use crate::ha::node::{HardState, LogMark, NodeConfig, NodeState, PersistJob, RaftNode};
    use crate::ha::persist::{
        HARD_STATE_INDEX, MARK_SLOT_VERSION, Recovered, ReplayBase, Sidecar, WalWriter,
        load_hard_state,
    };

    const CLUSTER: u64 = 7;
    const LINEAGE: u64 = 0x11;

    fn geo() -> Geometry {
        Geometry {
            segment_len: 64 * 1024,
            slots: 4,
        }
    }

    /// The workload: `(term, vote, first entry, last entry, entry term)` per job. Job 0
    /// assigns the lineage; job 3 is a vote-only job (empty range).
    fn scenario() -> Vec<PersistJob> {
        let plan: [(u64, u64, u64, u64, u64); 6] = [
            (1, 1, 1, 2, 1),
            (1, 1, 3, 4, 1),
            (1, 1, 5, 5, 1),
            (2, 2, 1, 0, 2),
            (2, 2, 6, 7, 2),
            (3, 3, 8, 8, 3),
        ];
        let mut mark = LogMark::default();
        let mut out = Vec::new();
        for (seq, (term, vote, lo, hi, et)) in (1u64..).zip(plan) {
            let entries: Vec<HaEntry> = (lo..=hi)
                .map(|i| HaEntry::store(et, i, EntryKind::Noop).unwrap())
                .collect();
            if let Some(e) = entries.last() {
                mark = mark.max(LogMark::at(e.index, e.term));
            }
            out.push(PersistJob {
                seq,
                reset: None,
                entries,
                hard_state: HardState {
                    term,
                    vote,
                    commit: 0,
                    lineage_id: if seq == 1 { LINEAGE } else { 0 },
                },
                watermark: mark,
            });
        }
        out
    }

    // ------------------------------------------------------------ fault injection

    /// What the next durable op does.
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Fate {
        Done,
        /// The crash lands during this op: a half-written WAL frame or mark slot, or a
        /// sidecar `rename` that happened but whose directory `fsync` never returned.
        Torn,
        /// The crash lands before this op: nothing of it reaches the media.
        Lost,
    }

    /// A process crash after `left` more durable ops, shared by both stores.
    #[derive(Default)]
    struct Crash {
        left: Cell<usize>,
        torn: bool,
        dead: Cell<bool>,
        /// Completed durable ops in issue order: `H` sidecar publish, `W` WAL write, `M`
        /// mark-slot write.
        trace: RefCell<String>,
    }

    impl Crash {
        fn at(left: usize, torn: bool) -> Rc<Self> {
            Rc::new(Crash {
                left: Cell::new(left),
                torn,
                ..Crash::default()
            })
        }

        fn never() -> Rc<Self> {
            Self::at(usize::MAX, false)
        }

        fn op(&self, tag: char) -> Fate {
            if self.dead.get() {
                return Fate::Lost;
            }
            let left = self.left.get();
            if left == 0 {
                self.dead.set(true);
                return if self.torn { Fate::Torn } else { Fate::Lost };
            }
            self.left.set(left - 1);
            self.trace.borrow_mut().push(tag);
            Fate::Done
        }
    }

    fn killed() -> io::Error {
        io::Error::other("injected crash")
    }

    fn half(bytes: &[u8]) -> &[u8] {
        bytes.get(..bytes.len() / 2).unwrap_or_default()
    }

    /// The WAL device, crashing on schedule.
    struct CrashWal<'a> {
        inner: &'a mut MemStore,
        crash: Rc<Crash>,
    }

    impl BlockStore for CrashWal<'_> {
        fn geometry(&self) -> Geometry {
            self.inner.geometry()
        }

        fn read_at(&mut self, slot: u32, offset: u64, buf: &mut [u8]) -> rk_wal::Result<()> {
            self.inner.read_at(slot, offset, buf)
        }

        fn write_durable(&mut self, slot: u32, offset: u64, data: &[u8]) -> rk_wal::Result<()> {
            match self.crash.op('W') {
                Fate::Done => self.inner.write_durable(slot, offset, data),
                Fate::Torn => {
                    self.inner.write_durable(slot, offset, half(data))?;
                    Err(killed().into())
                }
                Fate::Lost => Err(killed().into()),
            }
        }

        fn prepare_for_writes(&mut self) -> rk_wal::Result<()> {
            self.inner.prepare_for_writes()
        }
    }

    /// The snapshot store, crashing on schedule. Every mark-slot write also checks the
    /// slot rule (never the slot of the newest valid generation) and remembers the bytes
    /// it replaced, so a test can tear it afterwards. `marks: false` hides the mark
    /// slots (a store from before design C).
    struct CrashCkpts {
        inner: MemCheckpointStore,
        crash: Rc<Crash>,
        marks: bool,
        replaced: Option<(u8, Vec<u8>)>,
    }

    impl CrashCkpts {
        fn new(crash: Rc<Crash>, marks: bool) -> Self {
            CrashCkpts {
                inner: MemCheckpointStore::default(),
                crash,
                marks,
                replaced: None,
            }
        }
    }

    impl CheckpointStore for CrashCkpts {
        fn bind(&mut self, owner: u64) {
            self.inner.bind(owner);
        }
        fn bound_owner(&self) -> u64 {
            self.inner.bound_owner()
        }
        fn list(&mut self) -> io::Result<Vec<u64>> {
            self.inner.list()
        }
        fn read(&mut self, index: u64, max_len: u64) -> io::Result<Vec<u8>> {
            self.inner.read(index, max_len)
        }
        fn publish(&mut self, index: u64, bytes: &[u8]) -> io::Result<()> {
            match self.crash.op('H') {
                Fate::Done => self.inner.publish(index, bytes),
                Fate::Torn => {
                    self.inner.publish(index, bytes)?;
                    Err(killed())
                }
                Fate::Lost => Err(killed()),
            }
        }
        fn remove(&mut self, index: u64) -> io::Result<()> {
            self.inner.remove(index)
        }
        fn supports_mark_slots(&self) -> bool {
            self.marks
        }
        fn read_mark_slots(&mut self) -> io::Result<Option<Vec<u8>>> {
            if self.marks {
                self.inner.read_mark_slots()
            } else {
                Ok(None)
            }
        }
        fn write_mark_slot(&mut self, slot: u8, bytes: &[u8]) -> io::Result<()> {
            let newest = load_hard_state(&mut self.inner).unwrap().mark_generation;
            assert!(
                newest == 0 || u64::from(slot) != newest % 2,
                "mark write into slot {slot}, which holds the newest valid generation {newest}"
            );
            let lo = usize::from(slot) * MARK_SLOT_LEN;
            let old = self.inner.read_mark_slots()?.map_or_else(
                || vec![0; MARK_SLOT_LEN],
                |f| f[lo..lo + MARK_SLOT_LEN].to_vec(),
            );
            self.replaced = Some((slot, old));
            match self.crash.op('M') {
                Fate::Done => self.inner.write_mark_slot(slot, bytes),
                Fate::Torn => {
                    self.inner.write_mark_slot(slot, half(bytes))?;
                    Err(killed())
                }
                Fate::Lost => Err(killed()),
            }
        }
    }

    // ---------------------------------------------------------------- recovery

    /// Recovery exactly as `Replica::open` runs it (no snapshot): sidecar + mark slots,
    /// WAL replay with the HA chain-break policy, then tip adoption. Also returns the
    /// recovered sidecar as loaded, before the tip raised it.
    fn open_writer<S: BlockStore>(
        store: S,
        ck: &mut dyn CheckpointStore,
    ) -> Result<(Sidecar, WalWriter<S>, Recovered)> {
        let side = load_hard_state(&mut *ck)?;
        let base = ReplayBase {
            sidecar: side,
            ..ReplayBase::default()
        };
        let (mut w, mut rec) = WalWriter::open(store, 0, ChainBreakPolicy::TruncateToPrefix, base)?;
        // Design C under test: the explicit transition (`HaConfig::mark_slots_from_start`).
        w.enable_mark_slots();
        w.adopt_recovered_tip(&mut rec, &mut *ck)?;
        Ok((side, w, rec))
    }

    fn reopen(mem: &mut MemStore, ck: &mut dyn CheckpointStore) -> Result<(Sidecar, Recovered)> {
        open_writer(mem, ck).map(|(side, _w, rec)| (side, rec))
    }

    /// Restarts, then persists and reports every job of `jobs`.
    fn persist_all(mem: &mut MemStore, ck: &mut dyn CheckpointStore, jobs: &[PersistJob]) {
        let (_, mut w, _) = open_writer(mem, &mut *ck).unwrap();
        for j in jobs {
            w.persist(j, &mut *ck).unwrap();
        }
    }

    /// Would replica 1, restored from `rec` as a voter of `{1, 2, 3}`, grant
    /// `candidate`'s `Vote` in `term` for a log ending at `last`?
    fn grants_vote(rec: &Recovered, candidate: NodeId, term: u64, last: LogMark) -> bool {
        let mut node = RaftNode::new(
            NodeConfig::new(CLUSTER, 1),
            NodeState {
                hard_state: rec.hard_state,
                log: rec.log.clone(),
                membership: Membership::with_voters(&[1, 2, 3]),
                pending_reset: rec.pending_reset,
                watermark: rec.watermark,
            },
        );
        node.step(Message {
            cluster_id: CLUSTER,
            from: candidate,
            to: 1,
            term,
            lineage_id: rec.hard_state.lineage_id,
            body: MsgBody::Vote {
                pre: false,
                force: false,
                last_index: last.index,
                last_term: last.term,
            },
        });
        let (msgs, jobs) = node.take_ready();
        let granted = |m: &Message| {
            m.to == candidate
                && matches!(
                    m.body,
                    MsgBody::VoteResp {
                        pre: false,
                        granted: true
                    }
                )
        };
        msgs.iter().any(granted)
            || jobs
                .iter()
                .any(|j| (j.hard_state.term, j.hard_state.vote) == (term, candidate))
    }

    /// No lost vote, no term regression: the recovered `(term, vote)` covers every vote
    /// in `acked`, and a competitor of the recovered vote is refused in its term.
    fn assert_votes_kept(rec: &Recovered, acked: &[&PersistJob], at: &str) {
        let hs = rec.hard_state;
        for j in acked {
            let (t, v) = (j.hard_state.term, j.hard_state.vote);
            assert!(
                hs.term > t || (hs.term == t && hs.vote == v),
                "{at}: lost the vote ({t}, {v}); recovered ({}, {})",
                hs.term,
                hs.vote
            );
        }
        if hs.vote != 0 {
            let rival = if hs.vote == 2 { 3 } else { 2 };
            let ahead = LogMark::at(1_000, hs.term);
            assert!(
                !grants_vote(rec, rival, hs.term, ahead),
                "{at}: granted a second vote in term {}",
                hs.term
            );
            if hs.vote != 1 {
                assert!(grants_vote(rec, hs.vote, hs.term, ahead), "{at}: control");
            }
        }
    }

    /// No lost acknowledged write: every acked job's entries and watermark survive.
    fn assert_acks_kept(rec: &Recovered, acked: &[&PersistJob], at: &str) {
        for j in acked {
            assert!(
                rec.watermark >= j.watermark,
                "{at}: watermark {:?} below the ack {:?}",
                rec.watermark,
                j.watermark
            );
            if let Some((i, t)) = j.last() {
                assert_eq!(rec.log.term(i), Some(t), "{at}: lost acked entry {i}");
            }
        }
    }

    // ------------------------------------------------- every durable step (kill -9)

    /// Runs `jobs` against `mem` / `ck` with a crash scheduled by `crash` (restart and
    /// tip adoption never crash). Returns the snapshot store and how many jobs were
    /// reported.
    fn run_until_crash(
        mem: &mut MemStore,
        ck: MemCheckpointStore,
        jobs: &[PersistJob],
        crash: &Rc<Crash>,
    ) -> (MemCheckpointStore, usize) {
        let mut ck = CrashCkpts {
            inner: ck,
            ..CrashCkpts::new(Rc::clone(crash), true)
        };
        let wal = CrashWal {
            inner: mem,
            crash: Rc::clone(crash),
        };
        let left = crash.left.replace(usize::MAX);
        let (_, mut w, _) = open_writer(wal, &mut ck).unwrap();
        crash.left.set(left);
        let mut reported = 0;
        for j in jobs {
            if w.persist(j, &mut ck).is_err() {
                assert!(crash.dead.get(), "job {} failed without a crash", j.seq);
                break;
            }
            reported += 1;
        }
        drop(w);
        (ck.inner, reported)
    }

    /// Crashes at op 0, 1, 2, ... of the workload until a run completes, restarting
    /// after each crash. `legacy`: job 0 was persisted by a binary without mark slots
    /// (an `"HL"` store that upgrades itself). Returns the number of crash points.
    fn crash_at_every_op(legacy: bool, torn: bool) -> usize {
        let jobs = scenario();
        let (before, todo) = jobs.split_at(usize::from(legacy));
        let mut base_mem = MemStore::new(geo()).unwrap();
        let mut old = CrashCkpts::new(Crash::never(), false);
        persist_all(&mut base_mem, &mut old, before);
        let base_ck = old.inner;
        let mut k = 0usize;
        loop {
            let mut mem = base_mem.clone();
            let crash = Crash::at(k, torn);
            let (mut ck, reported) = run_until_crash(&mut mem, base_ck.clone(), todo, &crash);
            let acked: Vec<&PersistJob> = before.iter().chain(&todo[..reported]).collect();
            let at = format!("legacy {legacy} torn {torn} crash point {k}");
            let (side, rec) = reopen(&mut mem, &mut ck)
                .unwrap_or_else(|e| panic!("{at}: a crash-only fault failed the open: {e:?}"));
            let tip = LogMark::at(rec.log.last_index(), rec.log.last_term());
            assert!(
                side.watermark <= tip,
                "{at}: mark {side:?} ahead of {tip:?}"
            );
            if !acked.is_empty() {
                assert_eq!(rec.hard_state.lineage_id, LINEAGE, "{at}");
            }
            assert_acks_kept(&rec, &acked, &at);
            assert_votes_kept(&rec, &acked, &at);
            // O1: the next open converges on the same state.
            let (again, rec2) = reopen(&mut mem, &mut ck).unwrap();
            assert_eq!(again.watermark, rec.watermark, "{at}");
            assert_eq!(rec2.hard_state, rec.hard_state, "{at}");
            if !crash.dead.get() {
                assert_eq!(reported, todo.len());
                return k;
            }
            k += 1;
        }
    }

    /// H3 (kill -9 shape), H4, U1, W1, W2, W3, M1, R1 and O1. The crash hits before or
    /// during every durable op of the workload in turn: every sidecar publish, WAL write
    /// and mark write. "During" means a half-written frame or slot, or a `rename` whose
    /// directory `fsync` never returned. Both a fresh store and an upgraded `"HL"` store
    /// are covered. A crash-only fault never fails the open closed.
    #[test]
    fn kill_before_or_during_every_durable_step_loses_no_vote_and_no_acked_write() {
        for legacy in [false, true] {
            for torn in [false, true] {
                let points = crash_at_every_op(legacy, torn);
                assert!(points >= 10, "only {points} crash points");
            }
        }
    }

    /// The order behind I1 and I3, per job: sidecar (only on change), then the WAL
    /// commit, then the mark write (only when the watermark advances), then the report.
    /// A fresh store writes mark generation 1 before its first `"HK"` publish. An
    /// upgraded `"HL"` store writes its first slot before its `"HK"` publish.
    #[test]
    fn sidecar_precedes_the_wal_commit_and_the_mark_write_follows_it() {
        fn shape(trace: &str) -> String {
            let mut out = String::new();
            for c in trace.chars() {
                if !(c == 'W' && out.ends_with('W')) {
                    out.push(c);
                }
            }
            out
        }
        let jobs = scenario();
        let crash = Crash::never();
        let mut ck = CrashCkpts::new(Rc::clone(&crash), true);
        let mut mem = MemStore::new(geo()).unwrap();
        let wal = CrashWal {
            inner: &mut mem,
            crash: Rc::clone(&crash),
        };
        let (_, mut w, _) = open_writer(wal, &mut ck).unwrap();
        for (j, want) in jobs.iter().zip(["MHWM", "WM", "WM", "HW", "WM", "HWM"]) {
            crash.trace.borrow_mut().clear();
            w.persist(j, &mut ck).unwrap();
            assert_eq!(shape(&crash.trace.take()), want, "job {}", j.seq);
        }
        drop(w);

        let mut mem = MemStore::new(geo()).unwrap();
        let mut old = CrashCkpts::new(Crash::never(), false);
        persist_all(&mut mem, &mut old, &jobs[..1]);
        let crash = Crash::never();
        let mut ck = CrashCkpts {
            inner: old.inner,
            ..CrashCkpts::new(Rc::clone(&crash), true)
        };
        let wal = CrashWal {
            inner: &mut mem,
            crash: Rc::clone(&crash),
        };
        let (_, mut w, _) = open_writer(wal, &mut ck).unwrap();
        crash.trace.borrow_mut().clear();
        w.persist(&jobs[1], &mut ck).unwrap();
        assert_eq!(
            shape(&crash.trace.take()),
            "WMH",
            "upgrade of an \"HL\" store"
        );
        assert_eq!(&ck.inner.read(HARD_STATE_INDEX, 64).unwrap()[..2], b"HK");
    }

    // ------------------------------------------------------------ mark slots

    /// W3 at every tear offset. Generation `g + 1` is torn into its slot (a prefix of
    /// the new record over the old one, or the reverse), at every byte of the record and
    /// at sector boundaries. Recovery keeps generation `g` from the other slot, and the
    /// WAL tip still covers the job whose mark write was torn.
    #[test]
    fn torn_mark_slot_write_keeps_the_previous_generation() {
        let jobs = scenario();
        let mut mem = MemStore::new(geo()).unwrap();
        let mut ck = CrashCkpts::new(Crash::never(), true);
        persist_all(&mut mem, &mut ck, &jobs[..2]);
        let before = ck.inner.read_mark_slots().unwrap().unwrap();
        let prev = load_hard_state(&mut ck.inner).unwrap();
        persist_all(&mut mem, &mut ck, &jobs[2..3]);
        let after = ck.inner.read_mark_slots().unwrap().unwrap();
        let next = load_hard_state(&mut ck.inner).unwrap();
        assert_eq!(next.mark_generation, prev.mark_generation + 1);
        assert_eq!(next.watermark, jobs[2].watermark);
        let slot = usize::try_from(next.mark_generation % 2).unwrap();
        let (lo, hi) = (slot * MARK_SLOT_LEN, (slot + 1) * MARK_SLOT_LEN);
        let other = (1 - slot) * MARK_SLOT_LEN;
        assert_eq!(
            before[other..other + MARK_SLOT_LEN],
            after[other..other + MARK_SLOT_LEN],
            "one write touches one slot"
        );
        for cut in (0..=64).chain([512, MARK_SLOT_LEN / 2, MARK_SLOT_LEN]) {
            for new_prefix in [true, false] {
                let mut img = before.clone();
                let (a, b) = if new_prefix {
                    (lo, lo + cut)
                } else {
                    (lo + cut, hi)
                };
                img[a..b].copy_from_slice(&after[a..b]);
                let mut torn = ck.inner.clone();
                *torn.marks_mut().unwrap() = img.clone();
                let got = load_hard_state(&mut torn).unwrap();
                let want = if img == after { next } else { prev };
                assert_eq!(
                    (got.mark_generation, got.watermark),
                    (want.mark_generation, want.watermark),
                    "cut {cut} new prefix {new_prefix}"
                );
                let (_, rec) = reopen(&mut mem.clone(), &mut torn).unwrap();
                assert!(rec.watermark >= jobs[2].watermark, "cut {cut}");
            }
        }
    }

    /// The slot rule over many batches, restarts and torn writes: every mark write is
    /// checked by `CrashCkpts`. A write never targets the slot holding the newest valid
    /// generation, and after every restart the recovered mark covers every ack.
    #[test]
    fn mark_slot_selection_never_overwrites_the_newest_valid_generation() {
        // 64 rounds, each a reopen that writes into a fresh segment, and nothing is
        // compacted: room for two segments per round (`geo()`'s 4 slots fill with
        // `RingFull` by the fifth round).
        let mut mem = MemStore::new(Geometry {
            slots: 136,
            ..geo()
        })
        .unwrap();
        let mut ck = CrashCkpts::new(Crash::never(), true);
        let mut rng = 0x9E37_79B9_7F4A_7C15u64;
        let mut next = 1u64;
        let mut writes = 0usize;
        for round in 0..64 {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            let batch: Vec<PersistJob> = (0..1 + rng % 3)
                .map(|_| {
                    let i = next;
                    next += 1;
                    PersistJob {
                        seq: i,
                        reset: None,
                        entries: vec![HaEntry::store(1, i, EntryKind::Noop).unwrap()],
                        hard_state: HardState {
                            term: 1,
                            vote: 1,
                            commit: 0,
                            lineage_id: LINEAGE,
                        },
                        watermark: LogMark::at(i, 1),
                    }
                })
                .collect();
            persist_all(&mut mem, &mut ck, &batch);
            writes += batch.len();
            if rng.is_multiple_of(4) {
                // Tear the last mark write: keep a prefix of it, restore the old rest.
                let (slot, old) = ck.replaced.take().unwrap();
                let cut = usize::try_from((rng >> 8) % 41).unwrap();
                let lo = usize::from(slot) * MARK_SLOT_LEN;
                let m = ck.inner.marks_mut().unwrap();
                m[lo + cut..lo + MARK_SLOT_LEN].copy_from_slice(&old[cut..]);
            }
            let (_, rec) = reopen(&mut mem, &mut ck).unwrap();
            let acked = LogMark::at(next - 1, 1);
            assert_eq!(rec.watermark, acked, "round {round}");
            assert_eq!(rec.log.last_index(), next - 1, "round {round}");
        }
        assert!(writes >= 64);
    }

    /// One corrupt slot is a torn-write shape: recovery falls back to the other slot,
    /// and the WAL tip still covers every ack. Two corrupt slots cannot come from a
    /// crash: the open fails closed (`CheckpointCorrupt`) and changes nothing.
    #[test]
    fn both_mark_slots_corrupt_fails_closed_and_touches_nothing() {
        let jobs = scenario();
        let mut mem = MemStore::new(geo()).unwrap();
        let mut ck = CrashCkpts::new(Crash::never(), true);
        persist_all(&mut mem, &mut ck, &jobs[..3]);
        let side = load_hard_state(&mut ck.inner).unwrap();
        let g = side.mark_generation;
        let newest = usize::try_from(g % 2).unwrap();
        ck.inner.marks_mut().unwrap()[newest * MARK_SLOT_LEN + 12] ^= 0xFF;
        let one = load_hard_state(&mut ck.inner).unwrap();
        assert_eq!(one.mark_generation, g - 1);
        let (_, rec) = reopen(&mut mem.clone(), &mut ck.inner.clone()).unwrap();
        assert!(rec.watermark >= jobs[2].watermark);

        ck.inner.marks_mut().unwrap()[(1 - newest) * MARK_SLOT_LEN + 12] ^= 0xFF;
        let marks = ck.inner.read_mark_slots().unwrap();
        let wal = mem.images().to_vec();
        let e = load_hard_state(&mut ck.inner).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::CheckpointCorrupt);
        let e = reopen(&mut mem, &mut ck.inner).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::CheckpointCorrupt);
        assert_eq!(ck.inner.read_mark_slots().unwrap(), marks);
        assert_eq!(mem.images(), wal.as_slice());
    }

    /// A slot written by another format version (here: the next one, and the last one)
    /// is `UnsupportedFormat`, whichever slot it is in, before its checksum is looked at.
    #[test]
    fn unknown_mark_slot_version_refuses_to_start() {
        let jobs = scenario();
        let mut mem = MemStore::new(geo()).unwrap();
        let mut ck = CrashCkpts::new(Crash::never(), true);
        persist_all(&mut mem, &mut ck, &jobs[..3]);
        for slot in [0usize, 1] {
            for version in [MARK_SLOT_VERSION + 1, u16::MAX] {
                let mut bad = ck.inner.clone();
                let lo = slot * MARK_SLOT_LEN;
                bad.marks_mut().unwrap()[lo + 2..lo + 4].copy_from_slice(&version.to_le_bytes());
                let e = load_hard_state(&mut bad).unwrap_err();
                assert_eq!(
                    e.kind(),
                    ErrorKind::UnsupportedFormat,
                    "slot {slot} v{version}"
                );
                let e = reopen(&mut mem.clone(), &mut bad).unwrap_err();
                assert_eq!(e.kind(), ErrorKind::UnsupportedFormat);
            }
        }
    }

    /// Once the sidecar is `"HK"`, a deleted, resized or zeroed mark file, or a snapshot
    /// store that cannot hold mark slots, fails the open closed. An `"HL"` store written
    /// without mark slots needs none: no migration.
    #[test]
    fn lost_mark_file_under_hk_fails_closed() {
        let jobs = scenario();
        let mut mem = MemStore::new(geo()).unwrap();
        let mut ck = CrashCkpts::new(Crash::never(), true);
        persist_all(&mut mem, &mut ck, &jobs[..2]);
        assert_eq!(&ck.inner.read(HARD_STATE_INDEX, 64).unwrap()[..2], b"HK");
        assert!(load_hard_state(&mut ck.inner).unwrap().marks_required);

        let mut gone = ck.inner.clone();
        gone.remove_marks();
        let mut short = ck.inner.clone();
        short.marks_mut().unwrap().truncate(MARK_SLOT_LEN);
        let mut zeroed = ck.inner.clone();
        zeroed.marks_mut().unwrap().fill(0);
        for (what, mut bad) in [("deleted", gone), ("resized", short), ("zeroed", zeroed)] {
            let e = load_hard_state(&mut bad).unwrap_err();
            assert_eq!(e.kind(), ErrorKind::CheckpointCorrupt, "{what}");
            let e = reopen(&mut mem.clone(), &mut bad).unwrap_err();
            assert_eq!(e.kind(), ErrorKind::CheckpointCorrupt, "{what}");
        }
        let mut hidden = CrashCkpts {
            inner: ck.inner.clone(),
            ..CrashCkpts::new(Crash::never(), false)
        };
        let e = load_hard_state(&mut hidden).unwrap_err();
        assert_eq!(
            e.kind(),
            ErrorKind::CheckpointCorrupt,
            "store without slots"
        );

        let mut legacy = CrashCkpts::new(Crash::never(), false);
        persist_all(&mut MemStore::new(geo()).unwrap(), &mut legacy, &jobs[..2]);
        assert_eq!(
            &legacy.inner.read(HARD_STATE_INDEX, 64).unwrap()[..2],
            b"HL"
        );
        let side = load_hard_state(&mut legacy.inner).unwrap();
        assert_eq!(
            (side.mark_generation, side.watermark),
            (0, jobs[1].watermark)
        );
    }

    /// U1 / the first write ever: a torn or zero first slot without `"HK"` is "no mark",
    /// and the sidecar's own field rules. A slot of a foreign lineage, or a record in the
    /// slot of the other generation parity, fails closed.
    #[test]
    fn first_write_torn_is_no_mark_but_foreign_or_misplaced_slots_fail_closed() {
        let jobs = scenario();
        let mut legacy = CrashCkpts::new(Crash::never(), false);
        persist_all(&mut MemStore::new(geo()).unwrap(), &mut legacy, &jobs[..1]);
        for torn in [&b"WM\x01\x00\x01\x00\x00"[..], &[0u8; 8][..]] {
            let mut first = legacy.inner.clone();
            first.write_mark_slot(1, torn).unwrap();
            let side = load_hard_state(&mut first).unwrap();
            assert_eq!(
                (side.mark_generation, side.watermark, side.marks_required),
                (0, jobs[0].watermark, false)
            );
        }

        let mut mem = MemStore::new(geo()).unwrap();
        let mut ck = CrashCkpts::new(Crash::never(), true);
        persist_all(&mut mem, &mut ck, &jobs[..2]);
        let mut other = CrashCkpts::new(Crash::never(), true);
        let mut foreign_jobs = jobs[..2].to_vec();
        foreign_jobs[0].hard_state.lineage_id = LINEAGE + 1;
        persist_all(
            &mut MemStore::new(geo()).unwrap(),
            &mut other,
            &foreign_jobs,
        );
        let mut foreign = ck.inner.clone();
        *foreign.marks_mut().unwrap() = other.inner.read_mark_slots().unwrap().unwrap();
        let e = load_hard_state(&mut foreign).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::CheckpointCorrupt, "foreign lineage");

        let mut swapped = ck.inner.clone();
        let (a, b) = swapped.marks_mut().unwrap().split_at_mut(MARK_SLOT_LEN);
        a.swap_with_slice(b);
        let e = load_hard_state(&mut swapped).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::CheckpointCorrupt, "wrong slot parity");
    }

    /// A CRC-sealed sidecar of `magic` with `(term, vote, mark_term, mark_index,
    /// lineage)`.
    fn sealed(magic: [u8; 2], fields: [u64; 5]) -> Vec<u8> {
        let mut out = magic.to_vec();
        for v in fields {
            out.extend_from_slice(&v.to_le_bytes());
        }
        let crc = rk_wal::crc32c(&out);
        out.extend_from_slice(&crc.to_le_bytes());
        out
    }

    /// I5: the sidecar mark, the newest slot and the recovered tip can each be the
    /// largest. Recovery takes the `max` and makes the tip durable before returning.
    #[test]
    fn recovered_mark_is_the_max_of_sidecar_mark_slot_and_tip() {
        let jobs = scenario();
        let mut mem = MemStore::new(geo()).unwrap();
        let mut ck = CrashCkpts::new(Crash::never(), true);
        persist_all(&mut mem, &mut ck, &jobs[..2]);
        let slot_mark = jobs[1].watermark;
        assert_eq!(load_hard_state(&mut ck.inner).unwrap().watermark, slot_mark);

        let high = LogMark::at(50, 7);
        let side = sealed(*b"HK", [1, 1, high.term, high.index, LINEAGE]);
        let mut sidecar_max = ck.inner.clone();
        sidecar_max.publish(HARD_STATE_INDEX, &side).unwrap();
        assert_eq!(load_hard_state(&mut sidecar_max).unwrap().watermark, high);

        let low = sealed(*b"HK", [1, 1, 0, 0, LINEAGE]);
        ck.inner.publish(HARD_STATE_INDEX, &low).unwrap();
        assert_eq!(load_hard_state(&mut ck.inner).unwrap().watermark, slot_mark);
        {
            // W3: the WAL commit of job 2, then the crash before its mark write.
            let (_, mut w, _) = open_writer(&mut mem, &mut ck).unwrap();
            w.write(&jobs[2]).unwrap();
        }
        let (side, rec) = reopen(&mut mem, &mut ck).unwrap();
        assert_eq!(side.watermark, slot_mark);
        assert_eq!(rec.watermark, jobs[2].watermark);
        assert_eq!(
            load_hard_state(&mut ck.inner).unwrap().watermark,
            jobs[2].watermark,
            "the adopted tip is durable"
        );
    }

    // ------------------------------------------------- X1: post-ack WAL loss

    /// X1, the fault kill -9 alone cannot produce. After **every** reported batch, all
    /// WAL bytes that batch wrote rot (post-ack media loss), and the replica reopens with
    /// `TruncateToPrefix`. The mark slots alone still cover the ack. The recovered
    /// `(term, vote)` covers every vote sent. A candidate whose log ends at the
    /// truncated tip is refused, while a candidate holding the acked entry is granted.
    #[test]
    fn acked_wal_frames_lost_then_truncating_reopen_loses_no_vote_and_no_acked_write() {
        let jobs = scenario();
        // One reopen per job, and every reopen writes into a fresh segment while
        // nothing is compacted: the ring needs a slot per job (`geo()`'s 4 would fill
        // with `RingFull` at the fifth reopen).
        let mut mem = MemStore::new(Geometry { slots: 8, ..geo() }).unwrap();
        let mut ck = CrashCkpts::new(Crash::never(), true);
        persist_all(&mut mem, &mut ck, &jobs[..1]);
        for (b, job) in jobs.iter().enumerate().skip(1) {
            let before = mem.images().to_vec();
            persist_all(&mut mem, &mut ck, std::slice::from_ref(job));
            let mut lost = mem.clone();
            let mut rotted = 0;
            for (slot, old) in (0u32..).zip(&before) {
                let img = lost.image_mut(slot).unwrap();
                if let Some(first) = img.iter().zip(old).position(|(a, o)| a != o) {
                    for byte in &mut img[first..] {
                        *byte ^= 0x5A;
                    }
                    rotted += 1;
                }
            }
            assert!(rotted > 0, "batch {b} wrote nothing");
            let at = format!("batch {b} lost");
            let (side, rec) = reopen(&mut lost, &mut ck.inner.clone()).unwrap();
            assert!(side.watermark >= job.watermark, "{at}: marks lag the ack");
            let acked: Vec<&PersistJob> = jobs[..=b].iter().collect();
            assert!(rec.watermark >= job.watermark, "{at}");
            assert_votes_kept(&rec, &acked, &at);
            let tip = LogMark::at(rec.log.last_index(), rec.log.last_term());
            if tip < job.watermark {
                let next = rec.hard_state.term + 1;
                assert!(!grants_vote(&rec, 3, next, tip), "{at}: elected a laggard");
                assert!(grants_vote(&rec, 2, next, job.watermark), "{at}: control");
            }
        }
    }

    // ------------------------------------------------- real files (DirCheckpointStore)

    /// H1 / H2 on real files: a torn `.tmp` of a newer sidecar (kill -9 mid-write), and a
    /// complete, CRC-valid one (kill -9 after its `fsync`, before the `rename`). Each
    /// leaves the old `(term, vote)`, is swept at open, and never blocks the next
    /// publish. Then a deleted mark file under `"HK"` fails the open closed, and putting
    /// the file back recovers it.
    #[test]
    fn dir_store_sidecar_tmp_crash_keeps_the_vote_and_a_lost_mark_file_fails_closed() {
        const OPTS: DirCheckpointOptions = DirCheckpointOptions {
            allow_volatile: true,
        };
        let dir = std::env::temp_dir().join(format!("rk-raft-durability-{}", std::process::id()));
        drop(fs::remove_dir_all(&dir));
        let open = || DirCheckpointStore::open_with(&dir, OPTS).unwrap();
        let jobs = scenario();
        let mut mem = MemStore::new(geo()).unwrap();
        persist_all(&mut mem, &mut open(), &jobs[..3]);

        let mut newer = CrashCkpts::new(Crash::never(), true);
        persist_all(&mut MemStore::new(geo()).unwrap(), &mut newer, &jobs);
        let newer = newer.inner.read(HARD_STATE_INDEX, 64).unwrap();
        let tmp = dir.join(checkpoint_file_name(HARD_STATE_INDEX, true));
        for staged in [half(&newer), &newer[..]] {
            fs::write(&tmp, staged).unwrap();
            let mut ck = open();
            let side = load_hard_state(&mut ck).unwrap();
            assert_eq!((side.term, side.vote), (1, 1));
            ck.sweep_tmp().unwrap();
            assert!(!tmp.exists());
        }
        persist_all(&mut mem, &mut open(), &jobs[3..]);
        let (_, rec) = reopen(&mut mem, &mut open()).unwrap();
        assert_eq!((rec.hard_state.term, rec.hard_state.vote), (3, 3));
        assert_eq!(rec.watermark, jobs[5].watermark);

        let marks = dir.join(MARK_FILE_NAME);
        let saved = fs::read(&marks).unwrap();
        fs::remove_file(&marks).unwrap();
        let e = load_hard_state(&mut open()).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::CheckpointCorrupt);
        assert!(reopen(&mut mem, &mut open()).is_err());
        fs::write(&marks, &saved).unwrap();
        assert_eq!(
            load_hard_state(&mut open()).unwrap().watermark,
            jobs[5].watermark
        );
        let f = fs::OpenOptions::new().write(true).open(&marks).unwrap();
        f.set_len(100).unwrap();
        drop(f);
        assert!(load_hard_state(&mut open()).is_err(), "resized mark file");
        drop(fs::remove_dir_all(&dir));
    }

    // ------------------------------------------------- gboat crash harness (VM only)

    /// libtest name of a test in this module (`ha::durability::tests::<f>`): the crash
    /// rig re-runs it as the child replica (`--exact`).
    fn rig_test(f: &str) -> String {
        let m = module_path!();
        let path = m.split_once("::").map_or(m, |(_crate, rest)| rest);
        format!("{path}::{f}")
    }

    /// Real kill -9 of a real replica at every durable op and every durable syscall.
    ///
    /// `crash_rig::kill9`: replica 1 is a child process over the production stores on a
    /// real ext4 / xfs directory; voters 2 and 3 run in-process and every ack and vote of
    /// the child is `fdatasync`-logged before it is delivered. For N = 0, 1, ... it is
    /// SIGKILLed before / after its Nth store op (H1-H4, U1, W1-W3, M1, R1, O1) and at its
    /// Nth `fdatasync` / `fsync` / `pwrite*` / `rename*` (`strace` inject), until a run
    /// finishes without a kill. After every kill: it reopens; `(term, vote)`, the
    /// watermark and the tip cover the log; rival and laggard candidates are refused.
    /// Every 3rd crashed directory also gets acked WAL frames rotted (truncating reopen),
    /// the mark file deleted, each / both slots flipped and an unknown slot version.
    /// Skips (prints `SKIPPED`) unless `RK_CRASH_RIG_DIR` is set.
    #[test]
    #[ignore = "gboat crash harness"]
    fn kill9_at_every_durable_syscall_of_a_real_replica_loses_no_vote_and_no_acked_write() {
        if super::crash_rig::child_requested() {
            super::crash_rig::child_main()
        }
        super::crash_rig::kill9(&rig_test(
            "kill9_at_every_durable_syscall_of_a_real_replica_loses_no_vote_and_no_acked_write",
        ));
    }

    /// Power loss: every flush prefix of the write stream, with torn writes.
    ///
    /// `crash_rig::power_loss` (root): the child's filesystem (`RK_CRASH_RIG_FS`, ext4 or
    /// xfs) sits on `dm-log-writes` over loop images. After the workload, the logged
    /// writes are replayed up to every FLUSH / FUA, and up to it plus the first 512 B of
    /// the next write (torn); each image is mounted and checked against the acks and votes
    /// logged before that point (log marks `e<seq>`). `replay-log` replays the whole log
    /// once as an oracle for the in-test parser. Skips with a message when not root or
    /// when `dmsetup`, `replay-log` or the `log-writes` target is missing.
    #[test]
    #[ignore = "gboat crash harness"]
    fn power_loss_at_every_flush_prefix_loses_no_vote_and_no_acked_write() {
        if super::crash_rig::child_requested() {
            super::crash_rig::child_main()
        }
        super::crash_rig::power_loss(&rig_test(
            "power_loss_at_every_flush_prefix_loses_no_vote_and_no_acked_write",
        ));
    }

    /// Cluster-level I3 / I4 / X1 soak.
    ///
    /// `crash_rig::soak`: three child voters on real directories under a client workload
    /// (unique-key puts, a single-writer register read back linearizably). For
    /// `RK_CRASH_RIG_SOAK_SECS` (default 600 s): kill -9 a random voter; when all three
    /// have converged, rot the tail of its WAL ring (post-ack loss, `TruncateToPrefix`
    /// reopen) half the time; restart it. Asserts: no two leaders in a term, no double
    /// vote, every read within its real-time window, and every acked write readable from
    /// every voter at the end.
    #[test]
    #[ignore = "gboat crash harness"]
    fn three_voter_kill9_soak_with_post_ack_wal_loss_never_loses_a_committed_write() {
        if super::crash_rig::child_requested() {
            super::crash_rig::child_main()
        }
        super::crash_rig::soak(&rig_test(
            "three_voter_kill9_soak_with_post_ack_wal_loss_never_loses_a_committed_write",
        ));
    }
}
