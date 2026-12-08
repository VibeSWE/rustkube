//! # HA durability ledger and the watermark-batching safety argument (design only)
//!
//! This module holds no runtime code. It records exactly what the HA path makes durable,
//! in which order, and what each acknowledgement waits for. It also argues a cheaper
//! replacement for the per-batch hard-state sidecar republish (crate-perf HANDOFF §2
//! item 2). The `tests` below are `#[ignore]`d specifications of the crash proof. The
//! implementation lands only after those tests pass on a cloud VM, with kill -9 and
//! fault-injected torn writes at every sync point listed here.
//!
//! ## 1. What is durable today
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
//! * **The hard-state sidecar** `"HL"`. This is a 46-byte CRC32C record
//!   `(term, vote, mark_term, mark_index, lineage_id)` stored in the snapshot store under
//!   `HARD_STATE_INDEX` (`checkpoint-18446744073709551615.chk`). It is published by
//!   `DirCheckpointStore::publish`, which takes 4 durable steps: `openat(O_CREAT|O_EXCL)`
//!   plus `write` of a `.tmp`, then `sync_all`, then `renameat` over the old file, then
//!   `fsync(dir)`.
//!
//! **The sidecar "watermark" is not the commit index.** It is a `LogMark` `(term, index)`:
//! the highest log end this replica made durable, and therefore may have acknowledged.
//! The commit index exists durably only as the `"HS"` record's `commit` *hint* in the WAL
//! (`min(commit, written)`). The sidecar never holds it.
//!
//! ### Per-batch durable ops, in order (writer thread `ha::store::wal_loop` / `drain_jobs`)
//!
//! The writer drains every queued `WalCmd` into one batch. For each job in the batch:
//!
//! 1. If `(term, vote, lineage)` changed (`WalWriter::needs_hard_state`), it publishes
//!    `"HL"` with the new `(term, vote, lineage)` and the watermark of jobs **already
//!    written** (`written_mark`). That is 4 durable steps under the snapshot-store
//!    mutex. This happens only around elections and lineage adoption.
//! 2. `WalWriter::write`, which is one `WalEngine::commit`: one or more frame writes,
//!    plus a header write on rotation. `written_mark` is raised to `job.watermark`.
//!
//! Once per batch, if any job raised the watermark:
//!
//! 3. `WalWriter::sync_watermark` republishes `"HL"` with the same `(term, vote)` and
//!    the new watermark. That is 4 more durable steps under the snapshot-store mutex.
//!    The snapshot thread holds that mutex for a whole snapshot publish (`snap_loop`), so
//!    every ack can queue behind a large snapshot write.
//! 4. Every `PersistDone` is reported (`Cmd::Persisted`). Only then does
//!    `RaftNode::on_persisted` move `done_seq` / `persisted` and release deferred replies.
//!
//! ### What each ack, vote and commit waits for
//!
//! * **Granted vote / candidate `Vote` request** (`handle_vote`, `campaign` →
//!   `send_after_persist`): waits for `"HL"` holding the new `(term, vote)`, then the WAL
//!   job carrying `"HS"(term, vote)`. The step-3 republish is a no-op for a vote-only job.
//! * **Follower `AppendResp` / `SnapshotResp`** (`send_after_persist`,
//!   `ack_durable_prefix`): waits for the WAL job holding the entries (or reset marker),
//!   then the `"HL"` watermark covering them (step 3).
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
//! 1. `load_hard_state` reads `"HL"`. A missing file means all zero. Any decode or read
//!    error is fatal (fail closed).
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
//!    `max(sidecar watermark, recovered log end)` and publishes it before `open` returns.
//! 5. `RaftNode::new` sets `term = max(hs.term, log.last_term())` and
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
//! harmless. Suppose the published watermark lags the acknowledgements already sent, and
//! a truncating open then drops the lagging suffix. The replica forgets an ack it gave:
//! it then votes for a candidate behind it. Concretely, take voters `{1, 2, 3}`. Entry `e`
//! is committed by `{1, 2}`. Then 1 crashes, and 2 loses `e` to truncation with a stale
//! watermark. 2 votes for 3, which lacks `e`, and `e` is gone. Any lag window reopens
//! `p1_2`.
//!
//! **Consequence for the crash proof:** kill -9 plus torn *in-flight* writes alone
//! cannot tell B (or deleting the watermark) apart from a correct design. Every
//! acknowledged frame was durable before the ack, so it survives. The VM proof must also
//! inject **post-ack loss of durable WAL frames** (`TruncateToPrefix`), as
//! `truncated_wal_after_every_acked_batch_refuses_votes_behind_the_ack` specifies.
//!
//! ## 4. Chosen design C: two-slot in-place watermark block, `"HL"` only on change
//!
//! * **`(term, vote, lineage)` stay exactly as today.** `"HL"` is published with
//!   tmp + `fsync` + `rename` + `fsync(dir)` **before** the WAL job carrying a changed
//!   value. Its watermark field is still filled (a lower bound, `max` of what it held
//!   and `written_mark`). Its format, magic and every byte stay unchanged.
//! * **The per-batch watermark moves to a dedicated mark block (`"WM"`).** This is a
//!   preallocated file of two fixed 4 KiB slots, outside the WAL ring and outside the
//!   snapshot-store mutex. One option is `rk-wal`'s `LinuxDirectStore` with
//!   `Geometry { slots: 2, segment_len: MIN_SEGMENT_LEN }` in its own directory, reusing
//!   the probe-selected durable mode, `O_DIRECT`, NOCOW and `flock`. Slot `g % 2` holds
//!   `"WM" | version | generation g | mark_term | mark_index | lineage_id | crc32c`,
//!   zero-padded. One publish is **one** in-place durable write: no `rename`, no
//!   directory `fsync`, no inode size change, no filesystem-journal commit.
//! * **Write order per batch (unchanged contract):** optional `"HL"` (only on change),
//!   then the WAL commit, then the `"WM"` write of generation `g + 1` into slot
//!   `(g + 1) % 2`, then the report. A `"WM"` write is issued only after the WAL commit
//!   returns, and a batch is reported only after its `"WM"` write returns.
//! * **Slot rule:** a writer never overwrites the slot holding the newest valid
//!   generation. At open, `g = max valid generation` and the next write goes to the other
//!   slot. That slot is the older one, or the one torn by the crash.
//! * **Recovery:** decode both slots.
//!   * The newest CRC-valid one wins.
//!   * One valid slot plus one torn or zero slot is a normal crash.
//!   * Two zero slots, or one zero plus one torn, means never written: there is no mark,
//!     only the first write could have been in flight, and no ack depended on it.
//!   * Two CRC-invalid non-zero slots cannot come from a crash, because only one write is
//!     ever in flight. That is fatal (`CheckpointCorrupt`), like an undecodable `"HL"`.
//!   * A CRC-valid slot with an unknown version is `UnsupportedFormat` (refuse, touch
//!     nothing).
//!   * A slot whose nonzero `lineage_id` differs from the resolved lineage is fatal.
//!
//!   Then: watermark = `max(HL.mark, WM.mark, recovered log end)`. `adopt_recovered_tip`
//!   writes the raised mark with one `"WM"` write instead of an `"HL"` publish.
//!
//! ### Invariants
//!
//! * **I1 — one vote per term across restarts.** A vote leaves only after `"HL"` holds
//!   it (rename-atomic, fsynced, unchanged from today) and after the WAL `"HS"` holds it.
//!   `merge_sidecar` takes the higher term and fills a zero vote. It never replaces a
//!   nonzero vote of the same term. `"WM"` never carries or alters `(term, vote)`.
//! * **I2 — `currentTerm` never regresses.** Recovery uses
//!   `max(HL.term, last "HS".term, last entry term)`. `"HL"` is replaced only by
//!   `rename`, so its old contents stay intact until the new contents are durable.
//!   `"WM"` never lowers anything, because every input is combined with `max`.
//! * **I3 — no ack beyond durability.** An `AppendResp`, `SnapshotResp` or leader
//!   self-match at `(t, i)` is released only after (a) the WAL frames holding `i` are
//!   durable and (b) a `"WM"` slot holding a mark `>= (t, i)` is durable. So every
//!   quorum counted for commit is a quorum of replicas that can each prove the entry
//!   after any crash, including a truncating open.
//! * **I4 — applied never exceeds durable, and is never a different history.** Apply
//!   waits for commit (I3 quorum). Re-apply after restart replays only `<= HS.commit`
//!   (clamped to the recovered log) on top of a snapshot published at an applied index.
//!   The in-memory state machine may restart at a *lower* index than before the crash.
//!   It is re-derived, never rolled onto another history: committed entries are never
//!   overwritten (`handle_append` refuses to rewrite at or below `commit`).
//! * **I5 — the watermark never decreases.** The generation is strictly increasing, the
//!   newest valid slot is never overwritten, and recovery takes the `max` of all
//!   sources.
//!
//! ### Crash points, in write order (kill -9 or power loss; "torn" = any prefix of the write)
//!
//! | # | crash point | recovery sees | why the invariants hold |
//! | :--- | :--- | :--- | :--- |
//! | H1 | during `"HL"` tmp create / write (torn tmp) | old `"HL"`; `.tmp` swept at open | new `(term, vote)` never left the node |
//! | H2 | after tmp `fsync`, before `rename` | old `"HL"` + complete `.tmp` (swept, never read) | same as H1 |
//! | H3 | after `rename`, before `fsync(dir)` | power loss: old or new `"HL"`, never mixed; kill -9: new (made durable by the open's `sync`) | new term/vote adopted is only conservative; nothing was sent |
//! | H4 | after `"HL"`, before / during WAL commit | new `"HL"`, WAL without the job | I1: the vote is remembered, never re-granted to another; I2: term from `"HL"` |
//! | W1 | torn rotation header | WAL ends at the previous segment | the job was never reported |
//! | W2 | torn frame k of an n-frame job | prefix ending at frame k-1 | not reported; a recovered partial job raises the mark via `adopt_recovered_tip` before any RPC |
//! | W3 | after WAL commit, before / torn `"WM"` | full job in the WAL; `"WM"` slot `(g+1)%2` torn, slot `g%2` valid | slot `g` covers every released ack (I3); the tip covers the rest |
//! | M1 | after `"WM"`, before the report | `"WM"` ahead of every released ack | conservative: at worst a replica refuses a vote until re-replicated (liveness only, same as today) |
//! | R1 | after the report | everything acknowledged is in WAL + `"WM"` | I3 |
//! | X1 | any of the above, then a later truncating open drops acked frames | `"WM"` (or `"HL"`) mark `>=` every released ack | votes behind it are refused (`handle_vote`); no campaign while `behind_watermark` |
//! | O1 | during the open's own `"WM"` write (tip adoption) | old valid slot + recovered tip | the next open recomputes the same `max` |
//!
//! ### Expected durable ops per watermark-advancing batch (steady state, no term change)
//!
//! | | WAL | watermark | flush barriers | fs-journal commits | snapshot-mutex |
//! | :--- | :--- | :--- | :--- | :--- | :--- |
//! | before | 1 FUA frame | `"HL"`: create + write, `fsync`, `rename`, `fsync(dir)` (4) | 3 | 2 | held per batch |
//! | after | 1 FUA frame | `"WM"`: 1 in-place FUA write | 2 | 0 | never |
//!
//! Batches that change `(term, vote, lineage)` add the unchanged 4-step `"HL"` publish
//! before the WAL write, exactly as today. A later step may pipeline batch `k`'s `"WM"`
//! write with batch `k + 1`'s WAL commit, because the slots are independent. The report
//! of `k` still waits for its own `"WM"` write.
//!
//! ### Rejected refinements
//!
//! * Skipping `"WM"` writes for learners is unsafe. A learner's acknowledged `matched`
//!   survives its promotion to voter and counts toward commit at once.
//! * Writing `"WM"` concurrently with (not after) the WAL commit can make the mark
//!   overtake the log. That is not a safety violation. It is a liveness hazard: a
//!   replica stuck behind its own watermark can neither campaign nor vote for an equal
//!   log. So it is rejected.
//!
//! ### Format and rollback
//!
//! `"WM"` is a new on-disk artifact. A binary that does not know it falls back to
//! `max(HL.mark, tip)`. That is safe against crashes, but it narrows the
//! truncation defence to the acks since the last `"HL"` publish. If any HA release
//! before this change has shipped, the change needs a rollback guard. One option is to
//! refresh `"HL"` on clean shutdown.

#[cfg(test)]
mod tests {
    //! Crash-proof specification for design C (module docs). Each test drives the real
    //! `WalWriter` + `Replica` over `rk-dst` storage. The VM variant uses real files with
    //! kill -9 and a fault-injecting block layer. Each test restarts and asserts **no
    //! lost vote** (never two granted votes in one term), **no term regression** and **no
    //! lost acknowledged write**.

    // --------------------------------------------------------------- "HL" (term / vote)

    /// H1: a crash with the `"HL"` `.tmp` torn (any byte prefix) recovers the previous
    /// `(term, vote)`. The open sweeps the `.tmp`, and a peer's retried `Vote` in the old
    /// term is never granted to a second candidate.
    #[test]
    #[ignore = "crash proof: implement with batching (item 2)"]
    fn torn_sidecar_write_keeps_previous_vote() {
        // Tear the tmp at every byte offset; reopen; assert sidecar == previous and the
        // vote decision for a competing candidate in that term is unchanged.
    }

    /// H2: kill -9 after the tmp `fsync`, before `rename`. Recovery reads the old
    /// `"HL"`, never the complete `.tmp`, and sweeps the `.tmp` before the first publish
    /// (`O_EXCL` never trips).
    #[test]
    #[ignore = "crash proof: implement with batching (item 2)"]
    fn kill9_between_tmp_fsync_and_rename_keeps_previous_vote() {
        // Crash point H2; reopen; publish again succeeds; no vote granted twice.
    }

    /// H3: kill -9 (and, separately, power loss) between `rename` and `fsync(dir)`.
    /// Recovery sees the old or the new `"HL"`, never a torn one. The term recovered is
    /// `>=` every term this replica sent a message in.
    #[test]
    #[ignore = "crash proof: implement with batching (item 2)"]
    fn kill9_between_rename_and_dir_fsync_keeps_term() {
        // Both outcomes of the un-synced rename; assert term never below the last term
        // seen on the wire from this replica and the open re-syncs the directory first.
    }

    /// H4: crash after `"HL"` holds a new vote, before the WAL job carrying it commits.
    /// Recovery keeps the vote from `"HL"`. A second candidate of that term is refused.
    #[test]
    #[ignore = "crash proof: implement with batching (item 2)"]
    fn kill9_after_sidecar_publish_before_wal_commit_never_grants_second_vote_in_term() {
        // Vote for 2 in term t, crash before the WAL write, restart, ask for 3's vote in
        // t: refused; ask for 2's: granted (idempotent).
    }

    /// I2 over every crash point: the recovered `currentTerm` is never below the highest
    /// term this replica put on the wire before the crash.
    #[test]
    #[ignore = "crash proof: implement with batching (item 2)"]
    fn current_term_never_regresses_across_any_crash_point() {
        // Enumerate H1..O1; record max wire term before each crash; compare after open.
    }

    // --------------------------------------------------------------------- WAL commit

    /// W2 (single frame): a crash with the job's WAL frame torn loses nothing that was
    /// acknowledged. The job was never reported, so no `AppendResp` or leader self-match
    /// covers it.
    #[test]
    #[ignore = "crash proof: implement with batching (item 2)"]
    fn crash_after_wal_append_before_fsync_loses_no_acked_write() {
        // Tear the frame at every 512 B boundary; reopen; every acked (t, i) is in the
        // recovered log or below the snapshot.
    }

    /// W2 (multi-frame): a torn frame `k` of an `n`-frame job recovers the prefix of the
    /// job up to frame `k - 1`. `adopt_recovered_tip` raises the durable mark to that
    /// prefix before the first RPC is answered.
    #[test]
    #[ignore = "crash proof: implement with batching (item 2)"]
    fn torn_frame_of_multi_frame_job_raises_the_mark_before_any_rpc() {
        // Job > 1 MiB frame cap; tear frame k for every k; assert mark >= recovered tip
        // on disk before the first message leaves.
    }

    /// W1: a torn segment-activation header (rotation into a recycled slot) loses no
    /// acknowledged write. The log ends at the previous segment.
    #[test]
    #[ignore = "crash proof: implement with batching (item 2)"]
    fn torn_segment_activation_header_loses_no_acked_write() {
        // Force rotation; tear block 0 of the activated slot; reopen.
    }

    // ------------------------------------------------------------- "WM" mark block

    /// W3: kill -9 after the WAL commit, before the `"WM"` write. Recovery adopts the
    /// WAL tip, and the previous slot covers every released ack.
    #[test]
    #[ignore = "crash proof: implement with batching (item 2)"]
    fn kill9_after_wal_commit_before_mark_write_adopts_recovered_tip() {
        // Crash point W3 (no "WM" write); assert recovered mark == WAL tip >= acked.
    }

    /// W3 (torn): the in-flight `"WM"` slot torn at every byte offset leaves the other
    /// slot (previous generation) valid. The recovered mark is `>=` every released ack.
    #[test]
    #[ignore = "crash proof: implement with batching (item 2)"]
    fn torn_mark_slot_write_keeps_previous_generation() {
        // Tear slot (g+1)%2; reopen; assert mark == max(slot g, tip).
    }

    /// M1: kill -9 after the `"WM"` write, before the report. The mark may be ahead of
    /// the released acks (conservative), never ahead of the durable WAL.
    #[test]
    #[ignore = "crash proof: implement with batching (item 2)"]
    fn kill9_after_mark_write_before_report_is_conservative() {
        // Crash point M1; assert recovered mark <= WAL tip and >= every released ack.
    }

    /// O1: a crash during the open's own tip-adoption `"WM"` write recovers the same
    /// `max(HL.mark, WM.mark, tip)` on the next open.
    #[test]
    #[ignore = "crash proof: implement with batching (item 2)"]
    fn torn_tip_adoption_mark_write_converges_on_reopen() {
        // Tear the adopt_recovered_tip write; reopen twice; same watermark both times.
    }

    /// Slot rule: across any sequence of writes and crashes, a write never targets the
    /// slot that holds the newest valid generation.
    #[test]
    #[ignore = "crash proof: implement with batching (item 2)"]
    fn mark_slot_selection_never_overwrites_newest_valid_generation() {
        // Property test over (write | tear | reopen)*; track the newest valid slot.
    }

    /// Two CRC-invalid non-zero slots cannot result from a crash (one write in flight).
    /// The open fails closed (`CheckpointCorrupt`) and touches nothing.
    #[test]
    #[ignore = "crash proof: implement with batching (item 2)"]
    fn both_mark_slots_corrupt_fails_closed() {
        // Corrupt both slots; open errs; WAL and snapshot bytes unchanged.
    }

    /// A zero slot plus a torn slot (first write ever torn) means no mark. A CRC-valid
    /// slot with an unknown version is `UnsupportedFormat`. A foreign lineage is fatal.
    #[test]
    #[ignore = "crash proof: implement with batching (item 2)"]
    fn mark_block_first_write_torn_unknown_version_and_foreign_lineage() {
        // Three fixtures, three outcomes.
    }

    /// I5: after a term change, `"HL"`'s watermark field and `"WM"` may each be the
    /// larger. Recovery takes the `max` and never lowers the mark.
    #[test]
    #[ignore = "crash proof: implement with batching (item 2)"]
    fn recovered_mark_is_the_max_of_sidecar_mark_block_and_tip() {
        // Fixtures with each source being the largest.
    }

    // ------------------------------------------------- ack / vote / commit gating (I3)

    /// A granted vote leaves only after `"HL"` (rename-durable) and the WAL `"HS"` hold
    /// it. A vote-only job performs no `"WM"` write.
    #[test]
    #[ignore = "crash proof: implement with batching (item 2)"]
    fn vote_reply_waits_for_sidecar_then_wal() {
        // Instrumented stores record op order; assert HL < WAL < VoteResp.
    }

    /// A follower's `AppendResp` at `(t, i)` leaves only after the WAL holds `i` and a
    /// durable `"WM"` slot holds a mark `>= (t, i)`.
    #[test]
    #[ignore = "crash proof: implement with batching (item 2)"]
    fn follower_ack_waits_for_wal_then_mark_block() {
        // Op-order trace per batch; assert WAL < WM < AppendResp.
    }

    /// The leader's own match index (`persisted`) moves, and so can count toward commit,
    /// only after its `"WM"` write for that index is durable.
    #[test]
    #[ignore = "crash proof: implement with batching (item 2)"]
    fn leader_counts_own_index_only_after_mark_block_durable() {
        // Stall the leader's "WM" write; assert commit does not include its own vote.
    }

    /// X1, the case kill -9 alone cannot catch. After **every** acknowledged batch, the
    /// test tears the WAL frames of that batch (post-ack media loss) and reopens with
    /// `TruncateToPrefix`. The replica refuses `(Pre)Vote` from a candidate behind the
    /// acknowledged mark and never campaigns while behind it. A 3-voter cluster never
    /// elects a leader missing a committed entry (the `regress_r2::p1_2` scenario for
    /// every batch boundary).
    #[test]
    #[ignore = "crash proof: implement with batching (item 2)"]
    fn truncated_wal_after_every_acked_batch_refuses_votes_behind_the_ack() {
        // For each batch b: snapshot images, ack b, corrupt b's frames, reopen, run an
        // election with the lagging peer; assert every committed entry survives.
    }

    /// I4: after any crash point, a restarted replica re-applies only `<= HS.commit`
    /// (clamped to the recovered log), on the same history. Every entry it applies is
    /// committed on a quorum.
    #[test]
    #[ignore = "crash proof: implement with batching (item 2)"]
    fn reapply_after_restart_never_exceeds_quorum_durable_commit() {
        // Compare the applied (key, rev) stream after restart with the pre-crash prefix.
    }

    /// The VM harness: real files, kill -9 at each sync point H1..O1, and a
    /// fault-injected torn write at each one. Each run is followed by restart, a
    /// randomized election and a client workload. The assertions: no lost vote, no term
    /// regression, no lost acknowledged write.
    #[test]
    #[ignore = "crash proof: implement with batching (item 2)"]
    fn kill9_and_torn_write_at_every_sync_point_loses_no_vote_and_no_acked_write() {
        // Driven by the cloud-VM crash rig; enumerates every sync point in the table.
    }

    /// Op-count probe: a watermark-advancing batch performs 1 WAL write plus 1 `"WM"`
    /// write (no `rename`, no directory `fsync`, no snapshot-mutex acquisition). Today it
    /// performs 1 WAL write plus the 4-step `"HL"` publish.
    #[test]
    #[ignore = "crash proof: implement with batching (item 2)"]
    fn durable_ops_per_batch_drop_from_sidecar_publish_to_one_mark_write() {
        // Counting CheckpointStore / BlockStore wrappers; budget consts pinned by owner.
    }
}
