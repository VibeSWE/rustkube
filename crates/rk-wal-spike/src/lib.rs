//! # `rk-wal-spike` — `spike-nvme-wal` (Phase 0, Track 01)
//!
//! Evidence crate for ADR-001 / ADR-023 WAL storage physics. It implements — and measures —
//! the exact engine `rk-wal` will productise:
//!
//! * [`io`]: recycled 64 MiB segments, preallocated by **zero-filling** (real extents) inside a
//!   directory marked `FS_NOCOW_FL` (`chattr +C` via `FS_IOC_SETFLAGS`) *before* any segment
//!   exists, with verified fallback ([`NocowStatus`]) on ext4/xfs/tmpfs; safe `O_DIRECT`
//!   aligned buffers; the four [`SyncMode`]s.
//! * [`frame`]: 4 KiB-aligned frames carrying CRC32C + global monotonic `seq` + record index +
//!   **segment epoch** tag; a 4 KiB segment header per activation. Layout pinned by the
//!   `golden_frame_and_segment_header_bytes` test.
//! * [`wal`]: adaptive group commit whose batch window is *the in-flight durable write*
//!   (zero sleeps, zero timers), ring recycling with epoch bump, seal-on-open recovery.
//! * [`probe`]: the start-up sync-mode probe and its selection rule.
//! * [`recovery`]: a pure scan over segment images; truncates at the first bad frame.
//! * [`mod@bench`] + `src/bin/rk-wal-spike-bench.rs`: sparse / burst workloads and the
//!   background I/O + memory (zram) stressors used for the tables below.
//!
//! Tier-1 CI runs the deterministic unit / recovery / regression tests plus the `proptest`
//! suites unprivileged in a few seconds. The probe/benchmark smoke test only runs
//! with `RK_WAL_SPIKE_BENCH=1` (optionally `RK_WAL_SPIKE_DIR=<dir on the volume under test>`);
//! the loopback / LUKS volume matrix is driven by root on a throwaway VM with the bench binary.
//!
//! ## Verdict (exit criteria of `spike-nvme-wal`)
//!
//! | criterion | result |
//! |---|---|
//! | p95 ≤ 50 ms normal | **Met on every volume, mode and workload.** Worst normal p95 was 24.2 ms (loop LUKS2+btrfs NOCOW, burst32, FUA through a loop device with no native FUA). Raw-PD btrfs/LUKS2+btrfs ≤ 10.6 ms, ext4 ≤ 3.1 ms, workstation NVMe LUKS2+btrfs ≤ 3.9 ms. |
//! | p95 ≤ 250 ms stressed **or a documented fallback** | **Met with the documented fallback; partly met without it.** Raw PD, unisolated stress, probe-selected mode: btrfs NOCOW sparse 6.9 / burst32 217.8 ms, LUKS2+btrfs NOCOW sparse 9.0 / burst32 196.3 ms (both under 250), but p99 reaches 0.3–1.2 s, and the loop and ext4 arms exceed 250 ms. **Fallback (measured):** put the noisy writers in a cgroup v2 with `io.max wbps` (60 MB/s here, ≈ 40 % of the device budget). Stressed p95 then drops to **3.6 / 7.5 ms** (btrfs) and **4.4 / 8.4 ms** (LUKS2+btrfs), and p99 to **5.1 / 23.1 ms** and **9.3 / 11.4 ms** (sparse / burst32). The unisolated external-process control under the same harness shows p95 up to 425 ms and p99 455–1385 ms. In HA mode the parallel leader WAL + replication (ADR-001 §2.1) additionally masks one stalled disk. |
//! | sync mode decision recorded | **Yes**, see "Sync-mode decision" below. |
//!
//! **Scope:** these cloud-sandbox and loopback numbers validate the engine, the probe and the
//! fallback rules. They are **not** the reference-node-2 NVMe numbers. A GCP Persistent Disk is
//! network block storage with a ~0.5 ms FUA floor and a ~150 MB/s write budget that the
//! stressor saturates. The **physical mini-PC NVMe (btrfs on LUKS2, DRAM-less, live K3s etcd)
//! numbers remain for the later homelab hardware gate**, which re-runs exactly this binary.
//! One unstressed data point from a workstation with the same hardware class (DRAM-less Kingston
//! NV2 NVMe, LUKS2, btrfs, zram) is included as a preview. `rk-wal`'s own exit criterion "p95
//! within spike budget on test node" binds to that gate.
//!
//! ## Sync-mode decision
//!
//! 1. **`rk-wal` runs the start-up probe ([`probe`]) on every start and uses its pick.** The
//!    preference order is ADR-023's **`O_DIRECT` + `pwritev2(RWF_DSYNC)`** →
//!    `O_DIRECT|O_DSYNC` → `O_DIRECT` + `fdatasync` → buffered + `fdatasync`. A 15 % p50 tie
//!    band plus a "p99 ≤ 2× best p99" guard break ties toward `RWF_DSYNC`. The probe selects
//!    the **fastest syscall strategy on this stack**; it does not prove the device performs a
//!    native FUA write. Native FUA is block-layer evidence recorded separately for each test
//!    bed (GCP PD `queue/fua=1`; dm-linear and dm-crypt pass FUA through). On those stacks the
//!    `RWF_DSYNC` default won or tied; on ext4 it is 26 % faster than `fdatasync` (0.625 vs
//!    0.848 ms p50).
//! 2. **The probe is not ceremonial.** On stacks without native FUA (a `loop` device here; also
//!    some USB/SATA bridges and older dm targets), the block layer emulates FUA as
//!    write + post-flush. `RWF_DSYNC`/`O_DSYNC` then cost about **2×** `fdatasync`: 10.2 vs
//!    5.7 ms on loop btrfs NOCOW, and the same pattern on loop LUKS2. The probe picked
//!    `direct+fdatasync` there every time. On the workstation NVMe+LUKS2 NOCOW it also picked
//!    `fdatasync` (0.77 vs 1.03 ms).
//! 3. **Across all 30 probe runs the pick was within 1.26× of the best workload p50.** Picks
//!    among modes closer than the band flip between runs, which is harmless. Under stress, the
//!    differences in tail latency between modes come from stall timing, not from the mode: each
//!    mode is measured in a different window of the stressor.
//! 4. **Keep `O_DIRECT`.** Buffered + `fdatasync` has a competitive p50, but under memory
//!    pressure it exposes the WAL to page-cache reclaim and dirty throttling. It had the worst
//!    stressed tails in several arms (ext4 sparse p95 277 vs 143 ms; loop LUKS2 burst p95 1256 vs
//!    449 ms). It stays only as the universal last-resort fallback (tmpfs/overlay/FUSE).
//! 5. **Pitfall recorded:** rustix 1.1.6 `OFlags::DSYNC` is `O_SYNC` on the `linux_raw` backend
//!    (it carries `__O_SYNC`). See [`io::O_DSYNC_ONLY`] and the `o_dsync_is_not_o_sync` test.
//!
//! ## Other measured findings
//!
//! * **NOCOW vs CoW:** on a freshly made filesystem there is **no measurable unstressed
//!   difference**: raw PD 2.85 vs 2.87 ms, raw-PD LUKS2 3.23 vs 3.41 ms, workstation 0.77 vs
//!   0.85 ms. Stressed tails do not separate them consistently either. The CoW penalty ADR-001
//!   targets comes from **aging**: extent fragmentation of a 64 MiB file rewritten in 4 KiB frames,
//!   csum-tree and extent-tree growth, and allocation on a nearly full volume. Minutes on a fresh
//!   volume cannot show that; it is a homelab-gate item (hours of WAL churn on the real volume).
//!   NOCOW stays mandatory for the reasons ADR-001 gives, plus two measured properties:
//!   in-place overwrites need no allocation in the commit path, and `nodatasum` makes the frame
//!   CRC32C the only integrity check, which the format provides.
//! * **btrfs vs ext4:** on the same PD, btrfs DSYNC costs **~4.5×** ext4 (2.8 vs 0.63 ms p50). The
//!   extra cost is btrfs's sync path (log tree and ordering flushes). `noatime,lazytime`
//!   recovers only ~10 % (2.44 / 2.92 ms). Recommend `lazytime` on the WAL subvolume; it is
//!   cheap but not decisive.
//! * **dm-crypt (LUKS2, aes-xts-plain64, `--sector-size 4096`)** adds ~0.4–0.5 ms p50 on raw PD
//!   (FUA 3.23 vs 2.75 ms) and passes FUA through. `dm-crypt` was loadable on the GCP kernel
//!   (`7.0.0-1018-gcp`). The 4 KiB LUKS sector size **requires a 4 KiB-aligned device size**:
//!   `luksFormat` refused the 957 350 400-byte partition, so a trimmed `dm-linear` went underneath.
//! * **Capping dirty memory is not a fallback** (`vm.dirty_bytes=64M`,
//!   `dirty_background_bytes=16M`). It made things worse: sparse p50 rose from 3.2 to 16.2 ms
//!   (btrfs) and stressed p95 reached 600 ms (LUKS2). The stressor then saturates the device
//!   continuously instead of in bursts. Isolate with `io.max` / `io.latency` instead.
//! * **Group commit is self-clocking.** With 32 closed-loop writers, batches settle at W/2 = 16
//!   records (two cohorts alternate around the single in-flight write), max 31–32. Burst p50 ≈
//!   2× sparse p50, the optimum for pipeline depth 1. That is ~5 000 durable commits/s on
//!   PD-btrfs and ~18 700/s on PD-ext4, with zero timers. Optional `rk-wal` follow-up: pipeline
//!   depth 2 (issue frame N+1 while N is in flight, ack in order). Recovery already truncates at
//!   the first bad frame, so a durable N+1 behind a torn N is simply dropped, never acked.
//! * **zram pressure was light:** the hog pinned 13.0–13.4 GiB (13 312–13 696 MiB) of 15.6 GiB
//!   with an 8 GiB zstd zram swap active, mostly evicting page cache. Swap-in/out storms are
//!   another homelab-gate item.
//!
//! ## `rk-wal` handoff contract
//!
//! 1. **Directory:** create it, then `FS_IOC_SETFLAGS |= FS_NOCOW_FL` **before** any segment
//!    exists, then re-read the flag. On ext4/xfs/tmpfs record `NocowStatus::Unsupported` or
//!    `Ignored` and continue; those overwrite in place anyway. Report the **effective** `+C` of
//!    each segment inode (`FS_IOC_GETFLAGS` after create *and* reuse, [`io::EffectiveNocow`]),
//!    never the request: a reused CoW segment stays CoW, and an inherited `+C` is not "off".
//! 2. **Segments:** a ring of N ≥ 2 × 64 MiB files, **zero-filled with real writes** (not
//!    `fallocate`: unwritten extents make each first overwrite a metadata transaction), then
//!    `fsync` the file and the directory. A slot is reused only after its last record is
//!    covered by a checkpoint. The spike recycles round-robin; `rk-wal` must gate reuse.
//! 3. **Activation:** each (re)activation bumps a directory-global `epoch` and durably writes a
//!    4 KiB segment header `{magic RKWS, ver 1, epoch, slot, base_seq, base_index,
//!    segment_len, crc32c}` at offset 0. Frames start at 4096.
//! 4. **Frames:** `{magic RKWF, ver 1, flags, hdr_len 48, epoch, seq, first_index,
//!    payload_len, record_count, frame_len, crc32c(hdr[0..44] ++ payload)}` + records
//!    `(u32 len, bytes)*`, zero-padded to 4 KiB. One frame = one batch = one durable write.
//!    The bytes are pinned by `golden_frame_and_segment_header_bytes`.
//! 5. **Group commit:** enqueue under a lock. If nothing is in flight, become leader, take the
//!    whole queue, write it with the lock released, publish `durable_index`, `notify_all`. No
//!    sleeps or timers. Cap a batch (for example 1 MiB) so one frame never exceeds the free space
//!    left in a segment.
//! 6. **Recovery:** order segments by epoch. Scan each, stopping at the **first** frame that fails
//!    structure, CRC, epoch, seq, index or record framing. A later segment must continue
//!    `(seq, index)` exactly, otherwise it is a chain break: a single voter refuses to start;
//!    an HA voter truncates and re-fetches from the leader. Never skip a bad frame.
//! 7. **Seal on open:** never append into a recovered segment. Activate the next slot with
//!    `max_epoch + 1`. This fences torn-tail leftovers without zeroing them.
//! 8. **Probe:** as specified in [`probe`]. Log every probe line once. Refuse to start if no
//!    mode is durable, on a volatile filesystem (`tmpfs`/`ramfs`), or with zero iterations.
//!    The read-back is a coherency check, not a power-loss proof.
//! 9. **Operational fallback for the stressed budget:** the node agent puts image pulls,
//!    container writable layers and log writers into cgroups with `io.max` (or `io.latency`)
//!    on the WAL device. Do **not** rely on `vm.dirty_*` caps. In HA, quorum masking covers
//!    one stalled disk.
//! 10. **Single writer:** hold a non-blocking exclusive `flock` on the WAL directory for the
//!     writer's lifetime, taken **before** recovery; a second opener fails with `WouldBlock`
//!     instead of double-acknowledging the same index.
//! 11. **Recover before mutate:** validate existing segments (canonical `seg-NNNN.wal` matched
//!     on raw bytes so non-UTF-8 names are refused, regular file, no symlink, one distinct
//!     inode per slot, exact `segment_len`, slot inside the ring — shrinking `segments` is
//!     refused) and run recovery before setting NOCOW, creating *missing* slots (atomically,
//!     `.tmp` + `RENAME_NOREPLACE`) or writing any header. Never delete or recreate an existing
//!     segment. A non-zero corrupt block 0 or any chain break refuses start-up with
//!     `InvalidData` and leaves every byte on disk untouched (corruption evidence preserved).
//! 12. **Durable directory creation:** after creating the WAL directory (or missing ancestors)
//!     `fsync` each new directory's parent so the entry itself survives a crash.
//! 13. **Bounded frames / non-sticky validation:** reject a record larger than
//!     `min(1 MiB, segment_len - 4096) - 48 - 4` before consuming an index (non-sticky
//!     `InvalidInput`), so no frame — not even a lone record's — exceeds the 1 MiB cap;
//!     split a large queue into consecutive frames of at most `min(1 MiB, segment_len - 4096)`.
//!     Release scratch buffers above 64 KiB once the queue drains. The writer keeps only a
//!     recovery summary; record payloads are handed to the caller once
//!     ([`Wal::open_with_records`]).
//!
//! ## Test bed (ephemeral `gboat` `large` VM, deleted after the run)
//!
//! * GCP `large` Spot VM (8 vCPU, 15.6 GiB), Ubuntu 24.04.5, kernel `7.0.0-1018-gcp`, root.
//!   Boot disk `PersistentDisk` 111 GiB: `fua=1`, `write_cache=write back`, 512 B logical /
//!   4 KiB physical, scheduler `none`. `btrfs-progs 6.6.3`, `cryptsetup 2.7.0`. The `dm_crypt`,
//!   `btrfs` and `zram` modules all loaded; 8 GiB zstd zram swap.
//! * **Loop arms:** 6 GiB zero-filled images on the ext4 root,
//!   `losetup --direct-io=on --sector-size 4096`; `mkfs.btrfs` defaults (`ssd`,
//!   `space_cache=v2`). LUKS2 arms use `luksFormat --type luks2 --sector-size 4096`
//!   (aes-xts-plain64). Loop flushes become an `fsync` of the backing file (~5 ms floor), so
//!   compare loop arms only with each other.
//! * **Raw-PD arms (`pd-*`):** btrfs or LUKS2+btrfs directly on the unused 913 MiB `/boot`
//!   partition (via a 4 KiB-trimmed `dm-linear` for LUKS), with native FUA end to end.
//! * **`ext4-pd`:** a directory on the ext4 root. `FS_NOCOW_FL` reports `Unsupported`, the
//!   graceful-fallback path.
//! * **Workload:** 1 KiB records; 2 × 64 MiB segments; sparse = 500 sequential durable appends;
//!   burst32 = 32 threads × 50 appends. Latency is enqueue → durable.
//! * **Stress (`io+mem`):** same-filesystem buffered 4 MiB sequential writer with an
//!   `fdatasync` every 256 MiB (2 GiB file on loop, 256 MiB on raw PD), 4 KiB random
//!   `O_DIRECT` writer with an `fdatasync` every 32 writes, and an anonymous hog re-dirtying
//!   90 % of `MemAvailable`. 5 s warm-up, then probe and every mode. `+extstress` /
//!   `+iomax60` run the same stressor in a separate process inside cgroup `/noisy`, without
//!   and with `io.max wbps=62914560` on `8:0` and the dm devices.
//! * Sandbox `bx_y77qkpca` (`gboat new --type large`), 3 064 s billed (≈ $0.07), removed
//!   with `gboat rm` once the results were copied off.
//! * Reproduce: `cargo build --release -p rk-wal-spike` then, as root on the volume under test,
//!   `rk-wal-spike-bench --dir <mnt>/rkwal --label <name> --nocow on|off`.
//!
//! ## R2 audit polish (Astra 6.2 / DeepSeek 1017) re-verification
//!
//! The R2 changes (directory `flock`, recover-before-mutate open, corrupt-header refusal,
//! bounded multi-frame commits, probe hardening) do not touch the per-frame commit path for
//! batches under 1 MiB, so the tables below stand. Re-checked on a fresh ephemeral `gboat`
//! `large` VM (kernel `7.0.0-1018-gcp`, ext4 root on PD, deleted afterwards) with
//! `RK_WAL_SPIKE_BENCH=1 cargo test --release`: probe on ext4 → `direct+o_dsync` (all four
//! modes within 17 % p50, 0.35–0.41 ms); effective segment NOCOW `off` (`FS_IOC_GETFLAGS`
//! readable, `+C` unsupported); sparse p50 / p95 / p99 0.351 / 0.460 / 0.548 ms; burst32 (1 KiB)
//! 1.096 / 1.342 / 1.614 ms; burst32 × 64 KiB records 7.245 / 9.548 / 10.276 ms, committed as
//! 260 frames over 258 batches (max batch 28 records), zero errors.
//!
//! ## Summary: probe-selected mode per volume (ms)
//!
//! | volume | probe pick | sparse p50 / p95 / p99 | burst32 p50 / p95 / p99 | stressed probe pick | stressed sparse p50 / p95 / p99 | stressed burst32 p50 / p95 / p99 |
//! |---|---|---|---|---|---|---|
//! | `btrfs-nocow` | `direct+fdatasync` | 5.684 / 6.894 / 7.752 | 11.596 / 13.579 / 15.006 | `direct+fdatasync` | 5.960 / 316.327 / 830.142 | 12.111 / 739.871 / 886.149 |
//! | `btrfs-cow` | `direct+rwf_dsync` | 5.405 / 6.409 / 6.843 | 11.138 / 12.678 / 13.176 | `direct+rwf_dsync` | 5.974 / 71.626 / 1036.831 | 12.785 / 431.542 / 1398.683 |
//! | `luks-btrfs-nocow` | `direct+fdatasync` | 5.416 / 6.559 / 7.182 | 11.903 / 14.100 / 14.763 | `direct+fdatasync` | 5.966 / 71.490 / 1312.231 | 12.176 / 448.980 / 1361.724 |
//! | `luks-btrfs-cow` | `direct+o_dsync` | 6.323 / 7.782 / 8.657 | 13.984 / 16.491 / 19.409 | `direct+rwf_dsync` | 6.888 / 105.304 / 1265.467 | 14.300 / 1145.503 / 1382.800 |
//! | `ext4-pd` | `direct+rwf_dsync` | 0.625 / 0.865 / 1.064 | 1.712 / 2.437 / 2.899 | `direct+rwf_dsync` | 0.794 / 142.772 / 280.707 | 1.982 / 421.308 / 512.485 |
//! | `pd-btrfs-nocow` | `direct+fdatasync` | 2.846 / 3.885 / 4.486 | 7.091 / 9.868 / 10.892 | `direct+rwf_dsync` | 3.232 / 6.892 / 283.997 | 6.306 / 217.770 / 500.041 |
//! | `pd-btrfs-cow` | `direct+rwf_dsync` | 2.871 / 3.633 / 3.896 | 7.248 / 8.368 / 8.654 | `direct+rwf_dsync` | 2.508 / 4.310 / 378.709 | 5.682 / 319.281 / 1015.287 |
//! | `pd-btrfs-nocow+dirtycap` | — | — | — | `direct+rwf_dsync` | 16.166 / 222.880 / 307.621 | 125.647 / 389.388 / 451.088 |
//! | `pd-luks-btrfs-nocow` | `direct+rwf_dsync` | 3.230 / 4.168 / 4.546 | 6.482 / 7.790 / 8.317 | `direct+rwf_dsync` | 3.270 / 9.021 / 791.349 | 7.027 / 196.296 / 1195.502 |
//! | `pd-luks-btrfs-cow` | `direct+rwf_dsync` | 3.410 / 4.386 / 4.851 | 7.872 / 9.198 / 9.974 | `direct+rwf_dsync` | 3.001 / 5.416 / 688.431 | 6.989 / 40.179 / 914.788 |
//! | `pd-luks-btrfs-nocow+dirtycap` | — | — | — | `direct+fdatasync` | 3.861 / 636.280 / 796.495 | 9.165 / 1136.537 / 1277.982 |
//! | `pd-btrfs-nocow+lazytime` | `direct+rwf_dsync` | 2.442 / 3.008 / 3.322 | 5.416 / 7.248 / 8.245 | `direct+rwf_dsync` | 2.763 / 40.062 / 448.838 | 6.164 / 24.926 / 655.153 |
//! | `pd-luks-btrfs-nocow+lazytime` | `direct+o_dsync` | 3.023 / 3.852 / 4.528 | 6.423 / 7.578 / 8.122 | `direct+rwf_dsync` | 2.957 / 5.871 / 817.866 | 6.049 / 8.606 / 691.408 |
//! | `pd-btrfs-nocow+extstress` | — | — | — | `direct+rwf_dsync` | 2.657 / 138.410 / 454.359 | 5.686 / 425.241 / 468.660 |
//! | `pd-btrfs-nocow+iomax60` | — | — | — | `direct+rwf_dsync` | 2.737 / 3.643 / 5.091 | 6.099 / 7.541 / 23.064 |
//! | `pd-luks-btrfs-nocow+extstress` | — | — | — | `direct+rwf_dsync` | 3.014 / 10.493 / 728.039 | 6.433 / 14.319 / 1385.061 |
//! | `pd-luks-btrfs-nocow+iomax60` | — | — | — | `direct+rwf_dsync` | 3.112 / 4.368 / 9.328 | 6.696 / 8.382 / 11.405 |
//! | `ws-nvme-luks-btrfs-nocow-on` | `direct+fdatasync` | 0.771 / 1.612 / 2.475 | 1.739 / 3.042 / 4.984 | — | — | — |
//! | `ws-nvme-luks-btrfs-nocow-off` | `direct+rwf_dsync` | 0.854 / 1.588 / 3.082 | 1.953 / 3.275 / 3.590 | — | — | — |
//!
//! ## Full per-mode tables (ms; `avg batch` = records per durable write in burst32)
//!
//! `btrfs-nocow` / stress=none / probe → `direct+fdatasync`
//!
//! | mode | sparse p50 | p95 | p99 | burst32 p50 | p95 | p99 | avg batch |
//! |---|---:|---:|---:|---:|---:|---:|---:|
//! | `direct+rwf_dsync` | 10.182 | 12.188 | 13.190 | 20.360 | 24.026 | 25.179 | 16.0 |
//! | `direct+o_dsync` | 10.714 | 13.061 | 14.745 | 19.408 | 23.716 | 25.240 | 16.0 |
//! | `direct+fdatasync` | 5.684 | 6.894 | 7.752 | 11.596 | 13.579 | 15.006 | 16.0 |
//! | `buffered+fdatasync` | 5.289 | 6.165 | 6.530 | 10.735 | 12.448 | 12.994 | 16.0 |
//!
//! `btrfs-nocow` / stress=io+mem / probe → `direct+fdatasync`
//! (seq 25856 MiB, 24204 rand, 13504 MiB pinned, 166 s)
//!
//! | mode | sparse p50 | p95 | p99 | burst32 p50 | p95 | p99 | avg batch |
//! |---|---:|---:|---:|---:|---:|---:|---:|
//! | `direct+rwf_dsync` | 11.096 | 439.303 | 1316.884 | 22.292 | 1311.723 | 1394.864 | 16.0 |
//! | `direct+o_dsync` | 10.465 | 649.637 | 1175.435 | 21.283 | 747.670 | 1377.572 | 16.0 |
//! | `direct+fdatasync` | 5.960 | 316.327 | 830.142 | 12.111 | 739.871 | 886.149 | 16.0 |
//! | `buffered+fdatasync` | 5.462 | 319.950 | 693.713 | 12.476 | 517.262 | 1140.018 | 16.0 |
//!
//! `btrfs-cow` / stress=none / probe → `direct+rwf_dsync`
//!
//! | mode | sparse p50 | p95 | p99 | burst32 p50 | p95 | p99 | avg batch |
//! |---|---:|---:|---:|---:|---:|---:|---:|
//! | `direct+rwf_dsync` | 5.405 | 6.409 | 6.843 | 11.138 | 12.678 | 13.176 | 16.0 |
//! | `direct+o_dsync` | 5.656 | 6.839 | 7.874 | 11.620 | 13.372 | 13.860 | 16.0 |
//! | `direct+fdatasync` | 5.397 | 6.557 | 7.038 | 12.083 | 14.243 | 15.268 | 16.0 |
//! | `buffered+fdatasync` | 5.769 | 6.848 | 7.422 | 12.092 | 13.643 | 14.406 | 16.0 |
//!
//! `btrfs-cow` / stress=io+mem / probe → `direct+rwf_dsync`
//! (seq 19356 MiB, 18676 rand, 13504 MiB pinned, 124 s)
//!
//! | mode | sparse p50 | p95 | p99 | burst32 p50 | p95 | p99 | avg batch |
//! |---|---:|---:|---:|---:|---:|---:|---:|
//! | `direct+rwf_dsync` | 5.974 | 71.626 | 1036.831 | 12.785 | 431.542 | 1398.683 | 16.0 |
//! | `direct+o_dsync` | 6.085 | 119.664 | 964.860 | 14.953 | 929.883 | 1267.990 | 16.0 |
//! | `direct+fdatasync` | 6.036 | 217.712 | 1033.873 | 12.698 | 276.464 | 1260.115 | 16.0 |
//! | `buffered+fdatasync` | 6.161 | 294.200 | 861.641 | 16.637 | 763.073 | 1387.945 | 16.0 |
//!
//! `luks-btrfs-nocow` / stress=none / probe → `direct+fdatasync`
//!
//! | mode | sparse p50 | p95 | p99 | burst32 p50 | p95 | p99 | avg batch |
//! |---|---:|---:|---:|---:|---:|---:|---:|
//! | `direct+rwf_dsync` | 10.891 | 13.903 | 21.069 | 21.496 | 24.226 | 26.083 | 16.0 |
//! | `direct+o_dsync` | 10.556 | 12.482 | 13.154 | 19.530 | 23.252 | 24.257 | 16.0 |
//! | `direct+fdatasync` | 5.416 | 6.559 | 7.182 | 11.903 | 14.100 | 14.763 | 16.0 |
//! | `buffered+fdatasync` | 5.761 | 7.016 | 7.405 | 12.194 | 13.575 | 14.002 | 16.0 |
//!
//! `luks-btrfs-nocow` / stress=io+mem / probe → `direct+fdatasync`
//! (seq 29084 MiB, 22418 rand, 13568 MiB pinned, 183 s)
//!
//! | mode | sparse p50 | p95 | p99 | burst32 p50 | p95 | p99 | avg batch |
//! |---|---:|---:|---:|---:|---:|---:|---:|
//! | `direct+rwf_dsync` | 11.220 | 410.699 | 1387.228 | 23.105 | 1394.458 | 1400.763 | 16.0 |
//! | `direct+o_dsync` | 11.544 | 867.145 | 1384.880 | 24.311 | 1396.354 | 1404.078 | 16.0 |
//! | `direct+fdatasync` | 5.966 | 71.490 | 1312.231 | 12.176 | 448.980 | 1361.724 | 16.0 |
//! | `buffered+fdatasync` | 6.124 | 64.520 | 1311.759 | 16.457 | 1255.963 | 1389.812 | 16.0 |
//!
//! `luks-btrfs-cow` / stress=none / probe → `direct+o_dsync`
//!
//! | mode | sparse p50 | p95 | p99 | burst32 p50 | p95 | p99 | avg batch |
//! |---|---:|---:|---:|---:|---:|---:|---:|
//! | `direct+rwf_dsync` | 7.095 | 8.973 | 9.931 | 14.389 | 16.862 | 18.596 | 16.0 |
//! | `direct+o_dsync` | 6.323 | 7.782 | 8.657 | 13.984 | 16.491 | 19.409 | 16.0 |
//! | `direct+fdatasync` | 6.386 | 7.813 | 8.962 | 13.233 | 15.731 | 17.240 | 16.0 |
//! | `buffered+fdatasync` | 6.409 | 7.623 | 8.442 | 13.114 | 15.202 | 15.830 | 16.0 |
//!
//! `luks-btrfs-cow` / stress=io+mem / probe → `direct+rwf_dsync`
//! (seq 22688 MiB, 16883 rand, 13504 MiB pinned, 144 s)
//!
//! | mode | sparse p50 | p95 | p99 | burst32 p50 | p95 | p99 | avg batch |
//! |---|---:|---:|---:|---:|---:|---:|---:|
//! | `direct+rwf_dsync` | 6.888 | 105.304 | 1265.467 | 14.300 | 1145.503 | 1382.800 | 16.0 |
//! | `direct+o_dsync` | 6.898 | 77.588 | 1228.332 | 16.339 | 951.291 | 1419.680 | 16.0 |
//! | `direct+fdatasync` | 7.112 | 79.633 | 1295.019 | 15.074 | 1112.727 | 1314.747 | 16.0 |
//! | `buffered+fdatasync` | 7.442 | 204.183 | 1299.986 | 16.058 | 1275.736 | 1385.155 | 16.0 |
//!
//! `ext4-pd` / stress=none / probe → `direct+rwf_dsync`
//!
//! | mode | sparse p50 | p95 | p99 | burst32 p50 | p95 | p99 | avg batch |
//! |---|---:|---:|---:|---:|---:|---:|---:|
//! | `direct+rwf_dsync` | 0.625 | 0.865 | 1.064 | 1.712 | 2.437 | 2.899 | 14.8 |
//! | `direct+o_dsync` | 0.627 | 0.950 | 1.115 | 1.723 | 2.512 | 2.938 | 14.6 |
//! | `direct+fdatasync` | 0.848 | 1.174 | 1.373 | 2.143 | 3.083 | 3.655 | 14.8 |
//! | `buffered+fdatasync` | 0.804 | 1.217 | 1.467 | 2.201 | 2.951 | 3.466 | 15.2 |
//!
//! `ext4-pd` / stress=io+mem / probe → `direct+rwf_dsync`
//! (seq 11872 MiB, 3553 rand, 13376 MiB pinned, 69 s)
//!
//! | mode | sparse p50 | p95 | p99 | burst32 p50 | p95 | p99 | avg batch |
//! |---|---:|---:|---:|---:|---:|---:|---:|
//! | `direct+rwf_dsync` | 0.794 | 142.772 | 280.707 | 1.982 | 421.308 | 512.485 | 15.0 |
//! | `direct+o_dsync` | 0.677 | 141.972 | 280.387 | 1.987 | 422.147 | 470.085 | 15.0 |
//! | `direct+fdatasync` | 0.777 | 184.943 | 283.513 | 2.509 | 489.968 | 561.180 | 15.3 |
//! | `buffered+fdatasync` | 0.708 | 277.309 | 281.946 | 2.180 | 512.756 | 795.248 | 15.0 |
//!
//! `pd-btrfs-nocow` / stress=none / probe → `direct+fdatasync`
//!
//! | mode | sparse p50 | p95 | p99 | burst32 p50 | p95 | p99 | avg batch |
//! |---|---:|---:|---:|---:|---:|---:|---:|
//! | `direct+rwf_dsync` | 2.748 | 3.873 | 4.592 | 6.146 | 9.739 | 11.023 | 16.0 |
//! | `direct+o_dsync` | 2.656 | 3.721 | 4.487 | 6.439 | 8.405 | 9.749 | 16.0 |
//! | `direct+fdatasync` | 2.846 | 3.885 | 4.486 | 7.091 | 9.868 | 10.892 | 16.0 |
//! | `buffered+fdatasync` | 2.751 | 3.664 | 4.350 | 6.915 | 8.537 | 9.065 | 16.0 |
//!
//! `pd-btrfs-nocow` / stress=io+mem / probe → `direct+rwf_dsync`
//! (seq 9620 MiB, 11896 rand, 13440 MiB pinned, 63 s)
//!
//! | mode | sparse p50 | p95 | p99 | burst32 p50 | p95 | p99 | avg batch |
//! |---|---:|---:|---:|---:|---:|---:|---:|
//! | `direct+rwf_dsync` | 3.232 | 6.892 | 283.997 | 6.306 | 217.770 | 500.041 | 16.0 |
//! | `direct+o_dsync` | 2.790 | 131.412 | 273.801 | 5.658 | 323.257 | 589.049 | 16.0 |
//! | `direct+fdatasync` | 2.657 | 76.479 | 388.830 | 5.595 | 25.927 | 1051.107 | 16.0 |
//! | `buffered+fdatasync` | 2.648 | 153.467 | 356.577 | 5.553 | 69.304 | 1207.489 | 16.0 |
//!
//! `pd-btrfs-cow` / stress=none / probe → `direct+rwf_dsync`
//!
//! | mode | sparse p50 | p95 | p99 | burst32 p50 | p95 | p99 | avg batch |
//! |---|---:|---:|---:|---:|---:|---:|---:|
//! | `direct+rwf_dsync` | 2.871 | 3.633 | 3.896 | 7.248 | 8.368 | 8.654 | 16.0 |
//! | `direct+o_dsync` | 2.921 | 3.552 | 3.858 | 7.002 | 8.311 | 8.741 | 16.0 |
//! | `direct+fdatasync` | 2.805 | 3.528 | 4.057 | 6.546 | 7.643 | 8.267 | 16.0 |
//! | `buffered+fdatasync` | 3.057 | 3.753 | 4.164 | 5.773 | 7.547 | 8.242 | 16.0 |
//!
//! `pd-btrfs-cow` / stress=io+mem / probe → `direct+rwf_dsync`
//! (seq 9216 MiB, 11818 rand, 13376 MiB pinned, 60 s)
//!
//! | mode | sparse p50 | p95 | p99 | burst32 p50 | p95 | p99 | avg batch |
//! |---|---:|---:|---:|---:|---:|---:|---:|
//! | `direct+rwf_dsync` | 2.508 | 4.310 | 378.709 | 5.682 | 319.281 | 1015.287 | 16.0 |
//! | `direct+o_dsync` | 2.554 | 4.569 | 388.820 | 5.502 | 10.372 | 534.214 | 16.0 |
//! | `direct+fdatasync` | 2.605 | 4.626 | 552.168 | 5.581 | 375.443 | 526.302 | 16.0 |
//! | `buffered+fdatasync` | 2.634 | 4.445 | 388.908 | 5.766 | 73.238 | 659.046 | 16.0 |
//!
//! `pd-btrfs-nocow+dirtycap` / stress=io+mem / probe → `direct+rwf_dsync`
//! (seq 33100 MiB, 9444 rand, 13696 MiB pinned, 200 s)
//!
//! | mode | sparse p50 | p95 | p99 | burst32 p50 | p95 | p99 | avg batch |
//! |---|---:|---:|---:|---:|---:|---:|---:|
//! | `direct+rwf_dsync` | 16.166 | 222.880 | 307.621 | 125.647 | 389.388 | 451.088 | 16.0 |
//! | `direct+o_dsync` | 27.122 | 200.759 | 312.093 | 102.885 | 326.123 | 426.404 | 15.8 |
//! | `direct+fdatasync` | 52.750 | 241.687 | 326.153 | 124.701 | 361.585 | 505.041 | 16.0 |
//! | `buffered+fdatasync` | 47.649 | 225.508 | 330.446 | 128.773 | 381.534 | 446.249 | 16.0 |
//!
//! `pd-luks-btrfs-nocow` / stress=none / probe → `direct+rwf_dsync`
//!
//! | mode | sparse p50 | p95 | p99 | burst32 p50 | p95 | p99 | avg batch |
//! |---|---:|---:|---:|---:|---:|---:|---:|
//! | `direct+rwf_dsync` | 3.230 | 4.168 | 4.546 | 6.482 | 7.790 | 8.317 | 16.0 |
//! | `direct+o_dsync` | 3.337 | 4.405 | 5.279 | 7.141 | 9.310 | 12.007 | 16.0 |
//! | `direct+fdatasync` | 3.341 | 4.249 | 5.260 | 7.966 | 10.570 | 11.197 | 16.0 |
//! | `buffered+fdatasync` | 3.118 | 4.067 | 4.584 | 6.238 | 7.751 | 8.849 | 16.0 |
//!
//! `pd-luks-btrfs-nocow` / stress=io+mem / probe → `direct+rwf_dsync`
//! (seq 12288 MiB, 10592 rand, 13440 MiB pinned, 78 s)
//!
//! | mode | sparse p50 | p95 | p99 | burst32 p50 | p95 | p99 | avg batch |
//! |---|---:|---:|---:|---:|---:|---:|---:|
//! | `direct+rwf_dsync` | 3.270 | 9.021 | 791.349 | 7.027 | 196.296 | 1195.502 | 16.0 |
//! | `direct+o_dsync` | 3.252 | 6.333 | 721.859 | 6.642 | 209.780 | 909.120 | 16.0 |
//! | `direct+fdatasync` | 3.029 | 6.760 | 786.826 | 7.327 | 10.387 | 763.562 | 16.0 |
//! | `buffered+fdatasync` | 3.206 | 6.038 | 798.696 | 7.183 | 22.783 | 1080.636 | 16.0 |
//!
//! `pd-luks-btrfs-cow` / stress=none / probe → `direct+rwf_dsync`
//!
//! | mode | sparse p50 | p95 | p99 | burst32 p50 | p95 | p99 | avg batch |
//! |---|---:|---:|---:|---:|---:|---:|---:|
//! | `direct+rwf_dsync` | 3.410 | 4.386 | 4.851 | 7.872 | 9.198 | 9.974 | 16.0 |
//! | `direct+o_dsync` | 3.146 | 3.925 | 4.213 | 7.054 | 9.188 | 9.848 | 16.0 |
//! | `direct+fdatasync` | 3.696 | 4.953 | 6.059 | 8.187 | 10.198 | 10.948 | 16.0 |
//! | `buffered+fdatasync` | 3.020 | 3.909 | 4.290 | 6.537 | 7.895 | 8.955 | 16.0 |
//!
//! `pd-luks-btrfs-cow` / stress=io+mem / probe → `direct+rwf_dsync`
//! (seq 10292 MiB, 11149 rand, 13312 MiB pinned, 67 s)
//!
//! | mode | sparse p50 | p95 | p99 | burst32 p50 | p95 | p99 | avg batch |
//! |---|---:|---:|---:|---:|---:|---:|---:|
//! | `direct+rwf_dsync` | 3.001 | 5.416 | 688.431 | 6.989 | 40.179 | 914.788 | 16.0 |
//! | `direct+o_dsync` | 3.100 | 5.354 | 637.319 | 6.355 | 11.388 | 672.185 | 16.0 |
//! | `direct+fdatasync` | 3.017 | 5.647 | 666.333 | 6.750 | 210.848 | 726.515 | 16.0 |
//! | `buffered+fdatasync` | 3.017 | 6.118 | 631.961 | 6.436 | 243.289 | 959.141 | 16.0 |
//!
//! `pd-luks-btrfs-nocow+dirtycap` / stress=io+mem / probe → `direct+fdatasync`
//! (seq 50196 MiB, 9410 rand, 13696 MiB pinned, 301 s)
//!
//! | mode | sparse p50 | p95 | p99 | burst32 p50 | p95 | p99 | avg batch |
//! |---|---:|---:|---:|---:|---:|---:|---:|
//! | `direct+rwf_dsync` | 3.685 | 611.168 | 819.889 | 11.294 | 998.287 | 1291.418 | 15.8 |
//! | `direct+o_dsync` | 4.017 | 595.672 | 816.346 | 11.971 | 1119.196 | 1327.655 | 16.0 |
//! | `direct+fdatasync` | 3.861 | 636.280 | 796.495 | 9.165 | 1136.537 | 1277.982 | 16.0 |
//! | `buffered+fdatasync` | 3.583 | 614.602 | 779.368 | 11.534 | 1037.997 | 1331.371 | 16.0 |
//!
//! `pd-btrfs-nocow+lazytime` / stress=none / probe → `direct+rwf_dsync`
//!
//! | mode | sparse p50 | p95 | p99 | burst32 p50 | p95 | p99 | avg batch |
//! |---|---:|---:|---:|---:|---:|---:|---:|
//! | `direct+rwf_dsync` | 2.442 | 3.008 | 3.322 | 5.416 | 7.248 | 8.245 | 16.0 |
//! | `direct+o_dsync` | 2.176 | 2.727 | 2.961 | 4.810 | 5.689 | 6.159 | 16.0 |
//! | `direct+fdatasync` | 2.281 | 2.846 | 3.121 | 5.303 | 6.300 | 6.707 | 16.0 |
//! | `buffered+fdatasync` | 2.375 | 3.083 | 3.402 | 5.101 | 6.785 | 7.340 | 16.0 |
//!
//! `pd-btrfs-nocow+lazytime` / stress=io+mem / probe → `direct+rwf_dsync`
//! (seq 9840 MiB, 11006 rand, 13312 MiB pinned, 63 s)
//!
//! | mode | sparse p50 | p95 | p99 | burst32 p50 | p95 | p99 | avg batch |
//! |---|---:|---:|---:|---:|---:|---:|---:|
//! | `direct+rwf_dsync` | 2.763 | 40.062 | 448.838 | 6.164 | 24.926 | 655.153 | 16.0 |
//! | `direct+o_dsync` | 2.760 | 118.570 | 396.261 | 5.706 | 312.826 | 427.806 | 16.0 |
//! | `direct+fdatasync` | 2.785 | 115.256 | 291.454 | 6.429 | 395.787 | 548.669 | 16.0 |
//! | `buffered+fdatasync` | 2.700 | 117.420 | 320.049 | 6.209 | 8.787 | 713.289 | 16.0 |
//!
//! `pd-luks-btrfs-nocow+lazytime` / stress=none / probe → `direct+o_dsync`
//!
//! | mode | sparse p50 | p95 | p99 | burst32 p50 | p95 | p99 | avg batch |
//! |---|---:|---:|---:|---:|---:|---:|---:|
//! | `direct+rwf_dsync` | 2.923 | 3.773 | 4.099 | 6.434 | 8.453 | 9.010 | 16.0 |
//! | `direct+o_dsync` | 3.023 | 3.852 | 4.528 | 6.423 | 7.578 | 8.122 | 16.0 |
//! | `direct+fdatasync` | 2.927 | 3.757 | 4.239 | 6.655 | 7.801 | 8.523 | 16.0 |
//! | `buffered+fdatasync` | 2.706 | 3.431 | 3.678 | 6.189 | 7.095 | 7.489 | 16.0 |
//!
//! `pd-luks-btrfs-nocow+lazytime` / stress=io+mem / probe → `direct+rwf_dsync`
//! (seq 11688 MiB, 10639 rand, 13568 MiB pinned, 74 s)
//!
//! | mode | sparse p50 | p95 | p99 | burst32 p50 | p95 | p99 | avg batch |
//! |---|---:|---:|---:|---:|---:|---:|---:|
//! | `direct+rwf_dsync` | 2.957 | 5.871 | 817.866 | 6.049 | 8.606 | 691.408 | 16.0 |
//! | `direct+o_dsync` | 2.938 | 6.220 | 862.261 | 6.498 | 15.194 | 1373.941 | 16.0 |
//! | `direct+fdatasync` | 2.920 | 6.001 | 737.307 | 6.506 | 135.665 | 994.109 | 16.0 |
//! | `buffered+fdatasync` | 3.041 | 6.738 | 683.260 | 7.105 | 634.111 | 1365.011 | 16.0 |
//!
//! `pd-btrfs-nocow+extstress` / stress=none / probe → `direct+rwf_dsync`
//!
//! | mode | sparse p50 | p95 | p99 | burst32 p50 | p95 | p99 | avg batch |
//! |---|---:|---:|---:|---:|---:|---:|---:|
//! | `direct+rwf_dsync` | 2.657 | 138.410 | 454.359 | 5.686 | 425.241 | 468.660 | 15.8 |
//! | `direct+o_dsync` | 2.467 | 119.558 | 325.704 | 5.635 | 277.532 | 568.112 | 16.0 |
//! | `direct+fdatasync` | 2.532 | 129.878 | 285.198 | 6.192 | 305.336 | 429.189 | 16.0 |
//! | `buffered+fdatasync` | 2.752 | 127.215 | 337.307 | 5.911 | 456.933 | 695.501 | 16.0 |
//!
//! `pd-btrfs-nocow+iomax60` / stress=none / probe → `direct+rwf_dsync`
//!
//! | mode | sparse p50 | p95 | p99 | burst32 p50 | p95 | p99 | avg batch |
//! |---|---:|---:|---:|---:|---:|---:|---:|
//! | `direct+rwf_dsync` | 2.737 | 3.643 | 5.091 | 6.099 | 7.541 | 23.064 | 15.8 |
//! | `direct+o_dsync` | 2.399 | 3.244 | 4.145 | 6.143 | 7.912 | 48.445 | 16.0 |
//! | `direct+fdatasync` | 2.615 | 3.359 | 4.220 | 5.389 | 6.593 | 7.028 | 16.0 |
//! | `buffered+fdatasync` | 2.540 | 3.107 | 3.501 | 5.487 | 6.658 | 8.233 | 16.0 |
//!
//! `pd-luks-btrfs-nocow+extstress` / stress=none / probe → `direct+rwf_dsync`
//!
//! | mode | sparse p50 | p95 | p99 | burst32 p50 | p95 | p99 | avg batch |
//! |---|---:|---:|---:|---:|---:|---:|---:|
//! | `direct+rwf_dsync` | 3.014 | 10.493 | 728.039 | 6.433 | 14.319 | 1385.061 | 16.0 |
//! | `direct+o_dsync` | 3.072 | 5.866 | 887.139 | 6.163 | 49.437 | 1367.930 | 16.0 |
//! | `direct+fdatasync` | 3.173 | 12.709 | 691.624 | 6.623 | 385.241 | 827.054 | 16.0 |
//! | `buffered+fdatasync` | 3.055 | 7.206 | 657.768 | 7.713 | 338.394 | 1292.012 | 16.0 |
//!
//! `pd-luks-btrfs-nocow+iomax60` / stress=none / probe → `direct+rwf_dsync`
//!
//! | mode | sparse p50 | p95 | p99 | burst32 p50 | p95 | p99 | avg batch |
//! |---|---:|---:|---:|---:|---:|---:|---:|
//! | `direct+rwf_dsync` | 3.112 | 4.368 | 9.328 | 6.696 | 8.382 | 11.405 | 16.0 |
//! | `direct+o_dsync` | 3.013 | 4.003 | 8.878 | 6.772 | 10.963 | 13.912 | 16.0 |
//! | `direct+fdatasync` | 3.105 | 4.371 | 8.076 | 7.939 | 11.881 | 14.885 | 16.0 |
//! | `buffered+fdatasync` | 2.954 | 3.939 | 8.983 | 6.571 | 8.860 | 11.669 | 16.0 |
//!
//! ### Workstation preview (DRAM-less Kingston NV2 NVMe, LUKS2 + btrfs, kernel 7.2, unstressed)
//!
//! `ws-nvme-luks-btrfs-nocow-on` / stress=none / probe → `direct+fdatasync`
//!
//! | mode | sparse p50 | p95 | p99 | burst32 p50 | p95 | p99 | avg batch |
//! |---|---:|---:|---:|---:|---:|---:|---:|
//! | `direct+rwf_dsync` | 1.031 | 1.890 | 2.403 | 2.422 | 3.878 | 4.362 | 16.0 |
//! | `direct+o_dsync` | 1.031 | 2.155 | 3.588 | 2.401 | 3.813 | 4.748 | 16.0 |
//! | `direct+fdatasync` | 0.771 | 1.612 | 2.475 | 1.739 | 3.042 | 4.984 | 16.0 |
//! | `buffered+fdatasync` | 0.769 | 1.624 | 2.620 | 1.678 | 2.652 | 3.218 | 16.0 |
//!
//! `ws-nvme-luks-btrfs-nocow-off` / stress=none / probe → `direct+rwf_dsync`
//!
//! | mode | sparse p50 | p95 | p99 | burst32 p50 | p95 | p99 | avg batch |
//! |---|---:|---:|---:|---:|---:|---:|---:|
//! | `direct+rwf_dsync` | 0.854 | 1.588 | 3.082 | 1.953 | 3.275 | 3.590 | 16.0 |
//! | `direct+o_dsync` | 0.862 | 1.665 | 2.461 | 2.043 | 3.027 | 3.610 | 16.0 |
//! | `direct+fdatasync` | 0.863 | 1.527 | 2.113 | 1.916 | 2.928 | 3.618 | 16.0 |
//! | `buffered+fdatasync` | 0.847 | 1.535 | 2.425 | 1.924 | 3.311 | 5.464 | 16.0 |

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod bench;
pub mod crc32c;
pub mod frame;
pub mod io;
pub mod probe;
pub mod recovery;
pub mod stats;
pub mod wal;

#[cfg(test)]
mod tests;

pub use frame::{MAX_FRAME_BYTES, MAX_SEGMENT_LEN, max_frame_len, max_single_record_len};
pub use io::{EffectiveNocow, FsKind, NocowStatus, SyncMode};
pub use probe::{ProbeConfig, ProbeOutcome, ProbeReport, probe_sync_modes, select_mode};
pub use recovery::{Recovered, StopReason, recover_images, scan_segment};
pub use stats::LatencyStats;
pub use wal::{CommitStats, Wal, WalConfig};
