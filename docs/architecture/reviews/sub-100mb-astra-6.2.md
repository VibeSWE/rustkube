# RustKube memory review for the 59-pod HA cluster

**Decision.** Prototype an 82 MiB steady-state process-RSS design (30 + 26 + 26 MiB).
This is an allocation of engineering targets, with no measured RustKube binary behind it.
The strongest change is giving each committed version one owner, including during LIST and watch.
The largest uncertainty is how much executable code and transient API working memory stays resident after real traffic.
A universal 100 MiB peak for Kubernetes-compatible deployments is indefensible. The current default deployment also misses this budget.

## Scope and arithmetic

- Track 10's 500–600 MiB is an estimate. Its 450–540 MiB server line already includes kubelet and proxy.
- Count all RustKube processes on all three physical hosts, including the anchor and supervisor.
- Include native DNS, local CSI provisioner, resource metrics, sandbox bookkeeping and any pause reapers.
- Assume a converged server/kubelet/proxy, native runtime, built-in networking implementation, and parity-tested integrated DNS.
- Count private anonymous, shared library, executable and data-map resident pages each time they appear in process RSS.
- Never deduplicate an executable across hosts. Even on one host summed RSS counts a shared page in both processes.
- Report incremental kernel and unmapped file-cache charges separately. They still consume physical memory.
- External operators, application containers, tailscaled, third-party driver pods and OS daemons have no allocation here.
- If “plumbing” includes deployed SeaweedFS CSI sidecars, CNI daemons or a Gateway controller, add their measured RSS.
- The supplied pod count lacks that breakdown. An all-installed-infrastructure result cannot be certified from these documents.
- 32 MiB average means 96 MiB total. Literal 100 decimal MB means 95.37 MiB. The prototype targets both.
- Two default CoreDNS replicas at Track 08's 32–41 MiB each already spend 64–82 MiB.
- At those observed sizes, keeping two replicas and three Track 07 runtime/kubelet sets at even 8 + 15 MiB each gives 133 MiB before API/storage.
- That is a conditional baseline, not a lower bound imposed by the Kubernetes API.

## One version owner from WAL through response

1. Replace the two current-object trees in Tracks 01/02 with a single revision-published index owned by the API/storage subsystem.
   Each leaf resolves a key to a version descriptor. Each descriptor holds an extent ID, offset, length, storage GVK and revision.
   Store a compact ordered key index for namespace/name range scans. Numeric symbol insertion order cannot implement lexical LIST order.
2. Persist one lossless storage payload per version. Favor native built-in protobuf payloads and validated storage-version JSON for CRs.
   Persist authoritative metadata including managedFields, finalizers, unknown-preserved CR fields and representation-sensitive numeric values.
   A versioned side index contains only selected field offsets and projections. It can be rebuilt from original payloads after upgrade.
3. Avoid a new full rkyv image alongside the canonical payload. An archived Rust graph still needs a separate Kubernetes response encoding.
   If offsets are archived, validate bounds, endianness and schema version before access. Fuzz corrupt offsets and rolling upgrades.
4. Assign the revision at ordered apply. Store enough information to materialize the correct resourceVersion on every response.
   Embedded ObjectMeta means serving unchanged bytes is conditional. A changed nested protobuf length can change outer varints.
   Cache an already stamped hot response only inside the bounded fan-out pool. Re-encode when conversion or projection requires it.
5. Treat network input, WAL assembly, Raft replication, validation, disk encryption, TLS and the socket boundary as separate copy sites.
   Borrow contiguous input fields for one request, gather WAL header/payload/checksum with vectored writes, and handle short writes.
   Retain ownership through write completion and durability acknowledgement. Raft peers need their own durable bytes.
6. Swap one applied-revision root after key, projection and event publication are coherent. Track the global applied watermark even for quiet GVRs.
   A fresh read waits for ReadIndex and local apply. An informer sees only authorized API projections through RkClient.
7. Replace dual HistoryRing/EventRing full snapshots with one ordered descriptor stream. Entries reference both previous and current extents.
   Example: 8,192 × 32 B = 256 KiB for revision, key, old/new version IDs, flags and alignment. Budget the underlying extents separately.
   Append old versions to durable segments; keep only hot blocks resident. Snapshot generation and reclamation require explicit reader epochs.
8. For pagination, retain the matching revision and lexical cursor under a bounded lease or use on-disk MVCC traversal.
   An expired token follows upstream expiration semantics. Never continue on a newer root while claiming the old revision.
9. A slow watcher gets a cursor and bounded output credit. Remove the proposed 256-payload queue per watcher.
   Compare selectors against old and new projections; preserve exit/delete payload and resourceVersion semantics against upstream traces.
   Replay while retained, signal expiration when compacted, and support initial events, bookmarks and ordinary reconnects.
10. Remove all three per-entry OnceLocks and per-event frame caches. The 64 KiB/object cutoff does not bound their aggregate.
    At 2,048 objects, two hot 3 KiB encodings alone cost 12 MiB/node before heap headers. This is a scenario, not a cluster measurement.
    Share short-lived frames by revision, served version, media type and projection. Include watch framing and negotiated options in identity.
    Evict by retained backing capacity. A 32-byte Bytes slice can keep an entire input slab resident.
11. Stream LIST with bounded read-ahead. JSON arrays can advance itemwise; protobuf length-delimited containers require known encoded lengths.
    Compute lengths from descriptors or do a counting pass/spool for conversion; validate with stock protobuf clients.
    Keep k8s-NUL envelope, actual negotiated GVK, PartialObjectMetadata, Table, JSON fallback and client error behavior.
12. Move cold Helm Secrets, large ConfigMaps and infrequently touched CR specs into immutable extent files.
    Compress each eligible block independently; skip already-compressed Helm bodies when compression yields little.
    Keep Secrets encrypted at rest including checkpoints, temporary files and old versions. Map ciphertext; bound and clear plaintext scratch.
    Avoid cross-principal compression dictionaries. Decompression windows and authenticated decryption count against request scratch.
13. Use bounded pread buffers for cold scans or small mapped windows with explicit unmap. A huge mapping is cheap only until touched.
    Never truncate a mapped live extent. Pin files per revision, atomically publish checkpoints, then reclaim after all readers finish.
    FS_NOCOW reduces CoW amplification; it supplies neither durability nor an RSS limit. Stream snapshot send/install and WAL replay.
14. Precompress static OpenAPI v2 and per-group v3 documents in file-backed read-only sections; serve negotiated gzip directly.
    Stream identity encoding as required. Rebuild dynamic CRD overlays by schema revision and preserve discovery hashes, ETags and invalidation.
    Cache compiled schema/CEL programs by revision with bounded residency. Old requests retain the schema version they validated against.

## Locality and ownership by subsystem

- Target 64-byte cache lines on the mini-PCs; verify hardware. Align slab starts, not every 12-byte row.
- Use column arrays for hot filter inputs and dense fixed rows for fields consumed together. Keep names, annotations and plugin extensions cold.
- Example Pod hot columns: node, namespace, UID-slot, flags (4 × u32), CPU and memory (2 × i64) = 32 B/pod.
  Sixty-four slots occupy 2 KiB. Align each column base and scan flags/node IDs without fetching an entire PodSpec.
- Example Node resource columns: three nodes × four i64 counters = 96 B before column padding. Charge extended-resource maps separately.
  Retain exact quantity comparisons and overflow handling; handle init/sidecar/overhead semantics and device/volume constraints upstream requires.
- For 59 pods a candidate set fits one u64. Three node candidates fit in a byte; scalar intersections beat a wide SIMD dispatch unless measured.
  Grow bitsets by actual cardinality. Avoid allocating one bitmap per unique label value. Use sparse postings for rare labels.
- Intern repeated namespaces, verbs, resource names and label keys into u32 IDs. Compare full bytes on hash collisions.
  Keep unpredictable values out of immortal interners. Reclaim by generation; protect readers from recycled IDs and handle ID exhaustion.
- Keep sorted packed (keyID,valueID) pairs. A 64 B line holds eight 8 B pairs; one contiguous scan often suffices.
  Verify missing-key, negative, set and field-selector semantics; use a slow path for unindexed fields.
- Track 05 needs a reversible assume/bind overlay and plugin-specific projections, not Arc<NodeInfo> snapshots per cycle.
  Freeze a generation per cycle. Share immutable columns and copy only changed chunks. Reconcile ambiguous binds by UID.
- Track 06 informers share committed descriptors through the API seam. Store IDs and generations in dirty/processing queues.
  Dedupe by resource identity, retain retry timing and expectations; perform the GC live owner check before deletion.
- Initialize scheduler/controller columns only after their respective leases are acquired. Follower API, RBAC and node functions stay active.
  Rebuild from a consistent LIST plus watch, gate readiness until caught up, fence old leaders and release old epoch slabs.
  If leases split, distribute the leader rows below by role. Check promotion overlap separately; there can briefly be two warmed copies.
- Track 04 RBAC: contiguous subject-to-rule ranges, flat verb/resource postings, sparse wildcard paths; keep non-resource URL behavior.
  Version RBAC, aggregation and node dependency graph coherently; stale allow decisions and stale bound-token UID checks are security failures.
- Track 08: packed EndpointSlice address/family, port, node and readiness columns. Share a revision with DNS and proxy views.
  Preserve dual-stack, terminating/serving, topology, session affinity and local-traffic policy; stage atomic kernel map updates.
- Track 07: index sandbox/container structs by UID and generation; use a shared timer wheel and bounded log/stream buffers.
  Keep anchor FD recovery and short-lived launchers. Attribute exec, CNI and OCI helper RSS to peaks. Charge shared-PID pause processes.
- Track 09: retain compact volume handles, journal offsets and publish state. Decode CSI protobuf per operation.
  Stream projection writes from decrypted chunks where safe; keep atomic generation switches, token rotation and fd-based path resolution.
  Projected tmpfs Secret files can duplicate bytes outside RSS; charge their shmem pages at the host/cgroup boundary.
- Track 10: bound metric series, not only histogram buckets. Stream scrapes, audit spools and OTLP exports under explicit overload policy.
  Bound per-stream HPACK tables, HTTP/2 flow credit, pending frames, rustls plaintext/ciphertext and ticket caches independently.
  Long-lived watches, exec, port-forward, CRI, webhooks and Raft need separate progress credits to avoid deadlock.

## Per-node budget

All cells below are **design allowances in KiB**, including resident capacity and padding, not measurements.
F1 and F2 have the same allowance. Model 2,048 live keys, 128 open API/watch connections, 28 installed CRDs and ~20 local pods per node.
These are sizing inputs to verify, never imposed Kubernetes object-count limits. Cold data grows on disk.
Leader rows assume colocated controller and scheduler leases. Count allocations once across the following exclusive buckets.

| Private anonymous resident allocation | Leader | Each follower | Sizing assumption / owner |
|---|---:|---:|---|
| Key/version index, symbols, selectors | 1024 | 1024 | 2,048 × 128 B descriptors + 768 KiB strings/postings |
| History, cursors, epoch metadata | 512 | 512 | 256 KiB ring + 256 KiB readers/headroom |
| Raft/WAL/checkpoint I/O | 768 | 768 | 3 × 256 KiB buffer credits, stream large entries |
| Wire, encode, retained response slabs | 1024 | 1024 | 16 × 64 KiB concurrent chunks |
| Mutation, conversion, SSA, CEL scratch | 1536 | 1536 | one large operation; spills or exceeds target on expansion |
| Schemas, dynamic discovery, CEL programs | 768 | 768 | ~24 KiB/CRD plus 96 KiB common hot state |
| TLS/HTTP/2 and peer sessions | 1536 | 1536 | 128 × 8 KiB idle + 512 KiB shared active credit |
| Auth, admission, APF, audit | 1024 | 1024 | bounded snapshots/queues including rebuild overlap |
| Kubelet, pod workers, probes, metrics | 1024 | 1024 | 32 local slots × 24 KiB + 256 KiB shared |
| Anchor, rt, sandbox and pause private pages | 768 | 768 | 512 KiB base + 256 KiB local allowance |
| CNI, proxy, DNS records and queries | 768 | 768 | integrated, shared endpoint columns, no DNS daemon |
| CSI, volume state and projection scratch | 512 | 512 | 256 KiB state + 4 × 64 KiB chunks |
| Tasks, timers, tracing, miscellaneous | 512 | 512 | 256 KiB async frames + 256 KiB other |
| Touched stacks, thread-local storage | 1024 | 1024 | 8 × 128 KiB across processes |
| Allocator headers, slack, dirty free pages | 1024 | 1024 | process-wide allowance, verify after churn |
| Decrypt/decompress and cold reads | 512 | 512 | bounded windows, serialized large reads |
| Unassigned private peak margin | 2048 | 2048 | includes ancillary anonymous mappings |
| Scheduler projections, plugins, queues | 1536 | 0 | active lease only |
| Controller queues, GC graph, informer indexes | 2560 | 0 | active lease only |
| **Private anonymous subtotal** | **20480** | **16384** | 20 / 16 MiB |
| Executable, ELF/DSO, static rodata RSS | 8192 | 8192 | combined across processes, including mapped OpenAPI |
| Resident file-backed object/index pages | 2048 | 2048 | active windows including old versions |
| **Sum of process RSS** | **30720** | **26624** | **30 / 26 MiB** |

- Cluster total = 30 + 26 + 26 = **82 MiB = 85,983,232 bytes = 85.98 MB**. Average 27⅓ MiB/node.
- Cluster composition = 52 MiB anonymous + 24 MiB executable/library/static data + 6 MiB mapped object data.
- File-backed RSS is already page cache. Add only unmapped file cache when estimating physical use; it has no fixed steady-state floor or cap here.
- Kernel stacks, skb/socket buffers, pipe pages, page tables, conntrack, BPF/nft maps, inode/slab, tmpfs and journal memory are separate.
- An additional 8 MiB of warm code per host makes 106 MiB cluster RSS. One extra 16 KiB resident per connection costs 6 MiB cluster-wide.
- Substituting default CoreDNS adds 64–82 MiB before crediting any freed integrated DNS pages. Keeping external plugins adds their own RSS.
- A 64 MiB HistoryRing fully resident on each host alone exceeds the goal. Its configured upper limit is not evidence of actual residency.

## Runtime, burst behavior and validation

- Configure a shared two-worker Tokio executor and a small blocking pool. Keep WAL fsync independently schedulable.
  Enumerate resolver, TLS, allocator and exporter threads. A 20-thread host does not need 20 API workers for this envelope.
- Stack reservation is address space; touched stack is RSS. Start with measured high-water plus margin and guard pages.
  Stress recursive schemas, parser nesting, plugin calls and panic unwinding before shrinking stacks. Avoid large inline async futures.
- Compare glibc with MALLOC_ARENA_MAX=2 against mimalloc and jemalloc with bounded arenas and prompt decay on identical churn.
  Per-thread caches, dirty spans and retained huge pages can outlive requests. Prefer the measured post-churn resident winner.
- Build release variants with ThinLTO, section GC and a shared nongeneric core under thin typed wrappers for serde/prost and axum/tonic.
  Inspect linker maps and sampled hot pages. Stripping debug sections mainly saves disk; on-disk binary size cannot establish code RSS.
- Keep cold codecs, OpenAPI paths and launcher logic in separate sections or executables; preserve runtime isolation and crash recovery.
  Validate panic behavior before selecting abort. Use smaps mapping categories to reconcile private dirty ELF relocations with anonymous totals.
- Budget conflicts: a 1 MiB Secret admitted over JSON may require base64 text, decoded bytes, webhook bodies, SSA and two versions simultaneously.
  Do not reject an otherwise supported object to meet a scratch estimate. Stream/spool with encryption where feasible; record unavoidable peaks.
- At 59 pods the number of Secrets, managedFields bytes, Helm revisions, endpoint addresses and watch clients is unspecified.
  Inventory actual encoded-size histograms and high-water concurrency without recording Secret contents. Recompute each line from capacities.
- No topology-only proof yields a 32 MiB compatibility floor. Given arbitrarily many concurrent clients or third-party agents, no constant covers all peaks.
  The falsifiable claim is steady-state residency for one workload and traffic envelope, with separate peak and failover reporting.
- Gate 1: run three release builds on the stated hosts; record role, process tree, actual cgroups, live keys, body sizes and open streams.
  Sample summed per-PID smaps_rollup RSS/PSS and full smaps by mapping; reconcile against cgroup memory.stat anon/file/shmem/kernel/sock.
  Avoid counting shmem twice in memory.stat. Record system cache and slab deltas on otherwise quiescent nodes, including Btrfs/LUKS I/O.
- Gate 2: replay all 59 pods, 43 Services, 28 CRDs, Helm history, RBAC and normal monitoring. Warm all APIs before a 24-hour soak.
  Sample watcher lag, Raft apply delay, request p99, disk reads, faults, allocations and copy bytes by boundary alongside RSS.
  Compare identical traces with perf cycles, instructions, branch misses and hardware cache misses per scheduled pod or LIST item.
- Gate 3: run concurrent Helm upgrades, cold LIST, large CRD conversion, slow watches, TLS churn, checkpoint/install, leader loss and node restart.
  Capture short-lived helpers with process lifecycle tracing and cgroup peak alongside RSS sampling. Report steady p95, maximum and recovery time.
- Gate 4: run upstream differential API/watch/SSA/RBAC cases, kubectl, Helm, external CNI/CSI, DNS parity and Sonobuoy conformance.
  Test custom Corefiles with CoreDNS as a separate footprint profile. Verify storage-version migration, compaction and credential revocation under load.
- Accept the lean claim only after compatibility passes and measured summed RSS meets the threshold in its advertised envelope.
  Publish default deployment and all-installed totals beside it. If residency misses, attribute pages to a budget row before revising the target.

## First prototype decision

- Implement version descriptors and the disk-backed history cursor first; replay one full LIST while a slow watch holds an old revision.
- Instrument retained backing capacity per reader and fail the experiment if a single cursor can pin unbounded anonymous slabs.
- Measure post-Helm resident code and idle TLS cost early. These two measurements can invalidate the whole budget before scheduler tuning matters.
- Credit SIMD or a different allocator only after end-to-end comparisons include failover, throughput and tail latency.
