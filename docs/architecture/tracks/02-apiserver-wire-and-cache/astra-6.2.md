# RFC 02 · API server, wire compatibility and MVCC read cache

**Status** — proposed. Each API replica maintains a complete, independently rebuildable read model.
Track 01 owns commit order and durability. Track 03 owns versioned types, schemas and conversion.
The release manifest must pin one upstream Kubernetes minor, feature-gate set and client skew matrix.
That manifest governs discovery, protocol versions and differential fixtures throughout this RFC.

## Evidence from Rusternetes

Paths below are relative to `rusternetes/crates/api-server/src/`.

- `watch_cache.rs::subscribe` shares one storage watch per prefix and an `Arc<String>` per value.
  Its 500-entry history and 1,000-slot broadcast channel bound event count but leave byte use workload-dependent.
  Both stream adapters continue after `Lagged`. A client maintaining an informer can silently miss a deletion.
- The same file searches serialized metadata for revision digits, including in the previous value on delete.
  The deletion commit and previous object can have different revisions. Carry both from storage.
- `handlers/watch.rs` coordinates historical storage watches, initial listing and bookmark construction.
  Combining these operations in a single cache cursor gives the initial list an explicit replay boundary.
- `router.rs::build_router`, the custom-resource fallback and `dynamic_routes.rs` illustrate the number of routing surfaces.
  Derive routes, allowed verbs, discovery and subresources from one versioned resource descriptor.
- `protobuf.rs::ProtoRegistry` hand-describes native messages. `middleware.rs` disables outbound protobuf
  via `wants_protobuf = false`. `response.rs::create_response` takes an unused content-type argument.
  Choose a serializer before executing a handler and test with a protobuf-only client.
- `patch.rs::strategic_merge_arrays` infers list merge behavior from a field named `name`.
  Service ports already defeat this heuristic. Generate patch strategies and merge keys from upstream metadata.
  `handlers/apply.rs` exposes field-manager and force parameters. Persist the resulting ownership with the object.
- `spdy_upgrade.rs` separates HTTP upgrade extraction from sessions. Keep that boundary.
  `spdy.rs::SpdyFrame` uses a channel byte and length. SPDY/3.1 needs control frames, header compression and stream windows.
  `streaming.rs` exercises paired port channels and handles websocket exec. Test each negotiated protocol against kubectl.

## Commit feed and read model

Track 01 must expose these logical operations (signatures omit cancellation and errors).

```rust
trait RevisionSource {
    async fn bootstrap(&self) -> SnapshotAndResumeToken;
    async fn resume(&self, after: ResumeToken) -> CommitStream;
    async fn read_index(&self) -> CommittedRevision;
    async fn compare_and_write(&self, write: ConditionalMutation) -> CommitReceipt;
}
```

A snapshot covers every registered key at a single revision S. Resume yields complete ordered transactions after S.
Progress records certify that every relevant change through R has arrived, including on idle resources.
Require at most one externally visible mutation per object per transaction.
For watchable collections, Track 01 must supply a distinct resumable public revision per visible mutation,
or constrain a commit to one visible mutation per collection. A disconnect mid-batch must be resumable by object RV alone.
Treat RVs as opaque strings at the HTTP boundary. Only the storage adapter compares internal revisions.

- Partition by group/resource and stable namespace ranges. A range owns persistent ordered B+ trees.
  The primary key is (namespace, name), with an empty namespace for cluster-scoped objects.
  Each immutable leaf entry holds UID, object RV, storage GVK, schema generation and an Arc to the canonical object.
- A shard writer path-copies changed tree pages. Unaffected children and unchanged objects share allocations.
  Avoid cloning an entire standard-library BTreeMap on each write. Benchmark page fanout and leaf split cost.
- Secondary trees map (selector key, normalized value, primary key) to membership. Index declared field selectors,
  namespace, and hot label keys. Project field values using each served version's field-label conversion rules.
  Build optional indexes from snapshot S, catch up through the journal and publish with their coverage revision.
- Parse selectors once. Intersect the smallest positive postings first. Evaluate the full predicate on candidates.
  Support existence, absence, set membership and negative matches on missing labels. Scan the primary range if needed.
  Reject unsupported field selectors with the upstream Status. Index unavailability changes only query cost.
- Each replica has one commit sequencer and one writer per active shard. Writers return new roots and old/new event Arcs.
  Publish a directory of primary and secondary roots with a common watermark through a single ArcSwap exchange.
  Batch consecutive commits while retaining revision lookup for Exact reads. A reader pins one directory.
  Multi-namespace LIST never mixes roots observed on opposite sides of a commit.
- Keep directories indexed by revision/change point. For an idle collection, the last root before R represents R
  only when the feed certifies progress through R. Delete events retain the preimage and carry the deletion RV.
- Append events to segmented byte-accounted journals before publishing their watermark. Notify watchers after publication.
  Readers traverse immutable pages without writer locks. Socket tasks never hold shard locks across I/O.
  Retire pages after the last reader releases them. Charge pinned pages and outbound buffers against memory limits.

## GET, LIST and WATCH contracts

1. On bootstrap, stage a complete snapshot and tail its resume token before advertising cache readiness.
   On a feed gap, resume from the last complete commit or rebuild in a second generation.
   Fence requests requiring freshness while catching up. Fail with a retryable Status on deadline.
2. For a most-recent read, obtain a consensus read index initiated after request arrival, then wait for applied >= index.
   Batch barriers for already-arrived requests. The quorum round trip reads no object payload from disk.
   RV zero permits an available snapshot. Honor the upstream GET minimum-RV semantics for nonzero RV.
3. LIST resolves the release's full options matrix before snapshot selection. Exact pins the requested revision.
   NotOlderThan chooses an applied revision at or above the minimum. Preserve legacy behavior when match is omitted,
   particularly the distinction between paginated and unpaginated nonzero-RV lists. Validate invalid combinations.
4. Traverse in storage-key order across ranges. Return the snapshot RV in ListMeta and the last mutation RV on each item.
   Seal continue tokens with a cluster-wide rotation-aware key, snapshot RV, next scan key, query identity and expiry.
   Replicas share the revision space and verify scope, filters and API identity. Reauthorize every page.
   A limited scan can return zero matches and a continuation. Only emit remainingItemCount when permitted.
5. Retain bounded historical roots for token lifetime under ordinary load. On expiry or unavailable history return 410
   ResourceExpired with the upstream replacement-token behavior for continuation. Never silently advance a snapshot.
   A future RV waits within the release's timeout policy. Distinguish this from expired history.
6. A watch opened after R replays journal entries strictly after R. It follows the same cursor into live publication.
   Notifications are hints. On wake, compare cursor and watermark; recheck after registering a waiter to avoid lost wakes.
   If a cursor precedes the journal floor, send a watch ERROR Status when possible, then close.
7. Evaluate both preimage and postimage for selectors. Outside→inside emits ADDED, inside→inside MODIFIED,
   inside→outside DELETED with the last matching object stamped with the transition RV. Outside→outside emits nothing.
   Physical deletes follow the same rule. Index-based watcher routing must consider both preimage and postimage.
8. For sendInitialEvents=true validate resourceVersionMatch=NotOlderThan. An empty RV needs a most-recent barrier.
   Capture root S and cursor after S together. Emit matching objects as synthetic ADDED at their object RVs,
   then the initial-completion BOOKMARK at S with `k8s.io/initial-events-end: "true"`, per negotiated bookmark options.
   Replay subsequent changes from the saved cursor. Apply pinned-release defaults for absent sendInitialEvents and RV.
9. Ordinary bookmarks report only completely delivered progress. Honor allowWatchBookmarks and timeoutSeconds.
   Bound initial enumeration duration, replay lag and write-buffer bytes. End slow streams with a recoverable boundary.
   After headers, use the negotiated watch-event error representation or disconnect if the socket cannot drain.

## HTTP surface and zero-copy fan-out

Authenticate, authorize and audit the resolved request attributes before exposing any cache result.
Track 04 supplies admission and priority/fairness hooks. Long-running streams use admission-time and lifetime quotas.
Serve TLS with ALPN h2/http/1.1, HTTP/2 flow-controlled DATA and HTTP/1.1 streamed responses.
Discovery includes legacy and aggregated discovery, OpenAPI v2/v3 and resource/subresource verb declarations.
Negotiate request Content-Type and response Accept independently, including quality, wildcards, parameters and projections.
Return 415 for unsupported request formats, 406 for unsatisfiable responses and versioned metav1.Status errors.
Implement Table and PartialObjectMetadata list/object projections, pretty printing and Warning headers where applicable.
CR instances negotiate JSON among the required base formats. A protobuf-only request for an unsupported kind receives 406.

- Generate protobuf codecs from the pinned Kubernetes proto2 descriptors. Preserve presence, custom scalar encodings,
  quantities, timestamps, IntOrString, RawExtension and list metadata. Use native payloads in runtime.Unknown with
  the Kubernetes four-byte magic prefix. Enforce envelope, GVK, size and recursion limits before allocating.
- JSON watches emit separately decodable newline-delimited WatchEvents. Protobuf watches use upstream stream framing:
  four-byte big-endian length followed by the raw protobuf WatchEvent, with its embedded object encoded by the
  negotiated object serializer. Verify the outer versus embedded envelope distinction with apimachinery stream decoders.
- Use a lazy single-flight wire entry keyed by immutable object/event identity, served GVK, media type, projection,
  schema/conversion epoch and formatting options. A selector-exit delete uses its own preimage-plus-transition key.
  Cache only representations valid for all eligible consumers. Bypass sharing for caller-dependent renderings.
- Serialize on a bounded CPU pool into immutable Bytes. Send cheap shared slices through response bodies.
  Stream lists from the pinned root. Reuse JSON item bytes or native protobuf item payloads, calculating length
  prefixes before emitting protobuf list segments. Keep request-specific ListMeta outside shared object bytes.
- Bound representation variants with a byte-weighted cache and admission on reuse. Evict derived bytes before history.
  TLS, transport and compression may still copy. Measure serializer invocations separately from network writes.
  Treat conversion webhook failures as request failures. Invalidate converted variants on conversion dependency changes.

## Writes, field ownership and subresources

Resolve REST strategy, type-check the request, convert/default through Track 03 and run Track 04's admission chain
at the pinned release's operation-specific hooks. Return the committed representation with its assigned RV.
Use a conditional storage transaction for object, UID/RV preconditions and managedFields. Never publish speculative state.
On CAS conflict recompute against fresh committed state where the upstream operation permits retry.
Respect dry-run admission side-effect rules and return the predicted object without writing or emitting a watch event.

- JSON Patch implements RFC 6902 operation order, escaped pointers, array indices, move/copy and atomic test failure.
  JSON Merge Patch implements RFC 7386 including null deletion and array replacement.
- Strategic Merge Patch uses built-in patchStrategy/patchMergeKey, deletion/replacement directives, retainKeys and
  list-order directives. CR instances reject strategic merge patch with 415. Helm upgrade tests must cover both paths.
- Implement structured-merge-diff typed field sets over structural schemas, including atomic/granular maps, atomic/set/map
  lists and composite list keys. Convert ownership across served versions; preserve opaque fields per structural schema.
  Apply parses the release's apply media types, requires fieldManager and supports create-on-apply.
- Keep ownership by manager, operation, API version and subresource, encoded as FieldsV1 in metadata.managedFields.
  Equal values can be co-owned. Omission relinquishes the manager's claim and prunes fields only when ownership allows.
  Conflicting changes return 409 with per-field causes. Forced apply transfers the conflicting paths.
  Ordinary writes update ownership via Update rules. Handle defaults, admission changes and reset fields as upstream does.
- Resource strategies govern generation, status isolation, scale mapping, deletion grace, finalizers and preconditions.
  Field validation honors Ignore/Warn/Strict including duplicate fields. Differential-test invalid and successful writes.

## Exec, attach and port-forward

Authorize the actual connect verb and subresource, resolve the scheduled node and authenticate its kubelet endpoint.
Track 07 supplies the authenticated stream backend. Preserve repeated command arguments, TTY and requested channels.
Negotiate upgrades on HTTP/1.1 alongside normal h2 API traffic. Validate protocol and establish the backend before 101.
For matching transports, proxy the upgraded byte stream with bounded bidirectional buffers and independent half-close.
Prefer this path for SPDY/3.1 so the upstream endpoints implement SYN_STREAM, flow control and compressed headers.
For translation, terminate only supported protocol pairs and implement the complete negotiated framing state machine.
Remotecommand WebSockets multiplex binary stdin/stdout/stderr/status/resize and v5 stream close. TTY combines stderr.
Propagate the negotiated exit-status encoding, including structured nonzero exit codes for v4/v5.
Port-forward multiplexes independent data/error stream pairs by request ID and port. Support kubectl's
SPDY-over-WebSocket tunneling handshake and framing separately from channel-based WebSocket port forwarding.
Cancel both legs on disconnect. Test simultaneous connections to one port, backpressure, resize and stdin EOF.

## Crate ownership, budgets and release gates

| Proposed crate | Responsibility and dependencies |
| --- | --- |
| rustkube-apiserver | Axum/Tower routing, Hyper/h2, rustls, discovery, flow control and Track 04 integration |
| rustkube-cacher | Persistent B+ tree, arc-swap publication, journal, selectors, Tokio notifications and Track 01 feed |
| rustkube-wire | Generated prost codecs, serde JSON, bytes, Status/projection and streaming serializers |
| rustkube-fieldmanagement | Typed ownership algebra, patch semantics and Track 03 schema adapters |
| rustkube-streaming | Upgrade proxy, WebSocket framing, SPDY interoperability and Track 07 connection lifecycle |

The observed three-node K3s baseline is 680–1,026 MiB RSS/server and 13.1 MB/s of Go allocation at 2.6 API requests/s.
Those figures include other K3s components. They cannot establish cache savings or an API-only speedup.
Proposed acceptance targets below are hypotheses for a release build on the same machines.

- Replay 10,000 objects averaging 2 KiB, 100 watches and the measured request mix; record object and selector distributions.
  Target API-only RSS <=192 MiB/replica, including TLS, primary data, indexes, history, derived bytes and pinned readers.
  Start with 32 MiB journal and 24 MiB wire budgets. Sweep cardinality, churn and retained revisions to find eviction cliffs.
- Target <2 MB/s cumulative allocator-requested bytes at the baseline mix after warmup. Record allocator sampling overhead.
  Compare whole-node RSS and allocation rates separately under identical control-plane workload and cluster size.
- Target hot GET p99 <2 ms and 500-item indexed LIST p99 <20 ms server time on loopback with ready roots.
  Report freshness barrier, webhook conversion and network drain times separately and include end-to-end p99.
- At 1, 10 and 100 identical watch subscribers target one encode per distinct event representation while resident.
  Expected encoding work scales with distinct representations; socket bytes still scale with recipients.
  Require zero object-store reads on warm cache paths. Count bootstrap, rebuild and consensus barriers independently.
- Run unmodified kubectl, Helm and client-go against both servers for the pinned minor. Compare decoded responses,
  Status causes, discovery, stream transcripts and ownership after multi-manager edits; normalize nondeterministic metadata.
  Exercise HA page continuation, leader loss during bootstrap, compacted replay, index rebuilds and slow-client eviction.
  Fuzz codecs and patch paths, model-check publication/replay interleavings, and run upstream API machinery conformance.
- Principal risks are SSA drift, incorrect protobuf presence, SPDY client skew and unbounded retained roots.
  Gate release on Go structured-merge-diff differential tests, bidirectional Go codec fixtures, transport skew tests
  and memory-pressure soak tests. Record any failing combination as a compatibility blocker.

Protocol references: [API concepts](https://kubernetes.io/docs/reference/using-api/api-concepts/),
[Server-Side Apply](https://kubernetes.io/docs/reference/using-api/server-side-apply/),
[upstream apimachinery](https://github.com/kubernetes/apimachinery) and [client-go](https://github.com/kubernetes/client-go).
