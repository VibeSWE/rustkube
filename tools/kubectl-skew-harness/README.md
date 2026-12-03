# kubectl skew harness (`tool-kubectl-skew-harness`)

Runs real, pinned client tools (`kubectl` 1.36 / 1.37 / 1.38, Helm 3 / 4 and
standalone `kustomize`) against any `KUBECONFIG`, one **capability group** at a
time, and writes a normalised transcript per (group, client). The
`test-kubectl-*` and `helm-chart-installs` gates in `docs/build-graph/graph.yaml`
are `run.py diff <control> <rustkube>`: once both sides are normalised, any
difference is a compatibility bug.

Stdlib Python 3.10+ only. No pip installs.

```bash
cd tools/kubectl-skew-harness
python3 run.py install                      # pinned kubectl/helm/kustomize -> ~/.cache/rustkube/kubectl-skew-harness
python3 run.py list                         # groups, the gate each one feeds, runnable steps per profile
python3 run.py run --kubeconfig KC --namespace rk-skew --group crud --kubectl 1.37
python3 run.py run --kubeconfig KC --namespace rk-skew --all --out results/
python3 run.py run --kubeconfig KC --namespace rk-skew --all --expected golden/kube-apiserver-v1.37.3/control-plane
python3 run.py diff golden/kube-apiserver-v1.37.3/control-plane results/
python3 -m unittest discover -s tests -v    # normaliser / diff / safety unit tests
```

## Pinned versions (`versions.json`)

| Tool | Slot | Version | Source |
| --- | --- | --- | --- |
| kubectl | 1.36 | v1.36.7 | `dl.k8s.io/release/stable-1.36.txt` |
| kubectl | 1.37 | v1.37.3 | `dl.k8s.io/release/stable-1.37.txt` |
| kubectl | 1.38 | **v1.38.0-beta.0** | `latest-1.38.txt`. 1.38 is not GA yet (`stable-1.38.txt` returns HTTP 404). Bump the slot when v1.38.0 ships. |
| helm | 3 | v3.22.1 | client-side 3-way merge |
| helm | 4 | v4.3.2 | server-side apply by default |
| kustomize | 5 | v5.8.3 | standalone `kustomize build \| kubectl apply -f -` |
| kube-apiserver, kube-controller-manager | control | v1.37.3 | upstream control (sandbox only) |
| etcd | control | v3.7.3 | upstream control (sandbox only) |
| k3s | control | v1.37.3+k3s1 | ephemeral full-cluster control (sandbox only) |

Every artifact has the publisher's SHA256 (linux/amd64, plus linux/arm64 for
the client tools). `install` downloads to a temp file, verifies the hash,
extracts the tarball member, and only then moves the binary into the cache.
Before every use a cached binary is re-verified against the pin itself, never
against something the cache holds: a raw binary must hash to `pin.sha256`; for
a tarball member the verified archive is kept as `<binary>.archive`, must hash
to `pin.sha256`, and the binary must equal the member extracted from it.
Anything else is re-downloaded. A platform with no pin for a requested tool
(for example `darwin/arm64`) is an error, not an empty install. The runner
installs any missing pins itself.

## Capability groups

| `--group` | Gate | What it pins down |
| --- | --- | --- |
| `discovery` | test-kubectl-discovery | `version`, `api-versions`, `api-resources` (filters), `explain` (OpenAPI v3, `--recursive`), `/api`, `/apis`, `/openapi/v3`, `/openapi/v2` (JSON + protobuf, ETag/`304`), aggregated discovery v2 + ETag/`304`, the on-disk discovery cache and its refresh when a CRD appears |
| `crud` | test-kubectl-crud | create/get/replace/delete, `-o json\|yaml\|jsonpath\|go-template\|custom-columns\|name`, label/field selectors, `--chunk-size` and raw `limit`/`continue` pages, stale-RV `409`, `--validate=strict\|warn\|ignore`, server dry-run, `--cascade=orphan\|foreground`, ownerReference GC, finalizers (`deletionTimestamp`, no new finalizers while terminating, removal deletes), Pod graceful deletion (`deletionGracePeriodSeconds`, shortening the grace period, immediate delete of unscheduled pods) |
| `watch` | test-kubectl-watch | `get -w --output-watch-events` order, raw watch resume from a resourceVersion, WatchList + `initial-events-end` bookmark (RV `>=` the initial events), `410 Gone` (`Expired`) for a too-old RV then relist + resume, `resourceVersionMatch=Exact\|NotOlderThan`, `allowWatchBookmarks` bookmarks, `wait --for=delete\|condition\|jsonpath\|create`, wait timeouts |
| `table-and-negotiation` | test-kubectl-table-and-negotiation | printed tables (incl. `-o wide`, `-L`, `--show-labels`, CRD printer columns, Pod/Node columns on a full cluster), `as=Table`, `PartialObjectMetadata(List)`, protobuf decoded (`k8s\0` + `runtime.Unknown` envelope and the object), protobuf watch frames, `406` for protobuf CRs / protobuf Tables / bogus `Accept`, `415`, gzip over 128 KiB |
| `patch-edit` | test-kubectl-patch-edit | merge/json/strategic (incl. `$patch: delete`), SMP on CRs rejected, `--subresource=status\|scale`, label/annotate, raw `409 Conflict` for a stale `resourceVersion` on PUT and PATCH, `set image\|env\|resources`, `edit` round trip, `edit` re-open after an invalid save, `edit` conflict |
| `apply-client` | test-kubectl-apply-client | last-applied 3-way merge (an out-of-band field survives a removal), `diff` exit codes, `view-/set-last-applied`, `apply -k`, standalone kustomize piped to apply, `--prune` with an allowlist |
| `apply-ssa` | test-kubectl-apply-ssa | conflict naming the manager, `--force-conflicts`, shared ownership, field release and removal, `managedFields` hidden by `kubectl get` unless `--show-managed-fields`, `diff --server-side`, CSA to SSA migration (`kubectl` + `kubectl-last-applied` managers) |
| `auth` | test-kubectl-auth | `can-i` (+`--list`, `--subresource`), SelfSubjectAccessReview, `whoami` (SelfSubjectReview), `create token` (+`--audience`, claims), bearer-token auth, Forbidden messages, impersonation (`--as`, `--as-group`, `--as-uid`, `--as-user-extra`) and its denial, `auth reconcile` |
| `helm` | helm-chart-installs | lint/template/install `--wait`/upgrade/history/rollback/status/uninstall of a hook-free two-Deployment chart, release Secrets, field-manager operation (Helm 3 `Update`, Helm 4 `Apply`), both named Deployments ready and their pods reaching each other over the Services (web → `rel-api`, api → `rel-web`), no orphans after uninstall |
| `logs` | test-kubectl-logs | `-c`, default container, `--tail`, `--since(-time)`, `--limit-bytes`, `--timestamps`, `--prefix`, `-l`, `--previous` after a restart, `-f`, `-f` across kubelet log rotation (1.2M sequenced lines, no gaps) |
| `exec-attach-cp` | test-kubectl-exec-attach-cp | exit codes, stdin half-close, `-c`, real TTY + resize (pty), each over WebSocket and forced SPDY with the negotiated transport asserted; `attach -i` over both; `cp` to a pending pod (server-side failure); `cp` of 100 MiB in both directions with SHA256 checks |
| `port-forward-proxy` | test-kubectl-port-forward-proxy | `kubectl proxy` (incl. exec-path rejection), port-forward to pod (WS and SPDY, negotiated transport asserted), Service and Deployment with 8 concurrent streams, `services/proxy`, `pods/proxy` |
| `rollout-scale-events` | test-kubectl-rollout-scale-events | scale subresource (Deployment and CR), `--current-replicas` precondition, pause/resume, history/undo/restart/status, events.k8s.io Events through `kubectl events` (`--for`, `--types`, `--watch`) and `describe`, controller/scheduler/kubelet events |

### Profiles: control plane only vs full cluster

Every step declares the cluster features it needs, and `--profile` says what
the cluster has:

| `--profile` | Features | Use |
| --- | --- | --- |
| `apiserver` | API only | kube-apiserver or rk-apiserver alone (no GC, no namespace/SA/deployment controllers) |
| `control-plane` (default) | API + controllers | plus kube-controller-manager / rk-controllers |
| `full-cluster` | API + controllers + nodes | plus scheduler, kubelet and a runtime (K3s, RustKube with nodes) |

A step the profile cannot run is recorded as `skip` with the reason. The
pod-lifecycle groups (`logs`, `exec-attach-cp`, `port-forward-proxy`,
`rollout-scale-events`) still run their API-level steps on control-plane-only
servers. For example, they use a deliberately unschedulable pod, so its
Pending/no-node error behaviour is identical in every profile. A group whose
steps all skip is reported `SKIP`, never `PASS`.

## Scratch namespaces and safety

* `--namespace PREFIX` is a prefix. Each (group, client) runs in its own
  `PREFIX-<group>-<client>` namespace (for example `rk-skew-crud-137`),
  labelled `skew.rustkube.dev/harness=true` and
  `skew.rustkube.dev/run-id=<uuid of this run>`. The runner deletes it
  afterwards unless you pass `--keep-namespaces`.
* Every delete is ownership-verified: the run records the uid the API server
  returned when it created a Namespace or CRD and deletes with a uid
  precondition; before the DELETE the live Namespace or CRD must still have
  that uid *and* carry this run's run-id label (a CRD labelled with another
  run's id is left alone and reported, even when its uid was recorded). A
  CRD this run did not create (for example a create that failed with
  `AlreadyExists`) is never deleted. If a create response was lost to an
  interrupt, the object is adopted only when it carries this run's run-id.
  Any ownership lookup that fails with something other than `404` (a `503`,
  say) is a cleanup error that fails the run, never a silent "nothing to do".
* A namespace that already exists is never touched: without the harness label
  the run refuses it; with it (left by an earlier or concurrent run) the run
  refuses unless you pass `--reclaim-stale-namespaces` (never together with
  `--keep-namespaces`). `default`, `kube-*` and other system prefixes are
  refused.
* The only cluster-scoped objects it creates are CRDs named
  `skewwidgets.<group><client>.<prefix>.skew.rustkube.dev` (labelled with the
  run-id, deleted after each group) and the Namespaces.
* Every client command runs in its own process group. A timed-out step, a
  stopped background command, cleanup and `SIGTERM` / `SIGINT` signal the
  whole group (recorded at spawn time), even when its leader already exited,
  so no forked worker outlives its step.
* `SIGTERM` / `SIGINT` stop the run: background kubectl process groups are
  terminated, the run-owned CRDs and namespaces are deleted (signals during
  cleanup are held back), `summary.json` is written with `overall:
  INTERRUPTED`, and the runner exits `143` / `130`. Cleanup failures are
  reported (stderr, `summary.json`) and fail the run.
* If the API server is not on loopback, or the kubeconfig routes through a
  `proxy-url` (a loopback address behind a tunnel can be anywhere), `run`
  stops until you pass `--confirm-context <current-context>`. Pointing it at
  the homelab therefore needs an explicit, deliberate flag. The client
  certificate key is written to a private temp dir only for the duration of
  `SSLContext.load_cert_chain` and removed in a `finally`, so a refused run
  leaves no key on disk. Harness-internal kubectl calls use an isolated
  environment (no inherited `KUBECONFIG` / proxy variables).
* `control-plane up` / `k3s-up` / `down` refuse to run unless
  `SKEW_HARNESS_SANDBOX=1`. Pid files record pid, kernel start time and
  argv[0]; `down` signals a process group only if all three still match.
  `up` checks its ports are free, checks that the daemons it spawned are the
  ones answering readiness, and rolls back everything it started on failure:
  each daemon's Popen handle and pgid are tracked in memory before its pid
  file is written, so a failed pid-file write or readiness check still
  terminates every process group it started.

### Running against the homelab K3s v1.37 (after human go-ahead)

Do **not** run this before `k3s-baseline-captured` is done and the go-ahead is
given (Protocol Rule 7). When it is:

```bash
python3 run.py run --kubeconfig ~/.kube/k3s.yaml --confirm-context <ctx> \
  --namespace rk-skew --profile full-cluster --all --out k3s-v1.37/ \
  --image busybox=<mirror>/busybox:1.37.0-1   # optional image overrides
python3 run.py diff golden/k3s-v1.37.3/full-cluster k3s-v1.37/   # homelab K3s vs ephemeral K3s
```

It is the same code path that already passes against ephemeral K3s
v1.37.3+k3s1 on gboat. Only `--confirm-context` and the kubeconfig differ.

## Output

* `OUT/summary.json` is machine-readable: per (group, client) `status`
  (`PASS|FAIL|SKIP`), pass/fail/skip counts, duration, cleanup errors and,
  with `--expected`, the number of golden diffs. `overall` is `FAIL` (exit 1)
  on any failing step, golden diff or cleanup error. With `--expected`, *any*
  difference the diff reports fails the run, including ones no result row
  owns (a golden the run did not produce, a stale or unexpected transcript in
  `--out`; listed as `golden_diffs_unattributed`), so `run --expected` and
  `run.py diff` always agree; `SKIP` (exit 3) when a
  selected (group, client) had nothing runnable for the profile, unless
  `--allow-skip`; `INTERRUPTED` (exit 143/130) on a signal; else `PASS`.
  Transcripts and `summary.json` are written atomically.
* A human-readable table goes to stdout, and failing checks with their
  normalised stderr go to stderr.
* A (group, client) transcript is finalised only after its cleanup ran: a
  cleanup failure (for example a namespace `DELETE` answering `503`) makes the
  transcript `status: FAIL` with `cleanup_errors`, so a standalone
  `run.py diff` against a golden fails too.
* `OUT/<group>/<tool>-<slot>.json` is the normalised transcript. Each step
  records `cmd` (normalised; values captured from server output, such as
  resourceVersions, `continue` cursors and pod names, appear as `<var>`),
  `rc`, `stdout` (parsed JSON when the step asks for it, otherwise normalised
  text), `stderr`, its checks, `status`, `compare` mode and, for streaming
  steps, the negotiated `transport`.
* A step whose command, helper, output parsing, filter or normaliser fails is
  recorded as `fail` with the diagnostics; the run continues (or stops with
  `--fail-fast`). Non-JSON output from a JSON step is a failed check.
* `run.py diff` always compares, per step, `status`, every check (description
  and outcome), `cmd`, `rc` and the transport evidence. `compare` only adds
  payloads: `full` adds stdout and stderr, `stdout` adds stdout, `rc` and
  `none` add nothing (used for output that is legitimately timing-dependent,
  such as controller event streams). Transcripts are compared over the union
  of both sides (a missing golden or an extra transcript is a difference), a
  trailing newline is a difference, and the diff fails closed (exit 2) on a
  missing or empty directory, an unknown `--group` / `--client`, or an empty
  comparison set. `--client` must name a slot of the pinned matrix
  (`versions.json`): `kubectl-9.99` is refused even when both sides have it.

  | `run.py diff` exit | Meaning |
  | --- | --- |
  | `0` | every compared transcript is identical after normalisation |
  | `1` | differences: step status/checks/cmd/rc/transport/payload (a trailing newline included), transcript status/counts/cleanup errors, a transcript missing from actual, an unexpected transcript |
  | `2` | invalid comparison: bad arguments, missing or empty expected (baseline) or actual directory, unknown group or client, nothing to compare |
* Watch steps validate payloads strictly: an HTTP 200 watch body must be
  empty or newline-delimited `WatchEvent`s (`type` one of
  ADDED/MODIFIED/DELETED/BOOKMARK/ERROR, `object` an object). `watch-410`
  accepts exactly an empty body or one `ERROR` event carrying a `410 Expired`
  `Status`; plain text or any other JSON (an unrelated ConfigMap) fails.
  Protobuf bodies must be a full `k8s\0` envelope with a typeMeta kind (a bare
  `k8s\0` is rejected) and every protobuf watch frame's outer kind must be
  `WatchEvent`.

### Streaming transports

kubectl 1.30+ execs/attaches over WebSocket (`v5.channel.k8s.io`) and 1.31+
port-forwards over WebSocket (`SPDY/3.1+portforward.k8s.io`), but silently
falls back to SPDY when the upgrade fails. Every exec / attach / port-forward
step therefore runs kubectl with `-v=8`, parses the upgrade request and the
`101 Switching Protocols` response from its log, strips the log lines from
stderr, records `transport: {negotiated, protocol, attempts, fallback}` and
fails unless the expected transport was negotiated on the first attempt
(`KUBECTL_REMOTE_COMMAND_WEBSOCKETS=false` / `KUBECTL_PORT_FORWARD_WEBSOCKETS=false`
must give SPDY). kubectl 1.38 ignores both opt-outs and always offers
WebSocket only (the transport check caught this), so the forced-SPDY steps
run with kubectl 1.36 / 1.37 and are skipped for 1.38.

## Normalisation (`skewharness/normalize.py`)

These values are rewritten deterministically:

* `uid` becomes `<uid:N>`, numbered by first appearance across the whole
  transcript, so an `ownerReferences[].uid` still equals its owner's uid.
* `resourceVersion` becomes `<rv>`. Watch and event-stream steps use `RV#k`
  instead, the rank within the stream, so ordering is still compared but
  absolute values are not. An etcd RV of `812` and a RustKube RV of
  `1000000000042` normalise the same. Only object/list `metadata`, object
  references (`involvedObject`, `regarding`, `related`) and delete
  `preconditions` are rewritten, in JSON and in YAML/JSON text (by
  indentation or brace nesting); a ConfigMap `data.resourceVersion` key is
  user data and is kept. The same scoping applies to `token` (TokenRequest
  `status.token`, kubeconfig `user.token`) and `continue`
  (`metadata.continue`), in structured output and in YAML / JSON text: a
  ConfigMap `data.token` / `data.continue` or an annotation of that name is
  kept.
* The WatchList `initial-events-end` bookmark carries the snapshot RV, which
  may be ahead of the last initial event when an unrelated object changed in
  between. Once checked to be `>=` every initial `ADDED` RV it becomes
  `<initial-events-end>` (`<initial-events-end:stale>` otherwise), so ordinary
  watch events keep strict ranks and the golden stays deterministic.
* Timestamps become `<timestamp>`: RFC 3339 (`creationTimestamp`,
  `managedFields[].time`, conditions, `restartedAt`), RFC 1123Z (`describe`),
  ANSI C (`helm`), and Go `time.String()` (`helm list`).
* Table cells in `AGE` / `LAST SEEN` / ... columns become `<age>`. The table is
  then re-rendered with kubectl's tabwriter rules, so a width change in one
  cell does not shift the rest of the table.
* Server-generated values are rewritten: cluster, pod and host IPs (IPv4 and
  IPv6) become `<ip>`, node ports become `<port>`, node names become
  `<node:N>`, container and image IDs, JWTs (also base64-encoded ones), list
  `continue` tokens, `pod-template-hash` / `controller-revision-hash`,
  generateName suffixes, kubectl diff temp dirs and local forwarded ports.
  Two keys that normalise to the same key are both kept (`<collision:N>`)
  instead of one overwriting the other.
* The environment is substituted: the scratch namespace becomes `<ns>`, the
  CRD group `<crdgroup>`, the run id `<run-id>`, the server URL `<server>`
  and the work dir `<work>`.

Deterministic **server defaults are kept** (for example `dnsPolicy`,
`terminationMessagePath`, the `strategy` defaults, Table column definitions,
Status `reason`s and Forbidden message wording). They are exactly what RustKube
must reproduce.

## Goldens

All three sets were recorded on throwaway gboat sandboxes, never on the
homelab:

| Directory | Server | Profile |
| --- | --- | --- |
| `golden/kube-apiserver-v1.37.3/control-plane/` | upstream etcd 3.7.3 + kube-apiserver / kube-controller-manager v1.37.3 | `control-plane` |
| `golden/k3s-v1.37.3/full-cluster/` | ephemeral K3s v1.37.3+k3s1 (embedded containerd + kubelet) | `full-cluster` |

A `control-plane`-profile run against the same ephemeral K3s diffed identical
to the upstream goldens for all 38 transcripts, so it is not stored
separately. The upstream directory is the control-plane control for both.

* Two consecutive runs of the same profile against the same server diff
  empty. That is the determinism check for the normaliser.
* The goldens contain no credentials, private keys, JWTs or raw pagination
  cursors / server resourceVersions (also not in recorded `cmd`s).
* Upstream and K3s (`control-plane` profile) diff empty too, for every group.
  The one real difference found was hidden by scoping a step, and is worth
  knowing: controller-written status `managedFields` are named after the
  controller binary, so they read `kube-controller-manager` upstream and `k3s`
  on K3s. RustKube will have its own name.

To re-record, run in a throwaway gboat sandbox, never on a workstation:

```bash
export SKEW_HARNESS_SANDBOX=1
python3 run.py install --control-plane
python3 run.py control-plane up --dir /tmp/cp        # prints the admin kubeconfig
python3 run.py run --kubeconfig /tmp/cp/admin.kubeconfig --namespace rk-skew --all --out golden/kube-apiserver-v1.37.3/control-plane
python3 run.py control-plane down --dir /tmp/cp
```

## Adding a step

Groups live in `skewharness/groups/<group>.py`, written with the small DSL in
`skewharness/dsl.py`:

```python
k("get-json", "get", "configmap", "cm1", "-o", "json", parse="json", checks=[jp("data.a", "1")])
http("as-table", "/api/v1/namespaces/${ns}/configmaps", headers={"Accept": TABLE}, checks=[jp("body.kind", "Table")])
k("gc-collected", "get", "configmap", "dependent", rc=1, requires=CTRL, retry=60, checks=[err_has("not found")])
```

Checks assert the behaviour, and the transcript diff then catches everything
the checks did not think of. Step ids must be unique within a group (a unit
test enforces this). Group names must match the build graph (also tested).
