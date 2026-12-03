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
python3 -m unittest discover -s tests       # normaliser / diff unit tests
```

## Pinned versions (`versions.json`)

| Tool | Slot | Version | Source |
| --- | --- | --- | --- |
| kubectl | 1.36 | v1.36.7 | `dl.k8s.io/release/stable-1.36.txt` |
| kubectl | 1.37 | v1.37.3 | `dl.k8s.io/release/stable-1.37.txt` |
| kubectl | 1.38 | **v1.38.0-beta.0** | `latest-1.38.txt`. 1.38 is not GA yet (`stable-1.38.txt` is empty). Bump the slot when v1.38.0 ships. |
| helm | 3 | v3.22.1 | client-side 3-way merge |
| helm | 4 | v4.3.2 | server-side apply by default |
| kustomize | 5 | v5.8.3 | standalone `kustomize build \| kubectl apply -f -` |
| kube-apiserver, kube-controller-manager | control | v1.37.3 | upstream control (sandbox only) |
| etcd | control | v3.7.3 | upstream control (sandbox only) |
| k3s | control | v1.37.3+k3s1 | ephemeral full-cluster control (sandbox only) |

Every artifact has the publisher's SHA256 (linux/amd64, plus linux/arm64 for
the client tools). `install` downloads to a temp file, verifies the hash,
extracts the tarball member, and only then moves the binary into the cache. A
cached binary is re-hashed against its `.sha256` sidecar before use. The
runner installs any missing pins itself.

## Capability groups

| `--group` | Gate | What it pins down |
| --- | --- | --- |
| `discovery` | test-kubectl-discovery | `version`, `api-versions`, `api-resources` (filters), `explain` (OpenAPI v3, `--recursive`), `/api`, `/apis`, `/openapi/v3`, aggregated discovery v2 + ETag/`304`, the on-disk discovery cache |
| `crud` | test-kubectl-crud | create/get/replace/delete, `-o json\|yaml\|jsonpath\|go-template\|custom-columns\|name`, label/field selectors, `--chunk-size` and raw `limit`/`continue` pages, stale-RV `409`, `--validate=strict\|warn\|ignore`, server dry-run, `--cascade=orphan\|foreground`, ownerReference GC |
| `watch` | test-kubectl-watch | `get -w --output-watch-events` order, raw watch resume from a resourceVersion, WatchList + `initial-events-end` bookmark, `wait --for=delete\|condition\|jsonpath\|create`, wait timeouts |
| `table-and-negotiation` | test-kubectl-table-and-negotiation | printed tables (incl. `-o wide`, `-L`, `--show-labels`, CRD printer columns), `as=Table`, `PartialObjectMetadata(List)`, protobuf (`k8s\0` envelope), `406` for protobuf CRs / protobuf Tables / bogus `Accept`, `415`, gzip over 128 KiB |
| `patch-edit` | test-kubectl-patch-edit | merge/json/strategic (incl. `$patch: delete`), SMP on CRs rejected, `--subresource=status\|scale`, label/annotate, `set image\|env\|resources`, `edit` round trip, `edit` re-open after an invalid save, `edit` conflict |
| `apply-client` | test-kubectl-apply-client | last-applied 3-way merge (an out-of-band field survives a removal), `diff` exit codes, `view-/set-last-applied`, `apply -k`, standalone kustomize piped to apply, `--prune` with an allowlist |
| `apply-ssa` | test-kubectl-apply-ssa | conflict naming the manager, `--force-conflicts`, shared ownership, field release and removal, `diff --server-side`, CSA to SSA migration (`kubectl` + `kubectl-last-applied` managers) |
| `auth` | test-kubectl-auth | `can-i` (+`--list`, `--subresource`), SelfSubjectAccessReview, `whoami` (SelfSubjectReview), `create token` (+`--audience`, claims), bearer-token auth, Forbidden messages, impersonation (`--as`, `--as-group`, `--as-uid`) and its denial, `auth reconcile` |
| `helm` | helm-chart-installs | lint/template/install `--wait`/upgrade/history/rollback/status/uninstall of a hook-free two-Deployment chart, release Secrets, field-manager operation (Helm 3 `Update`, Helm 4 `Apply`), no orphans after uninstall |
| `logs` | test-kubectl-logs | `-c`, default container, `--tail`, `--since(-time)`, `--limit-bytes`, `--timestamps`, `--prefix`, `-l`, `--previous` after a restart, `-f`, `-f` across kubelet log rotation (1.2M sequenced lines, no gaps) |
| `exec-attach-cp` | test-kubectl-exec-attach-cp | exit codes, stdin half-close, `-c`, real TTY + resize (pty), each over WebSocket and forced SPDY; `attach -i` over both; `cp` of 100 MiB in both directions with SHA256 checks |
| `port-forward-proxy` | test-kubectl-port-forward-proxy | `kubectl proxy` (incl. exec-path rejection), port-forward to pod (WS and SPDY), Service and Deployment with 8 concurrent streams, `services/proxy`, `pods/proxy` |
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
  labelled `skew.rustkube.dev/harness=true`. The runner deletes it afterwards
  unless you pass `--keep-namespaces`.
* The runner refuses to touch a pre-existing namespace without that label, and
  refuses `default`, `kube-*` and other system prefixes.
* The only cluster-scoped objects it creates are CRDs named
  `skewwidgets.<group><client>.<prefix>.skew.rustkube.dev` (deleted after each
  group) and the Namespaces.
* If the API server is not on loopback, `run` stops until you pass
  `--confirm-context <current-context>`. Pointing it at the homelab therefore
  needs an explicit, deliberate flag.
* `control-plane up` / `k3s-up` refuse to start unless `SKEW_HARNESS_SANDBOX=1`.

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
  (`PASS|FAIL|SKIP`), pass/fail/skip counts, duration and, with `--expected`,
  the number of golden diffs.
* A human-readable table goes to stdout, and failing checks with their
  normalised stderr go to stderr.
* `OUT/<group>/<tool>-<slot>.json` is the normalised transcript. Each step
  records `cmd` (normalised), `rc`, `stdout` (parsed JSON when the step asks
  for it, otherwise normalised text), `stderr`, its checks, `status` and
  `compare` mode.
* `compare` controls what a diff looks at. `full` compares rc, stdout and
  stderr. `stdout` compares rc and stdout. `rc` compares only the exit code
  (used for output that is legitimately timing-dependent, such as controller
  event streams). `none` skips the step.

## Normalisation (`skewharness/normalize.py`)

These values are rewritten deterministically:

* `uid` becomes `<uid:N>`, numbered by first appearance across the whole
  transcript, so an `ownerReferences[].uid` still equals its owner's uid.
* `resourceVersion` becomes `<rv>`. Watch and event-stream steps use `RV#k`
  instead, the rank within the stream, so ordering is still compared but
  absolute values are not. An etcd RV of `812` and a RustKube RV of
  `1000000000042` normalise the same.
* Timestamps become `<timestamp>`: RFC 3339 (`creationTimestamp`,
  `managedFields[].time`, conditions, `restartedAt`), RFC 1123Z (`describe`),
  ANSI C (`helm`), and Go `time.String()` (`helm list`).
* Table cells in `AGE` / `LAST SEEN` / ... columns become `<age>`. The table is
  then re-rendered with kubectl's tabwriter rules, so a width change in one
  cell does not shift the rest of the table.
* Server-generated values are rewritten: cluster, pod and host IPs become
  `<ip>`, node ports become `<port>`, node names become `<node:N>`, container
  and image IDs, JWTs, list `continue` tokens, `pod-template-hash` /
  `controller-revision-hash`, generateName suffixes, kubectl diff temp dirs and
  local forwarded ports.
* The environment is substituted: the scratch namespace becomes `<ns>`, the
  CRD group `<crdgroup>`, the server URL `<server>` and the work dir `<work>`.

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
