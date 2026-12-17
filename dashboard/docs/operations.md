---
title: Operations and upgrades
description: Check cluster health, troubleshoot requests, measure performance and upgrade a single node or HA cluster.
---

Run these checks with the admin kubeconfig for the intended cluster. Confirm the API address before changing anything.

## Establish a baseline

```sh
kubectl config view --minify -o jsonpath='{.clusters[0].cluster.server}'
kubectl get --raw=/version
kubectl get --raw=/livez
kubectl get --raw=/readyz
kubectl get nodes -o wide
kubectl get pods -A
kubectl get events -A --sort-by=.metadata.creationTimestamp
```

A healthy API returns `ok` for both probes. Liveness checks the process. Readiness determines whether it can serve requests. On HA, check each voter's endpoint directly with its own kubeconfig. A healthy load balancer can hide a lagging voter.

RustKube advertises Kubernetes v1.37.3. Record the RustKube commit and binary checksum separately. Read the [conformance results](https://github.com/VibeSWE/rustkube/actions/workflows/conformance.yml) for the revision you plan to deploy. The fake runtime exercises the API and controllers. Validate networking, storage and workload behavior on a real node before upgrading.

## Investigate slow or failed requests

```sh
kubectl get --raw=/metrics | grep -E '^(kubernetes_build_info|process_resident_memory_bytes|process_cpu_seconds_total|rustkube_metrics_cardinality_dropped_total)'
kubectl get --raw=/metrics | grep '^apiserver_request_sli_duration_seconds_count{' | head
```

Generate some API traffic before checking the histograms. The authenticated API endpoint serves `/metrics` even when `--no-metrics` disables the separate metrics listener. On Linux the process metrics come from procfs. A growing `rustkube_metrics_cardinality_dropped_total` means some new label combinations could not be recorded.

Use this PromQL query with an authenticated scrape of the API listener. It calculates the p99 in seconds for each API operation with recent samples.

```promql
histogram_quantile(0.99,
  sum by (le, verb, resource, subresource, scope) (
    rate(apiserver_request_sli_duration_seconds_bucket{verb!="WATCH"}[5m])
  )
)
```

The request SLI excludes dry runs, admission webhook time and API Priority and Fairness queue wait. Compare it with `apiserver_request_duration_seconds` for total time. The latter also includes internal requests. Check traffic counts before interpreting either percentile. An empty result gives no latency evidence.

### Identify the source of a delay

* **Watches.** `apiserver_watch_list_duration_seconds` measures time through delivery of the initial-events-end bookmark. A cancelled WatchList can have no sample. `apiserver_init_events_total` counts initial snapshot and replay events processed by watches. `apiserver_terminated_watchers_total` counts subscribers whose own queue filled. A rising count points to slow consumers. RustKube uses a shared MVCC store, so there is no separate per-resource `apiserver_watch_cache_initializations_total`.
* **Storage.** `apiserver_resource_objects` counts live keys for built-in resources. `apiserver_resource_size_estimate_bytes` estimates their stored value bytes from up to 32 samples per storage prefix. For 32 or fewer values it is exact. Keys, history, indexes and WAL space are excluded. Use disk usage to size the data volume.
* **Scheduling.** `scheduler_scheduling_algorithm_duration_seconds` times node selection. `scheduler_framework_extension_point_duration_seconds` measures the Bind call. `scheduler_pod_scheduling_sli_duration_seconds` spans the first enqueue through confirmed binding, including retry backoff. Compare its `attempts="1"` series with higher counts. The last bucket groups 15 or more attempts under `15+`.

## Troubleshooting

### Connection refused

Compare the server in your kubeconfig with `--bind-addr` and the startup log.
Use the generated `admin.kubeconfig` for this data directory. Check
`--advertise-host` for remote clients.

### Startup stops before Ready

Read the reported `code`, `cause` and `fix`. Reproduce with `--error-format json`.
Check ports, directory ownership, free disk space and the CNI installation.

### Liveness succeeds but readiness returns 503

Check `/readyz?verbose` and the server logs. On HA, inspect
`kubectl get --raw=/raft/status` on each voter. Wait for leader election and
replication to catch up before restarting another voter.

During a mixed-version upgrade across an RBAC migration bump, `[+]raft-ha ok`
with `waiting for leader (node <id>) to apply pending RBAC migrations` is
expected until an upgraded voter leads. See [Maintain HA quorum](#maintain-ha-quorum).

### Metrics returns 403

Run `kubectl auth can-i get /metrics`. Use a client authorized to read the
non-resource path.

### Pod remains Pending

Run `kubectl describe pod NAME -n NS`. Inspect scheduling events, node capacity
and pending volume claims.

### A snapshot operation exits 4

Read the refusal and check the data and destination paths. Stop the correct
writer for a full save or use a fresh restore directory.
See [Snapshot exit codes](../recovery/#snapshot-exit-codes).

## Reproduce a performance result

Run these from the repository root on an idle Linux machine. Use the same host, build profile, duration and concurrency for each revision. Record the commit alongside the report.

```sh
report=$(mktemp -d)
git rev-parse HEAD > "$report/revision"
tools/load-test/run.sh --bin-dir "$PWD/target/release" \
  --duration 60 --concurrency 12 --require-metrics --report-out "$report/load.json"
echo "$report"
```

The load test starts a temporary loopback server and exercises ConfigMap create, get, update, list and delete over HTTPS. Check errors and per-operation p99 in milliseconds. Use `--max-p99-ms` to enforce a latency budget. The default checks request success and the command above also requires matching metrics.

To isolate the cost of delivering an atomic write to multiple watch subscribers, run

```sh
cargo test --locked --profile gate -p rk-mvcc-cacher --test suite -- \
  measure_live_batch_fanout --ignored --nocapture
```

This measures writer time in nanoseconds. It excludes network I/O and drains the subscribers between commits. For cluster-scale evidence, use the [ClusterLoader2 workflow](https://github.com/VibeSWE/rustkube/actions/workflows/clusterloader2.yml). Start with 50 simulated nodes. Read the workload status and metric gaps before comparing p99. The request SLI requires observations after five minutes of active test steps. Setup and teardown time do not count.

## Upgrade a single node

Keep a verified backup, the prior executable, startup flags, configuration, PKI and access to the original encryption keys. Rehearse recovery with the candidate binary on isolated infrastructure. Check for changes in store format and runtime compatibility before using an older binary with newer state.

From the repository root, test the two binaries against temporary data before stopping the service. Set the previous binary path to the build you currently run.

```sh
python3 tools/quickstart-gate/recovery.py \
  --previous-rustkube /usr/local/bin/rustkube \
  --rustkube "$PWD/target/release/rustkube" --kubectl "$(command -v kubectl)"
```

The rehearsal starts a private loopback server with the fake runtime. It takes a cold backup, upgrades in place and checks that a new write survives a restart. It then restores the original backup into separate directories with both binaries. The rollback must recover the pre-upgrade value. Test real workloads and volumes separately.

For a systemd-managed node that runs the native runtime, use these service settings to keep pod processes alive when the server stops.

```ini
[Service]
ExecStart=/usr/local/bin/rustkube server
KillMode=process
Delegate=yes
Restart=always
```

The following example assumes a service named `rustkube` and a freshly built candidate. Use a fresh backup location for each upgrade.

```sh
set -eu
backup=$(sudo mktemp -d /var/backups/rustkube.XXXXXXXX)
echo "$backup"
sudo cp -p /usr/local/bin/rustkube "$backup/rustkube.previous"
sudo systemctl stop rustkube
sudo rustkube ctl snapshot save "$backup/state.rksnap" --data-dir /var/lib/rustkube
sudo rustkube ctl snapshot verify "$backup/state.rksnap"
sudo install -m 0755 target/release/rustkube /usr/local/bin/rustkube.next
sudo mv /usr/local/bin/rustkube.next /usr/local/bin/rustkube
sudo systemctl start rustkube
```

Repeat the baseline checks and verify an existing workload. If a backup step failed, leave the executable unchanged and restart the original service after inspecting the error. If the candidate fails, stop it and inspect `journalctl -u rustkube`. Restore the saved executable only when the current state is compatible. Otherwise [restore the verified archive](../recovery/) to a fresh path and reconcile any writes since the backup before cutover.

Normal shutdown leaves the native runtime running for adoption. Avoid `--stop-runtime-on-exit` during maintenance because it tears down pods, mounts and cgroups.

## Maintain HA quorum

For three voters, keep two healthy throughout a rolling change. Verify mixed-version operation for the exact builds first. Start with a follower, keep each voter's original identity, peer addresses, data path and PKI, and check `/livez`, `/readyz?verbose` and `/raft/status` on each voter directly after every restart. Stop the rollout if Raft quorum, replication (`applied` vs. `commit`), unexpected readiness checks, or workload checks fail. A quorum-based cold backup requires a separate coordinated maintenance window.

### Upgrading across an RBAC migration bump

Only the Raft leader applies new one-time RBAC migrations (`rbac_migration::MIGRATIONS`) and retired-node cleanup so followers never race on bootstrap writes and no voter serves external API traffic or starts controllers against an un-migrated RBAC policy. When upgrading from an older release to a release that appends a new RBAC migration (for example, `v20-resourcequota-controller`), an upgraded follower rejoins Raft and catches up on the log, then deliberately holds `/readyz` at `503` until a Raft leader running the new binary applies the pending migration(s).

Confirm that a follower is in this expected mixed-version wait rather than unhealthy:

* `GET /livez` returns `200 ok`.
* `GET /raft/status` returns `200` with `"role": "follower"`, `"poisoned": false`, and `"applied"` caught up to `"commit"`.
* `GET /readyz?verbose` returns `503` showing healthy Raft plus the exact leader and pending migration names:

```text
[+]raft-ha ok
[-]startup failed: waiting for leader (node 2) to apply pending RBAC migrations: v20-resourcequota-controller
readyz check failed
```

* The server log emits a rate-limited `WARN` (`component=ha-bringup event=rbac_migrations_waiting`) with the leader node ID, Raft indices and pending migration list.

Follow this order when rolling a 3-voter cluster across a migration bump:

1. Inspect `kubectl get --raw=/raft/status` on each voter to identify the current Raft leader and followers.
2. **Upgrade Follower 1 first.** Confirm `/livez` is `200 ok` and `/raft/status` reports `poisoned: false` with `applied` caught up to `commit`. If `/readyz?verbose` returns `200 ok`, no migration bump is pending; otherwise confirm it reports `[+]raft-ha ok` and `waiting for leader (node <id>) to apply pending RBAC migrations`.
3. **Upgrade Follower 2 next** while Follower 1 and the old leader maintain 2/3 Raft quorum (the old leader continues serving `/readyz=ok`). Wait until Follower 2 also reports `/livez=ok` and `applied` caught up to `commit` in `/raft/status`.
4. **Upgrade the old Raft leader last.** On graceful `SIGTERM`, the leader transfers Raft leadership (`step_down`) to one of the two already-upgraded followers. The new leader applies the pending RBAC migrations immediately, and all upgraded voters flip to `/readyz=ok` within a few seconds.

If you instead restart the old leader right after upgrading Follower 1 (Follower 1 -> Old Leader -> Follower 2), leadership may transfer to Follower 1—applying the migrations immediately while the older Follower 2 stays `/readyz=ok` because older binaries tolerate newer migration markers—or to the older Follower 2, in which case upgrading Follower 2 next hands leadership to an upgraded voter and completes the rollout. Never restart the old leader first if you want migrations to apply without another restart: with two older followers, graceful step-down always elects another older voter. Never restart another voter if fewer than two voters are alive and caught up in `/raft/status`, or if `/readyz?verbose` reports `[-]raft-ha failed`.
