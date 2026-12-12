# Operations and upgrades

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

### Troubleshooting

| Symptom | First check | Next action |
|---|---|---|
| Connection refused | Compare the kubeconfig server with `--bind-addr` and the startup log | Use the generated `admin.kubeconfig` for this data directory. Check `--advertise-host` for remote clients. |
| Startup stops before Ready | Read the reported `code`, `cause` and `fix` | Reproduce with `--error-format json`. Check ports, directory ownership, free disk space and CNI installation. |
| Liveness succeeds but readiness returns 503 | Read the response body and server logs | On HA inspect `kubectl get --raw=/raft/status` on each voter. Wait for leader election and replication to catch up before restarting another voter. |
| Metrics returns 403 | Run `kubectl auth can-i get /metrics` | Use a client authorized to read the non-resource path. |
| Pod remains Pending | Run `kubectl describe pod NAME -n NS` | Inspect scheduling events, node capacity and pending volume claims. |
| A snapshot operation exits 4 | Read the refusal and check the data and destination paths | Stop the correct writer for a full save or use a fresh restore directory. See [Backup and recovery](../recovery/). |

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

For three voters, keep two healthy throughout a rolling change. Verify mixed-version operation for the exact builds first. Start with a follower, keep each voter's original identity, peer addresses, data path and PKI, and check readiness and Raft progress after every restart. Stop the rollout if quorum, readiness or workload checks fail. A quorum-based cold backup requires a separate coordinated maintenance window.
