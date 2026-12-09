# F-087 same-venue K3s baseline (venue driver)

The cutover gate `test-bench-vs-k3s-baseline` (`../run.sh`, `../compare_baseline.py`) compares RustKube
against a K3s baseline. That baseline must come from the **same gboat venue** as RustKube, never from
homelab numbers. Every run uses one fresh privileged gboat VM of the same type. K3s `v1.37.2+k3s1` and the
RC-verified RustKube binaries run the identical workload. Each node is captured by
`tools/baseline-harness/measure.py` (schema_version 1) with identical flags.

| mode | venue | system |
| :--- | :--- | :--- |
| `single-k3s` / `single-rustkube` | the VM itself | `k3s server` / `rustkube-server-single server --single-node --spawn-runtime` |
| `three-k3s` | 3 systemd-nspawn nodes `rkn1..3` on one VM | 3 K3s servers, embedded etcd (`--cluster-init` + 2 joins) |
| `three-rustkube` | same nspawn venue | 3 HA voters `server --ha-cluster --disable-agent` + `rustkube agent` + `rustkube-rt` per node |

Files:
* `orchestrate.sh` runs on the workstation. It creates the VM, pushes the stage, launches the run detached
  and polls in 3500 s windows. It pulls `rkvenue-<mode>.tgz` back and always deletes the VM. Exit codes:
  0 OK, 1 FAIL, 2 INCOMPLETE (preempted or no result), 64 usage error.
* `run-venue.sh` runs as root on the VM. It does the venue prep, the verified installs, the bring-up, the
  pods and workload, the capture, the idle probe, and packing the results.
* `nspawn-setup.sh` sets up the 3-node venue. It is the two-node conformance venue plus a third node and a
  `/dev/kmsg` bind. It keeps the cpu-delegation, `/proc/sys`, apt-timer and mirror fixes, and fails
  closed with `VENUE_BROKEN`.
* `venue.py` holds the pure helpers and subcommands. `test_venue.py` runs from `../run.sh --self-test`.

Workload, identical on both systems:
* `PODS` pause pods (`registry.k8s.io/pause:3.10`) per node, bound with `spec.nodeName`.
* A paced HTTPS client per node apiserver: `RATE` cycles/s, each cycle a ConfigMap create, get,
  label-selected list and delete. That is 2 writes and 2 reads per cycle, at a fixed rate with no
  catch-up bursts. The run fails if a node drops below 90 % of the rate or above 1 % failed operations.
  compare_baseline needs equivalent observed write throughput on both sides, within 10 %.
* `measure.py --target <k3s|rustkube> --kubeconfig <node admin kc> --kubectl-bin <pinned kubectl 1.37>
  --node-name <node> --metrics-url https://127.0.0.1:6443/metrics --metrics-{cacert,cert,key} <admin creds>
  --duration D --interval I --no-samples-file` runs on every node at once, after a warm-up. The pod count
  is `kubectl_node_scoped` with `pod_count_node_name` equal to the node's hostname. That is valid for
  zero-shim RustKube, where a shim count would be 0.
* K3s runs with traefik, servicelb, metrics-server, local-storage and coredns disabled. RustKube runs
  no DNS or add-ons. Both sides run their service proxy and CNI.
* `kernel.sched_schedstats=1` is set on both systems, so measure.py's wakeups come from real `nr_wakeups`.

`three-node-measurement.json` (`rustkube.three-node-measurement/v1`, three-rustkube only) is built from
these sources:
* `pss_mib`: measure.py `by_role.control_plane.pss_bytes`, from exact smaps_rollup (voter plus agent).
* `idle_wakeups_per_s`: after the workload stops and `SETTLE` seconds pass, schedstat `nr_wakeups` summed
  over every task of each node's control-plane processes, over `IDLE_WINDOW` seconds. The window is
  retried if a task exits; the run fails after 3 tries.
* `sched_yield`: an `strace -c -f` count over a separate window. strace writes no summary when there were
  zero calls, so 0 is accepted only when every task showed strace as its `TracerPid`.
* `bpf_maps_mib`: `bpftool -j map show` `bytes_memlock` of maps owned by the node's processes. This needs
  bpftool skeleton (pid) support, otherwise the run FAILS. If bpftool is absent, the value is 0 and the
  `method` field says it was NOT measured.

Any metric that cannot be measured fails the run. No value is guessed.

Usage: see the header of `orchestrate.sh`. Inputs for compare_baseline after a `three-k3s` and a
`three-rustkube` run:
`../run.sh --baseline-node-report <k3s>/rkvenue-out/reports/k3s-rkn{1,2,3}.json
--rustkube-node-report <rk>/rkvenue-out/reports/rustkube-rkn{1,2,3}.json
--server-version-json <rk>/rkvenue-out/kubectl-version.json --report-out <comparison.json>`.
The single-node pair cannot pass this 3-node gate (topology parity is hard). Compare it with
`measure.py --diff` instead.
