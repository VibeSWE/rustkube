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

Both `three-*` modes end with the same idle probe and write `three-node-measurement.json` (see below).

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

`three-node-measurement.json` (`rustkube.three-node-measurement/v2`) is written by BOTH 3-node modes, with
`target` `rustkube` or `k3s`. The idle probe runs identically in `three-k3s` and `three-rustkube`: after the
workload stops and `SETTLE` seconds pass, over `IDLE_WINDOW` seconds, with the `PODS` pause pods still running.
Each file records the venue facts (`vm_type`, `cpu_model`, `vcpus`, `kernel`, ...), the workload parameters, the
scope and the bpftool used. Sources:
* Scope (F-095 ruling 2026-12-09, venue.py `SCOPE_DOC` / `scope_role`). Only control-plane processes count, like
  for like:
  * RustKube: the voter `rustkube-server-single server` (raft, apiserver, controllers) **plus** the
    `rustkube agent`. In this venue the agent (the kubelet role) runs out of process. K3s's server process runs
    its kubelet in-process, so leaving the agent out would flatter RustKube. `rustkube-rt`, `rustkube-anchor`,
    `rustkube-launch`, shims and pods are excluded.
  * K3s: the `k3s server` process only (comm `k3s-server`, or comm/argv0 `k3s` with argv[1] `server`).
    containerd, `containerd-shim*` and pods are excluded.
  Roles are matched on comm and argv. Exactly one process per role per node is required, otherwise the run fails.
* `pss_mib`: measure.py `by_role.control_plane.pss_bytes`, from exact smaps_rollup.
* `idle_wakeups_per_s`: schedstat `nr_wakeups` summed over every task of the scope processes. The window is
  retried if a task exits; the run fails after 3 tries. `wakeup_breakdown` splits it per process and per thread.
* `sched_yield`: an `strace -c -f` count over a separate window. strace writes no summary when there were
  zero calls, so 0 is accepted only when every task showed strace as its `TracerPid`.
* `bpf_maps_mib` (F-095 ruling 2: "not measured" is never written). `run-venue.sh` looks for a working
  bpftool in this order, and `bpftool version` must really run:
  a) on PATH or in `/usr/lib/linux-tools*/`, then after `apt-get install linux-tools-$(uname -r)`, then
     `linux-tools-gcp`;
  b) the pinned static release `libbpf/bpftool` v7.8.1. Its tarball sha256 comes from the release's published
     `.sha256sum` asset. A mismatch fails the run.
  c) none: no bpftool.
  `bpftool.json` records the source, version and sha256. Method c always runs as well, as a cross-check: it sums
  `memlock:` over every `bpf-map` fd in `/proc/<pid>/fdinfo` of the scope pids, plus the maps pinned under
  `/sys/fs/bpf` (host and the node's view). Pinned maps are opened with raw `bpf(BPF_OBJ_GET)`. If a pinned
  object's memlock cannot be read, the run fails. With bpftool (maps owned by the scope pids, or pinned) the
  value is the larger of the two. Without bpftool it is method c. A config that loads no maps yields a measured
  0, and `nodes[].bpf.method` says so. If both fail, the probe fails.

The rc2 gate (F-095) compares the two files. `package_rc.py three-node --measurement <rk>
--baseline-measurement <k3s>` refuses a pair from a different venue (`vm_type`, `cpu_model`, `vcpus`,
`kernel`) or with different pods, settle or window. For every node pair, matched by sorted node name, RustKube
idle wakeups/s must be <= K3s's. The ADR-024 `< 6/s` goal is reported (`adr_goal_6_per_s_met`) but does not block.

Any metric that cannot be measured fails the run. No value is guessed.

Usage: see the header of `orchestrate.sh`. Inputs for compare_baseline after a `three-k3s` and a
`three-rustkube` run:
`../run.sh --baseline-node-report <k3s>/rkvenue-out/reports/k3s-rkn{1,2,3}.json
--rustkube-node-report <rk>/rkvenue-out/reports/rustkube-rkn{1,2,3}.json
--server-version-json <rk>/rkvenue-out/kubectl-version.json --report-out <comparison.json>`.
The single-node pair cannot pass this 3-node gate (topology parity is hard). Compare it with
`measure.py --diff` instead.
