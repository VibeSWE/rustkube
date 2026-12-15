# RustKube

A first-principles, strictly Kubernetes-compatible container orchestration system written in Rust.

## Design Goals
- **Kubernetes API & Wire Compatibility:** Works with stock `kubectl`, Helm, CRDs, CNI (Cilium/Flannel/Tailscale), CSI (SeaweedFS/local-path), and passes unmodified upstream CNCF Sonobuoy conformance over native `application/vnd.kubernetes.protobuf`.
- **First-Principles Performance:** Eliminates Go GC heap overhead, per-pod Go `containerd-shim-runc-v2` memory tax (18 MiB/pod → <1 MiB/pod), polling-heavy kubelet PLEG loops, and redundant JSON/watch serialization.
- **Resilient on Modest Hardware:** Architected for both single-binary edge nodes and 3+ node HA mini-PC clusters on Linux `>= 6.15` / `btrfs` + LUKS consumer NVMe / Tailscale.

## Quick Start
One Linux machine (cgroup v2, run as root), with the standard CNI plugins installed:

<!-- quickstart:begin (tools/quickstart-gate checks these commands) -->
```sh
sudo apt-get install -y containernetworking-plugins   # Arch: cni-plugins, Fedora: containernetworking-plugins
sudo rustkube server
```
<!-- quickstart:end -->

When the node is ready the server prints a `next:` line to run in another shell (`export KUBECONFIG=… && kubectl get nodes`). `rustkube server --help` lists every flag; `--config /etc/rustkube/config.yaml` takes the same flags as YAML; startup problems print a `code`, `cause` and `fix` (`--error-format json` for scripts and agents).

### Restarts, upgrades and systemd
Stopping the server (Ctrl-C, `SIGTERM`, a crash or `SIGKILL`) detaches it from the node runtime: pods keep running and the next `rustkube server` adopts them, so an upgrade is "replace the binary, restart". `--stop-runtime-on-exit` makes a stop tear down every pod, mount and cgroup instead (uninstall). Under systemd keep the runtime out of the stop with `KillMode=process`:

```ini
[Service]
ExecStart=/usr/local/bin/rustkube server
KillMode=process
Delegate=yes
Restart=always
```
An adopted node runtime keeps running the release that started it until the runtime itself is restarted, which a plain server restart does not do. On an `AppArmor` host, a runtime from rc11 or earlier cannot apply `Localhost` profiles. After upgrading over one, containers requesting a `Localhost` profile are stopped (`AppArmorNotEnforced` event) and cannot be recreated, `Localhost` execs are refused, and the Node reports `RuntimeAppArmorUnavailable=True`. To move the node onto the new runtime, stop the server once with `--stop-runtime-on-exit` (this stops every pod) and start it again; the condition then clears by itself.

A host shutdown or reboot is different: with systemd-logind, `rustkube server` and `rustkube agent` hold a logind *delay* inhibitor (graceful node shutdown, upstream KEP-2000; see `systemd-inhibit --list`). When logind announces the shutdown, the Node turns `NotReady`, new pods are rejected (`NodeShutdown`), and pods are terminated lowest priority first. Regular pods get up to `--shutdown-grace-period` minus `--shutdown-grace-period-critical-pods`; critical pods (priority ≥ 2000000000) go last with the rest. Each pod ends `Failed` with reason `Terminated` and a `DisruptionTarget` condition. The server then stops its managed runtime for good, so systemd's final sweep finds nothing, and only after that releases the lock. Unlike upstream, this is on by default (30s, 10s of it for critical pods; `--shutdown-grace-period=0` turns it off). A server stop only detaches, so without it a reboot would end every pod with a SIGKILL. A stop, restart or binary upgrade of the server never triggers it. Only logind's announcement does (as root, `busctl emit /org/freedesktop/login1 org.freedesktop.login1.Manager PrepareForShutdown b true` simulates one). To make logind wait long enough, the server writes `/etc/systemd/logind.conf.d/99-rustkube.conf` (`InhibitDelayMaxSec` = the grace period + 55s, room to tear the pods down and stop the runtime after the drain; the lock is released as soon as that is done) when needed. Without logind (containers, nspawn) the feature is off and a `NodeShutdownUnavailable` event says why.

### Install as a service (Linux, systemd)
```sh
sudo sh install/install.sh --binary ./rustkube                      # server; re-run to upgrade in place
sudo sh install/install.sh --binary ./rustkube --enable-agent-join  # server that accepts workers
sudo RUSTKUBE_JOIN_TOKEN=K10… sh install/install.sh --binary ./rustkube --join https://SERVER:6443  # worker
sudo rustkube-uninstall.sh            # or: sudo rustkube uninstall [--dry-run] [--keep-data]
```
The installer puts the binary in `/usr/local/bin`, writes `/etc/rustkube/config.yaml` (server flags as YAML), and installs the unit the binary generates itself (`rustkube install-service [--print]`): `KillMode=process` + `Delegate=yes` when the server detaches on stop (it has `--stop-runtime-on-exit`), so restarts and upgrades keep the pods, else `KillMode=control-group`; `rustkube features` shows which. `--url URL --sha256 HEX` downloads instead of `--binary` (the checksum is mandatory). `rustkube uninstall` does the full stop (every pod, like `--stop-runtime-on-exit`) and removes the units, mounts, cgroups, CNI interfaces and hostport rules, pod network routes, `rustkube_*` nftables tables, `/etc/rustkube`, the data dirs (kept with `--keep-data`) and the binary; it never touches K3s.

### Approve a worker's serving certificate
A joined worker requests its kubelet serving certificate with a `kubernetes.io/kubelet-serving` CSR; RustKube never auto-approves it, nor the new request at each rotation. Until a cluster admin approves it, `kubectl logs` / `exec` / `attach` / `port-forward` for pods on that node fail with `error dialing backend`; after 10 s the agent logs `serving CSR NAME waits for a cluster admin`.

```sh
kubectl get csr                    # the Pending kubernetes.io/kubelet-serving request
kubectl get csr NAME -o yaml       # verify the requestor and SANs first (below)
kubectl certificate approve NAME   # or: kubectl certificate deny NAME
```
Approve only when `spec.username` is `system:node:NODE` (groups include `system:nodes`) for the worker you joined, and the requested SANs (`kubectl get csr NAME -o jsonpath='{.spec.request}' | base64 -d | openssl req -noout -text`) are exactly DNS `NODE` and that node's IP (`kubectl get node NODE -o wide`). Then confirm `kubectl logs` and `kubectl exec` work for a pod on that worker.

### LoadBalancer Services
Off by default (`type: LoadBalancer` stays `<pending>`, as upstream without a cloud). `--lb-mode=l2` hands out addresses from your pools and makes one node answer ARP/NDP for each, moving it when that node fails (MetalLB layer-2 style; `metallb.io/loadBalancerIPs`, `address-pool` and `allow-shared-ip` annotations work unchanged). `--lb-mode=node-ip` uses the nodes' own addresses (one Service per port, k3s ServiceLB style).

```sh
rustkube server --lb-mode l2 --lb-pool 198.51.100.240-198.51.100.250   # unused addresses on the nodes' LAN, outside DHCP
kubectl get svc                       # EXTERNAL-IP from the pool
kubectl describe svc NAME             # events: IPAllocated, nodeAssigned, AllocationFailed (with the reason)
```
Workers follow the server's mode; `rustkube agent --lb-interface IFACE` picks the LAN interface when the route to the pool is ambiguous. `--lb-failover-timeout` (default 10s) bounds failover; a node that loses the API server stops answering after half of it. Label a node `node.kubernetes.io/exclude-from-external-load-balancers` to keep addresses off it. `--lb-mode=off` releases every address RustKube handed out; run it once before downgrading to a release without load balancing, or Services keep the `lb.rustkube.io/release` finalizer and deletes wait for it. `allow-shared-ip` keys match across namespaces, as in MetalLB; give tenants separate pools to keep their addresses apart. Use only one load balancer per Service class: Services with another `loadBalancerClass` (MetalLB, Tailscale, a cloud) are never touched.

## Development

Use `./dev` for local and VM development. It runs [Forge v0.2.1](https://github.com/0xtlt/forge/releases/tag/v0.2.1) with the workspace lockfile for the default build. Its default output is `target/forge/debug/rustkube`.

```sh
./dev setup                     # once on a fresh host with rustup
./dev                           # build the multicall binary
./dev run --locked -p rustkube -- --help
./dev check --locked -p rk-meta-soa
./dev test --locked -p rk-meta-soa
./dev bench --locked -p rk-meta-soa --no-run
./dev xtask ci-fast
./scripts/verify-crate.sh rk-meta-soa
```

Forge supports glibc Linux on [x86-64-v2](https://github.com/0xtlt/forge/blob/v0.2.1/docs/cross-compilation.md#linux-glibc-from-a-mac) and ARM64, and macOS on Apple Silicon. On older x86-64 CPUs, use `RUSTKUBE_DEV_TOOL=cargo ./dev`. The wrapper prefers installed Rust 1.100.1, then 1.99.1. With rustup, `./dev setup` adds a supported toolchain, Clippy and rustfmt if needed. Add `--msrv` for Rust 1.85.0 and `./scripts/verify-crate.sh rk-meta-soa --msrv`. Setup preserves existing defaults and directory overrides. On a new installation, rustup can select its first toolchain as the default.

The first Forge command downloads a pinned archive and verifies its SHA-256 and OpenSSH signature before extraction. It needs `curl`, `tar`, `ssh-keygen` and either `sha256sum` or `shasum`. Worktrees share the installation and local cache under `${XDG_CACHE_HOME:-$HOME/.cache}/rustkube/forge/`. To use an existing v0.2.1 installation, specify `RUSTKUBE_FORGE_HOME` or `FORGE_HOME`. Use `FORGE_VERBOSE=1 ./dev` to see cache hits. Cargo can download dependencies. Use `--offline` with a populated cache.

If Forge cannot run, the command stops. For a Cargo/LLVM control, prefix the command with `RUSTKUBE_DEV_TOOL=cargo`. Bare Cargo, formatting, explicit `+toolchain`, `--release` or `--profile` arguments, MSRV, CI, release candidates, conformance and size gates keep their existing tools and profiles.

### Local and VM benchmarks

```sh
tools/load-test/run.sh --duration 30 --concurrency 8       # build z and measure
tools/load-test/run.sh --bin-dir target/forge-pgo/release --duration 30  # repeat without rebuilding
./dev release                   # build z without measuring
./dev release mixed             # prioritize import and export speed
RUSTKUBE_DEV_TOOL=cargo ./dev release   # Cargo/LLVM control in target/release/
```

`./dev release` uses Forge's native profile-guided optimization (PGO). Both modes use `opt-level = "z"` for cold code, preserve the workspace's hot-crate overrides and set level 3 for `rk-raft-store-snapshot` to speed up archive verification. For faster imports and exports, `mixed` also sets level 3 for `rustkube`, `serde_json`, `rk-api-meta`, `bytes` and `rk-ssa`.

Training runs a dry import and a loopback ConfigMap load test. The second pass reuses the libraries and recompiles only the executable. Use independent workloads to confirm any throughput improvement.

The latest build and its metadata are `target/forge-pgo/release/rustkube` and `rustkube.build.json` in the same directory. Load tests record the binary's SHA-256 and check it against the metadata when present. Set `RK_LOAD_TEST_BUILD=forge-mixed` or `RK_LOAD_TEST_BUILD=cargo` to select another build. Allow about 2 GiB of temporary space. Logs, profiles and results stay under `target/forge-pgo/runs/`. Use `./dev release --out NEW_DIR` to keep intermediate builds too.

The Colab `crate-test` and `verify-crate` jobs use Forge on revisions that provide `./dev setup` and report `dev_tool`. Older revisions and the release, workspace and CI jobs retain the runtime's stable Cargo.

## Architecture Documentation
Synthesized from 30 independent architectural RFCs (10 tracks × 3 models: Gemini 4 Neon, Claude Fable 5.2, GPT-6.2 Astra):

- [Executive Architecture Overview](docs/architecture/overview.md)
- [Sub-100 MiB Plumbing, Zero-Copy & CPU Cache-Locality Architecture](docs/architecture/memory-and-cache-architecture.md)
- [Architecture Decision Records (ADRs) & 3-Model Synthesis](docs/architecture/decisions.md)
- [Track 01 — Storage Engine, MVCC, Consensus & Watch Log](docs/architecture/01-storage-and-consensus.md)
- [Track 02 — API Server, Wire Compatibility & In-Memory Watch/List Cache](docs/architecture/02-apiserver-wire-and-cache.md)
- [Track 03 — Type System, Versioning, Conversion & Dynamic CRDs](docs/architecture/03-type-system-and-crds.md)
- [Track 04 — Security, AuthN/AuthZ, RBAC, Secrets Encryption & Admission](docs/architecture/04-auth-rbac-and-admission.md)
- [Track 05 — High-Throughput Event-Driven Scheduler](docs/architecture/05-scheduler-architecture.md)
- [Track 06 — Controller Manager, Informers & Reconciliation Runtime](docs/architecture/06-controllers-and-reconciliation.md)
- [Track 07 — Kubelet, Embedded `youki`/libcontainer & Zero-Shim Pod Lifecycle](docs/architecture/07-kubelet-and-container-runtime.md)
- [Track 08 — Networking, CNI, DNS & eBPF/nftables Service Data Plane](docs/architecture/08-networking-cni-and-service-proxy.md)
- [Track 09 — CSI, Volumes, Local-Path & Ephemeral/Projected Storage](docs/architecture/09-csi-storage-and-volumes.md)
- [Track 10 — Workspace Topology, Single-Binary vs. HA, Observability & Conformance](docs/architecture/10-deployment-conformance-and-ops.md)
- [Phased Implementation, Benchmarking & K3s Migration Roadmap](docs/architecture/roadmap.md)
- [Deterministic Simulation Testing (DST) & Kubernetes Compatibility Property Testing](docs/architecture/dst-and-property-testing.md)

All 30 raw model RFCs are preserved under `docs/architecture/tracks/<track>/{neon-4,fable-5.2,astra-6.2}.md`.
