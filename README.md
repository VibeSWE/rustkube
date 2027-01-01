# RustKube

<!-- Badge reads badge.json on the conformance-status branch (conformance.yml creates it on main); it 404s until that branch exists. -->
[![Conformance (GitHub iteration runs)](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2FVibeSWE%2Frustkube%2Fconformance-status%2Fbadge.json)](https://github.com/VibeSWE/rustkube/actions/workflows/conformance.yml)
[![Raft and crash evidence](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2FVibeSWE%2Frustkube%2Fraft-evidence%2Fbadge.json)](https://github.com/VibeSWE/rustkube/tree/raft-evidence)

RustKube is a Kubernetes-compatible control plane and node runtime written in Rust. It targets the Kubernetes 1.38 API.

[Documentation](https://vibeswe.github.io/rustkube/docs/) · [CI dashboard](https://vibeswe.github.io/rustkube/) · [Cargo vs Forge benchmarks](https://vibeswe.github.io/rustkube/bench/)

The Linux amd64 GNU package in [v0.0.1-rc.1](https://github.com/VibeSWE/rustkube/releases/tag/v0.0.1-rc.1) passed **462 of 462 Kubernetes v1.37.3 conformance tests twice** on separate two-node clusters. [Download the proof](https://github.com/VibeSWE/rustkube/releases/download/v0.0.1-rc.1/rustkube-v0.0.1-rc.1-conformance.zip) or [verify both reports](#prove-conformance-on-one-release). This is a prerelease. CNCF certification is a separate process.

## Design Goals
- **Kubernetes API & Wire Compatibility:** Works with stock `kubectl`, Helm, CRDs, CNI (Cilium/Flannel/Tailscale), CSI (SeaweedFS/local-path), and passes unmodified upstream CNCF Sonobuoy conformance over native `application/vnd.kubernetes.protobuf`.
- **First-Principles Performance:** Eliminates Go GC heap overhead, per-pod Go `containerd-shim-runc-v2` memory tax (18 MiB/pod → <1 MiB/pod), polling-heavy kubelet PLEG loops, and redundant JSON/watch serialization.
- **Resilient on Modest Hardware:** Architected for both single-binary edge nodes and 3+ node HA mini-PC clusters on Linux `>= 6.15` / `btrfs` + LUKS consumer NVMe / Tailscale.

## Quick Start

Build from a checkout on Linux with Rust 1.87 or newer, a C toolchain and `kubectl`. Record the revision so you can reproduce the build.

```sh
git rev-parse HEAD
cargo build --locked --release -p rustkube --bin rustkube
./target/release/rustkube server --help
```

To try the API as a regular user, run `./target/release/rustkube server --fake-runtime`. Run the printed `next:` command in a second shell, then `kubectl get --raw=/readyz`. Expect `ok`. This mode simulates pods and keeps state under `~/.local/share/rustkube`.

For a real node, use a dedicated Linux machine with cgroup v2. Install the binary on a fresh host before starting the service. For an existing installation, follow the [upgrade and rollback guide](https://vibeswe.github.io/rustkube/docs/operations/#upgrade-a-single-node).

```sh
sudo install -m 0755 target/release/rustkube /usr/local/bin/rustkube
```

<!-- quickstart:begin (tools/quickstart-gate checks these commands) -->
```sh
sudo apt-get install -y containernetworking-plugins   # Arch: cni-plugins, Fedora: containernetworking-plugins
sudo rustkube server
```
<!-- quickstart:end -->

Once the node is Ready, follow the printed `next:` line from a shell that can read the generated admin kubeconfig. Run `kubectl get nodes` and `kubectl get pods -A`.

- [Requirements and network ports](https://vibeswe.github.io/rustkube/docs/requirements/)
- [First workload and API checks](https://vibeswe.github.io/rustkube/docs/quickstart/)
- [Health checks, troubleshooting and upgrades](https://vibeswe.github.io/rustkube/docs/operations/)
- [Snapshot, restore and HA recovery](https://vibeswe.github.io/rustkube/docs/recovery/)

## Raft and crash testing

RustKube replicates state with its own Raft implementation. The [HA workflow](.github/workflows/ha-3node.yml) tests it every week and records each result, including failures, on the [`raft-evidence` branch](https://github.com/VibeSWE/rustkube/tree/raft-evidence) and the [CI dashboard](https://vibeswe.github.io/rustkube/).

- **etcd's robustness suite** runs unmodified validators against three RustKube voters on disk.
- **Deterministic simulation** runs fresh seeds of network, disk, clock and membership faults. Each campaign must first catch four planted bugs.
- **Crash tests** kill the server under write load and replay power loss at every flush on ext4 and xfs.
- **Linearizability checks** cover API reads, writes and watches in JSON and protobuf.

The run with at least 1,000 crashes under write load is started by hand: `gh workflow run ha-3node.yml -f suites=crash-powerloss -f kill_cycles=1500`. Any failed simulation seed prints the command that replays it.

## Rehearse an existing cluster migration

Use disposable guests for these checks. The extended e2e workflow accepts a
`strict` input to fail on skipped, missing or failing RustKube specs. For
local analysis, `compare.py --retry DIR` writes the original result alongside
each retry in `retry.tsv`. Retries leave the original verdict intact.

Render 25 checksum-pinned application charts with Helm 3.22.1. The first run
downloads the archives. Omit `--fetch` to repeat from the local cache.

```bash
python3 -IB tools/cluster-compat/charts.py --cache "$HOME/.cache/rk-charts" --fetch
```

For a live test, run inside a fresh disposable guest. Set `DISPOSABLE_RK_VM=1`
and supply `--chart NAME --kubeconfig PATH` to the same command. The test installs,
upgrades, rolls back and uninstalls one release. Add `--upgrade-values FILE` to
require a manifest change on upgrade. Helm can leave CRDs and other resources
behind, so discard the guest after testing. Rendering alone establishes no
runtime compatibility.

To check continuity, quiesce writers and capture an inventory before cutover.
Repeat against the restored RustKube and rollback clusters with the same source
profile (`k3s` or `kubeadm`) and their respective kubeconfigs.

```bash
python3 -IB tools/cluster-compat/continuity.py capture --distribution k3s --kubeconfig "$SOURCE" > before.json
python3 -IB tools/cluster-compat/continuity.py capture --distribution k3s --kubeconfig "$RESTORED" > restored.json
python3 -IB tools/cluster-compat/continuity.py capture --distribution k3s --kubeconfig "$ROLLBACK" > rollback.json
python3 -IB tools/cluster-compat/continuity.py compare before.json restored.json rollback.json
```

The inventory contains hashes for selected resources. Review any missing,
added, recreated or changed objects. This read-only comparison does not move
data or inspect Secrets. Verify application reads, writes, network policies
and storage recovery separately.

## Prove conformance on one release

The [release workflow](.github/workflows/release.yml) sends its Linux amd64 GNU package through [two serial Sonobuoy runs](.github/workflows/conformance-proof.yml) before publishing a tag's assets. Each run uses certified-conformance mode on a fresh two-node cluster. The second starts only after the first passes all 467 Kubernetes v1.38.0 ledger tests on one Ginkgo worker. Neither run rebuilds the package or retries a subset of tests.

The badge tracks [iteration runs](https://github.com/VibeSWE/rustkube/actions/workflows/conformance.yml). A parallel v1.38.0 run can credit 466 of 467 tests even when every test passes. The remaining API pagination test requires a serial run at default settings. Both [v0.0.1-rc.1 runs](https://github.com/VibeSWE/rustkube/actions/runs/49130284819) passed it on commit `77df699cc8fa`.

To check a published release, use a clean checkout at its tag, Python 3.11 or newer and the GitHub CLI. For v0.0.1-rc.1, run

```sh
(
set -eu
TAG=v0.0.1-rc.1
test "$(git rev-parse HEAD)" = "$(git rev-parse "$TAG^{commit}")"
assets=$(mktemp -d)
gh release download "$TAG" -D "$assets"
(cd "$assets" && sha256sum -c SHA256SUMS)
unzip -q "$assets/rustkube-$TAG-conformance.zip" -d "$assets/proof"
python3 -IB tools/certify/proof.py verify --commit "$(git rev-parse HEAD)" "$assets/proof"
for tarball in "$assets"/proof/candidate/*.tar.gz; do
    cmp "$tarball" "$assets/$(basename "$tarball")"
done
)
```
An adopted node runtime keeps running the release that started it until the runtime itself is restarted, which a plain server restart does not do. On an `AppArmor` host, a runtime from rc11 or earlier cannot apply `Localhost` profiles. After upgrading over one, containers requesting a `Localhost` profile are stopped (`AppArmorNotEnforced` event) and cannot be recreated, `Localhost` execs are refused, and the Node reports `RuntimeAppArmorUnavailable=True`. To move the node onto the new runtime, stop the server once with `--stop-runtime-on-exit` (this stops every pod) and start it again; the condition then clears by itself.

CRDs that use a schema form RustKube accepts only since rc17 (as upstream does) are not served by older releases, which drop them on load: `type`, `properties` or `items` next to `x-kubernetes-int-or-string` (external-snapshotter's `VolumeSnapshot`), the `[{type: integer}, {type: string}]` `anyOf` without it, or that pair in `allOf[0]` with sibling validations. Downgrading below rc17 is unsupported once such a CRD exists. CRDs stored by an older release keep serving after the upgrade; only a create, or an edit that changes a version's schema, is held to the stricter rules.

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
A joined worker requests its kubelet serving certificate with a `kubernetes.io/kubelet-serving` CSR; by default RustKube never auto-approves it, nor the new request at each rotation. Until a cluster admin approves it, `kubectl logs` / `exec` / `attach` / `port-forward` for pods on that node fail with `error dialing backend`; after 10 s the agent logs `serving CSR NAME waits for a cluster admin`.

```sh
kubectl get csr                    # the Pending kubernetes.io/kubelet-serving request
kubectl get csr NAME -o yaml       # verify the requestor and SANs first (below)
kubectl certificate approve NAME   # or: kubectl certificate deny NAME
```
Approve only when `spec.username` is `system:node:NODE` (groups include `system:nodes`) for the worker you joined, and the requested SANs (`kubectl get csr NAME -o jsonpath='{.spec.request}' | base64 -d | openssl req -noout -text`) are exactly DNS `NODE` and that node's IP (`kubectl get node NODE -o wide`). Then confirm `kubectl logs` and `kubectl exec` work for a pod on that worker.

To approve only once per node, run every server with `--auto-approve-serving-renewals`. Your first approval after that records the node's exact name and IPs, and rotations asking for the same ones are approved automatically. A new node, a changed IP or any other SAN still waits for you. To make a node wait again, delete `approvedServingSans` from its `kube-system/rk-node-claim-NODE` ConfigMap.

### LoadBalancer Services
Off by default (`type: LoadBalancer` stays `<pending>`, as upstream without a cloud). `--lb-mode=l2` hands out addresses from your pools and makes one node answer ARP/NDP for each, moving it when that node fails (MetalLB layer-2 style; `metallb.io/loadBalancerIPs`, `address-pool` and `allow-shared-ip` annotations work unchanged). `--lb-mode=node-ip` uses the nodes' own addresses (one Service per port, k3s ServiceLB style).

```sh
rustkube server --lb-mode l2 --lb-pool 198.51.100.240-198.51.100.250   # unused addresses on the nodes' LAN, outside DHCP
kubectl get svc                       # EXTERNAL-IP from the pool
kubectl describe svc NAME             # events: IPAllocated, nodeAssigned, AllocationFailed (with the reason)
```
Workers follow the server's mode; `rustkube agent --lb-interface IFACE` picks the LAN interface when the route to the pool is ambiguous. `--lb-failover-timeout` (default 10s) bounds failover; a node that loses the API server stops answering after half of it. Label a node `node.kubernetes.io/exclude-from-external-load-balancers` to keep addresses off it. `--lb-mode=off` releases every address RustKube handed out; run it once before downgrading to any older release, or Services can keep a finalizer that release does not remove (`lb.rustkube.io/release` or the standard `service.kubernetes.io/load-balancer-cleanup`) and deletes wait for it. `allow-shared-ip` keys match across namespaces, as in MetalLB; give tenants separate pools to keep their addresses apart. Use only one load balancer per Service class: Services with another `loadBalancerClass` (MetalLB, Tailscale, a cloud) are never touched.

For a standalone proof without publishing, dispatch the workflow with a full tag or a non-main branch ref. To test a trusted release branch with its own proof harness, set `CANDIDATE` to the pushed branch name, keep it fixed through both runs, and run

```sh
gh workflow run conformance-proof.yml --ref "${CANDIDATE:?}" -f candidate="refs/heads/$CANDIDATE"
```

Use **Re-run all jobs** for a new attempt. Each attempt has its own package and reports. To verify a successful run, use the harness checkout at the workflow revision and Python 3.11 or newer. Set `RUN_ID` to the Actions run ID, `ATTEMPT` to its attempt number, and `COMMIT` to the full candidate SHA from the build summary.

```sh
proof=$(mktemp -d)
gh run download "${RUN_ID:?}" -n "conformance-proof-${COMMIT:?}-${ATTEMPT:?}" -D "$proof"
python3 -IB tools/certify/proof.py verify --commit "$COMMIT" "$proof"
```

Both bundles include the package in `candidate/`, both original e2e reports, gate results in `qualification/proof.json`, and a proposed ledger in `qualification/ledger-proposed.toml`. Review the four files under `second/<Kubernetes minor>/rustkube/` (for example, `second/v1.38/rustkube/` for v1.38.0) and confirm the vendor matches the signed CNCF participation form before submitting them. Ledger promotion and CNCF approval are separate steps. The amd64 proof covers that package only. Check each target's qualification report for remaining release gates.

## Development

Use `./dev` for local and VM development. It runs [Forge v0.3.0-rk2](https://github.com/VibeSWE/forge/releases/tag/v0.3.0-rk2) on Linux x86-64 and [v0.3.0-rk1](https://github.com/VibeSWE/forge/releases/tag/v0.3.0-rk1) on Linux ARM64 and Apple Silicon. Both use the workspace lockfile. Its default output is `target/forge/debug/rustkube`.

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

`verify-crate.sh` skips the tests of a crate that already passed on this machine with the same inputs: its files, the workspace crates it depends on, `Cargo.lock`, the toolchain and the test environment. Formatting, `xtask ci-fast`, Clippy and MSRV always run. The last line lists skipped crates as `tests_cached=`. Passes expire after 7 days. Set `VERIFY_CRATE_CACHE=0` to test everything. CI and Colab always do.

Forge supports glibc Linux on [x86-64-v2](https://github.com/0xtlt/forge/blob/v0.2.3/docs/cross-compilation.md#linux-glibc-from-a-mac) and ARM64, and macOS on Apple Silicon. On older x86-64 CPUs, use `RUSTKUBE_DEV_TOOL=cargo ./dev`. The wrapper prefers installed Rust 1.100.1, then 1.99.1. With rustup, `./dev setup` adds a supported toolchain, Clippy and rustfmt if needed. Add `--msrv` for Rust 1.87.0 and `./scripts/verify-crate.sh rk-meta-soa --msrv`. Setup preserves existing defaults and directory overrides. On a new installation, rustup can select its first toolchain as the default.

The first Forge command downloads a pinned archive and checks its SHA-256 before extraction. Upstream archives also require an OpenSSH signature. It needs `curl`, `tar`, `ssh-keygen` and either `sha256sum` or `shasum`. Worktrees share the installation, compiled store, and bounded solid-zstd incremental session packs under `${XDG_CACHE_HOME:-$HOME/.cache}/rustkube/forge/`, with zero-config relative debug paths for LLDB, GDB and macOS `dsymutil`. To use an existing installation of the pinned version, specify `RUSTKUBE_FORGE_HOME` or `FORGE_HOME`. Use `./dev store status` (or `gc` / `config`), `./dev doctor` and `./dev du` to inspect the pinned Forge setup, and `FORGE_VERBOSE=1 ./dev` to see cache hits. Cargo can download dependencies. Use `--offline` with a populated cache.

If Forge cannot run, the command stops. For a Cargo/LLVM control, prefix the command with `RUSTKUBE_DEV_TOOL=cargo`. Bare Cargo, formatting, explicit `+toolchain`, `--release` or `--profile` arguments, MSRV, CI, release candidates, conformance and size gates keep their existing tools and profiles.

### Documentation and GitHub Pages

Edit the guides in [dashboard/docs](dashboard/docs/) and the sidebar in [astro.config.mjs](dashboard/astro.config.mjs). With Node.js 24 and Bun installed, run these commands from the repository root.

```sh
cd dashboard
bun install --frozen-lockfile
bun run check
bun run build
bun test
bun run preview
```

Open `/rustkube/docs/` on the preview server to try full-text search. Use `bun run dev` while editing. The [Pages workflow](.github/workflows/dashboard.yml) collects workflow results and benchmark files into `dashboard/public/` before building and publishes only `dashboard/dist/`.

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

On an AMD EPYC Linux VM with Rust sources at `b04113c41`, Forge v0.2.1, Rust 1.100.1 and four build jobs, `z` produced a 48.7 MiB binary, `mixed` 60.4 MiB and Cargo/LLVM 52.6 MiB. Across 24 rounds, the snapshot override cut median verification time for an archive of 24,576 Pods, Services and Deployments by 17% with `z` and 19% with `mixed`. The medians were 18.4 ms, 19.0 ms and 18.7 ms for `z`, `mixed` and Cargo/LLVM, respectively.

### Benchmark on a disposable VM

To build inside a fresh gboat guest, use the checkout path printed by `gboat-sync.sh`. The example assumes `/home/user/rustkube`. Some images use `/root/rustkube`.

```sh
(
  set -e
  ID=$(./scripts/gboat-new.sh)
  trap 'gboat rm "$ID"' EXIT
  ./scripts/gboat-sync.sh "$ID"
  gboat exec "$ID" --timeout 600 -- 'cd /home/user/rustkube && ./dev setup && ./scripts/verify-crate.sh rk-wire'
  gboat exec "$ID" --timeout 600 -- 'cd /home/user/rustkube && tools/load-test/run.sh --duration 30'
)
```

To measure a host build in a synced guest, replace both `gboat exec` lines above with the following commands. Run `./dev release` on the host before starting the VM. The guest needs Python 3, a compatible CPU and a compatible glibc.

```sh
gboat exec "$ID" --timeout 60 -- 'mkdir -p /tmp/rkbin'
gboat scp target/forge-pgo/release/rustkube "$ID:/tmp/rkbin/rustkube"
gboat scp target/forge-pgo/release/rustkube.build.json "$ID:/tmp/rkbin/rustkube.build.json"
gboat exec "$ID" --timeout 60 -- 'cd /home/user/rustkube && tools/load-test/run.sh --bin-dir /tmp/rkbin --duration 30'
```

The Colab `crate-test` job uses Forge on revisions that provide `./dev setup`. For `verify-crate`, the checkout's verifier must also run Nextest through `./dev`. A verifier that invokes Cargo directly stays on Cargo even when you request Forge. Set `RUSTKUBE_DEV_TOOL=cargo` for Cargo/LLVM evidence, including release candidate checks. Older revisions and the release, workspace and CI jobs use Cargo. Check `dev_tool` in the job results or verification log before comparing runs. Colab runs the job again unless you explicitly set `RUSTKUBE_DEV_TOOL=cargo` or `RUSTKUBE_DEV_TOOL=forge` and a matching result is cached.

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
