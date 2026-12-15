# RustKube

<!-- Badge reads badge.json on the conformance-status branch (conformance.yml creates it on main); it 404s until that branch exists. -->
[![Conformance (GitHub iteration runs)](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2FVibeSWE%2Frustkube%2Fconformance-status%2Fbadge.json)](https://github.com/VibeSWE/rustkube/actions/workflows/conformance.yml)

RustKube is a Kubernetes-compatible control plane and node runtime written in Rust. It targets the Kubernetes 1.37 API.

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

For a real node, use a dedicated Linux machine with cgroup v2. Install the binary on a fresh host before starting the service. For an existing installation, follow the [upgrade and rollback guide](dashboard/docs/operations.md).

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

- [Requirements and network ports](dashboard/docs/requirements.md)
- [First workload and API checks](dashboard/docs/quickstart.md)
- [Health checks, troubleshooting and upgrades](dashboard/docs/operations.md)
- [Snapshot, restore and HA recovery](dashboard/docs/recovery.md)

## Prove conformance on one release

The [release workflow](.github/workflows/release.yml) sends its Linux amd64 GNU package through [two serial Sonobuoy runs](.github/workflows/conformance-proof.yml) before publishing a tag's assets. Each run uses certified-conformance mode on a fresh two-node cluster. The second starts only after the first passes all 462 ledger tests on one Ginkgo worker. Neither run rebuilds the package or retries a subset of tests.

The badge tracks [iteration runs](https://github.com/VibeSWE/rustkube/actions/workflows/conformance.yml). A parallel run can credit 461 tests even when every test passes. The remaining API pagination test requires a serial run at default settings. Both [v0.0.1-rc.1 runs](https://github.com/VibeSWE/rustkube/actions/runs/49130284819) passed it on commit `77df699cc8fa`.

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

For a standalone proof without publishing, dispatch the workflow with a full tag or a non-main branch ref. For example, set `CANDIDATE` to the name of a pushed release branch and run

```sh
gh workflow run conformance-proof.yml --ref main -f candidate="refs/heads/${CANDIDATE:?}"
```

Use **Re-run all jobs** for a new attempt. Each attempt has its own package and reports. To verify a successful run, use the harness checkout at the workflow revision and Python 3.11 or newer. Set `RUN_ID` to the Actions run ID, `ATTEMPT` to its attempt number, and `COMMIT` to the full candidate SHA from the build summary.

```sh
proof=$(mktemp -d)
gh run download "${RUN_ID:?}" -n "conformance-proof-${COMMIT:?}-${ATTEMPT:?}" -D "$proof"
python3 -IB tools/certify/proof.py verify --commit "$COMMIT" "$proof"
```

Both bundles include the package in `candidate/`, both original e2e reports, gate results in `qualification/proof.json`, and a proposed ledger in `qualification/ledger-proposed.toml`. Review the four files under `second/v1.37/rustkube/` and confirm the vendor matches the signed CNCF participation form before submitting them. Ledger promotion and CNCF approval are separate steps. The amd64 proof covers that package only. Check each target's qualification report for remaining release gates.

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

Forge supports glibc Linux on [x86-64-v2](https://github.com/0xtlt/forge/blob/v0.2.1/docs/cross-compilation.md#linux-glibc-from-a-mac) and ARM64, and macOS on Apple Silicon. On older x86-64 CPUs, use `RUSTKUBE_DEV_TOOL=cargo ./dev`. The wrapper prefers installed Rust 1.100.1, then 1.99.1. With rustup, `./dev setup` adds a supported toolchain, Clippy and rustfmt if needed. Add `--msrv` for Rust 1.87.0 and `./scripts/verify-crate.sh rk-meta-soa --msrv`. Setup preserves existing defaults and directory overrides. On a new installation, rustup can select its first toolchain as the default.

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
