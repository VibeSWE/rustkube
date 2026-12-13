# RustKube

<!-- Badge reads badge.json on the conformance-status branch (conformance.yml creates it on main); it 404s until that branch exists. -->
[![Conformance (GitHub iteration runs)](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2FVibeSWE%2Frustkube%2Fconformance-status%2Fbadge.json)](https://github.com/VibeSWE/rustkube/actions/workflows/conformance.yml)

RustKube is a Kubernetes-compatible control plane and node runtime written in Rust. It targets the Kubernetes 1.37 API. Check the [conformance runs](https://github.com/VibeSWE/rustkube/actions/workflows/conformance.yml) for results on a particular revision.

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

## Development

Use `./dev` for local development. With no arguments it builds `target/forge/debug/rustkube` using the workspace lockfile.

```sh
./dev
./dev run --locked -p rustkube -- --help
./dev check --locked -p rk-meta-soa
./dev test --locked -p rk-meta-soa
./dev xtask ci-fast
./scripts/verify-crate.sh rk-meta-soa
```

Local builds, checks, tests and scoped checks use [Forge v0.2.0](https://github.com/0xtlt/forge/releases/tag/v0.2.0) with Rust 1.100.1 or 1.99.1, whichever is installed first in that order. `RUSTUP_TOOLCHAIN` selects one of them explicitly. Supported hosts are glibc Linux (x86-64 or ARM64) and Apple Silicon. On a fresh host or VM, run `./dev setup` once (details below).

Forge never falls back silently. On another host or toolchain, or without a cached Forge in offline mode, `./dev` stops with the reason. Set `RUSTKUBE_DEV_TOOL=cargo` to use Cargo/LLVM for every command, for example `RUSTKUBE_DEV_TOOL=cargo ./scripts/verify-crate.sh rk-meta-soa`. Formatting, MSRV checks (`--msrv`), explicit `+toolchain` commands, CI and the release profiles keep using the regular Rust toolchain.

On first use, `./dev` downloads the pinned archive from GitHub and verifies its SHA-256 and OpenSSH signature before extraction. It needs `curl`, `tar`, `ssh-keygen` and `sha256sum` or `shasum`. A failed verification stops the build. Worktrees share the installation and Forge's local store under `${XDG_CACHE_HOME:-$HOME/.cache}/rustkube/forge/`. An inherited `FORGE_HOME` holding Forge v0.2.0, or `RUSTKUBE_FORGE_HOME`, is used instead. `./dev` selects the backend for the active rustc, keeps the store local and requires Forge for all target code. Use `FORGE_VERBOSE=1 ./dev` to see cache hits.

Forge runs in offline mode. Cargo can still fetch dependencies. Pass `--offline` or `--frozen` to prevent downloads.

### Fresh hosts and VMs

`./dev setup` prepares a host that has rustup but may lack a supported toolchain. It uses an installed Rust 1.100.1 or 1.99.1 (or the one `RUSTUP_TOOLCHAIN` names), otherwise installs Rust 1.100.1 with clippy and rustfmt through rustup, adds missing clippy or rustfmt components, then fetches and verifies Forge. `./dev setup --msrv` also installs Rust 1.87.0 for `verify-crate.sh --msrv`. Only `./dev setup` installs toolchains. It never changes the default toolchain or directory overrides, and stops instead of downloading with `--offline`, `CARGO_NET_OFFLINE=true` or `FORGE_OFFLINE=1`. It does nothing under `CI` or `RUSTKUBE_DEV_TOOL=cargo`. `CARGO_HOME` and `RUSTUP_HOME` are honored. Without rustup, put a supported `rustc` on `PATH`. On a host with no default toolchain, Cargo's own commands such as `./dev fmt` use the prepared toolchain. Formatting still uses the default toolchain wherever one exists, as CI does.

Build and check in a `gboat` guest. The repository is at `/home/user/rustkube` or `/root/rustkube`, as `gboat-sync.sh` reports:

```sh
ID=$(./scripts/gboat-new.sh)
./scripts/gboat-sync.sh "$ID"
gboat exec "$ID" --timeout 600 -- 'cd /home/user/rustkube && ./dev setup && ./scripts/verify-crate.sh rk-wire'
gboat exec "$ID" --timeout 600 -- 'cd /home/user/rustkube && ./dev release && tools/load-test/run.sh --duration 30'
gboat rm "$ID"
```

Or benchmark a binary built on the host. The guest needs Python 3 but no Rust or Forge, and the binary must suit its CPU architecture and glibc:

```sh
./dev release
gboat exec "$ID" --timeout 60 -- 'mkdir -p /tmp/rkbin'
gboat scp target/forge-pgo/release/rustkube "$ID:/tmp/rkbin/rustkube"
gboat scp target/forge-pgo/release/rustkube.build.json "$ID:/tmp/rkbin/rustkube.build.json"
gboat exec "$ID" --timeout 600 -- 'cd /home/user/rustkube && tools/load-test/run.sh --bin-dir /tmp/rkbin --duration 30'
```

`rk-colab-job <commit> crate-test|verify-crate` runs `./dev setup` and then `./dev` on commits that provide it, and records `dev_tool` in its results. Older commits and the other Colab modes keep using the runtime's stable Cargo.

### Benchmark builds

For local and VM benchmarks of the multicall binary, build it with Forge's native profile-guided optimization:

```sh
./dev release            # z: compact server, about 6% smaller than Cargo/LLVM
./dev release mixed      # optional: faster imports, larger binary
RUSTKUBE_DEV_TOOL=cargo ./dev release   # Cargo/LLVM control in target/release/
tools/load-test/run.sh --duration 30 --concurrency 8
```

`./dev release` uses the release profile with opt-level `z` for cold code and keeps the per-package opt-level 3 overrides. `mixed` also builds `rustkube`, `serde_json`, `rk-api-meta`, `bytes` and `rk-ssa` at opt-level 3. It instruments the `rustkube` binary, trains it on an import dry run and a short ConfigMap load test, then rebuilds only the final executable with the profiles, reusing the compiled libraries. Each run uses a new directory under `target/forge-pgo/runs/` without the shared store. A finished build is copied to `target/forge-pgo/release/rustkube` with `rustkube.build.json`, which records the policy, revision, toolchain, hashes and profile match. Copy both to a benchmark VM. Allow about 2 GiB of disk space per run.

In measurements of revision `05b7a7fde` with Rust 1.99.1 on x86-64 and four jobs, `z` took about 5 minutes including training, against 13 minutes for a Cargo/LLVM release build. It produced a 47.9 MiB binary with about 14% lower resident memory and the same API throughput. Its import was 8% slower than LLVM. `mixed` was 9% faster than LLVM at imports with a 59.0 MiB binary. LLVM with PGO used less CPU per API request.

`tools/load-test/run.sh` builds with `./dev release` unless `--bin-dir` is given. Set `RK_LOAD_TEST_BUILD` to `forge-mixed` or `cargo` to change it. Training uses the same workload, so check results on other workloads too. These are iteration builds. Release candidates, conformance runs, nightly builds, cloud VM builds (`gboat`, Colab) and binary-size gates keep their Cargo builds and pinned flags.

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
