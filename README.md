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
