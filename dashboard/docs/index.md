# RustKube

RustKube is a first-principles, strictly Kubernetes-compatible container
orchestrator written in Rust. One multicall binary provides the control plane,
the node agent and the low-level runtime supervisor, and the storage engine,
wire codec and scheduler are RustKube's own rather than a re-export of upstream
Kubernetes.

RustKube targets Linux nodes with cgroup v2, from a single edge box to a 3-node
HA control plane on modest hardware.

> **Status: pre-1.0.** Upstream conformance currently runs at **461 of 462**
> specs in iteration runs. The checked-in ratchet ledger has no qualifying
> passes yet, and there is no tagged release. Treat this documentation as
> describing a moving target.

## Why another Kubernetes?

- **Strict compatibility.** Stock `kubectl`, Helm, CNI and CSI plugins, and
  native `application/vnd.kubernetes.protobuf` on the wire.
- **Small footprint.** No Go GC, no per-pod shim process, and a watch cache
  that shares immutable objects between watchers.
- **Fewer moving parts.** Embedded Raft replaces etcd, and the scheduler,
  controllers, kubelet and proxy can all run in one process.
- **Resilient on modest hardware.** Designed for single-node edge devices and
  3-node HA mini-PC clusters alike.

## Architecture at a glance

| Concern | Implementation |
|---|---|
| API server | `rk-apiserver`: REST, watch, SSA, CRDs, admission, RBAC, APF |
| Durable state | `rk-wal` + `rk-raft-store` + `rk-mvcc-cacher` |
| Consensus / HA | Hand-written multi-voter Raft with ReadIndex and TLS 1.3 |
| Scheduling | `rk-scheduler-core` + event-driven `rk-scheduler` |
| Controllers | `rk-controller-manager` |
| Node agent | `rk-kubelet`, `rustkube-anchor`, `rustkube-rt`, `rustkube-oci` |
| Networking | `rk-cni`, `rk-proxy` (nftables/eBPF), `rk-dns-wire` |
| Storage | CSI node plugin, volume manager, built-in local CSI driver |

## Next steps

- [Requirements](requirements/)
- [Quick start](quickstart/)
- [Operations and upgrades](operations/)
- [Backup and recovery](recovery/)
- [Architecture RFCs](https://github.com/VibeSWE/rustkube/tree/main/docs/architecture)
- [CI and conformance dashboard](..)
