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
sudo install -d -m 0700 /etc/rustkube/agent && sudo sh -c 'umask 077; cat >/etc/rustkube/agent/join-token'  # worker: paste ID.SECRET, Ctrl-D
sudo sh install/install.sh --binary ./rustkube --join https://SERVER:6443 --ca-cert ./ca.crt --token-file /etc/rustkube/agent/join-token  # worker
sudo rustkube-uninstall.sh            # or: sudo rustkube uninstall [--dry-run] [--keep-data]
```
The installer puts the binary in `/usr/local/bin`, writes `/etc/rustkube/config.yaml` (server flags as YAML), and installs the unit the binary generates itself (`rustkube install-service [--print]`): `KillMode=process` + `Delegate=yes` when the server detaches on stop (it has `--stop-runtime-on-exit`), so restarts and upgrades keep the pods, else `KillMode=control-group`; `rustkube features` shows which. `--url URL --sha256 HEX` downloads instead of `--binary` (the checksum is mandatory). `rustkube uninstall` does the full stop (every pod, like `--stop-runtime-on-exit`) and removes the units, mounts, cgroups, CNI interfaces and hostport rules, pod network routes, `rustkube_*` nftables tables, `/etc/rustkube`, the data dirs (kept with `--keep-data`) and the binary; it never touches K3s.

A worker (`--join`) runs `rustkube agent --bootstrap-kubeconfig /etc/rustkube/agent/bootstrap-kubeconfig`; that kubeconfig names the server, the CA copied to `/etc/rustkube/agent/cluster-ca.crt` and the token copied to the managed `root:root 0600` `/etc/rustkube/agent/join-token` (`tokenFile:`; uninstall removes that copy, never the original `--token-file`), so the token is never on a command line or in a unit. The worker has its own env file (`/etc/rustkube/agent/agent.env`), data dir, runtime run dir and cgroup parent, so it can share a host with a server that runs no node of its own (`disable-agent: true`, e.g. an HA voter); next to a server that runs its own node it is refused. They share a host only in the default layout: the voter with `disable-agent: true` and `pod-network-backend: host-gw` in `/etc/rustkube/config.yaml`, the worker with `RUSTKUBE_AGENT_ARGS=--pod-network-backend host-gw` in its env file, the default data, run and cgroup paths, and both binaries outside `/var/lib/rustkube*`, `/run/rustkube*` and `/etc/rustkube`. Installing either role there restarts both roles (the installer says so before it happens), so do one voter host at a time while the other voters are healthy, and wait until the cluster has recovered before the next host. A running worker runtime is never restarted by an install: if it runs other settings than the new units, the install asks you to stop `rustkube-agent` and `rustkube-agent-rt` first (that node's pods restart). On such a host `rustkube uninstall` removes both roles (`--role server` and `--role agent` are refused); to go back, run `sudo rustkube uninstall --role all --keep-data`, reboot, then install the role or roles to keep again. The token goes in a `0600` root-owned `--token-file`, never on a command line (`sudo VAR=TOKEN …` shows it in sudo's argv). There is no `rustkube token create` yet: on the server, put a bootstrap token `[a-z0-9]{6}.[a-z0-9]{16}` in a `0600` file, add `bootstrap-token-file: FILE` to `/etc/rustkube/config.yaml` and restart `rustkube`. Give the worker that token and a copy of the server's `/var/lib/rustkube/pki/ca.crt` as `--ca-cert`.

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
