# Track 08: Networking, CNI, DNS & eBPF/nftables Service Data Plane

*Synthesized from [neon-4.md](tracks/08-networking-cni-and-service-proxy/neon-4.md), [fable-5.2.md](tracks/08-networking-cni-and-service-proxy/fable-5.2.md), and [astra-6.2.md](tracks/08-networking-cni-and-service-proxy/astra-6.2.md).*

---

## 1. Lessons from Rusternetes (`rusternetes/crates/kube-proxy`, `crates/kubelet/src/cni`)

| Rusternetes Defect | Location | Consequence | RustKube Fix |
| :--- | :--- | :--- | :--- |
| `kube-proxy` connects directly to `etcd` and rebuilds all rules on `RECONCILE_ALL_SENTINEL` | `kube-proxy/src/main.rs`, `proxy.rs` | Bypasses API server; O(N) rebuilds; XOR hash misses Service type changes | Watch `Service` + `EndpointSlice` via `RkClient`; per-ServicePort incremental delta compiler |
| Spawns `iptables-restore` subprocesses | `kube-proxy/src/iptables.rs` | High sync latency (36 ms on 43 Services) & O(N) packet traversal | Pure kernel data plane: `hybrid` Aya eBPF socket LB + netlink `nftables` (0 subprocesses) |
| CNI runs `DEL` in forward order, holds attachments only in RAM, serializes blocking exec under global mutex, selects config by network name instead of lexicographical filename | `kubelet/src/cni/{config,plugin}.rs` | Leaks pod IPs/veths across restarts; breaks Cilium/chained CNI plugins | Spec-strict `rk-cni` (CNI 1.0/1.1 `ADD`/`DEL` reverse/`CHECK`/`STATUS`/`GC`, durable journal, per-sandbox locking) |

*Worth keeping from Rusternetes:* Pure-syscall `unshare(CLONE_NEWNET)` bind-mount (`netns.rs`, zero `iproute2` dependency) and deterministic 64-hex `CNI_CONTAINERID` derivation.

---

## 2. First-Principles Architecture

### 2.1 Why `hybrid` Is the Default Service Proxy Mode (ADR-008)
Fable 5.2 surfaced a critical real-world constraint for Tailscale-underlay clusters:
* **Pure socket-level eBPF LB (`cgroup/connect4`)** rewrites ClusterIP destinations inside a local process's `connect()` syscall—delivering zero-conntrack O(1) east-west pod networking.
* **HOWEVER**, socket-level LB **cannot see packets DNATed inside a pod network namespace** (which is exactly how Tailscale Operator proxy pods forward tailnet traffic into ClusterIP services!), and `tailscale0` is an L3 TUN device where XDP cannot attach.
* Therefore, `rk-proxy` exposes three clean modes behind one `ServiceDataplane` trait:
  1. **`--proxy-mode=hybrid` (Default):**
     * **Aya eBPF (`cgroup/connect{4,6}`, `sendmsg`, `recvmsg`, `getpeername`):** O(1) BPF hash-map ClusterIP & UDP reverse-NAT for all pod/host east-west traffic.
     * **Incremental Netlink `nftables` (`nftnl`/`mnl`, private `inet rustkube_proxy` table, 0 subprocesses):** O(1) verdict-map (`vmap`) packet path handling NodePort, LoadBalancer, `ExternalTrafficPolicy=Local`, and forwarded/DNATed pod-netns packets (Tailscale proxies!).
  2. **`--proxy-mode=nftables`:** Pure incremental netlink `nftables` fallback for restricted kernels lacking BPF cgroup hooks.
  3. **`--proxy-mode=none`:** Clean auto-yield when **Cilium** (`kube-proxy-replacement=true`) owns Service forwarding.
  *(Opt-in TC/XDP NodePort eBPF is reserved as a Phase 3 optimization for non-TUN NICs.)*

### 2.2 Pure Incremental `ServiceGraph` Model (`rk-proxy-model`)
* Consumes `Service` and `EndpointSlice` (`discovery.k8s.io/v1`) via `RkClient` informers (ignoring legacy `Endpoints`).
* Computes minimal per-`(ServiceKey, Port)` diffs into atomic kernel updates:
  * **Dual-stack IPv4/IPv6** ClusterIP, NodePort, LoadBalancer, ExternalIPs, and Headless (`clusterIP: None`) handling.
  * **KEP-1669 Terminating Endpoints:** Falls back to `serving && terminating` endpoints when no `ready` endpoints exist.
  * **Topology Aware Routing (`forZones` hints)** and `internalTrafficPolicy=Local` / `externalTrafficPolicy=Local` (preserving client source IP).
  * **Session Affinity (`ClientIP`)** with configurable timeout.
  * **0-Endpoint Services:** Deterministic `REJECT` (`ECONNREFUSED`) rather than black-hole timeouts.
  * **Stale UDP Conntrack Eviction:** Explicitly flushes conntrack/BPF entries when a UDP backend terminates (critical for CoreDNS/WireGuard/Tailscale).

### 2.3 Spec-Strict CNI 1.0/1.1 Library (`rk-cni`) & Tailscale Coexistence
* Invoked directly by Track 07's native sandbox setup (`rustkube-rt` creates the `nsfs` bind-mounted netns; `rk-cni` attaches interfaces per sandbox with per-sandbox locks—no global mutex!). If a pod uses a `cri:<socket>` RuntimeClass (e.g., Kata), CRI handles CNI.
* **Strict CNI Spec Compliance:**
  * Lexicographical config selection from `/etc/cni/net.d/*.{conflist,conf,json}`.
  * Chained plugin execution: `ADD` forward, **`DEL` in strict reverse order**, `CHECK`, and CNI 1.1 `STATUS` / `GC`.
  * Durable result journal at `/var/lib/cni/results/` so crash recovery tears down leaked veths/IPAM allocations cleanly.
  * Full `capabilities` → `runtimeConfig` plumbing (`portMappings`, `bandwidth`, `dns`) and dual-stack `podIPs`.
* **First-Class Tailscale / WireGuard Coexistence:**
  * Flat no-NAT pod-to-pod routing via Tailscale subnet routes (with SNAT off, via `tailscaled` LocalAPI) or kernel WireGuard/direct routing—preserving pod source IPs across nodes (`flannel host-gw` is explicitly rejected over L3 TUN `tailscale0`).
  * **Auto-MTU Clamping:** Queries underlay interface MTU via `rtnetlink` and clamps pod MTU to `1280` (for `tailscale0`) automatically.
  * **Fwmark & Table Isolation:** RustKube uses fwmark `0x4000/0x4000` and private `inet rustkube_proxy` nftables table, completely isolated from Tailscale's `0x80000/0xff0000` and routing table `52`.

### 2.4 Cluster DNS: CoreDNS Default + Opt-In Node-Local `rk-dns` (ADR-010)
* **Default:** Unmodified **CoreDNS** runs out of the box (preserving custom Corefiles).
* **Opt-In `rk-dns` (Hickory DNS):** Runs **node-locally** behind the unchanged `kube-dns` ClusterIP (so pod DNS queries stop crossing the Tailscale tailnet!), watching `Service` + `EndpointSlice` directly into lock-free `ArcSwap` wire-format records implementing full K8s DNS v1.1.0 (`A`, `AAAA`, `SRV`, `CNAME`, `PTR`, headless pods, ExternalName) in **≤ 8–15 MiB RSS** (vs 32–41 MiB × 2 CoreDNS pods).

---

## 3. Kubernetes Compatibility Invariants
1. **Flat Pod-to-Pod & Pod-to-Node Reachability** without NAT across all nodes.
2. **Exact Service Semantics:** ClusterIP, NodePort, LoadBalancer, ExternalName, Headless, `SessionAffinity=ClientIP`, `ExternalTrafficPolicy=Local`, `InternalTrafficPolicy=Local`, `Terminating` fallback, and `ECONNREFUSED` on zero endpoints.
3. **Cilium, Flannel, Calico, NetworkPolicy & Gateway API:** Full CNI 1.0/1.1 contract; `NetworkPolicy` and Gateway API controllers run unmodified on top of CNI/CRDs.
4. **Tailscale Operator Compatibility:** Verified end-to-end with Tailscale proxy pods doing in-netns DNAT to ClusterIPs.

---

## 4. Performance Budget & Expected Gains (Design Targets)

| Metric | K3s Baseline (43 Services) | RustKube Track 08 Target |
| :--- | :--- | :--- |
| Service rule sync latency (1 endpoint change) | **36 ms** (`iptables-restore`) | **< 0.2 ms (eBPF) / < 1.5–5 ms p95 (nftables netlink)** |
| East-west ClusterIP lookup complexity | O(N) iptables chain walk | **O(1)** (eBPF hash map + nftables `vmap`) |
| `rk-proxy` RSS | Share of `k3s` (~30–50 MiB) | **≤ 12 MiB** |
| Optional node-local `rk-dns` RSS | 32–41 MiB × 2 CoreDNS pods | **≤ 8–15 MiB** (0 tailnet hops) |

---

## 5. Crate Boundaries & 3-Model Comparison
* **Crates:** `rk-proxy-model` (pure diff engine), `rk-proxy-ebpf` (Aya kernel programs + user loader), `rk-proxy-nft` (netlink `nftables`), `rk-proxy` (orchestrator), `rk-cni` (`libcni`-equivalent + netns), `rk-dns` (optional Hickory server).
* **3-Model Synthesis Notes:** Adopted Fable 5.2's critical **`hybrid` mode default** (catching the Tailscale pod-netns DNAT blind spot in pure socket-LB!), node-local DNS concept, and `tailscale0` TUN constraints; adopted Neon 4's `rtnetlink` auto-MTU clamping and Tailscale fwmark isolation; adopted Astra 6.2's durable CNI crash-recovery journal and CoreDNS-default / parity-gated `rk-dns` rollout.
