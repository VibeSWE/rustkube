# Track 08: Networking, CNI, DNS & eBPF/nftables Service Data Plane

**Author:** Architect (Gemini 4 Neon)  
**Target Cluster Baseline:** 3-node Tailscale mesh (sub-ms RTT), 43 Services, 183 IPv4 NAT `iptables` rules (36 ms full sync), CoreDNS (~32–41 MiB/pod), Tailscale operator/proxies.  
**Hard Constraint:** Strict Kubernetes networking model (flat pod-to-pod without NAT, CNI 1.0/1.1 compatibility incl. Cilium/Flannel/Calico, all Service types, `EndpointSlice`, `sessionAffinity`, `ExternalTrafficPolicy=Local`, dual-stack IPv4/IPv6, `NetworkPolicy`, Gateway API/Ingress, K8s DNS spec).

---

## 1. Lessons from Rusternetes

Inspecting `rusternetes/crates/kube-proxy/src` and `crates/kubelet/src/{cni,netns.rs}` reveals reusable low-level patterns alongside structural and conformance defects that RustKube must eliminate from day one:

| Reference File & Lines | Pattern / Defect Observed | RustKube Design Correction |
|---|---|---|
| `kube-proxy/src/main.rs:52-77`, `lib.rs:77-79` | Connects directly to etcd/SQLite/redb (`StorageBackend`), bypassing `kube-apiserver` RBAC and node authorization. | `rk-proxy` watches `v1/Service`, `discovery.k8s.io/v1/EndpointSlice`, and local `v1/Node` strictly via `kube-apiserver` `ListWatch` with `resourceVersion` bookmarks. |
| `kube-proxy/src/lib.rs:114-160`, `proxy.rs:33-187` | Enqueues `RECONCILE_ALL_SENTINEL` on any watch event, re-lists all Services/Endpoints/EndpointSlices, computes an incomplete XOR hash (missing `externalTrafficPolicy`, `clusterIPs`, `externalIPs`, `nodeName`, `terminating`), and rebuilds the entire table. | Maintain an in-memory normalized `ServiceGraph` updated incrementally from watch deltas; emit per-service/per-endpoint map updates or atomic netlink diffs. |
| `kube-proxy/src/proxy.rs:273,294` | Hardcodes IPv4 (`ip.contains('.')`), prefers deprecated `Endpoints` over `EndpointSlice`, omits graceful termination (`serving=true`), and skips 0-endpoint services (`iptables.rs:1422`) instead of rejecting traffic. | Dual-stack `IpAddr` everywhere, `EndpointSlice`-first, K8s terminating-endpoint fallback, and explicit `REJECT` / `ECONNREFUSED` for endpoint-less Services. |
| `kube-proxy/src/iptables.rs:30-81,174-694,1665-1732` | Spawns dozens of `iptables`/`ip`/`iptables-restore` subprocesses; duplicates `KUBE-FORWARD` setup (`L408-559` & `L598-690`); hardcodes `10.96.0.0/12`; applies blanket `ctstate DNAT -> MASQUERADE` (`L355-401`, destroying client source IP for `ExternalTrafficPolicy=Local` & `NetworkPolicy`); matches NodePort without `--dst-type LOCAL` (`L1640-1654`, hijacking outbound traffic on ports 30000–32767). | Zero subprocesses in steady state: Aya eBPF socket/TC data plane + netlink `nftables` fallback; strict `dst-type local` NodePort matching; scoped SNAT only when required; no hardcoded CIDRs or bridge heuristics. |
| `kubelet/src/netns.rs:37-126` | **Keep:** Pure-syscall `unshare(CLONE_NEWNET)` on a short-lived thread + `MS_SHARED\|MS_REC` `/var/run/netns` + bind-mount `/proc/thread-self/ns/net` + `MNT_DETACH` cleanup (no `iproute2` dependency). | Retain and extend with in-netns `rtnetlink` `lo` bring-up and per-netns sysctl setup before CNI `ADD`. |
| `kubelet/src/cni/runtime.rs:51-57,137-143` | **Keep:** Deterministic 64-hex SHA-256 `CNI_CONTAINERID` (prevents Cilium `tmp<5chars>` veth naming failures) and lazy plugin re-discovery for DaemonSet-installed CNIs. | Retain, but remove the global `Mutex` held across synchronous `Command::wait_with_output()` (`plugin.rs:83`) that serializes all pod startups and stalls async workers. |
| `kubelet/src/cni/{config.rs,plugin.rs,runtime.rs,result.rs}` | `config.rs:225,246` sorts by network `name` instead of filename and calls `configs.pop()` (picking the *last* config, not first); `plugin.rs:255-281` runs `DEL` in forward order without cached `prevResult`; no `runtimeConfig`/`capabilities`, no `CHECK`/`GC` result persistence (in-memory `attachments` lost on kubelet restart -> IP leaks); `result.rs:119` only extracts a single IP. | Full CNI 1.0/1.1 runtime: filename-lexicographical `.conflist`/`.conf`/`.json` selection + `inotify` watcher, forward `ADD` / reverse `DEL` / `CHECK` / `GC`, on-disk `/var/lib/cni/results/` cache, `capabilities` -> `runtimeConfig`, dual-stack `podIPs`. |

---

## 2. First-Principles Architecture

```
                         kube-apiserver (ListWatch: Service, EndpointSlice, Node, NetworkPolicy)
                           │                                   │
               ┌───────────▼───────────┐           ┌───────────▼───────────┐
               │       rk-proxy        │           │        rk-dns         │
               │ ServiceGraph + Diff   │           │  Hickory DNS (opt.)   │
               └─────┬───────────┬─────┘           │  ArcSwap ZoneTable    │
                     │           │                 └───────────────────────┘
        ┌────────────▼──┐     ┌──▼────────────┐
        │ rk-proxy-ebpf │     │ rk-proxy-nft  │      ┌─────────────────────┐
        │  (Primary)    │     │  (Fallback)   │      │   rk-cni (kubelet)  │
        │ Aya cgroupv2  │     │ Netlink nftnl │      │ netns + CNI 1.0/1.1 │
        │ + TC/XDP LB   │     │ O(1) vmap     │      │ Cilium/Flannel/etc. │
        └───────────────┘     └───────────────┘      └─────────────────────┘
```

### 2.1 Pluggable Service Proxy Data Plane (`ServiceDataplane` Trait)

`rk-proxy` compiles desired cluster state into a backend-agnostic `DataplaneDelta` (typed upserts/deletes of VIPs, backend lists, NodePorts, affinity timeouts, and traffic policies) and dispatches it to one of three modes:

1. **`ebpf` (Primary — Linux 5.10+, cgroupv2, `CAP_BPF` + `CAP_NET_ADMIN`):**
   - **East-West ClusterIP (Socket-level, zero packet NAT/conntrack overhead):** Aya BPF programs attached to root cgroupv2 (`cgroup/connect4`, `cgroup/connect6`, `cgroup/sendmsg4`, `cgroup/sendmsg6`, `cgroup/recvmsg4`, `cgroup/recvmsg6`, `cgroup/getpeername4`, `cgroup/getpeername6`).
     - On `connect()`/`sendmsg()` to a `ServiceKey { vip, port, proto }`, an `O(1)` BPF `HashMap` lookup resolves `ServiceValue { count, local_count, flags, affinity_timeout_ns, maglev_slot }`.
     - Backend selection happens once per TCP connection (or UDP datagram), rewriting `user_ip`/`user_port` in-place before a single packet is constructed. Reverse NAT for connected/unconnected UDP uses a per-cookie `SockRevNat` map in `recvmsg` and `getpeername`, preserving transparent DNS/UDP semantics.
     - Zero-endpoint services immediately return `-ECONNREFUSED` (rejecting cleanly without routing blackholes).
     - `sessionAffinity: ClientIP` uses a bounded `BPF_MAP_TYPE_LRU_HASH` keyed by `(client_ip, vip, port, proto)` storing `(backend_id, last_seen_ktime_ns)` — O(1), leak-free, and shared across ClusterIP/NodePort.
   - **North-South NodePort, LoadBalancer & ExternalIPs (TC/XDP):**
     - `sched_cls` TC ingress/egress programs attached on node external/Tailscale interfaces (optional XDP fast-path for pure DSR/remote-forward when driver supports it).
     - Matches `NodePort` strictly against local node IPs (tracked in a `LocalNodeIps` BPF map updated via `rtnetlink`), `LoadBalancer` ingress IPs, and `externalIPs`.
     - **Maglev consistent hashing** (small prime table `M = 251` per service in a BPF array) minimizes connection resets during endpoint churn.
     - **`ExternalTrafficPolicy=Local`:** Routes only to backends marked `is_local=1`; drops with ICMP/RST if `local_count == 0`, preserving original client source IP with **zero SNAT**. Runs an in-process HTTP server on `healthCheckNodePort` returning `200` when `local_count > 0` and `503` otherwise.
     - **`ExternalTrafficPolicy=Cluster`:** Forwards cross-node with minimal SNAT via a BPF conntrack LRU map (or delegates cross-node forwarding through kernel routing over `tailscale0` with SNAT only on non-local hops).
     - **Hairpin (Pod -> ClusterIP -> Self):** Handled automatically by socket-level `connect4`/`connect6` rewriting destination to pod's own IP (loopback inside pod netns), with no bridge hairpin MASQUERADE hack required.

2. **`nftables` (Zero-Subprocess Netlink Fallback — kernels lacking cgroup BPF or restricted environments):**
   - Built directly on `nftnl` + `mnl` (Linux `NETLINK_NETFILTER`) in a dedicated `inet rustkube_proxy` table (single dual-stack family — IPv4 + IPv6 unified, zero `iptables` or `nft` CLI forks).
   - **O(1) Service Dispatch:** Instead of linear chain traversal, `prerouting` and `output` chains perform a single verdict map (`vmap`) lookup: `ip daddr . meta l4proto . th dport vmap @svc_vmap_v4` (and `ip6` equivalent), jumping directly to per-service chains `svc-<hash>`.
   - **Backend Selection:** Uses nftables `numgen random mod N vmap { 0 : goto ep-0, ... }` for uniform load balancing, and dynamic nftables sets with per-element `timeout` (`add @aff_<hash> { ip saddr timeout 10800s : goto ep-k }`) for `ClientIP` sessionAffinity without `xt_recent`.
   - **Incremental Netlink Batches:** Each `DataplaneDelta` sends a single atomic `NFNL_MSG_BATCH_BEGIN` ... `NFNL_MSG_BATCH_END` transaction modifying *only* affected service chains, `vmap` entries, and `nodeport` rules.
   - **Scoped Masquerade:** Sets a dedicated firewall mark bit (`0x4000/0x4000`, disjoint from Tailscale's `0x80000/0xff0000`) *only* on traffic requiring SNAT (Cluster-policy NodePort/ExternalIP cross-node, local host-to-pod, hairpin). Pod-to-pod and `ExternalTrafficPolicy=Local` traffic is never masqueraded.

3. **`none` / Coexistence Auto-Detect:**
   - When Cilium runs with `kube-proxy-replacement=true` (detected via CLI flag `--proxy-mode=none` or CNI config capability inspection), `rk-proxy` stays idle so it never contends with Cilium's cgroup BPF hooks.

### 2.2 Incremental EndpointSlice Sync Engine

- **Watch Pipeline:** Dedicated Tokio tasks maintain `ListWatch` streams against `kube-apiserver` for `Service`, `EndpointSlice`, and the local `Node` object (with field selector `metadata.name=<node>`). On watch bookmark/reconnect, resource versions resume cleanly; on `410 Gone`, a relist + diff reconciles drift without tearing down active flows.
- **State Model:** `ServiceGraph` indexes `EndpointSlice` objects by `kubernetes.io/service-name` label and `addressType` (`IPv4` / `IPv6`), deduplicating dual-slice addresses and resolving ports strictly by port `name` (falling back to numeric `targetPort` only for single unnamed ports).
- **Graceful Termination & Topology:**
  - Normal pool: endpoints with `conditions.ready != Some(false)`.
  - Terminating fallback (per KEP-1669): if ready count is 0 (globally, or locally for `TrafficPolicy=Local`), promote endpoints with `conditions.serving == Some(true)` (and `terminating == Some(true)`) so rolling updates drop zero requests.
  - Topology Aware Routing: honors `hints.forZones` matching the node's `topology.kubernetes.io/zone` label when safe (non-empty zone match).
- **Debouncing & UDP Stale Conntrack Cleanup:** Watch bursts are coalesced over a 25–50 ms sliding window (`min_sync_period = 25ms`, `max_batch = 250ms`) into a single `DataplaneDelta`. Whenever a UDP backend is removed from a Service, `rk-proxy` deletes matching stale UDP conntrack entries via `NETLINK_NETFILTER` (`nfct`) or the BPF `SockRevNat` map so DNS/UDP clients immediately fail over.

### 2.3 Full CNI 1.0/1.1 Lifecycle & NetNS Handoff

`rk-cni` integrates into `rk-kubelet`'s pod sandbox creation path (`RunPodSandbox` / `StopPodSandbox`):

1. **NetNS Provisioning (`rk-cni::netns`):**
   - Uses Rusternetes's proven zero-subprocess `unshare(CLONE_NEWNET)` thread + bind-mount under `/var/run/netns/rk-<sandbox-hash>`.
   - Before invoking CNI plugins, opens the netns FD, brings `lo` UP via `rtnetlink`, and applies pod-safe sysctls (`net.ipv4.conf.all.arp_ignore`, IPv6 `disable_ipv6=0` when dual-stack) without spawning `ip` or `sysctl`.
2. **Spec-Compliant CNI Runtime (`rk-cni::runtime`):**
   - **Config Discovery:** Watches `/etc/cni/net.d` via `inotify`; selects the **first** valid `.conflist`, `.conf`, or `.json` file in **lexicographical filename order** (fixing Rusternetes's `name`-sort + `.pop()` bug). Updates `NodeCondition::NetworkUnavailable` (`False` when valid config + binaries present, `True` otherwise).
   - **Async Non-Blocking Execution:** Executes plugins via `tokio::process::Command` with per-sandbox locks (not a global mutex) and configurable timeouts (default 30s). Passes standard `CNI_COMMAND`, `CNI_CONTAINERID` (64-hex SHA-256), `CNI_NETNS`, `CNI_IFNAME=eth0`, `CNI_PATH`, and `CNI_ARGS` (`IgnoreUnknown=1;K8S_POD_NAMESPACE=...;K8S_POD_NAME=...;K8S_POD_INFRA_CONTAINER_ID=...;K8S_POD_UID=...`).
   - **Capabilities & Chaining:** Inspects each plugin's `capabilities` map (`portMappings`, `bandwidth`, `ipRanges`, `dns`, `mac`) and injects `runtimeConfig` into plugin stdin JSON. Chains `prevResult` forward on `ADD`, persists the final `CniResult` atomically to `/var/lib/cni/results/<net>-<id>-<ifname>` (surviving kubelet restarts), passes cached `prevResult` on `CHECK` and in **reverse plugin order** on `DEL` (idempotent even if netns is already gone), and supports CNI 1.1 `STATUS` and `GC` verbs.
   - **Cilium / Flannel / Calico Compatibility:** Keeps the sandbox cgroupv2 path intact before `ADD` (critical for Cilium's cgroup-aware eBPF endpoint attachment), handles late-installed binaries from CNI DaemonSets, and parses all dual-stack `ips[]` into ordered `PodStatus.podIPs`.

### 2.4 Cluster DNS: Optional `rk-dns` (Hickory DNS) vs CoreDNS

- **Standard K8s DNS Contract:** `rk-kubelet` generates `/etc/resolv.conf` identically for both DNS engines (`nameserver <clusterDNS>`, `search <ns>.svc.<clusterDomain> svc.<clusterDomain> <clusterDomain>`, `options ndots:5`, respecting `dnsPolicy`: `ClusterFirst`, `ClusterFirstWithHostNet`, `Default`, `None` and `pod.spec.dnsConfig`). Stock **CoreDNS** deployments run unmodified.
- **First-Principles `rk-dns` (Opt-in Drop-in Replacement for `kube-dns`):**
  - Built on `hickory-server` (UDP/TCP/DoT) + `hickory-resolver` (upstream forwarding with negative caching and `EDNS0`), running as a static Rust binary (~4–7 MiB RSS vs CoreDNS's 32–41 MiB/pod).
  - Watches `Service` and `EndpointSlice` directly via `kube-apiserver` `ListWatch` and publishes immutable, pre-encoded wire-format DNS records into an `ArcSwap<ZoneSnapshot>`.
  - Request hot path is **lock-free and zero-allocation** for cached cluster records:
    - `<svc>.<ns>.svc.<domain>` -> `A`/`AAAA` (ClusterIPs; or all ready EndpointSlice IPs for Headless `clusterIP: None`; or `CNAME` for `ExternalName`).
    - `_<port>._<proto>.<svc>.<ns>.svc.<domain>` -> `SRV` records.
    - `<hostname>.<svc>.<ns>.svc.<domain>` -> Headless StatefulSet pod `A`/`AAAA`.
    - `<ip-dashed>.<ns>.pod.<domain>` -> Pod `A`/`AAAA` and `in-addr.arpa`/`ip6.arpa` `PTR` records.
  - Exposes `/health` (`:8080`), `/ready` (`:8181`), and Prometheus `/metrics` (`:9153`) matching CoreDNS probe/scrape conventions.

### 2.5 Tailscale / WireGuard Multi-Node Overlay & Policy/Ingress Readiness

- **Tailscale / WireGuard Underlay Coexistence:**
  - `rk-kubelet` and `rk-proxy` bind node internal IPs cleanly on `tailscale0` / `wg0` (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`) and reserve fwmark bits disjoint from Tailscale (`0x80000/0xff0000`) and policy routing table `52` (never flushing foreign tables/chains).
  - **MTU Clamping:** Built-in reference CNI / node-agent reads the underlay interface MTU via `rtnetlink` (`tailscale0` defaults to `1280`) and automatically derives pod veth MTU (`underlay_mtu` for native subnet routing; `underlay_mtu - 50` for VXLAN or `- 60` for WireGuard-in-WireGuard), preventing silent TCP stalls and fragmentation over the sub-ms Tailscale mesh.
  - **Pod-to-Pod Without NAT:** Works natively with Cilium (native-routing or WireGuard), Flannel (`host-gw` / WireGuard backend over `tailscale0`), or RustKube's minimal `rk-net-wg` node-mesh plugin (per-node `/24` pod CIDR advertised via `Node.spec.podCIDRs` and routed directly across node WireGuard/Tailscale peers with zero pod-to-pod SNAT).
- **`NetworkPolicy` & Gateway API / Ingress:**
  - Delegated to CNI when Cilium/Calico is active. For minimal clusters using standard `bridge`/`host-gw` CNI, an optional `rk-netpol` controller (sharing `rk-proxy`'s watch connection) compiles `networking.k8s.io/v1/NetworkPolicy` into either Aya TC egress/ingress BPF maps (pod IP -> security identity -> L3/L4 allow-list) or an isolated `inet rustkube_netpol` nftables table.
  - Gateway API (`GatewayClass`/`Gateway`/`HTTPRoute`) and `Ingress` controllers operate unmodified on top of `Service`, `EndpointSlice`, and `LoadBalancer` + `ExternalTrafficPolicy=Local` plumbing (including Tailscale Ingress/Operator proxies).

---

## 3. Kubernetes Compatibility Invariants

| Requirement | Invariant Enforced by Track 08 |
|---|---|
| **Flat Pod-to-Pod (No NAT)** | Pod A sees Pod B's exact IP (and vice versa) intra-node and cross-node; SNAT is never applied to pod-CIDR-to-pod-CIDR traffic. |
| **CNI 1.0 / 1.1 Spec** | Lexicographical `.conflist`/`.conf`/`.json`, forward `ADD`, reverse idempotent `DEL`, `CHECK`/`GC`, `capabilities` -> `runtimeConfig`, persisted results, deterministic 64-hex `CNI_CONTAINERID`. |
| **Service Types** | `ClusterIP` (incl. Headless `None`), `NodePort` (local-dst-only), `LoadBalancer` (`status.loadBalancer.ingress` + `allocateLoadBalancerNodePorts`), `ExternalName` (DNS `CNAME`), `externalIPs`. |
| **EndpointSlice & Lifecycle** | `discovery.k8s.io/v1` primary; port-name resolution; `serving=true` terminating fallback; `forZones` topology hints; 0-endpoint `REJECT`/`ECONNREFUSED`; stale UDP conntrack eviction. |
| **Affinity & Traffic Policy** | `ClientIP` affinity with configurable `timeoutSeconds` (default 10800s) shared across ClusterIP/NodePort; `ExternalTrafficPolicy=Local` preserves client source IP + serves `healthCheckNodePort`; `InternalTrafficPolicy=Local`. |
| **Dual-Stack IPv4/IPv6** | Native `IpAddr` keys in eBPF (`*4`/`*6` maps) and `inet` nftables; `ipFamilyPolicy` (`SingleStack`, `PreferDualStack`, `RequireDualStack`); ordered `PodStatus.podIPs`. |
| **K8s DNS Spec v1.1.0** | Full `A`, `AAAA`, `SRV`, `CNAME`, `PTR` semantics for ClusterIP, Headless, StatefulSet, ExternalName, and Pod records; compatible with CoreDNS or `rk-dns`. |

---

## 4. Performance Budget & Expected Gains

Anchored against the 3-node Tailscale production baseline (43 Services, 183 IPv4 NAT rules, 36 ms sync, CoreDNS 32–41 MiB/pod, sub-ms node RTT):

| Metric | Baseline (Stock K8s / Rusternetes) | RustKube Target (eBPF Primary) | RustKube Target (`nftables` Fallback) |
|---|---|---|---|
| **Single Service/Endpoint Update Latency** | 36 ms (full `iptables-restore` of 183 rules) | **< 0.2 ms** (in-place BPF map `update` syscalls) | **< 1.5 ms** (incremental netlink `nftnl` batch) |
| **Full Sync (43 Services / 500 Services)** | 36 ms / ~400+ ms (`O(S+E)` text gen + fork) | **< 2 ms / < 15 ms** (batched BPF map updates) | **< 5 ms / < 35 ms** (single netlink `vmap` batch) |
| **Data-Plane Lookup Complexity** | `O(S + E)` linear NAT chain traversal | **`O(1)`** hash lookup at `connect()` (0 per-packet NAT) | **`O(1)`** `vmap` hash lookup in netfilter |
| **East-West Service RTT Overhead** | +0.08–0.15 ms (netfilter NAT + conntrack) | **< 0.01 ms** (direct pod-to-pod socket after `connect`) | **~0.04 ms** (`vmap` + conntrack) |
| **`rk-proxy` Resident Memory (RSS)** | ~35–55 MiB (Go `kube-proxy`) | **< 12 MiB** (static Rust + BPF maps < 2 MiB) | **< 10 MiB** (static Rust, zero subprocesses) |
| **Cluster DNS Memory (`rk-dns` vs CoreDNS)** | 32–41 MiB/pod (~64–82 MiB for 2 replicas) | **5–8 MiB/pod** (~78% RAM reduction, lock-free `ArcSwap`) | Drop-in CoreDNS supported unchanged |
| **Pod Sandbox CNI `ADD` Overhead (kubelet side)** | Serialized global mutex + `ip` forks | **< 2 ms** kubelet overhead (parallel per-pod async + syscalls) | Same |

---

## 5. Crate Boundaries, Key Dependencies & Risks/Trade-offs

### Workspace Crate Layout
- `crates/rk-net-types`: Pure `no_std`-compatible shared structs (`ServiceKey`, `BackendEntry`, `DataplaneDelta`, `CniResult`, `NetworkPolicyRule`) shared between userspace and `rk-proxy-ebpf`.
- `crates/rk-proxy`: API server `ListWatch` client, `ServiceGraph`, `ExternalTrafficPolicy=Local` healthz server, UDP conntrack evictor, and `ServiceDataplane` trait orchestrator.
- `crates/rk-proxy-ebpf` + `crates/rk-proxy-ebpf-prog`: Aya userspace loader/map manager + `#![no_std]` eBPF programs (`cgroup/connect{4,6}`, `sendmsg`/`recvmsg`/`getpeername`, `tc` NodePort/LB). Embedded via `include_bytes!` for single-binary deployment.
- `crates/rk-proxy-nft`: Pure netlink `nftables` backend (`nftnl` + `mnl`), atomic batch builder, `vmap` compiler.
- `crates/rk-cni`: Pure-syscall `netns` manager (`rustix`/`nix` + `rtnetlink`), async CNI 1.0/1.1 runner, `inotify` config watcher, persistent result store.
- `crates/rk-dns`: Optional Hickory DNS server watching `Service`/`EndpointSlice` with `ArcSwap` zone snapshots.

### Key Dependencies
- **eBPF:** `aya`, `aya-ebpf`, `aya-log` (pure Rust toolchain, CO-RE BTF, zero clang/libbpf runtime dependency).
- **Netlink / Kernel:** `nftnl`, `mnl` (or pure-Rust `netlink-packet-route` + `rtnetlink` for links/routes/IPs/netns `lo`, plus `netlink-sys` for `nfnetlink`/`nfct`), `rustix` (safe `unshare`/`mount`/`umount2` syscalls), `notify` (`inotify` for `/etc/cni/net.d`).
- **DNS:** `hickory-server`, `hickory-proto`, `hickory-resolver`, `arc-swap`.

### Key Risks & Mitigations
1. **eBPF Kernel & Verifier Portability:** Old kernels (< 5.10) or locked-down containers (unprivileged/missing `CAP_BPF`) cannot load cgroupv2 BPF programs.  
   *Mitigation:* Startup capability probe (`bpf(BPF_PROG_LOAD)` self-test) automatically falls back to `rk-proxy-nft` (netlink nftables) with identical `ServiceDataplane` semantics and emits a clear startup metric/log.
2. **Coexistence with Cilium / Existing eBPF CNIs:** Attaching `rk-proxy-ebpf` cgroup hooks alongside Cilium's `kube-proxy-replacement` causes double-DNAT or hook priority conflicts.  
   *Mitigation:* Explicit `--proxy-mode=auto|ebpf|nftables|none`; in `auto` mode, detect Cilium's active BPF cgroup links/CNI config and yield to `none` unless overridden.
3. **UDP Socket-Level Reverse NAT Edge Cases:** Unconnected UDP sockets (`sendto` to ClusterIP, `recvfrom` expecting ClusterIP source) break if reverse-NAT map entries are evicted under heavy DNS fan-out.  
   *Mitigation:* Size `SockRevNat` LRU map generously (65,536 entries, ~4 MiB) and expose LRU eviction counters via Prometheus metrics; fall back to TC NAT if a socket lacks cgroup cookie association.
4. **Tailscale MTU & Policy-Routing Interference:** Tailscale uses MTU 1280, fwmark `0x80000/0xff0000`, and routing table `52`; naive overlay or SNAT rules cause blackholes or asymmetric drops.  
   *Mitigation:* Auto-clamp pod MTU from underlay device via `rtnetlink`, isolate RustKube fwmark bits (`0x4000/0x4000`), and confine all nftables rules to a private `inet rustkube_proxy` table.
5. **Custom DNS Drift (`rk-dns` vs CoreDNS):** Some workloads rely on custom CoreDNS Corefiles (rewrite rules, stub domains, split-horizon plugins).  
   *Mitigation:* Keep `rk-dns` strictly opt-in (default lightweight profile) while preserving 100% stock CoreDNS compatibility as a drop-in workload.
