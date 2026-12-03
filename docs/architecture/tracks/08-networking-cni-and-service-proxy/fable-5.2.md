# Track 08 RFC — Networking, CNI, DNS & Service Data Plane

- **Author:** Claude Fable 5.2 (architect 1 of 3) · **Date:** 2026-12-03 · **Status:** Proposal
- **Scope:** Service proxy (eBPF + nftables), CNI runtime and netns handoff, cluster DNS, node overlay, NetworkPolicy.
- **Baseline:** 3 nodes on a tailnet (sub-ms RTT), 43 Services, 183 IPv4 NAT rules synced in 36 ms, CoreDNS at 32–41 MiB per pod, Tailscale operator and proxies.

All performance figures below are design targets, not measurements, unless they appear in the baseline line above.

## 1. Summary of decisions

1. **One pure model, many data planes.** A no-I/O crate turns Services and EndpointSlices into per-port deltas. Backends only apply deltas; they never see Kubernetes objects.
2. **Default mode is `hybrid`:** eBPF socket-level LB (`connect4/6` and friends) for everything that originates from a socket on the node, plus an always-programmed nftables packet path for everything else. Full TC/XDP NodePort is a later, opt-in mode.
3. **nftables is spoken over netlink in atomic batches.** No `iptables`, `iptables-restore`, `nft`, `ip`, `conntrack` or `modprobe` subprocess anywhere in the track.
4. **`mode=none` is a first-class outcome.** When Cilium runs with kube-proxy replacement, RustKube programs nothing and stays out of its way.
5. **CNI is a libcni-equivalent library**, with an on-disk result cache, reverse-order DEL, and CNI 1.1 `STATUS`/`GC`.
6. **Cluster DNS is optional `rk-dns`** (Hickory) served node-locally behind the unchanged `kube-dns` ClusterIP. CoreDNS remains a supported drop-in.
7. **Overlay for the target cluster is Tailscale subnet routes** driven through the tailscaled LocalAPI. Kernel WireGuard is the alternative when there is no tailnet.

## 2. Lessons from Rusternetes

Paths are relative to `rusternetes/crates/`.

| # | Observation | Where | Consequence for RustKube |
|---|---|---|---|
| 1 | Every watch event, and a 10 s timer, enqueues `RECONCILE_ALL_SENTINEL`. Each sync then does three full LISTs. | `kube-proxy/src/lib.rs:72-147`, `proxy.rs::sync` | Work is O(cluster) per event. We key the work queue by service port and do O(delta) work. |
| 2 | The proxy reads `/registry/...` straight from `StorageBackend`; the binary takes `--etcd-servers`. | `kube-proxy/src/main.rs`, `lib.rs:77-79` | Every node holds datastore credentials and skips authz. Our node components use only the API server's list/watch. |
| 3 | An XOR "order-independent hash" (`last_sync_hash`) skips no-op syncs. It hashes clusterIP, affinity and ports only, and legacy Endpoints only by count. | `proxy.rs:137-190` | A change to Service type or to legacy Endpoints addresses is silently never applied. A real desired-versus-applied diff replaces the hash. |
| 4 | 39 `Command::new` call sites. Rules are added by `-C` then `-A`, two forks per rule. The atomic path pipes text into `iptables-restore --noflush`; on failure it falls back to `flush_rules` plus a per-rule rebuild. | `kube-proxy/src/iptables.rs` (2,182 lines), `apply_nat_rules_atomic`, `proxy.rs:209-222` | The fallback has a window with no Service rules. We have one apply path, a netlink transaction that either commits or changes nothing. |
| 5 | Rule logic exists twice: the string builder `build_nat_rules` and the imperative `add_clusterip_rules` / `add_nodeport_rules`. | `iptables.rs:900-1290`, `1358-1660` | The two copies can drift. One rule compiler, tested as a pure function. |
| 6 | IPv4 only. Validity is `ip.contains('.')`, matches are `/32`, chains are named `KUBE-SEP-{ip without dots}-{port}-{idx}`. | `proxy.rs:279`, `iptables.rs:938,1452` | No dual-stack. Naming by list index means one endpoint removal renames every later chain and resets its `recent` affinity list. We name by stable hash of (service port, endpoint). |
| 7 | Affinity depends on a probe for `xt_recent` and silently degrades to none. `check_iptables` hard-codes `/usr/sbin/iptables-legacy`. | `iptables.rs:124-167`, `lib.rs:170` | Capabilities are probed once, reported in status and metrics, and a missing one is an error for the feature that needs it. |
| 8 | Endpoint selection only drops `ready == Some(false)`. No use of serving/terminating, hints, internal or external traffic policy, no reject for empty Services. A slice without the service-name label is matched by stripping its name suffix. | `proxy.rs:88-120`, `76-87` | These are conformance-visible. The suffix guess can attach a slice to the wrong Service. |
| 9 | Good: named netns made with `unshare` on a short-lived thread and a bind mount under a shared `/var/run/netns`, no iproute2. | `kubelet/src/netns.rs` | Adopt the technique nearly as is. |
| 10 | Good: deterministic 64-hex `CNI_CONTAINERID`, and plugin binaries resolved at ADD time so a plugin installed after start is found. | `kubelet/src/cni/runtime.rs:45-51`, test at `:361` | Adopt both. Cilium and Calico install their binaries from a DaemonSet after the node is up. |
| 11 | `execute_network` walks the plugin list forwards for every command, DEL included. | `kubelet/src/cni/plugin.rs:238-290` | The spec requires DEL in reverse. Chained setups (Cilium plus portmap, Calico plus bandwidth) leak state. |
| 12 | Attachments live in an in-memory `Mutex<HashMap>`. DEL passes no `prevResult`. | `cni/runtime.rs:162,205`, `:194-203` | After a kubelet restart DEL has nothing to give the plugin and IPs leak. We cache results on disk. |
| 13 | A global `plugin_manager.lock()` is held across a blocking `std::process::Command`. | `cni/runtime.rs:136-160`, `plugin.rs:48-84` | Pod network setup is serial for the whole node and blocks an async worker. |
| 14 | Only `1.0.0` and ADD/DEL/CHECK/VERSION. Configs are sorted by network `name` and `get_default_config` takes `pop()`, the last one, under a comment saying "first". | `cni/mod.rs:15-41`, `cni/config.rs:225,243-247` | libcni picks the first file by filename. Picking differently selects the wrong network when two CNIs coexist during a migration. |

## 3. First-principles architecture

### 3.1 Shape

```
API server ──watch──▶ informers (Service, EndpointSlice, Node, ServiceCIDR)
                          │ dirty keys: (namespace/name, port name, IP family)
                          ▼
                 rk-net-model  (pure: endpoint selection, policy, diff)
                          │ Delta { upsert, remove }
          ┌───────────────┼────────────────┐
          ▼               ▼                ▼
   dataplane-ebpf   dataplane-nft      rk-dns index
   (BPF maps)       (netlink batch)    (arc-swap snapshot)
```

The proxy runs inside the node agent by default, sharing informers with the kubelet and `rk-dns`. It can also be built as a standalone DaemonSet binary.

```rust
pub trait DataPlane: Send {
    fn capabilities(&self) -> Caps;                      // probed once at start
    async fn reconcile(&mut self, full: &Snapshot) -> Result<Applied>; // start, relist
    async fn apply(&mut self, delta: &Delta) -> Result<Applied>;       // all-or-nothing
}
```

`apply` is transactional per backend. On error the tracker keeps the keys dirty and retries with backoff. The applied state is a shadow kept in memory and rebuilt from the kernel at start, so a restart never flushes a working data plane.

### 3.2 Incremental EndpointSlice sync

- **Keying.** One unit of work is a `ServicePortKey`. An EndpointSlice event marks the ports of the Service named by its `kubernetes.io/service-name` label. Slices without that label are ignored.
- **Coalescing.** Dirty keys are drained after a 2 ms quiet period, bounded to 50 ms. A rolling update that touches one Service 20 times costs one or two applies.
- **Selection** is a pure function of (service port, slices, this node's name and zone):
  1. Take `ready` endpoints. If there are none, fall back to `serving && terminating`.
  2. Apply `internalTrafficPolicy` or `externalTrafficPolicy=Local` per traffic class.
  3. Apply `trafficDistribution` and `hints.forZones`/`forNodes`, with the upstream fallback to all endpoints when hints do not cover this node's zone.
- **Diff.** The new backend set is compared with the shadow. Only added and removed backends, and changed Service fields, reach the data plane.
- **No periodic rebuild.** Drift is caught by subscribing to nftables netlink notifications (`NFNLGRP_NFTABLES`), which reports a foreign flush such as a firewalld reload at once, and by a 5 minute audit of BPF maps against the shadow.
- **Filters.** Services labelled `service.kubernetes.io/service-proxy-name` and headless Services are never programmed.

### 3.3 eBPF data plane (Aya)

**Socket LB.** Programs attached at the cgroup v2 root: `connect4/6`, `sendmsg4/6`, `recvmsg4/6`, `getpeername4/6`. On `connect()` to a Service address the program rewrites the destination to a backend. The connection is then an ordinary pod-to-pod flow, so there is no per-packet NAT and no conntrack entry for east-west traffic. This covers ClusterIP, and NodePort, externalIPs and LoadBalancer IPs when reached from inside the cluster.

Maps, all pinned under `/sys/fs/bpf/rustkube/` together with the links:

| Map | Type | Key → value |
|---|---|---|
| `SERVICES` | hash | (addr16, port, proto, scope) → (svc_id, backend_count, flags, affinity_timeout) |
| `SLOTS` | hash | (svc_id, slot) → backend_id |
| `BACKENDS` | hash | backend_id → (addr16, port, flags) |
| `AFFINITY` | LRU hash | (svc_id, netns cookie or client IP) → (backend_id, last_used) |
| `REVNAT` | LRU hash | (socket cookie, backend addr, port) → original Service address and port |

Rules that keep lock-free readers correct:

- **Grow:** write `BACKENDS`, then `SLOTS`, then raise `backend_count`. **Shrink:** lower `backend_count`, then delete slots, then backends. A reader never picks a slot that does not resolve.
- **No endpoints:** the program returns `ECONNREFUSED`, matching the reject rule of the packet path.
- **Dual-stack:** addresses are 16 bytes. `connect6` handles v4-mapped destinations on `AF_INET6` sockets by looking up the v4 Service.
- **Hairpin:** a pod that reaches itself through a Service gets its own IP as destination and the kernel delivers it locally. No masquerade is needed.
- **UDP:** `recvmsg` and `getpeername` restore the Service address so that resolvers accept replies. When a backend disappears, connected sockets pinned to it are destroyed with `bpf_sock_destroy` (kernel 6.5 or later); on older kernels UDP Services stay on the packet path.

**What socket LB cannot see** is traffic that does not start at a host-kernel socket: packets from outside the cluster, packets DNATed inside a pod's own netns, and sandboxed runtimes with a guest kernel. The Tailscale operator's ingress proxies on the target cluster are the second case: they forward to the ClusterIP from inside the proxy pod. This is why `hybrid` keeps the nftables path programmed for every Service. A flow already rewritten at the socket never matches it, so the cost is a few map entries.

**Full mode (`ebpf`), phase 3.** `tcx` ingress programs on node-facing devices do NodePort, LoadBalancer and externalIPs with a BPF connection table and BPF SNAT, and optional XDP on NICs with native support. `tailscale0` is a TUN device with no Ethernet header, so programs there parse from L3 and XDP is generic only; TC is the attach point on it. This mode needs kernel 6.6 or later and replaces netfilter conntrack for Service traffic, which is the largest correctness surface in the track. It is not on the path to conformance.

### 3.4 nftables data plane

Tables `ip rustkube-proxy` and `ip6 rustkube-proxy`, owned exclusively by us, modelled on upstream kube-proxy's nftables mode.

- **Dispatch is by verdict map**, not by a chain of rules: `service-ips { addr . proto . port : goto svc-<hash> }`, `service-nodeports { proto . port : goto ext-<hash> }`, `no-endpoint-services { … : reject }`, `firewall-ips` for `loadBalancerSourceRanges`.
- **Per Service port:** a chain with `numgen random mod N vmap { i : goto ep-<hash> }`. **Per endpoint:** a chain with `dnat to addr:port`.
- **Affinity:** a dynamic set per endpoint with element timeout equal to `timeoutSeconds`; `update @aff-<hash> { ip saddr }` in the endpoint chain and a lookup in the Service chain.
- **Masquerade:** mark in the nat path, `masquerade fully-random` in postrouting, for hairpin and for `externalTrafficPolicy=Cluster`. `Local` traffic is never masqueraded, which preserves the client address.
- **Incremental apply.** One delta becomes one netlink batch (`NFNL_MSG_BATCH_BEGIN` … `END`) that adds or deletes only the affected map elements and chains. The kernel commits it atomically.
- **Conntrack.** When a UDP endpoint is removed, stale entries are deleted over ctnetlink.
- **Kernel floor:** 5.13, as upstream.

### 3.5 Modes

| Mode | East-west | North-south | When |
|---|---|---|---|
| `hybrid` (default) | socket LB | nftables | cgroup v2 and kernel 5.8 or later |
| `nft` | nftables | nftables | no BPF, or locked-down hosts |
| `ebpf` | socket LB | TC/XDP | kernel 6.6 or later, opt-in |
| `none` | — | — | Cilium kube-proxy replacement, or any external proxy |

`auto` probes capabilities and picks `hybrid` or `nft`. It selects `none` only from explicit configuration, never by guessing, because two service proxies that both believe they own the node fail in ways that are hard to diagnose.

### 3.6 CNI lifecycle and netns handoff

`rk-cni` is a library. It is used when the RustKube node agent creates sandboxes itself. If Track 07 delegates sandboxes to a CRI runtime such as containerd, that runtime invokes CNI and this crate is used only for `STATUS` and readiness. That choice belongs to Track 07 and this design works with either.

- **Config discovery.** Watch `/etc/cni/net.d` with inotify. Use the first `.conflist`, `.conf` or `.json` by filename. With no valid config the node reports `NetworkReady=false`, reason `NetworkPluginNotReady`, and pods that are not `hostNetwork` wait.
- **Sandbox netns.** Created as in `netns.rs` and pinned at `/run/netns/<id>`. `lo` is brought up over rtnetlink from a thread that has entered the namespace.
- **ADD.** Run the chain in order, threading `prevResult`.
  - `CNI_ARGS` is `IgnoreUnknown=1;K8S_POD_NAMESPACE=…;K8S_POD_NAME=…;K8S_POD_INFRA_CONTAINER_ID=…;K8S_POD_UID=…`. Cilium and Calico identify the pod from these.
  - `runtimeConfig` is filled only for capabilities a plugin declares: `portMappings`, `bandwidth`, `ipRanges`, `dns`.
  - The config's own `cniVersion` is passed through. Versions each plugin supports are learned from `VERSION` and cached by binary mtime.
- **Result cache.** Written to `/var/lib/cni/results/<network>-<containerID>-<ifname>` in libcni's layout before ADD is reported as successful.
- **DEL.** Reverse order, with the cached `prevResult`, idempotent, and valid with an empty `CNI_NETNS`. The netns is unmounted only after DEL succeeds. A failed DEL is retried and blocks sandbox removal, so an IP is never reused while a plugin still holds it.
- **CHECK, STATUS, GC.** `STATUS` (1.1) feeds `NetworkReady`. `GC` (1.1) runs at start and every 10 minutes with the set of live attachments.
- **Execution.** `tokio::process`, a deadline per call, kill on expiry. Calls are serialized per sandbox and run in parallel across sandboxes.
- **Pod IPs.** At most one IPv4 and one IPv6 address from the result's sandbox interface become `status.podIPs`, ordered by the cluster's primary family.
- **Cilium.** No special casing beyond the above and `mode=none` for the proxy. Cilium attaches its own programs to the veth it creates; we never attach to pod devices in `hybrid`.

### 3.7 Built-in CNI and node overlay

Used only when no third-party CNI is installed. `rustkube-cni` is one small binary providing `ptp` veth wiring and host-local IPAM from the node's `spec.podCIDRs`, configured over rtnetlink.

| Overlay | Mechanism | Pod MTU | Notes |
|---|---|---|---|
| `tailscale` (default on a tailnet) | Each node advertises its pod CIDRs as subnet routes and accepts its peers', through the tailscaled LocalAPI socket | 1280 | One encryption layer. Subnet-route SNAT must be off, or pod-to-pod traffic is NATed and violates the model. Routes need approval, normally by `autoApprovers` in the tailnet policy. |
| `wireguard` | Kernel `wg` device configured over generic netlink; peers and keys from Node annotations; allowed IPs are peer pod CIDRs | underlay − 80 | For clusters without Tailscale. Running it over the tailnet double-encrypts. |
| `direct` | Plain routes to peer pod CIDRs | underlay | Needs L2 adjacency. |

Notes for third-party CNIs on this cluster: Flannel `host-gw` cannot work over `tailscale0` because the device is L3 only; Flannel VXLAN over it works at MTU 1230. NodePort address detection must include the node's tailnet addresses.

### 3.8 Cluster DNS (`rk-dns`)

- **Records**, per the Kubernetes DNS specification:
  - `A`/`AAAA` for ClusterIP Services, and per-endpoint for headless Services.
  - `<hostname>.<svc>.<ns>.svc.<zone>` for endpoints with a hostname.
  - `SRV` for named ports, `PTR` for ClusterIPs and headless endpoints, `CNAME` for ExternalName.
  - The `dns-version` `TXT` record.
  - Correct `NXDOMAIN` versus empty `NOERROR`, which depends on whether the namespace exists.
- **Index.** Built from the shared informers. It stores only names, addresses, ports and hostnames. Readers load an immutable snapshot through `arc-swap`; a Service change rebuilds only that Service's entries.
- **Serving.** `hickory-server` over UDP and TCP with EDNS0 and truncation. Names outside the cluster zone are forwarded to the node's upstream resolvers with a bounded cache. Stub zones are plain configuration.
- **Placement.** One instance per node inside the node agent, listening on a link-local address. The `kube-dns` Service in `kube-system` and its EndpointSlices still exist and still carry the cluster DNS IP, so anything that looks them up keeps working. On each node the proxy pins that Service to the local instance, so a query does not cross the tailnet.
- **When to keep CoreDNS.** Any Corefile beyond forward and stub zones: rewrite, custom plugins, DNSSEC signing, federation. Switching is a deployment choice; nothing else in the system depends on which is running.

### 3.9 NetworkPolicy, Ingress and Gateway API

- **NetworkPolicy** is enforced by the CNI, as in Kubernetes. With Cilium or Calico we do nothing. With the built-in CNI, `rk-netpol` (phase 3) compiles policies into an `inet rustkube-netpol` table: one set per selected peer group, one chain per pod, evaluated on the forward hook after Service DNAT. Flannel enforces nothing and we document that.
- **Ingress and Gateway API** need no data-plane feature beyond correct Services and EndpointSlices. We honour `loadBalancerClass` (we never program a class we do not own) and `status.loadBalancer.ingress[].ipMode`: `Proxy` addresses are not short-circuited on the node.

## 4. Kubernetes compatibility invariants

Each is a named test, run against `nft`, `hybrid`, and both IP families.

1. Pod-to-pod and node-to-pod traffic is never NATed. A pod sees the peer's pod IP.
2. A Service rule set is replaced atomically. No packet observes a state with no rules for a Service that has ready endpoints.
3. A Service with no usable endpoints refuses connections promptly (TCP RST, ICMP port unreachable, or `ECONNREFUSED`). It never blackholes.
4. Endpoint eligibility follows ready, then serving-and-terminating fallback. `publishNotReadyAddresses` is honoured through the slice's `ready` value.
5. `sessionAffinity: ClientIP` holds for `timeoutSeconds` (default 10800) and survives unrelated endpoint changes.
6. `externalTrafficPolicy: Local` preserves the client source IP, uses only local endpoints, and `healthCheckNodePort` answers 200 with a local endpoint and 503 without.
7. `internalTrafficPolicy: Local` never leaves the node, and drops when there is no local endpoint.
8. NodePorts answer on all node addresses in the configured set, including tailnet addresses, for TCP, UDP and SCTP. SCTP is served by the packet path.
9. Headless and ExternalName Services create no data-plane state.
10. Dual-stack Services are programmed independently per family. A failure in one family does not block the other.
11. CNI DEL is idempotent, runs in reverse order, and receives the ADD result even after an agent restart.
12. An agent restart or upgrade does not interrupt established or new connections.
13. The proxy exposes `:10256/healthz` and `:10249/metrics`, with upstream metric names where an equivalent exists, because load balancers and dashboards depend on them.
14. DNS answers match the DNS specification's record schema. The CoreDNS conformance cases are the oracle.

## 5. Performance budget and expected gains

| Quantity | Baseline | Target | Why |
|---|---|---|---|
| One endpoint change → kernel programmed | Full `iptables-restore` of the NAT table, 36 ms for 183 rules | under 1 ms in BPF maps, under 3 ms p99 in nftables, plus coalescing | Work is O(delta): a few map syscalls or one small netlink batch, no fork |
| Scaling of that cost | Grows with total rules | Flat in cluster size | Verdict maps and hash maps |
| Subprocesses per sync | at least 1 | 0 | netlink and `bpf(2)` only |
| Cold start, 43 Services | — | under 10 ms | Diff against kernel state, usually empty |
| Cold start, 10k Services and 100k endpoints | — | under 2 s | One chunked batch |
| East-west per-packet cost | conntrack lookup plus NAT on every packet | none | Translation happens once, at `connect()` |
| Cluster DNS query round trip | crosses the tailnet when the resolver pod is on another node: sub-ms | loopback, well under 0.1 ms | Node-local instance |
| DNS memory | 32–41 MiB per CoreDNS pod | under 10 MiB added to the node agent | Projected index, no Go runtime |
| Proxy memory | separate process | under 15 MiB added to the node agent, BPF maps excluded | Shared informers |
| CNI harness overhead per ADD | serial across the node | under 2 ms beyond plugin time, parallel across pods | No global lock |

At 43 Services the throughput gain from O(1) dispatch is small; a 183-rule linear walk is already cheap. The gains that matter at this scale are update latency, the removal of the flush window and of subprocesses, DNS locality, and memory. The dispatch and sync gains become large from roughly a thousand Services up.

## 6. Crate boundaries

| Crate | Contents | Depends on |
|---|---|---|
| `rk-net-model` | Keys, endpoint selection, traffic policy, diff. No I/O, no async. Property-tested. | API types only |
| `rk-proxy` | Change tracker, `DataPlane` trait, mode selection, health-check and metrics servers | `rk-net-model` |
| `rk-dataplane-nft` | Rule compiler (pure) and netlink transaction, ctnetlink cleanup | `netlink-sys`, `netlink-packet-*` |
| `rk-dataplane-ebpf` | Loader, map sync, pinning | `aya` |
| `rk-ebpf-progs` | `no_std` programs, built for `bpfel-unknown-none` and embedded in the loader | `aya-ebpf` |
| `rk-ebpf-common` | `#[repr(C)]` map key and value types shared by the two crates above | none |
| `rk-netns` | Namespace create, pin, enter, remove | `rustix` or `libc` |
| `rk-cni` | Config discovery, chain execution, result cache, STATUS and GC | `rk-netns`, `tokio`, `serde_json` |
| `rk-cni-plugins` | `rustkube-cni` binary: ptp and host-local IPAM | `rtnetlink` |
| `rk-overlay` | Tailscale LocalAPI client, WireGuard netlink, route sync | `hyper` over a Unix socket, a WireGuard netlink crate |
| `rk-dns` | Index and Hickory authority | `hickory-server`, `hickory-proto`, `arc-swap` |
| `rk-netpol` | NetworkPolicy compiler for the built-in CNI | `rk-dataplane-nft` |

Rules: only `rk-proxy` and `rk-dns` see informers. Rule compilers are pure and are tested by golden output. Kernel-facing crates are tested in network namespaces in CI, with a kernel matrix for the eBPF crates.

## 7. Risks and trade-offs

| Risk | Impact | Mitigation |
|---|---|---|
| nftables over raw netlink has no mature pure-Rust library. `nftnl` links the C `libnftnl`; `nftables` shells out to `nft`. | We own an encoder for the subset we use | Evaluate `rustables` first. Otherwise write the encoder: about ten expression types. Verify by decoding our own batches and by comparing `nft list` output in CI only. |
| Socket LB changes what in-pod tools observe (`getpeername`, packet captures show the backend address) | Surprises during debugging; sidecar meshes that redirect in the pod netns | `getpeername` hook restores the Service address. Per-namespace opt-out falls back to the packet path. |
| Affinity in socket LB keys on the netns cookie, not on the source IP | Differs from ClientIP for pods with several source addresses | Falls back to source IP where the cookie is unavailable. Covered by invariant 5. |
| Two programmed paths in `hybrid` | Twice the surface for a divergence bug | Both consume the same `Delta`. A differential test asserts the same backend sets in both. |
| Aya coverage of newer features (tcx ordering, map-in-map, socket iterators) is uneven | Blocks parts of `ebpf` mode | `hybrid` needs only cgroup sock_addr programs and plain hash and LRU maps. Verify each newer feature against the Aya release in use before depending on it. |
| Full `ebpf` mode re-implements conntrack and NAT | High defect rate, kernel-version sensitivity | Deferred, opt-in, and not required for conformance. |
| Tailscale overlay depends on tailnet policy (route approval) and fixes MTU at 1280 | Pods unreachable until routes are approved; lower throughput for bulk transfers | Readiness gate that checks each peer route is active. `wireguard` and `direct` as alternatives. |
| Other software may attach cgroup sock_addr programs | Ordering conflicts with Cilium or with a mesh | `mode=none` under Cilium. Attach with multi-attach flags and report foreign programs in status. |
| `rk-dns` lacks the CoreDNS plugin ecosystem | Users with custom Corefiles cannot switch | It is optional and replaceable without touching anything else. |

## 8. Delivery order

1. `rk-net-model`, `rk-dataplane-nft`, `rk-proxy` in `nft` mode. Service conformance passes on IPv4 and IPv6.
2. `rk-netns` and `rk-cni`. Validate with Flannel, Calico, and Cilium with `mode=none`.
3. Socket LB and `hybrid` as default. `rk-overlay` with Tailscale, and `rustkube-cni`.
4. `rk-dns`, node-local.
5. `rk-netpol`, then `ebpf` full mode behind a flag.
