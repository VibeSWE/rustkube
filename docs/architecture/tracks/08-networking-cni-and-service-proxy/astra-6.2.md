# Track 08 · Networking, CNI, DNS and the Service data plane

**Status** Proposed Linux architecture. Kubernetes conformance gates each supported profile.
Pin the Kubernetes minor and feature gates in the release matrix. Use upstream kube-proxy
and CoreDNS at that minor as behavioral oracles in the same topology.

## Lessons from Rusternetes

Paths below are relative to `rusternetes/crates/`.

- `kube-proxy/src/proxy.rs::sync` lists three registry prefixes on each sync.
  It preserves slice port names and numbers, but turns a failed slice list into an empty list.
  A failed read must retain the last committed forwarding state.
- The same function infers a Service name from a slice name when its label is absent.
  Join on namespace and the discovery API's Service label. A slice name is opaque.
- `kube-proxy/src/iptables.rs::build_nat_rules` separates rule construction from installation.
  Keep that testable boundary. Its `apply_nat_rules_atomic` launches a restore process.
  Submit native kernel transactions and measure their acknowledgement latency.
- `kubelet/src/cni/plugin.rs::execute_network` carries prevResult along the list in forward order.
  Give each CNI verb its specified order and result contract.
- `kubelet/src/cni/runtime.rs::cni_container_id` documents Cilium deriving a veth
  name from an ID prefix. Generate a stable hex ID per sandbox incarnation.
  Its in-memory attachment map illustrates what must survive a node-agent restart.
- `kubelet/src/netns.rs::add` unshares on a dedicated thread and bind-mounts
  /proc/thread-self/ns/net. Keep that isolation from async executor threads.

## Ownership and incremental compilation

One node agent watches Services, discovery.k8s.io/v1 EndpointSlices and node topology
through the authenticated API. A pure compiler emits frontends, locality-specific pools,
affinity parameters and health state. Each node selects an explicit forwarding owner.
Cilium kube-proxy replacement and equivalent CNIs own every Service hook in delegated mode.
RustKube continues publishing API objects, managing sandbox lifecycle and serving DNS.

1. List and watch each kind from its own resourceVersion. Gate first publication on
   complete initial lists. Treat resourceVersions as opaque and independent across kinds.
2. Index slices by UID and by (namespace, kubernetes.io/service-name). On relabel,
   enqueue both old and new owners. Process selectorless Services and third-party slices.
3. Rebuild only dirty Services from the cache. Deduplicate address/port/protocol tuples
   across slices and resolve named ports per slice. Keep IPv4 and IPv6 pools separate.
4. Serialize changes per Service UID. Coalesce updates, bound queue memory and reconcile
   a fresh snapshot on overflow. A delete and recreate must invalidate old affinity.
5. On HTTP 410, relist into a replacement cache, then diff. Watch errors leave forwarding
   active. Report cache age, backlog age and kernel commit failures independently.
6. Compare desired and installed generations on restart and periodically audit owned objects.
   Preserve healthy pinned state during adoption. Garbage-collect only verified owned objects.

The API controller allocates ClusterIPs and NodePorts and publishes EndpointSlices.
The node consumes allocated addresses and resolved endpoint ports. A family allocation
failure belongs in API admission/allocation, before any node installs forwarding.

## Forwarding backends

Use Aya cgroup connect4/connect6 on eligible TCP and connected UDP sockets.
Resolve the frontend once, select a backend and retain the original peer identity
for getpeername. Unconnected UDP also needs sendmsg/recvmsg address translation.
Where source identity is still ambiguous at connect time, defer ClientIP selection
to the packet path. Bypass socket rewriting in meshes or policy profiles requiring
the original VIP. Host sockets, pods and forwarded packets all need coverage.

Use TC ingress/egress as the complete packet path for admitted BPF profiles.
XDP may accelerate eligible external NodePort traffic on explicitly selected devices.
Pass fragments, unsupported headers and policy-sensitive packets to the complete path
before mutation. Verify checksum offload, ICMP errors, PMTU and reverse translation.
Forward and reverse flow entries must agree before releasing the first translated packet.
Keep UDP replies, hairpin flows and node-originated NodePort traffic in the test matrix.
Tunnel ingress can arrive after physical XDP. Attach at the logical ingress if supported.
Avoid early redirects that would skip the CNI's policy or overlay processing.

Key a frontend by family, address, transport, port and traffic scope.
Publish an immutable backend generation through one active-generation map update per Service.
Prepare new frontend aliases before activation and guard stale aliases by generation.
Reclaim old pools after readers quiesce. Keep established flow translations independently
until protocol expiry. Size flow and affinity tables separately and expose exhaustion.
Never evict a live TCP translation to admit another flow. Count admission failures.

The nftables backend uses NFNETLINK via a Rust binding, with one owned inet table,
base chains for output/prerouting, filtering and postrouting, and family-specific maps.
Map frontend tuples to Service chains and bounded random indices to backend tuples.
Use conntrack NAT for reply translation and dynamic sets/maps for timed affinity.
A dirty Service updates only affected elements or its pool in one begin/end batch.
Require kernel ACK, decode extended errors, re-dump on ambiguous completion, then retry.
Use direct netlink throughout. Service synchronization launches zero iptables-restore processes.

Probe actual hook, map, conntrack, nft expression and protocol support at startup.
Select nftables for the node when the requested profile exceeds proven BPF coverage
(e.g. SCTP, fragmented datagrams or an incompatible CNI hook arrangement).
Keep ownership sticky across restarts. Move between backends under node drain,
with connection expiry and verified removal of owned hooks before activation.
A failed incremental update retains the previous generation and degrades readiness.

## Kubernetes forwarding invariants

- ClusterIP and each allocated external frontend select only same-family endpoints.
  TCP, UDP and SCTP have separate frontend keys. Honor configured NodePort addresses.
- ExternalIP and LoadBalancer IP traffic respects source ranges where applicable.
  The provider owns VIP advertisement and LoadBalancer status. Honor optional NodePort
  allocation, ingress IP mode and healthCheckNodePort for Local load balancers.
- ExternalTrafficPolicy Local preserves external source addresses and limits external
  traffic to node-local endpoints. Implement upstream distinctions for pod and host
  access to external frontends. InternalTrafficPolicy Local constrains internal VIP traffic.
- Treat absent ready as ready. Apply serving/terminating fallback when the eligible
  scope has only terminating serving endpoints, following the target minor's behavior.
  Health-check readiness counts local ready endpoints independently of drain fallback.
- Differentiate empty global pools (reject) from Local-policy misses (drop) according
  to frontend and scope. Test packet outcomes and health responses against kube-proxy.
- Honor topology hints and trafficDistribution preferences after hard locality constraints.
  ClientIP affinity uses the original client, scoped to Service port and family, with
  configurable idle timeout (default 10,800 s). Revalidate eligibility on each new flow.
- Headless and ExternalName Services publish discovery records without a forwarding VIP.
  Gateway API and Ingress controllers consume standard Services, EndpointSlices and
  status APIs. Their controllers own L7 routing, TLS and external address publication.

## Pod networking and CNI

A sandbox has one network owner. With external CRI the runtime owns CNI and netns.
With the native runtime, allocate a sandbox ID, pin its netns and record its inode.
Pass the same namespace to every container, including init and ephemeral containers.
Initialize loopback. hostNetwork pods join the host namespace and skip pod CNI.
Return all allocated IPs through sandbox status and preserve primary-family ordering.

Load the selected conflist, negotiate 1.0/1.1 via VERSION across its executable chain,
and retain unknown plugin JSON. Derive runtimeConfig only for advertised capabilities.
Pass Kubernetes pod name, namespace, UID and infra ID via standard CNI arguments.
Set CNI_PATH, IFNAME, NETNS, COMMAND and CONTAINERID and stream JSON on stdin.
Bound execution time and output. Decode structured CNI errors and retain stderr diagnostics.

Journal attachment intent, effective config, arguments, plugin progress and final result
durably before reporting the sandbox ready. Serialize operations on each attachment.
ADD runs forward with prevResult. After failure or uncertain execution, DEL the network
in reverse order, including cleanup for the plugin that may have partially allocated.
DEL accepts a missing namespace and is retryable. Retain journal data on failure.
On successful ADD use the cached final result for CHECK and DEL as the spec requires.
Honor disableCheck and disableGC. Coordinate 1.1 GC with live attachment enumeration
and exclude concurrent attachment operations. Use STATUS for 1.1 readiness diagnostics.
Release the namespace pin after teardown. Recover journals before starting new sandboxes.
[CNI execution and lifecycle](https://www.cni.dev/docs/spec/)

Cilium, Flannel and Calico supply their own routing/IPAM. Cluster pod CIDRs must be
nonoverlapping and reachable without inter-pod SNAT. For native routing over Tailscale
advertise approved per-node pod prefixes with return routes and subnet SNAT disabled.
For WireGuard map each peer to its node's pod prefixes and reconcile routes on node removal.
Alternatively let the CNI encapsulate over reachable node addresses. Choose one routing
owner per prefix and budget MTU for each actual encapsulation layer, including IPv6.
Tailscale operator proxies remain ordinary workloads. Keep their routes and marks intact.

Require a verified NetworkPolicy provider. Pair Flannel with a compatible policy engine.
Test default deny, additive ingress/egress allows, namespace selectors, named ports,
ipBlock exceptions and both IP families against real pods on different nodes.
Check VIP access and direct pod access separately to detect hook-order policy bypass.

## DNS

Ship CoreDNS by default. Offer a Hickory authoritative server behind the same kube-dns
Service after it passes DNS fixtures and load tests. Watch Services, namespaces and slices
directly. Atomically replace affected RRsets. Return SERVFAIL until initial cache sync.
Serve A/AAAA for allocated VIPs, CNAME for ExternalName and ready addresses for headless
Services, respecting publishNotReadyAddresses. Generate endpoint hostname records, SRV
for named ports (VIP target versus per-endpoint target and port), and required PTRs.
Implement the schema version TXT record, NXDOMAIN versus NODATA, TTL expiry, UDP truncation,
TCP retry and upstream forwarding outside cluster zones. Test negative caching on recreation.
Kubelet applies cluster domain, search list, dnsPolicy and dnsConfig, including
ClusterFirstWithHostNet. Preserve CoreDNS for installations requiring its plugin chain.
[DNS schema](https://github.com/kubernetes/dns/blob/master/docs/specification.md) · [EndpointSlice semantics](https://kubernetes.io/docs/concepts/services-networking/endpoint-slices/)

## Budgets and release gates

The supplied cluster has three nodes, sub-ms RTT, 43 Services, 183 IPv4 NAT rules,
a 36 ms sync and 32–41 MiB per CoreDNS pod. These observations establish the replay fixture.
The following targets are proposals requiring measurement on the same machines.

| Measurement | Initial acceptance target |
| --- | --- |
| Single endpoint change, compiler start to kernel ACK | p95 ≤5 ms, no unrelated Service writes |
| Full 43-Service replay, compiler start to kernel ACK | p95 ≤36 ms on each native backend |
| Watch receipt to successful new connection on all healthy nodes | p99 ≤250 ms under baseline churn |
| Same-node and cross-node Service overhead over direct pod TCP | ≤0.10 ms additional median connect latency |
| Hickory steady-state RSS per replica | ≤20 MiB at the same zone size, QPS and cache TTL as CoreDNS |

Expected savings come from bounded kernel writes and socket translation before packet NAT.
Measure DNS p99, CPU, packet loss and map memory alongside RSS. Separate direct versus
relayed Tailscale paths, cold versus warm flows, and full relist versus one-slice churn.
Run upstream network e2e plus backend parity tests on dual-stack Cilium, Flannel and Calico
profiles. Include sandbox crashes, lost ACKs, API outages, endpoint drains, affinity expiry,
node restart, DNS TCP fallback, MTU probes and policy denial while Services change.

## Proposed crate boundaries and risks

- `service-model` owns pure compilation, eligibility and snapshot diffs. Typed API watches
  live in `node-network`, which also owns journals of installed backend generations.
- `service-aya` loads Aya objects and owns pinned maps/links. A separate no_std
  `service-ebpf` crate uses aya-ebpf and shares versioned repr(C) map layouts.
- `service-nft` wraps libmnl/libnftnl or an equivalent tested NFNETLINK codec.
  Audit unsafe boundaries, transaction errors and distribution packaging before selection.
- `sandbox-network` owns CNI process I/O, serde_json configs and durable attachment state.
  Isolate namespace syscalls behind rustix/nix wrappers. Use rtnetlink for owned routes.
- `cluster-dns` uses hickory-server and a bounded forwarding cache. It has read-only API
  credentials and runs independently of the privileged node agent.
- Kernel verifier constraints, map ABI upgrades, CNI policy ordering and conntrack exhaustion
  are release risks. Ship the native nftables baseline first and enable Aya by tested profile.
  Promote Hickory only after differential DNS tests and the memory budget pass.
