//! # `rk-proxy-spike` — Phase-0 Tailscale Hybrid Proxy Spike (ADR-008 / ADR-020 / ADR-023)
//!
//! Throwaway Phase-0 evidence crate (`spike-tailscale-hybrid-proxy`) proving all
//! ADR-008 / ADR-020 / ADR-023 hybrid service-proxy invariants on a real
//! Linux 7.0 kernel (`gboat` VM) with `#![forbid(unsafe_code)]`, zero `libnftnl`,
//! and zero `nft`/`iptables`/`ip` subprocesses for kernel dataplane programming.
//!
//! ---
//!
//! ## Measured Kernel Evidence (`gboat` `large` VM — 8 vCPU / 16 GiB RAM)
//!
//! * **Kernel (`uname -a`):**
//!   `Linux boat-bx-j2v5v2dm.us-central1-a.c.gcp-boat-257fc5.internal 7.0.0-1018-gcp #20~24.04.1-Ubuntu SMP PREEMPT Fri Nov 13 17:31:51 UTC 2026 x86_64 GNU/Linux`
//! * **Toolchain & Kernel Tools:**
//!   `rustc 1.100.1` (workspace MSRV `1.85.0` verified), `Ubuntu clang 18.1.3`,
//!   `bpftool` (`linux-tools-6.8.0-151`), `nftables v1.0.9`.
//! * **Full Privileged E2E Result (`RK_PROXY_SPIKE_E2E=1` / `RK_REQUIRE_PRIVILEGED=1`):**
//!   `25/25` unit/`proptest` tests (`0.00s`) + `4/4` live-kernel E2E tests (`0.57s`),
//!   **0 failures**, verified zero leaked netns, bpffs pin dirs, or cgroup v2 dirs
//!   after RAII teardown.
//!
//! ### 1. Pure-Rust `nfnetlink` Protocol Safety, Concatenated DNAT Maps & Tailscale `fwmark` Isolation
//!
//! * **Wire Protocol (`nfnetlink` / `rtnetlink`):** Pure-Rust `NETLINK_NETFILTER`
//!   (`rustix::net::netlink::NETFILTER`) with `NFNL_MSG_BATCH_BEGIN`..`BATCH_END`
//!   and `BATCH_END`-only `NLM_F_ACK` (ADR-023), bounded `SO_RCVTIMEO` (`5s`),
//!   exact `send()` length validation, strict fail-closed netlink header / `NLMSG_ERROR` /
//!   `nla_iter` parsing, and identifier validation (no interior NULs, `<= 15 B` ifnames).
//! * **Linux 7.0 Batch Abort Proof (`e2e_nfnetlink_rejected_batch_returns_err_promptly_without_hanging`):**
//!   On Linux 7.0 (`net/netfilter/nfnetlink.c`), a rejected batch aborts and emits
//!   only the failing inner `NLMSG_ERROR` without a `BATCH_END` ACK. `NftClient::commit`
//!   detects `BatchAckOutcome::Aborted`, drains any immediately queued replies with
//!   `MSG_DONTWAIT`, and returns `Err` in **`5.68 ms`** (`5,683 µs`) while leaving
//!   the socket clean for subsequent valid batches.
//! * **Verified Concatenated Wire Layouts (cross-checked against `nft --debug=netlink`):**
//!   * Service key (`12 B`): `ip daddr` (`4 B` BE in `NFT_REG_1`) + `meta l4proto`
//!     (`1 B` + `3 B` zero pad in `NFT_REG32_01`) + `th dport` (`2 B` BE + `2 B`
//!     zero pad in `NFT_REG32_02`).
//!   * DNAT endpoint value (`8 B`): `backend_ip` (`4 B` BE in `NFT_REG_1`) +
//!     `backend_port` (`2 B` BE + `2 B` zero pad in `NFT_REG32_01`), consumed
//!     directly by `nat dnat ipv4 addr_min=NFT_REG_1 proto_min=NFT_REG32_01`.
//!   * Hairpin set key (`8 B`): `ip saddr . ip daddr` (`@hairpin_v4`), maintained
//!     with per-IP reference counts (`0 -> 1` insert, `1 -> 0` delete) for a single
//!     O(1) global hairpin rule (`ct status dnat ip saddr . ip daddr @hairpin_v4 masquerade`)
//!     with **zero per-endpoint chains** and zero leaked hairpin entries.
//!   * Multi-backend Services: O(1) `@svc_vmap_v4` (`NFT_GOTO`) -> generation-versioned
//!     per-service chain `svc_<id>_<gen>` executing `numgen inc mod N` -> `@ep_<id>_<gen>`
//!     concatenated DNAT map (**zero per-endpoint chains**).
//! * **Controller Lifecycle & Op Counts (Post-Commit State Mutation Only):**
//!   * `bootstrap()` is idempotent (`NEWTABLE` -> `DELTABLE` -> `NEWTABLE` + sets/chains/rules
//!     in one atomic batch; 2× `bootstrap()` verified zero duplicated rules).
//!   * **Single-backend steady-state swap:** **`2` netlink ops** (`DELSETELEM` + `NEWSETELEM`
//!     on `@svc_dnat_single_v4`; `<= 4` ops when hairpin refcount transitions `0 <-> 1`).
//!   * **Multi-backend update (Multi->Multi):** **`9` netlink ops** (`DELSETELEM` vmap +
//!     `FLUSHRULE`/`DELCHAIN`/`DELSET` old generation + `NEWSET`/`NEWSETELEM`/`NEWCHAIN`/
//!     `NEWRULE`/`NEWSETELEM` new generation; atomic, zero same-name collision).
//!   * Verified live: Single->Single, Multi->Multi, Multi->Single, Single->Multi,
//!     `remove_service` (stops DNAT and prunes refcounted `@hairpin_v4`), failed-commit
//!     state preservation (`installed` & `hairpin_refcount` untouched on `ENOENT`),
//!     TCP+UDP 0-endpoint `ECONNREFUSED` (`tcp_reject_pkts = 1`, `udp_reject_pkts = 1`),
//!     and atomic `DELTABLE` teardown leaving `inet tailscale_sim` intact.
//! * **Tailscale `fwmark` Bit-Disjointness Proof (upstream `tailscale/tsconst/linuxfw.go`):**
//!   * RustKube masquerade bit: `0x0000_4000` (bit 14, mask `0x0000_4000`).
//!   * Tailscale subnet-router mark: `0x0004_0000` (bit 18, `TAILSCALE_SUBNET_MARK`).
//!   * Tailscale bypass mark: `0x0008_0000` (bit 19, `TAILSCALE_BYPASS_MARK`).
//!   * Tailscale reserved mask: `0x00ff_0000` (`RUSTKUBE_MASQ_MASK & TAILSCALE_MASK == 0`).
//!   * Rules ALWAYS use bitwise RMW (`NFT_BITWISE_MASK_XOR` `mask=!0x4000, xor=0x4000`)
//!     placed *after* map `lookup` and test via masked single/multi-bit equality.
//!   * **Live Linux 7.0 Packet Counters (`e2e_nft_concat_dnat_fwmark_isolation_and_complete_dataplane`):**
//!     * `inet tailscale_sim.ts_post_verify`:
//!       `ts_0x40000_pkts = 10`, `combined_0x44000_pkts = 1`,
//!       `ts_0x80000_pkts = 106`, `combined_0x84000_pkts = 21`
//!       (proving BOTH upstream Tailscale marks `0x40000` and `0x80000` survive
//!       RustKube's RMW OR of `0x4000` on live packets through DNAT -> routing -> SNAT).
//!     * `inet rustkube_proxy.postrouting`: `rk_hairpin_pkts = 1`,
//!       `rk_masq_0x4000_pkts = 22`.
//!
//! ### 2. 1280-MTU `tailscale0` Simulation, Wire-Level MSS Clamping & Per-Route `RTAX_MTU=1280`
//!
//! * **Wire-Level TCP MSS Clamp Proof (`e2e_tailscale_1280_mtu_and_rtax_mtu_large_transfer`):**
//!   * With both peers at device MTU `1500` (naturally advertising `MSS = 1460`,
//!     no `RTAX_MTU` clamp, zero payload bytes so PMTUD cannot mask results),
//!     pure-Rust `AF_PACKET` (`ETH_P_IP`) capture across 1280-MTU `node_ns:tailscale0`
//!     directly verified:
//!     * Incoming SYN (`iifname "tailscale0"`): **`wire_syn_mss = 1240`** (`1460 -> 1240`).
//!     * Incoming SYN-ACK (`oifname "tailscale0"`, `rt tcpmss` + `byteorder hton(2, 2)`):
//!       **`wire_synack_mss = 1240`** (`1460 -> 1240`).
//!   * Live SYN-only MSS clamp counters: **`mss_oif_syn_pkts = 2`**,
//!     **`mss_iif_syn_pkts = 2`** (both `> 0`).
//! * **Per-Route `RTAX_MTU=1280` + 64 KiB DF-Enabled Transfer:**
//!   * `node_ns:tailscale0` device MTU = **`1280`**; pod `eth0` device MTU kept at **`1500`**
//!     with `rk_cni::clamp_routes_mtu_in_netns(..., 1280)` setting `RTAX_MTU = 1280`.
//!   * **`65,536` bytes (64 KiB)** with DF forced ON (`IP_PMTUDISC_DO`) echoed
//!     byte-for-byte across both `tailnet_ns -> tailscale0 -> proxy_pod_ns (in-pod DNAT)
//!     -> ClusterIP -> backend1_ns` and direct `proxy_pod_ns -> ClusterIP -> backend1_ns`.
//!
//! ### 3. Optional eBPF `BPF_MAP_TYPE_SK_STORAGE` + `BPF_F_NO_PREALLOC` Populated Budget & Coexistence
//!
//! * **Real Kernel Map `bytes_memlock` (`bpftool map show -j`, 8 vCPU Linux 7.0):**
//!   * **Empty (`0` Services / `0` overflow endpoints): `282,496 B` (`0.2694 MiB`)**
//!     * `rk_svc_v4` (`hash`, 8B key, 24B val w/ inline 1st backend, max=1024, `NO_PREALLOC`): `17,280 B`
//!     * `rk_ep_v4` (`hash`, 12B key, 8B val, max=4096, `NO_PREALLOC`): `66,432 B`
//!     * `rk_revnat_sk` (`sk_storage`, 4B key, 16B val, max=0, `NO_PREALLOC`): `448 B`
//!     * `rk_udp_revnat` (`lru_hash`, 12B key, 12B val, max=2048): `197,504 B`
//!     * `rk_stats` (`percpu_array`, 4B key, 64B val, max=1): `832 B`
//!   * **Target Populated Homelab/Single-Node (`128` Services + `256` overflow endpoints = `384` entries):**
//!     * `rk_svc_v4`: `28,544 B` (`+11,264 B` = `88 B/entry`)
//!     * `rk_ep_v4`: `86,912 B` (`+20,480 B` = `80 B/entry`)
//!     * **Total: `314,240 B` (`0.2997 MiB`)** — **14.4% under** ADR-023's `< 0.35 MiB`
//!       (`367,001 B`) target and **6.7× below** ADR-024's `<= 2.0 MiB` hard gate!
//!   * **Full Capacity (`1,024` Services + `4,096` overflow endpoints = 100% map saturation):**
//!     * **Total: `700,288 B` (`0.6678 MiB`)** — still **3.0× below** ADR-024's `<= 2.0 MiB`
//!       (`2,097,152 B`) hard release gate!
//!   * **Empirical Scaling Formula (`x86_64`, 8 vCPU Linux 7.0):**
//!     `bytes_memlock ≈ 282,496 + 88 * N_svc + 80 * N_ep_overflow` (stays `< 0.35 MiB` up
//!     to ~950 combined entries while `BPF_MAP_TYPE_SK_STORAGE` stays `448 B` baseline and
//!     auto-frees on socket close).
//! * **Non-Tautological Coexistence & Negative Control (`e2e_bpf_sk_storage_budget_and_hybrid_coexistence`):**
//!   * With ClusterIP `10.96.0.77:8080` installed in BOTH `rk_svc_v4` and `inet rustkube_proxy`:
//!     * Host-local cgroup `connect()` / `sendmsg()` hit `cgroup/connect4` & `cgroup/sendmsg4`
//!       and wrote `BPF_MAP_TYPE_SK_STORAGE` (`sk_storage_failures = 0`).
//!     * Forwarded Tailscale proxy-pod in-netns DNAT traffic to the SAME ClusterIP bypassed
//!       `cgroup/connect4` (`connect4_hits` unchanged) and reached `"nft-fallback-backend"`.
//!     * **Negative control:** deleting `inet rustkube_proxy` while eBPF remained attached
//!       caused forwarded Tailscale traffic to FAIL while host-local cgroup `connect()` to
//!       `10.96.0.77:8080` continued succeeding (`connect4_hits = 2`, `sendmsg4_hits = 1`,
//!       `sk_storage_writes = 3`).
//!   * **Verified Teardown:** RAII `Drop` removed ONLY invocation-owned private `0o700`
//!     bpffs pin dir and cgroup v2 dir (`!pin_dir.exists() && !cgroup_dir.exists()`).
//!
//! ---
//!
//! ## Handoff Contract for `rk-proxy-nft` & `rk-proxy-ebpf`
//!
//! 1. **`rk-proxy-nft` (Phase 1, complete standalone dataplane):**
//!    * Use direct pure-Rust `NETLINK_NETFILTER` with `BATCH_END`-only ACK, bounded
//!      `SO_RCVTIMEO`, prompt `BatchAckOutcome::Aborted` handling + `MSG_DONTWAIT` drain,
//!      and fail-closed netlink parsing — **do NOT link `libnftnl` or fork `nft`**.
//!    * Use idempotent atomic `bootstrap()`, post-commit state mutation only, generation-versioned
//!      per-service multi-backend chains/maps, and refcounted `@hairpin_v4`.
//!    * Reserve `fwmark 0x0000_4000/0x0000_4000` exclusively via bitwise RMW
//!      (`mask = !0x4000, xor = 0x4000`), strictly disjoint from Tailscale's `0x00ff_0000`
//!      (`0x40000` subnet-router + `0x80000` bypass).
//!    * Keep pod `veth` device MTU at `1500` with `rk-cni` per-route `RTAX_MTU=1280`
//!      plus SYN-only `mangle_forward` MSS clamping (`rt tcpmss` + `byteorder hton(2, 2)`).
//!    * Never apply blanket `NOTRACK` to `PodCIDR <-> PodCIDR`.
//! 2. **`rk-proxy-ebpf` (Phase 3, optional east-west fast path):**
//!    * Layer `cgroup/connect4` + `cgroup/sendmsg4` (and V6 lazy-loaded) on top
//!      of the always-complete `rk-proxy-nft` dataplane (`--proxy-mode=hybrid`).
//!    * Gate CI on **populated** `bpftool map show -j` `bytes_memlock` (requiring `bytes_memlock`
//!      presence, all expected maps, and `total > 0`): `< 0.35 MiB` at target homelab density
//!      (`0.2997 MiB` at 128 svc / 256 ep) and `<= 2 MiB` at full saturation (`0.6678 MiB` at
//!      1,024 svc / 4,096 ep), plus negative-control Tailscale proxy-pod coexistence tests.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod bpf_probe;
pub mod error;
pub mod fwmark;
pub mod nfnetlink;
pub mod proxy_nft;
pub mod rtnetlink;

pub use error::SpikeError;
