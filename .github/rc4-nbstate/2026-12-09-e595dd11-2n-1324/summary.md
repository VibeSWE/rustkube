# Nightly conformance 2026-12-09 @ e595dd11

**Result:** **462/462** genuine passes; 0 regressions; 24 newly passing; status complete.

| Item | Value |
|---|---|
| Commit | `e595dd11d0daca21110b43af95893dcbac0667a3` (e595dd11d0daca21110b43af95893dcbac0667a3 at 2026-12-09T13:24:01) |
| Binaries | RC release profile (fat LTO, CGU 1), digests verified against the RC manifest; server sha256 `218058e92fc7a177…` (/home/user/stage-e595dd11) |
| Venue | rkA (control plane) + rkB (agent) (Ubuntu 24.04 LTS, kernel 7.0.0-1018-gcp); two-node cluster (tools/two-node-cluster, --cni-profile conformance): ONE cluster for all specs, [Serial] specs alone at the end |
| Suite | upstream v1.37.3 e2e.test + ginkgo, --procs=4, kubectl v1.37.3, CNI ptp+portmap v1.9.0, CoreDNS v1.13.1 |
| Compared with | 2026-12-08-47501ab1-2n; ledger.toml 0 pass + retired pass-ledger 456 ids |
| Qualifying | yes: RC rc4 (release profile, digests verified) |
| Timing-sensitive | 1 id(s); parallel or non-default flags: passes count only with a serial pass on this SHA |
| Guard | n/a |
| Wall time | 40 min |

## Regressions (pass → not pass)

- none

## Newly passing

- `s14` [sig-api-machinery] CustomResourceConversionWebhook [Privileged:ClusterAdmin] should be able to convert from CR v1 to CR v2 [Conformance]
- `s05` [sig-api-machinery] CustomResourceFieldSelectors [Privileged:ClusterAdmin] CustomResourceFieldSelectors MUST list and watch custom resources matching the field selector [Conformance]
- `s07` [sig-api-machinery] Servers with support for API chunking should support continue listing from the last key if the original version has been compacted away, though the list is inconsistent [Conformance] [Slow]
- `s15` [sig-apps] StatefulSet Basic StatefulSet functionality [StatefulSetBasic] should validate Statefulset Status endpoints [Conformance]
- `s12` [sig-cli] Kubectl client Guestbook application should create and stop a working application [Conformance]
- `s03` [sig-node] Downward API should provide container's limits.cpu/memory and requests.cpu/memory as env vars [Conformance] [NodeConformance]
- `s05` [sig-node] Downward API should provide host IP as an env var [Conformance] [NodeConformance]
- `s06` [sig-node] Downward API should provide hostIPs as an env var [Conformance] [NodeConformance]
- `s07` [sig-node] Downward API should provide pod UID as env vars [Conformance] [NodeConformance]
- `s08` [sig-node] Downward API should provide pod name, namespace and IP address as env vars [Conformance] [NodeConformance]
- `s12` [sig-node] InitContainer should invoke init containers on a RestartAlways pod [Conformance] [NodeConformance]
- `s10` [sig-node] Pod InPlace Resize Container burstable pods - extended 6 containers - various operations performed (including adding limits and requests) [MinimumKubeletVersion:1.34] [Conformance]
- `s11` [sig-node] Pod InPlace Resize Container burstable pods - extended resize with equivalents [MinimumKubeletVersion:1.34] [Conformance]
- `s12` [sig-node] Pod InPlace Resize Container resize pod via the replace endpoint [MinimumKubeletVersion:1.34] [Conformance]
- `s10` [sig-node] Sysctls [LinuxOnly] should support sysctls [Environment:NotInUserNS] [Conformance] [NodeConformance]
- `s10` [sig-scheduling] SchedulerPredicates validates resource limits of pods that are allowed to run [Conformance] [Serial]
- `s02` [sig-storage] Downward API volume should provide container's cpu limit [Conformance] [NodeConformance]
- `s03` [sig-storage] Downward API volume should provide container's cpu request [Conformance] [NodeConformance]
- `s04` [sig-storage] Downward API volume should provide container's memory limit [Conformance] [NodeConformance]
- `s05` [sig-storage] Downward API volume should provide container's memory request [Conformance] [NodeConformance]
- `s10` [sig-storage] Projected downwardAPI should provide container's cpu limit [Conformance] [NodeConformance]
- `s11` [sig-storage] Projected downwardAPI should provide container's cpu request [Conformance] [NodeConformance]
- `s12` [sig-storage] Projected downwardAPI should provide container's memory limit [Conformance] [NodeConformance]
- `s13` [sig-storage] Projected downwardAPI should provide container's memory request [Conformance] [NodeConformance]

## Per-SIG

| SIG | Passed | Failed | Multi-node | Interrupted | Not run | Pass rate |
|---|---:|---:|---:|---:|---:|---:|
| `sig-api-machinery` | 100/100 | 0 | 0 | 0 | 0 | 100.0% |
| `sig-apps` | 60/60 | 0 | 0 | 0 | 0 | 100.0% |
| `sig-architecture` | 1/1 | 0 | 0 | 0 | 0 | 100.0% |
| `sig-auth` | 27/27 | 0 | 0 | 0 | 0 | 100.0% |
| `sig-cli` | 17/17 | 0 | 0 | 0 | 0 | 100.0% |
| `sig-instrumentation` | 4/4 | 0 | 0 | 0 | 0 | 100.0% |
| `sig-network` | 47/47 | 0 | 0 | 0 | 0 | 100.0% |
| `sig-node` | 104/104 | 0 | 0 | 0 | 0 | 100.0% |
| `sig-scheduling` | 11/11 | 0 | 0 | 0 | 0 | 100.0% |
| `sig-storage` | 91/91 | 0 | 0 | 0 | 0 | 100.0% |

## Failure signatures

| Specs | First failure line (normalized) |
|---:|---|

## Failing specs

- none

## Slices


Multi-node specs (counted: two-node venue): [sig-apps] Daemon set should rollback without unnecessary restarts [Conformance] [Serial]; [sig-architecture] Conformance Tests should have at least two untainted nodes [Conformance]

## Timing-sensitive specs (R1)

- passed (serial pass on this SHA): [sig-api-machinery] Servers with support for API chunking should support continue listing from the last key if the original version has been compacted away, though the list is inconsistent [Conformance] [Slow]

## Ledger

ledger-proposed.toml flips 462 spec(s) to pass (commit it; xtask ledger-check).

## Two-node run

- Topology: rkA (control plane + kubelet) + rkB (rustkube agent); one cluster for all specs; CNI profile conformance.
- ginkgo --procs=4; [Serial] specs ran alone after the parallel ones (upstream behaviour).
- Host K3s etcd during the run:  slow fdatasync > 1 s (k3s-fdatasync.log).
- Main run: Ran 462 of 3206 Specs in 2350.153 seconds; SUCCESS! -- 462 Passed | 0 Failed | 0 Pending | 2744 Skipped
- Re-run of failures: none needed (no failures)

## Gates (after this run)

- conformance-70: READY
- conformance-100: 1 of 2: confirm with a second full run on e595dd11 (nightly.sh --sha e595dd11)
