//! Single integration-test binary for `rk-kubelet` (all exit criteria of the
//! `rk-kubelet-core` build-graph node).

#![allow(clippy::expect_used)]
// Test-only: the harness futures embed a whole kubelet (default 2 MiB test
// thread stacks), and helper items are `pub` inside private test modules.
#![allow(
    clippy::too_many_lines,
    clippy::cognitive_complexity,
    clippy::large_futures,
    unreachable_pub
)]

mod apparmor_adopt;
mod async_responsiveness;
mod harness;
mod isolated_cases;
mod kill_grace;
mod kill_together;

mod advanced;
mod burst_start;
mod cni_dead_netns;

mod containers;
mod device_cgroup;
mod devices;
mod dra;
mod f340_r10;
mod f340_r11;
mod f340_r12;
mod f340_r13;
mod f340_r3;
mod f340_r4;
mod f340_r5;
mod f340_r6;
mod f340_r7;
mod f340_r8;
mod f340_r9;
mod f340_wipe;
mod kubelet_status;
mod lifecycle;
mod network;
mod node_drain;
mod node_lease;
mod node_shutdown;
mod pod_certificate;
mod pod_os;
mod pod_resources_api;
mod probes;
mod probes_h2;
mod prop_cni_gate;
mod prop_phase;
mod regressions;
mod regressions_r10;
mod regressions_r11;
mod regressions_r12;
mod regressions_r13;
mod regressions_r14;
mod regressions_r3;
mod regressions_r4;
mod regressions_r5;
mod regressions_r6;
mod regressions_r7;
mod regressions_r8;
mod regressions_r9;
mod resize_volumes;
mod restart;
mod restart_all;
mod runtime_class;
mod stale_sandbox;
mod stale_status;
mod stale_status_r2;
mod stale_status_r3;
mod stale_status_r4;
mod stale_status_r5;
mod start_backoff;
mod static_pods;
mod terminating_readiness;
mod termination;
mod volume_expansion;
mod volume_ownership;
mod volumes;
