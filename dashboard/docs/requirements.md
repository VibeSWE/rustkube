---
title: Requirements
description: Check Linux, cgroup, network port, CNI and build requirements for RustKube.
---

Use a dedicated Linux host for a real node. You can also try the API as a regular user with the fake runtime.

## Host

- **Linux kernel 6.15 or newer** with cgroup v2 (the unified hierarchy).
  Older kernels may work for basic pods, but 6.15 is the supported target.
- **Root**, or equivalent capabilities. The server mounts filesystems, creates
  network namespaces and cgroups, and supervises the container runtime.
- **CNI plugins** in the standard directory (`/opt/cni/bin`):
  `containernetworking-plugins` on Debian/Ubuntu, `cni-plugins` on Arch,
  `containernetworking-plugins` on Fedora.
- **systemd** (recommended) with `Delegate=yes` and `KillMode=process`, so a
  restart does not tear down running pods.

Optional:

- btrfs for the built-in local CSI driver's subvolumes, qgroups and snapshots.
- Tailscale or another WireGuard mesh for multi-node clusters.
- Your own CNI or CSI provider; the built-in defaults are enough to start.

## Ports

| Service and flags | Default listener |
|---|---|
| HTTPS API (real runtime)<br>`--bind-addr` | `0.0.0.0:6443` |
| HTTPS API (fake runtime or control plane only)<br>`--bind-addr` | `127.0.0.1:6443` |
| Dedicated HTTPS metrics<br>`--metrics-bind-addr` or `--no-metrics` | `127.0.0.1:10260` |
| Kubelet streaming endpoint<br>`--kubelet-port` | Ephemeral port on the node IP |
| HA peer transport<br>`--raft-bind-addr` | This voter's entry in `--initial-cluster` |

Check port availability and network exposure before startup. Set `--advertise-host` to the address clients should use in the generated kubeconfig. Disabling the dedicated metrics listener leaves the authorized API `/metrics` route available.

## Without root

`rustkube server --fake-runtime` starts the API, controllers and scheduling
with state under `~/.local/share/rustkube`. Pods are never actually run; use it
to explore the API, apply manifests and test clients.

## Building from source

- Rust 1.87 or newer (edition 2024), Cargo, a C compiler and linker.
- Git for the checkout and a Kubernetes 1.37 `kubectl` for the examples.
- No `protoc` for the default build. The quarantined Phase-0 spikes and the
  optional CRI client are the exceptions.

Follow the locked build in [Quick start](../quickstart/).
