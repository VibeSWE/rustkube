# Requirements

RustKube runs on Linux only. These are the requirements for a real node; the
API can also be tried without root (see below).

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

- API server: `6443` by default, bound to `127.0.0.1` unless configured.
- kubelet and streaming: `10250`.
- Service NodePorts: `30000-32767` by default.

## Without root

`rustkube server --fake-runtime` starts the API, controllers and scheduling
with state under `~/.local/share/rustkube`. Pods are never actually run; use it
to explore the API, apply manifests and test clients.

## Building from source

- Rust 1.87 or newer (edition 2024).
- No `protoc` for the default build. The quarantined Phase-0 spikes and the
  optional CRI client are the exceptions.

There is no tagged release yet, so building from source is currently the only
way to run RustKube. See [Quick start](quickstart/).
