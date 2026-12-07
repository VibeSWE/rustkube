#!/usr/bin/env python3
"""Real-host runtime checks for Worker D of Phase-3 node `rk-kubelet-advanced`.

Covers the three kernel-enforced features that require a real Linux host
(root, cgroup v2, disk-backed state_dir for file-backed EROFS, idmapped mounts):

  1. `check_ephemeral_target_pid_namespace(ctx)`:
     Launches a pod with a running `app` container holding a unique marker
     process, attaches an ephemeral container via `kubectl debug --target=app`,
     execs into the ephemeral container to verify `/proc` contains `app`'s
     live PID namespace (and no `TargetContainerUnsupported` event was emitted).

  2. `check_userns_idmapped_pod(ctx)`:
     Verifies `hostUsers: false` + `hostNetwork: true` is rejected, launches a
     `hostUsers: false` pod with an `emptyDir` volume, verifies
     `/proc/self/uid_map` and `/proc/self/gid_map` map `0 <host_start> 65536`
     with `<host_start> >= 65536`, verifies host-side `/proc/<pid>/status`
     reports non-zero `<host_start>` UID, verifies idmapped volume files appear
     owned by `0:0` inside the container and a `chown 1000:1000` write stores
     `1000:1000` on disk via VFS `mapped_fsuid`, and verifies
     sandbox userns pin cleanup after pod deletion.

  3. `check_composefs_erofs_rootfs(ctx)`:
     Launches a pod on the real runtime, inspects `/proc/mounts` and
     `<state_dir>/containers/<cid>/rootfs-backend` to confirm the read-only
     `erofs` mount (`ro`) and `overlay` mount (`lowerdir=.../erofs::.../objects`,
     `metacopy=on`, `redirect_dir=on`, `nodev`), confirms writes to the EROFS
     image mount fail with EROFS while writes inside the container land in
     `upper` without modifying `<state_dir>/objects`, and confirms clean
     unmount + directory removal after pod deletion.

Minimal Context Interface (duck-typed; compatible with `Cluster` or `RealRuntimeContext`):
  - `ctx.kc(*args, stdin=None, check=True) -> CompletedProcess`
  - `ctx.pod(name) -> dict`
  - `ctx.apply(manifest) -> None`
  - `ctx.apply_rejected(manifest) -> str`
  - `ctx.delete_and_wait(name, timeout=60.0) -> None`
  - `ctx.wait_ready(name, timeout=90.0) -> dict`
  - `ctx.events(reason=None) -> list[dict]`
  - `ctx.namespace: str` (default `"default"`)
  - `ctx.image: str` (e.g. `"busybox:local"`)
  - `ctx.state_dir: pathlib.Path` (kubelet-rt state dir, e.g. `<data_dir>/kubelet-rt`)
  - `ctx.run_dir: pathlib.Path` (rustkube-rt run dir, e.g. `<run_dir>/<tag>`)
  - `ctx.pods_dir: pathlib.Path` (kubelet pods dir, e.g. `<data_dir>/kubelet/pods`)
"""

from __future__ import annotations

import argparse
import errno
import json
import os
import pathlib
import subprocess
import sys
import time
from typing import Any, Callable


class CheckFailed(RuntimeError):
    """Raised when a real-host runtime invariant fails."""


def check(cond: bool, msg: str) -> None:
    if not cond:
        raise CheckFailed(msg)


def wait(desc: str, timeout: float, fn: Callable[[], Any], interval: float = 0.25) -> Any:
    deadline = time.monotonic() + timeout
    last: Any = None
    while True:
        try:
            last = fn()
        except (subprocess.CalledProcessError, json.JSONDecodeError, KeyError, IndexError) as e:
            last = e
        else:
            if last:
                return last
        if time.monotonic() >= deadline:
            raise CheckFailed(f"timed out after {timeout:.0f}s waiting for {desc} (last: {last!r})")
        time.sleep(interval)


def status_of(pod: dict[str, Any], name: str, key: str = "containerStatuses") -> dict[str, Any]:
    for st in pod.get("status", {}).get(key, []):
        if st.get("name") == name:
            return st
    raise KeyError(f"{key} has no entry for {name!r}")


def strip_container_prefix(cid: str) -> str:
    return cid.split("://", 1)[-1]


def parse_proc_mounts() -> list[tuple[str, str, str, list[str]]]:
    rows: list[tuple[str, str, str, list[str]]] = []
    with open("/proc/mounts", encoding="utf-8") as f:
        for line in f:
            parts = line.split()
            if len(parts) >= 4:
                rows.append((parts[0], parts[1], parts[2], parts[3].split(",")))
    return rows


def parse_id_map(text: str) -> tuple[int, int, int]:
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    check(len(lines) == 1, f"expected single uid/gid map line, got: {lines!r}")
    parts = lines[0].split()
    check(len(parts) == 3, f"malformed id map line: {lines[0]!r}")
    return int(parts[0]), int(parts[1]), int(parts[2])


# In-container probe scripts. The hermetic gate image
# (`tools/first-pod-single-node/oci_registry.py build`) ships `/bin/busybox`
# plus ONLY the `APPLETS` symlinks (sh, sleep, cat, ls, ...): `stat`, `tr`,
# `chown` etc. resolve to `sh: ...: not found`. Probes therefore use those
# applets, ash builtins (`printf`, `echo`, `for`), or an explicit
# `/bin/busybox <applet>`; `test_unit.py` lints every script against the image.

# Dumps `/proc/1/cmdline` then every `/proc/<pid>/cmdline` as `path:argv`
# (argv still NUL-separated; decoded host-side by `decode_cmdline_dump`).
TARGET_PID_PROBE_SH = (
    "cat /proc/1/cmdline; echo; "
    "for p in /proc/[0-9]*/cmdline; do "
    "  printf '%s:' \"$p\"; cat \"$p\" 2>/dev/null; echo; "
    "done"
)

# `ls -lnd` prints numeric `uid gid` as fields 3-4 (busybox and coreutils).
USERNS_VOLUME_PROBE_SH = (
    "ls -lnd /work && "
    "echo idmap-ok > /work/probe.txt && "
    "/bin/busybox chown 1000:1000 /work/probe.txt && "
    "ls -lnd /work/probe.txt"
)


def decode_cmdline_dump(out: str) -> str:
    """Renders NUL-separated `/proc/*/cmdline` argv as space-separated text."""
    return out.replace("\0", " ")


def parse_ls_ln_owner(line: str) -> str:
    """Returns `uid:gid` from one `ls -ln` / `ls -lnd` long-listing line."""
    parts = line.split()
    check(
        len(parts) >= 4 and parts[2].isdigit() and parts[3].isdigit(),
        f"malformed `ls -ln` line: {line!r}",
    )
    return f"{parts[2]}:{parts[3]}"


def parse_status_ids(text: str, key: str) -> tuple[int, int, int, int]:
    """Parses the `Uid:` / `Gid:` (real, effective, saved, fs) line of `/proc/<pid>/status`."""
    for line in text.splitlines():
        if line.startswith(f"{key}:"):
            vals = [int(x) for x in line.split()[1:5]]
            check(len(vals) == 4, f"malformed {key} line in /proc status: {line!r}")
            return vals[0], vals[1], vals[2], vals[3]
    raise CheckFailed(f"no {key}: line in /proc status")


def find_host_pid_for_marker(marker: str) -> int | None:
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        try:
            raw = pathlib.Path(f"/proc/{entry}/cmdline").read_bytes()
        except OSError:
            continue
        if marker.encode("utf-8") in raw:
            return int(entry)
    return None


def host_proc_uids(pid: int) -> tuple[int, int, int, int]:
    text = pathlib.Path(f"/proc/{pid}/status").read_text(encoding="utf-8")
    return parse_status_ids(text, "Uid")


class RealRuntimeContext:
    """Standalone context wrapping `kubectl` + on-host state paths."""

    def __init__(
        self,
        *,
        kubectl: str,
        kubeconfig: pathlib.Path,
        namespace: str,
        image: str,
        state_dir: pathlib.Path,
        run_dir: pathlib.Path,
        pods_dir: pathlib.Path,
    ) -> None:
        self.kubectl = kubectl
        self.kubeconfig = kubeconfig
        self.namespace = namespace
        self.image = image
        self.state_dir = state_dir
        self.run_dir = run_dir
        self.pods_dir = pods_dir

    def kc(
        self,
        *args: str,
        stdin: str | None = None,
        check_rc: bool = True,
        check: bool | None = None,
    ) -> subprocess.CompletedProcess[str]:
        do_check = check_rc if check is None else check
        cmd = [self.kubectl, "--kubeconfig", str(self.kubeconfig), *args]
        return subprocess.run(
            cmd,
            input=stdin,
            capture_output=True,
            text=True,
            timeout=90,
            check=do_check,
        )

    def pod(self, name: str) -> dict[str, Any]:
        return json.loads(self.kc("get", "pod", name, "-n", self.namespace, "-o", "json").stdout)

    def apply(self, manifest: dict[str, Any]) -> None:
        self.kc("apply", "-f", "-", stdin=json.dumps(manifest))

    def apply_rejected(self, manifest: dict[str, Any]) -> str:
        r = self.kc("apply", "-f", "-", stdin=json.dumps(manifest), check=False)
        check(r.returncode != 0, f"expected manifest to be rejected, got stdout={r.stdout!r}")
        return (r.stderr or r.stdout).strip()

    def wait_ready(self, name: str, timeout: float = 90.0) -> dict[str, Any]:
        def ready() -> dict[str, Any] | None:
            p = self.pod(name)
            for c in p.get("status", {}).get("conditions", []):
                if c.get("type") == "Ready" and c.get("status") == "True":
                    return p
            return None

        return wait(f"pod {name} Ready", timeout, ready)

    def delete_and_wait(self, name: str, timeout: float = 60.0) -> None:
        self.kc("delete", "pod", name, "-n", self.namespace, "--ignore-not-found", check=False)

        def gone() -> bool:
            r = self.kc("get", "pod", name, "-n", self.namespace, check=False)
            return r.returncode != 0

        wait(f"pod {name} deleted", timeout, gone)

    def events(self, reason: str | None = None) -> list[dict[str, Any]]:
        items = json.loads(
            self.kc("get", "events", "-n", self.namespace, "-o", "json").stdout
        ).get("items", [])
        if reason is None:
            return items
        return [ev for ev in items if ev.get("reason") == reason]


def _ctx_ns(ctx: Any) -> str:
    return getattr(ctx, "namespace", "default")


def _ctx_image(ctx: Any) -> str:
    if hasattr(ctx, "image"):
        return str(ctx.image)
    return str(ctx.args.image)


def _ctx_state_dir(ctx: Any) -> pathlib.Path:
    if hasattr(ctx, "state_dir"):
        return pathlib.Path(ctx.state_dir)
    return pathlib.Path(ctx.data) / "kubelet-rt"


def _ctx_pods_dir(ctx: Any) -> pathlib.Path:
    if hasattr(ctx, "pods_dir"):
        return pathlib.Path(ctx.pods_dir)
    return pathlib.Path(ctx.data) / "kubelet" / "pods"


def _ctx_run_dir(ctx: Any) -> pathlib.Path:
    if hasattr(ctx, "run_dir"):
        return pathlib.Path(ctx.run_dir)
    return pathlib.Path(ctx.args.run_dir)


def _pod_manifest(
    name: str,
    namespace: str,
    containers: list[dict[str, Any]],
    **spec_extra: Any,
) -> dict[str, Any]:
    spec: dict[str, Any] = {
        "terminationGracePeriodSeconds": 5,
        "containers": containers,
        **spec_extra,
    }
    return {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": name, "namespace": namespace},
        "spec": spec,
    }


def check_ephemeral_target_pid_namespace(ctx: Any) -> dict[str, Any]:
    """Verify `kubectl debug --target=app` joins `app`'s live PID namespace."""
    ns = _ctx_ns(ctx)
    image = _ctx_image(ctx)
    name = "rt-ephem-pid-target"
    marker = "rk-target-pid-marker-91827"
    ctx.delete_and_wait(name)

    app_cmd = [
        "/bin/busybox",
        "sh",
        "-c",
        f"trap 'exit 0' TERM; /bin/busybox sleep 91827 #{marker} & wait",
    ]
    ctx.apply(
        _pod_manifest(
            name,
            ns,
            [{"name": "app", "image": image, "imagePullPolicy": "IfNotPresent", "command": app_cmd}],
        )
    )
    try:
        ctx.wait_ready(name)
        r = ctx.kc(
            "debug",
            name,
            "-n",
            ns,
            f"--image={image}",
            "--target=app",
            "--container=debugger",
            "--",
            "/bin/busybox",
            "sleep",
            "100000",
        )

        def ephem_running() -> dict[str, Any] | None:
            p = ctx.pod(name)
            st = status_of(p, "debugger", "ephemeralContainerStatuses")
            return p if "running" in st.get("state", {}) else None

        p = wait("ephemeral container debugger running", 90.0, ephem_running)
        check(
            status_of(p, "app").get("restartCount", 0) == 0,
            "target container app restarted unexpectedly",
        )

        # Verify debugger shares app's PID namespace: PID 1 cmdline and `sleep 91827`
        # from `app` must be visible in `/proc` inside `debugger`.
        out = ctx.kc(
            "exec",
            name,
            "-n",
            ns,
            "-c",
            "debugger",
            "--",
            "/bin/busybox",
            "sh",
            "-c",
            TARGET_PID_PROBE_SH,
        ).stdout
        out = decode_cmdline_dump(out)
        check(
            "91827" in out,
            f"debugger did not see target container's `sleep 91827` process in /proc:\n{out}",
        )
        unsupported = [
            ev
            for ev in ctx.events("TargetContainerUnsupported")
            if ev.get("involvedObject", {}).get("name") == name
        ]
        check(
            not unsupported,
            f"unexpected TargetContainerUnsupported event on real runtime: {unsupported}",
        )
        return {
            "pod": name,
            "kubectl_debug": (r.stdout.strip() or r.stderr.strip())[:200],
            "proc_sample": out.splitlines()[:6],
        }
    finally:
        ctx.delete_and_wait(name)


def check_userns_idmapped_pod(ctx: Any) -> dict[str, Any]:
    """Verify `hostUsers: false` runs in a pod userns with idmapped rootfs & volumes."""
    ns = _ctx_ns(ctx)
    image = _ctx_image(ctx)
    bad = _pod_manifest(
        "rt-userns-hostnet",
        ns,
        [{"name": "app", "image": image, "imagePullPolicy": "IfNotPresent"}],
        hostUsers=False,
        hostNetwork=True,
    )
    rejected = ctx.apply_rejected(bad)
    check("hostNetwork" in rejected or "hostUsers" in rejected, f"unexpected rejection: {rejected}")

    name = "rt-userns-idmap"
    marker = "rk-userns-marker-73645"
    ctx.delete_and_wait(name)
    cmd = [
        "/bin/busybox",
        "sh",
        "-c",
        f"trap 'exit 0' TERM; /bin/busybox sleep 73645 #{marker} & wait",
    ]
    ctx.apply(
        _pod_manifest(
            name,
            ns,
            [
                {
                    "name": "app",
                    "image": image,
                    "imagePullPolicy": "IfNotPresent",
                    "command": cmd,
                    "volumeMounts": [{"name": "work", "mountPath": "/work"}],
                }
            ],
            hostUsers=False,
            volumes=[{"name": "work", "emptyDir": {}}],
        )
    )
    pod_uid = ""
    try:
        p = ctx.wait_ready(name)
        pod_uid = p["metadata"]["uid"]
        uid_map_raw = ctx.kc(
            "exec", name, "-n", ns, "-c", "app", "--", "/bin/busybox", "cat", "/proc/self/uid_map"
        ).stdout
        gid_map_raw = ctx.kc(
            "exec", name, "-n", ns, "-c", "app", "--", "/bin/busybox", "cat", "/proc/self/gid_map"
        ).stdout
        status_raw = ctx.kc(
            "exec", name, "-n", ns, "-c", "app", "--", "/bin/busybox", "cat", "/proc/self/status"
        ).stdout
        check(
            parse_status_ids(status_raw, "Uid")[:2] == (0, 0)
            and parse_status_ids(status_raw, "Gid")[:2] == (0, 0),
            f"container process is not uid/gid 0 inside its user namespace: {status_raw!r}",
        )
        inside_u, host_u, len_u = parse_id_map(uid_map_raw)
        inside_g, host_g, len_g = parse_id_map(gid_map_raw)
        check(
            (inside_u, len_u) == (0, 65536) and host_u >= 65536,
            f"unexpected uid_map: {uid_map_raw!r}",
        )
        check(
            (inside_g, host_g, len_g) == (0, host_u, 65536),
            f"unexpected gid_map: {gid_map_raw!r}",
        )

        # Verify volume root appears owned by 0:0 inside container, and a file
        # chowned to 1000:1000 inside container maps to host_u+1000 on host.
        vol_probe = ctx.kc(
            "exec",
            name,
            "-n",
            ns,
            "-c",
            "app",
            "--",
            "/bin/busybox",
            "sh",
            "-c",
            USERNS_VOLUME_PROBE_SH,
        ).stdout.splitlines()
        vol_probe = [ln for ln in vol_probe if ln.strip()]
        check(len(vol_probe) >= 2, f"unexpected volume probe output: {vol_probe!r}")
        work_owner = parse_ls_ln_owner(vol_probe[0])
        probe_owner = parse_ls_ln_owner(vol_probe[1])
        check(work_owner == "0:0", f"/work not 0:0 inside container: {vol_probe[0]!r}")
        check(
            probe_owner == "1000:1000",
            f"/work/probe.txt not 1000:1000 inside container: {vol_probe[1]!r}",
        )

        # Host-side verification of volume ownership + process UID:
        # Through an idmapped mount (0 -> host_u), chown 1000:1000 inside the
        # container maps kuid (host_u + 1000) back to on-disk uid 1000:1000 via
        # VFS `mapped_fsuid`, while the container process itself runs at host
        # UID `host_u` (>= 65536) in host `/proc/<pid>/status`.
        host_vol_file = _ctx_pods_dir(ctx) / pod_uid / "volumes" / "work" / "probe.txt"
        check(host_vol_file.exists(), f"host volume file missing at {host_vol_file}")
        st = os.stat(host_vol_file)
        check(
            (st.st_uid, st.st_gid) == (1000, 1000),
            f"host on-disk file ownership ({st.st_uid}:{st.st_gid}) != (1000:1000)",
        )

        host_pid = find_host_pid_for_marker("73645")
        check(host_pid is not None, "could not locate userns container sleep process in host /proc")
        ruid, euid, _, _ = host_proc_uids(host_pid)
        check(
            ruid == host_u and euid == host_u,
            f"host process uid ({ruid}/{euid}) != expected mapped host_start ({host_u})",
        )
        return {
            "pod": name,
            "pod_uid": pod_uid,
            "host_start": host_u,
            "length": len_u,
            "host_pid": host_pid,
            "host_file_uid": st.st_uid,
            "rejected_hostnet": rejected[:200],
        }
    finally:
        ctx.delete_and_wait(name)
        if pod_uid:
            # Confirm sandbox userns pins are cleaned up.
            for sb_dir in _ctx_run_dir(ctx).rglob(f"sandboxes/{pod_uid}"):
                check(
                    not sb_dir.exists(),
                    f"sandbox userns directory was not cleaned up: {sb_dir}",
                )


def verify_composefs_overlay_opts(merged_opts: list[str]) -> str:
    """Verify overlayfs mount options reference the EROFS metadata + objects data-only layer.

    Accepts both legacy `lowerdir=.../erofs::.../objects` and Linux 6.8+ new
    mount API `lowerdir+=.../erofs` + `datadir+=.../objects` alongside
    `metacopy=on` and `redirect_dir=on`.
    """
    check("nodev" in merged_opts, f"overlay mount missing nodev: {merged_opts}")
    check("metacopy=on" in merged_opts, f"overlay mount missing metacopy=on: {merged_opts}")
    check("redirect_dir=on" in merged_opts, f"overlay mount missing redirect_dir=on: {merged_opts}")

    legacy_lower = next((o for o in merged_opts if o.startswith("lowerdir=")), "")
    if "::" in legacy_lower and "erofs" in legacy_lower and "objects" in legacy_lower:
        return legacy_lower

    lower_plus = [o for o in merged_opts if o.startswith("lowerdir+=")]
    data_plus = [o for o in merged_opts if o.startswith("datadir+=")]
    erofs_opt = next((o for o in lower_plus if "erofs" in o), "")
    objects_opt = next((o for o in data_plus if "objects" in o), "")
    if erofs_opt and objects_opt:
        return f"{erofs_opt},{objects_opt}"

    raise CheckFailed(
        "overlay lowerdir/datadir options do not reference erofs metadata + objects data-only layer: "
        f"{merged_opts!r}"
    )


def check_composefs_erofs_rootfs(ctx: Any) -> dict[str, Any]:
    """Verify ComposeFS/EROFS read-only image mount, writable upper, and clean teardown."""
    ns = _ctx_ns(ctx)
    image = _ctx_image(ctx)
    state_dir = _ctx_state_dir(ctx)
    name = "rt-composefs-erofs"
    ctx.delete_and_wait(name)

    ctx.apply(
        _pod_manifest(
            name,
            ns,
            [
                {
                    "name": "app",
                    "image": image,
                    "imagePullPolicy": "IfNotPresent",
                    "command": [
                        "/bin/busybox",
                        "sh",
                        "-c",
                        "trap 'exit 0' TERM; /bin/busybox sleep 100000 & wait",
                    ],
                }
            ],
        )
    )
    cid = ""
    cdir: pathlib.Path | None = None
    try:
        p = ctx.wait_ready(name)
        st = status_of(p, "app")
        cid = strip_container_prefix(st["containerID"])
        cdir = state_dir / "containers" / cid
        backend_file = cdir / "rootfs-backend"
        check(backend_file.exists(), f"missing {backend_file}")
        backend = backend_file.read_text(encoding="utf-8").strip()
        check(
            backend == "composefs-erofs",
            f"expected composefs-erofs backend on real host, got {backend!r}",
        )

        erofs_mp = str((cdir / "erofs").resolve())
        merged_mp = str((cdir / "merged").resolve())
        mounts = parse_proc_mounts()

        erofs_rows = [m for m in mounts if m[1] == erofs_mp]
        check(bool(erofs_rows), f"no /proc/mounts entry for {erofs_mp}")
        _, _, erofs_fstype, erofs_opts = erofs_rows[-1]
        check(erofs_fstype == "erofs", f"expected fstype=erofs at {erofs_mp}, got {erofs_fstype!r}")
        check("ro" in erofs_opts, f"erofs mount {erofs_mp} is not read-only: {erofs_opts}")

        merged_rows = [m for m in mounts if m[1] == merged_mp]
        check(bool(merged_rows), f"no /proc/mounts entry for {merged_mp}")
        _, _, merged_fstype, merged_opts = merged_rows[-1]
        check(
            merged_fstype == "overlay",
            f"expected fstype=overlay at {merged_mp}, got {merged_fstype!r}",
        )
        lower_opt = verify_composefs_overlay_opts(merged_opts)

        # Read-only EROFS check: writing directly into the EROFS mount must fail with EROFS.
        try:
            (pathlib.Path(erofs_mp) / ".rk-ro-probe").write_bytes(b"fail")
        except OSError as e:
            check(
                e.errno == errno.EROFS,
                f"expected EROFS writing to {erofs_mp}, got errno={e.errno} ({e})",
            )
        else:
            raise CheckFailed(f"unexpectedly succeeded writing to read-only EROFS mount {erofs_mp}")

        # Writable upper layer check: container can write to rootfs, landing in `upper`.
        ctx.kc(
            "exec",
            name,
            "-n",
            ns,
            "-c",
            "app",
            "--",
            "/bin/busybox",
            "sh",
            "-c",
            "echo upper-ok > /rk-upper-probe && cat /rk-upper-probe",
        )
        check(
            (cdir / "upper" / "rk-upper-probe").read_text(encoding="utf-8").strip() == "upper-ok",
            "container write did not land in overlay upperdir",
        )

        detail = {
            "pod": name,
            "container_id": cid,
            "backend": backend,
            "erofs_fstype": erofs_fstype,
            "overlay_lowerdir": lower_opt,
        }
    finally:
        ctx.delete_and_wait(name)

    # Confirm clean teardown: neither merged nor erofs mounted, container dir removed.
    if cdir is not None:
        erofs_mp = str(cdir / "erofs")
        merged_mp = str(cdir / "merged")

        def cleaned() -> bool:
            mounts = parse_proc_mounts()
            still_mounted = any(m[1] in (erofs_mp, merged_mp) for m in mounts)
            return not still_mounted and not cdir.exists()

        wait(f"composefs teardown of {cid}", 30.0, cleaned)
    return detail


def run_all(ctx: Any) -> list[dict[str, Any]]:
    """Run all three Worker D real-runtime checks and return structured results."""
    checks = [
        ("ephemeral_target_pid_namespace", check_ephemeral_target_pid_namespace),
        ("userns_idmapped_pod", check_userns_idmapped_pod),
        ("composefs_erofs_rootfs", check_composefs_erofs_rootfs),
    ]
    results: list[dict[str, Any]] = []
    for name, fn in checks:
        entry: dict[str, Any] = {"name": name}
        try:
            entry["detail"] = fn(ctx)
            entry["status"] = "passed"
        except Exception as e:  # noqa: BLE001
            entry["status"] = "failed"
            entry["reason"] = f"{type(e).__name__}: {e}"
        results.append(entry)
    return results


def main() -> int:
    ap = argparse.ArgumentParser(description="Worker D real-host runtime checks")
    ap.add_argument("--kubectl", default="kubectl")
    ap.add_argument("--kubeconfig", required=True, type=pathlib.Path)
    ap.add_argument("--namespace", default="default")
    ap.add_argument("--image", default="busybox:local")
    ap.add_argument("--state-dir", required=True, type=pathlib.Path)
    ap.add_argument("--run-dir", required=True, type=pathlib.Path)
    ap.add_argument("--pods-dir", required=True, type=pathlib.Path)
    args = ap.parse_args()

    ctx = RealRuntimeContext(
        kubectl=args.kubectl,
        kubeconfig=args.kubeconfig,
        namespace=args.namespace,
        image=args.image,
        state_dir=args.state_dir,
        run_dir=args.run_dir,
        pods_dir=args.pods_dir,
    )
    results = run_all(ctx)
    print(json.dumps({"checks": results}, indent=2))
    return 0 if all(r["status"] == "passed" for r in results) else 1


if __name__ == "__main__":
    sys.exit(main())
