#!/usr/bin/env python3
"""Release-binary stage of `test-kubectl-krew-plugins`: `kubectl logs`, `kubectl logs -f`
and the log-following krew plugin `stern` against the SHIPPED `rustkube server
--single-node` binary, through the normal path
`kubectl -> apiserver (pods/log) -> kubelet endpoint (/containerLogs) -> LogFollower`.

Two modes share every check on what `kubectl` and `stern` print:

  * sandbox (default, unprivileged): `--fake-runtime`. The node has no real container,
    so the container's stdout is this gate: every line goes through `crilog_writer`,
    i.e. the runtime's own `rustkube_rt::crilog::CriLog` (naming, rotation, pruning), into
    the log path the kubelet gave the container. A container restart is a real one made
    by the kubelet: the pods carry a TCP liveness probe on a loopback port this gate
    listens on, and closing the listener makes the kubelet restart them.
  * real containers (`--node-local` as root, or `--ssh-host <host>` which stages this
    gate there and runs `--node-local` under sudo): `--spawn-runtime` with busybox
    containers that print numbered lines until the runtime has rotated their log
    (10 MiB) and then exit, so the kubelet restarts them.

What must hold (both modes):
  1. Discovery lists `pods/log`, and the Node publishes the kubelet port that is bound.
  2. `kubectl logs`, `--tail`, `--previous` return the container's lines.
  3. `kubectl logs -f` running across at least one log rotation prints every line of
     the attempt exactly once and in order, and ends cleanly (rc 0) when the container
     is restarted; a new `kubectl logs -f` follows the restarted attempt.
  4. `stern` running across the rotations and the restart prints, per container stream,
     every line exactly once and in order; `stern --no-follow` an ordered tail of it.

`--self-test` runs the pure checks (also run before every stage): a lost, duplicated or
reordered line MUST be reported.
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import errno
import hashlib
import json
import os
import re
import shlex
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import test_krew_plugins as kp  # noqa: E402
from test_krew_plugins import expect, expect_ok  # noqa: E402

NODE_NAME = "krew-release-node"
NS = "krew-release"
CONTAINER = "app"
STARTUP_TIMEOUT_S = 90.0
SANDBOX_BINS = ("rustkube", "examples/crilog_writer")
NODE_BINS = ("rustkube", "rustkube-server-single", "rustkube-anchor", "rustkube-rt", "rustkube-launch")
# sandbox: small files so a short run crosses many rotations; nothing is pruned mid-test.
SANDBOX_MAX_LOG_BYTES = 4096
SANDBOX_MAX_LOG_FILES = 4096
# real containers: the runtime rotates at its default 10 MiB; one attempt writes ~21 MiB.
REAL_BURSTS = 60
REAL_LINES_PER_BURST = 1500
REAL_LINES = REAL_BURSTS * REAL_LINES_PER_BURST
REAL_ROTATE_BYTES = 10 * 1024 * 1024


def log(msg: str) -> None:
    print(f"==> [test-kubectl-krew-plugins/release] {msg}", file=sys.stderr, flush=True)


def lines_of(text: str) -> list[str]:
    return [ln for ln in text.splitlines() if ln]


def seq_line(run: str, seq: int) -> str:
    return f"run={run} seq={seq:07d} {'x' * 60}"


def sequence_errors(got: list[str], want: list[str], what: str) -> list[str]:
    """`got` must be exactly `want`: complete, in order, nothing twice."""
    if got == want:
        return []
    at = next((i for i, (g, w) in enumerate(zip(got, want)) if g != w), min(len(got), len(want)))
    kind = "reordered" if sorted(got) == sorted(want) else "lost/duplicated/foreign"
    return [
        f"{what}: {kind} lines, first difference at line {at}: got {got[at:at + 2]!r} "
        f"want {want[at:at + 2]!r} ({len(got)} got, {len(want)} want)"
    ]


def tail_errors(got: list[str], want: list[str], what: str) -> list[str]:
    """`got` must be a non-empty ordered tail of `want` (what a reader that starts at the
    current log file, after earlier files were rotated away, can still see)."""
    if got and got == want[-len(got):]:
        return []
    return [f"{what}: not an ordered tail of the {len(want)} written lines: {len(got)} got, last {got[-2:]!r}"]


def runs_of(lines: list[str]) -> list[tuple[str, int, int]]:
    """Parse `run=<id> seq=<n> ...` lines into `(run, first_seq, last_seq)` per run, in
    order of appearance. Raises when a line is malformed, a run reappears, or the
    sequence inside a run is not consecutive (a lost, duplicated or reordered line)."""
    out: list[tuple[str, int, int]] = []
    for i, ln in enumerate(lines):
        parts = ln.split(" ")
        expect(
            len(parts) >= 2 and parts[0].startswith("run=") and parts[1].startswith("seq=") and parts[1][4:].isdigit(),
            f"line {i} is not a numbered line: {ln[:80]!r}",
        )
        run, seq = parts[0][4:], int(parts[1][4:])
        if out and out[-1][0] == run:
            expect(seq == out[-1][2] + 1, f"line {i}: run {run} jumps from seq {out[-1][2]} to {seq}")
            out[-1] = (run, out[-1][1], seq)
        else:
            expect(all(r != run for r, _, _ in out), f"line {i}: run {run} reappears after another run")
            out.append((run, seq, seq))
    return out


def decode_proc_mount_path_bytes(raw: bytes) -> bytes:
    """Decode Linux `/proc/mounts` octal escapes (`\\040` space, `\\011` tab, `\\012` LF, `\\134` backslash) on raw bytes."""
    out = bytearray()
    i = 0
    n = len(raw)
    while i < n:
        if raw[i] == 0x5C and i + 3 < n and all(0x30 <= raw[j] <= 0x37 for j in range(i + 1, i + 4)):
            out.append(int(raw[i + 1 : i + 4], 8))
            i += 4
        else:
            out.append(raw[i])
            i += 1
    return bytes(out)


def decode_proc_mount_path(raw: bytes | str) -> str:
    """Decode Linux `/proc/mounts` octal escapes, preserving arbitrary non-UTF-8 bytes via surrogateescape."""
    raw_b = bytes(raw) if isinstance(raw, (bytes, bytearray)) else os.fsencode(raw)
    return os.fsdecode(decode_proc_mount_path_bytes(raw_b))


def mounts_under_tree(tree: Path, proc_mounts_data: bytes | str) -> list[str]:
    """Return all mount points equal to or beneath `tree`, decoded and sorted deepest-first.

    Splits `/proc/mounts` records strictly on ASCII LF (`b"\\n"`) and fields strictly on ASCII
    space (`b" "`), decoding octal pathname escapes only AFTER field extraction so legal path
    bytes like vertical tab (`\\x0b`) or UTF-8 U+2028 never split a record prematurely.
    """
    raw = bytes(proc_mounts_data) if isinstance(proc_mounts_data, (bytes, bytearray)) else os.fsencode(proc_mounts_data)
    target = os.path.normpath(os.fsencode(tree))
    prefix = target.rstrip(b"/") + b"/"
    found: set[bytes] = set()
    for ln in raw.split(b"\n"):
        if not ln:
            continue
        parts = ln.split(b" ")
        if len(parts) < 2:
            continue
        mp = os.path.normpath(decode_proc_mount_path_bytes(parts[1]))
        if mp == target or mp.startswith(prefix):
            found.add(mp)
    return [os.fsdecode(p) for p in sorted(found, key=lambda p: (p.count(b"/"), len(p)), reverse=True)]


def _default_read_mounts() -> bytes:
    return Path("/proc/mounts").read_bytes()


def _default_unmount(mp: str) -> tuple[bool, str]:
    r = subprocess.run(["umount", "--", mp], capture_output=True, text=True, check=False)
    if r.returncode == 0:
        return True, ""
    r2 = subprocess.run(["umount", "-l", "--", mp], capture_output=True, text=True, check=False)
    if r2.returncode == 0:
        return True, ""
    return False, (r2.stderr or r.stderr or f"rc={r2.returncode}").strip()


def unmount_tree(
    tree: Path,
    *,
    read_mounts=None,
    unmount_fn=None,
) -> list[str]:
    """Unmount every mount beneath `tree` deepest-first and recheck `/proc/mounts` without
    deleting `tree`. Returns non-empty errors if `/proc/mounts` cannot be read, any unmount
    fails, or any mount still survives beneath `tree`."""
    if read_mounts is None:
        read_mounts = _default_read_mounts
    if unmount_fn is None:
        unmount_fn = _default_unmount

    errors: list[str] = []
    try:
        initial_mounts = mounts_under_tree(tree, read_mounts())
    except OSError as exc:
        return [f"failed to read /proc/mounts before unmounting {tree}: {exc}"]
    for mp in initial_mounts:
        ok, err = unmount_fn(mp)
        if not ok:
            errors.append(f"failed to unmount {mp!r} under {tree}: {err}")
    try:
        remaining = mounts_under_tree(tree, read_mounts())
    except OSError as exc:
        errors.append(f"failed to recheck /proc/mounts for {tree}: {exc}")
        return errors
    if remaining:
        errors.append(f"surviving mount(s) under {tree}, preserving directory: {remaining!r}")
    return errors


def safe_remove_tree(
    tree: Path,
    *,
    read_mounts=None,
    unmount_fn=None,
    rmtree_fn=None,
) -> list[str]:
    """Unmount every mount beneath `tree` deepest-first, recheck `/proc/mounts`, and delete
    `tree` ONLY when zero mounts remain and no unmount failed. If any mount survives, `tree`
    is preserved and non-empty errors are returned so the gate fails."""
    if rmtree_fn is None:
        rmtree_fn = shutil.rmtree

    errors = unmount_tree(tree, read_mounts=read_mounts, unmount_fn=unmount_fn)
    if errors:
        return errors
    if tree.exists():
        try:
            rmtree_fn(tree)
        except OSError as exc:
            errors.append(f"failed to remove {tree}: {exc}")
    return errors


def _inspect_cgroup_tree(cg_parent: Path, *, stat_fn=None) -> tuple[list[tuple[str, str]], list[str]]:
    """Walk `cg_parent` and read every `cgroup.procs`, surfacing BOTH surviving PIDs and any
    cgroup traversal/read errors explicitly (never silently ignoring `os.walk`, `stat`, or
    `read_text` errors)."""
    stat = os.stat if stat_fn is None else stat_fn
    live_procs: list[tuple[str, str]] = []
    inspect_errors: list[str] = []

    def _on_walk_err(exc: OSError) -> None:
        inspect_errors.append(f"cgroup walk failed under {cg_parent}: {exc}")

    try:
        stat(cg_parent)
    except OSError as exc:
        if exc.errno == errno.ENOENT:
            return live_procs, inspect_errors
        inspect_errors.append(f"cgroup stat failed for {cg_parent}: {exc}")
        return live_procs, inspect_errors

    walked_any = False
    for root, _, files in os.walk(cg_parent, onerror=_on_walk_err):
        walked_any = True
        procs_path = Path(root) / "cgroup.procs"
        if "cgroup.procs" not in files:
            try:
                stat(procs_path)
            except OSError as exc:
                if exc.errno == errno.ENOENT:
                    continue
                inspect_errors.append(f"failed to stat {procs_path}: {exc}")
                continue
        try:
            pids = procs_path.read_text(encoding="utf-8").strip()
        except OSError as exc:
            # A child cgroup removed concurrently while draining is harmless ONLY when
            # `stat` explicitly confirms `ENOENT`; any other error (e.g. `EACCES`) means
            # teardown is unverified.
            if exc.errno == errno.ENOENT and Path(root) != cg_parent:
                try:
                    stat(root)
                except OSError as root_exc:
                    if root_exc.errno == errno.ENOENT:
                        continue
                    inspect_errors.append(f"failed to stat {root}: {root_exc}")
                    continue
            inspect_errors.append(f"failed to read {procs_path}: {exc}")
            continue
        if pids:
            live_procs.append((root, pids))
    if not walked_any and not inspect_errors:
        inspect_errors.append(f"cgroup walk yielded no directories for {cg_parent}")
    return live_procs, inspect_errors


def _inspect_managed_runtime(
    rt_run_dir: Path,
    *,
    proc_root: Path = Path("/proc"),
    stat_fn=None,
    check_socket: bool = True,
) -> list[str]:
    """Independently verify that managed `rustkube-anchor`/`rustkube-rt` processes tied to
    `rt_run_dir` have actually exited before authorizing recursive deletion:
    1. `<rt_run_dir>/.rustkube-managed.cgroup` must be gone (deleted by `ManagedRuntime::shutdown`
       only after confirming anchor/rt exit and removing the owned cgroup subtree).
    2. `<rt_run_dir>/rt.sock`, if present, must NOT accept connections (only `ENOENT` /
       `ECONNREFUSED` proves no live listener).
    3. No live process in `proc_root` (other than ourselves) may still reference `rt_run_dir`.
    """
    stat = os.lstat if stat_fn is None else stat_fn
    errors: list[str] = []

    rec_path = rt_run_dir / ".rustkube-managed.cgroup"
    try:
        stat(rec_path)
    except OSError as exc:
        if exc.errno != errno.ENOENT:
            errors.append(f"failed to inspect managed runtime record {rec_path}: {exc}")
    else:
        errors.append(
            f"managed runtime recovery record still present at {rec_path} (anchor/rt teardown incomplete)"
        )

    if check_socket:
        sock_path = rt_run_dir / "rt.sock"
        sock_present = False
        try:
            stat(sock_path)
            sock_present = True
        except OSError as exc:
            if exc.errno != errno.ENOENT:
                errors.append(f"failed to inspect runtime socket {sock_path}: {exc}")
        if sock_present:
            s = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET | socket.SOCK_NONBLOCK)
            try:
                s.connect(str(sock_path))
                errors.append(f"managed runtime socket {sock_path} still has an active listener")
            except OSError as exc:
                if exc.errno not in (errno.ECONNREFUSED, errno.ENOENT):
                    errors.append(f"managed runtime socket {sock_path} still live or unverified: {exc}")
            finally:
                s.close()

    try:
        entries = os.listdir(proc_root)
    except OSError as exc:
        errors.append(f"failed to scan {proc_root} for managed runtime processes: {exc}")
        return errors

    my_pid = os.getpid()
    rt_bytes = os.fsencode(str(rt_run_dir))
    rt_prefix = rt_bytes + b"/"
    for name in entries:
        if not name.isdigit():
            continue
        pid = int(name)
        if pid == my_pid:
            continue
        cmdline_path = proc_root / name / "cmdline"
        try:
            raw = cmdline_path.read_bytes()
        except OSError as exc:
            # Only skip vanished PIDs; any other OSError (including EACCES/EPERM)
            # means a live process could not be inspected and MUST block deletion.
            if exc.errno in (errno.ENOENT, errno.ESRCH, errno.ENOTDIR):
                continue
            errors.append(f"failed to read {cmdline_path}: {exc}")
            continue
        if not raw:
            continue
        argv = [arg for arg in raw.split(b"\x00") if arg]
        if any(arg == rt_bytes or arg.startswith(rt_prefix) for arg in argv):
            preview = " ".join(os.fsdecode(a) for a in argv[:6])
            errors.append(f"managed runtime process pid={pid} still active for {rt_run_dir}: {preview!r}")
    return errors


def cleanup_node_local(
    *,
    server_clean_exit: bool,
    cg_parent: Path,
    rt_run_dir: Path,
    workdir: Path,
    keep_workdir: bool = False,
    read_mounts=None,
    unmount_fn=None,
    rmtree_fn=None,
    stat_fn=None,
    proc_root: Path = Path("/proc"),
    check_runtime_socket: bool = True,
    timeout_s: float = 10.0,
    sleep_fn=time.sleep,
) -> list[str]:
    """Verify server, managed-runtime, & cgroup teardown before touching any mount or directory.

    If server stop failed, any managed runtime/anchor process or cgroup process survived, or
    cgroup/runtime inspection itself errored, skip recursive deletion and preserve both
    `rt_run_dir` and `workdir` (still reporting all errors). With `keep_workdir=True` after
    confirmed teardown, unmount and verify `workdir` has zero remaining mounts before
    preserving its files.
    """
    stat = os.stat if stat_fn is None else stat_fn
    errors: list[str] = []
    teardown_confirmed = True

    if not server_clean_exit:
        teardown_confirmed = False
        errors.append("rustkube server did not stop cleanly on SIGTERM")

    # Never use `Path.exists()` here: Python 3.12+/3.14 suppresses `OSError` (including
    # `EACCES`) inside `Path.exists()`, which would falsely look like "cgroup absent".
    cg_exists = False
    try:
        stat(cg_parent)
        cg_exists = True
    except OSError as exc:
        if exc.errno != errno.ENOENT:
            teardown_confirmed = False
            errors.append(f"failed to inspect cgroup {cg_parent}: {exc}")

    if cg_exists:
        cg_kill = cg_parent / "cgroup.kill"
        cg_kill_present = False
        try:
            stat(cg_kill)
            cg_kill_present = True
        except OSError as exc:
            teardown_confirmed = False
            errors.append(f"failed to stat {cg_kill}: {exc}")
        if cg_kill_present:
            try:
                cg_kill.write_text("1", encoding="utf-8")
            except OSError as exc:
                teardown_confirmed = False
                errors.append(f"failed to write {cg_kill}: {exc}")

        deadline = time.monotonic() + timeout_s
        live_procs: list[tuple[str, str]] = []
        inspect_errors: list[str] = []
        while True:
            live_procs, inspect_errors = _inspect_cgroup_tree(cg_parent, stat_fn=stat)
            if not live_procs and not inspect_errors:
                break
            if time.monotonic() >= deadline:
                break
            sleep_fn(0.1)

        if inspect_errors:
            teardown_confirmed = False
            errors.extend(inspect_errors)
        for root, pids in live_procs:
            teardown_confirmed = False
            errors.append(f"cgroup {root} still has live processes after teardown: {pids!r}")

        if teardown_confirmed and not errors:
            for root, dirs, _ in os.walk(cg_parent, topdown=False):
                for d in dirs:
                    with contextlib.suppress(OSError):
                        (Path(root) / d).rmdir()
            with contextlib.suppress(OSError):
                cg_parent.rmdir()

    rt_errors = _inspect_managed_runtime(
        rt_run_dir,
        proc_root=proc_root,
        check_socket=check_runtime_socket,
    )
    if rt_errors:
        teardown_confirmed = False
        errors.extend(rt_errors)

    if not teardown_confirmed or errors:
        errors.append(
            f"teardown not confirmed; skipping recursive deletion and preserving {rt_run_dir} and {workdir}"
        )
        return errors

    errors.extend(
        safe_remove_tree(
            rt_run_dir,
            read_mounts=read_mounts,
            unmount_fn=unmount_fn,
            rmtree_fn=rmtree_fn,
        )
    )
    if keep_workdir:
        # Still unmount and verify zero mounts remain under workdir before preserving its files.
        errors.extend(
            unmount_tree(
                workdir,
                read_mounts=read_mounts,
                unmount_fn=unmount_fn,
            )
        )
    else:
        errors.extend(
            safe_remove_tree(
                workdir,
                read_mounts=read_mounts,
                unmount_fn=unmount_fn,
                rmtree_fn=rmtree_fn,
            )
        )
    return errors


WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def ws_accept_key(ws_key: str) -> str:
    """RFC 6455 section 1.3 `Sec-WebSocket-Accept` digest for `ws_key`."""
    digest = hashlib.sha1((ws_key + WS_GUID).encode("ascii")).digest()
    return base64.b64encode(digest).decode("ascii")


def validate_ws_handshake(head: str, ws_key: str, *, expected_protocol: str = "binary.k8s.io") -> None:
    """Verify HTTP 101 Switching Protocols headers including RFC 6455 `Sec-WebSocket-Accept`."""
    lines = head.split("\r\n")
    expect(bool(lines) and lines[0].startswith("HTTP/1.1 101 "), f"WebSocket pods/log did not upgrade: {head!r}")
    headers: dict[str, list[str]] = {}
    for ln in lines[1:]:
        if not ln:
            continue
        expect(":" in ln, f"malformed HTTP response header line: {ln!r}")
        k, v = ln.split(":", 1)
        headers.setdefault(k.strip().lower(), []).append(v.strip())
    upgrade_vals = [v.lower() for v in headers.get("upgrade", [])]
    expect("websocket" in upgrade_vals, f"missing/invalid Upgrade header: {head!r}")
    conn_tokens = {tok.strip().lower() for v in headers.get("connection", []) for tok in v.split(",")}
    expect("upgrade" in conn_tokens, f"missing/invalid Connection header: {head!r}")
    proto_vals = headers.get("sec-websocket-protocol", [])
    expect(proto_vals == [expected_protocol], f"expected Sec-WebSocket-Protocol {expected_protocol!r}, got {proto_vals!r}")
    want_accept = ws_accept_key(ws_key)
    got_accept = headers.get("sec-websocket-accept", [])
    expect(got_accept == [want_accept], f"Sec-WebSocket-Accept mismatch: got {got_accept!r}, want [{want_accept!r}]")


def decode_ws_binary_frames(
    ws: bytearray,
    payload: bytearray,
    in_binary: bool,
    *,
    require_close_code: bool = False,
) -> tuple[bool, bool, int | None]:
    """Consume complete RFC 6455 server->client frames from `ws` for `binary.k8s.io`.

    Requires binary data frames (`0x2`) and permits continuation frames (`0x0`) ONLY inside
    an active fragmented binary message. Explicitly rejects text frames (`0x1`), stray
    continuations, masked server frames, non-zero RSV bits, and unknown opcodes.
    Returns `(in_binary, closed, close_code)`.
    """
    closed = False
    close_code: int | None = None
    while len(ws) >= 2:
        b0, b1 = ws[0], ws[1]
        fin = (b0 & 0x80) != 0
        rsv = b0 & 0x70
        opcode = b0 & 0x0F
        masked = (b1 & 0x80) != 0
        expect(rsv == 0, f"WebSocket frame has non-zero RSV bits: 0x{rsv:02x}")
        expect(not masked, "server-to-client WebSocket frame MUST NOT be masked")
        lb = b1 & 0x7F
        if lb < 126:
            hlen, plen = 2, lb
        elif lb == 126:
            if len(ws) < 4:
                break
            hlen, plen = 4, struct.unpack("!H", ws[2:4])[0]
        else:
            if len(ws) < 10:
                break
            hlen, plen = 10, struct.unpack("!Q", ws[2:10])[0]
        if len(ws) < hlen + plen:
            break
        frame = bytes(ws[hlen : hlen + plen])
        del ws[: hlen + plen]
        if opcode == 0x2:
            expect(not in_binary, "unexpected new binary frame while fragmented binary message is active")
            payload.extend(frame)
            in_binary = not fin
        elif opcode == 0x0:
            expect(in_binary, "unexpected WebSocket continuation frame outside an active binary message")
            payload.extend(frame)
            in_binary = not fin
        elif opcode == 0x1:
            raise AssertionError("binary.k8s.io WebSocket stream sent forbidden text opcode (0x1) frame")
        elif opcode == 0x8:
            expect(fin, "fragmented WebSocket close control frame")
            expect(not in_binary, "WebSocket closed mid-fragmented binary message")
            expect(len(frame) != 1, "invalid 1-byte WebSocket close frame payload")
            if len(frame) >= 2:
                close_code = struct.unpack("!H", frame[:2])[0]
                expect(close_code == 1000, f"WebSocket closed with non-normal status {close_code}")
            else:
                expect(
                    not require_close_code,
                    "WebSocket close frame omitted required status code 1000 (CLOSE_NORMAL)",
                )
            closed = True
            break
        elif opcode in (0x9, 0xA):
            expect(fin, f"fragmented WebSocket control frame opcode=0x{opcode:x}")
        else:
            raise AssertionError(f"unexpected WebSocket opcode 0x{opcode:x} on binary.k8s.io stream")
    return in_binary, closed, close_code


def consume_ws_binary_until(
    recv_chunk,
    expected_line: str,
    initial: bytes = b"",
    timeout_s: float = 10.0,
    *,
    require_normal_close: bool = False,
) -> str:
    """Read RFC 6455 `binary.k8s.io` frames via `recv_chunk` until a **complete** binary
    message (`FIN=1`, `in_binary=False`) has delivered `expected_line`.

    When `require_normal_close=True` (finite requests such as `?tailLines=5`), do NOT return
    early upon seeing `expected_line`; keep draining frames until the server's Close frame
    arrives and assert its status code is `1000` (`CLOSE_NORMAL`), rejecting `1011`, empty
    close frames, or premature EOF without normal close.
    """
    ws = bytearray(initial)
    payload = bytearray()
    in_binary = False
    closed = False
    close_code: int | None = None
    deadline = time.monotonic() + timeout_s
    expected_bytes = expected_line.encode("utf-8")
    while time.monotonic() < deadline:
        in_binary, frame_closed, frame_close_code = decode_ws_binary_frames(
            ws, payload, in_binary, require_close_code=require_normal_close
        )
        if frame_closed:
            closed = True
            close_code = frame_close_code
            break
        if not require_normal_close and not in_binary and expected_bytes in payload:
            return payload.decode("utf-8", errors="replace")
        chunk = recv_chunk()
        if not chunk:
            break
        ws.extend(chunk)
    expect(not in_binary, "WebSocket stream ended mid-fragmented binary message (missing FIN=1)")
    if require_normal_close:
        expect(
            closed and close_code == 1000,
            f"finite WebSocket stream ended without normal 1000 close frame (closed={closed}, code={close_code!r})",
        )
    text = payload.decode("utf-8", errors="replace")
    expect(
        expected_line in text,
        f"WebSocket pods/log did not deliver {expected_line!r}; got {text[-400:]!r}",
    )
    return text


def _boottime_now() -> float:
    if hasattr(time, "CLOCK_BOOTTIME"):
        return time.clock_gettime(time.CLOCK_BOOTTIME)
    return time.monotonic()


def _parse_rfc3339_utc(ts: str) -> float:
    return datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()


def terminated_finished_at(cs: dict, cid: str) -> str | None:
    """Return `finishedAt` iff Pod containerStatus independently proves exact `cid` has
    terminated (with a recorded `finishedAt` timestamp) and is NOT still reported as `running`."""
    if not cid:
        return None
    if "running" in cs.get("state", {}) and cs.get("containerID") == cid:
        return None
    for block in (
        cs.get("state", {}).get("terminated"),
        cs.get("lastState", {}).get("terminated"),
    ):
        if isinstance(block, dict) and block.get("containerID") == cid and block.get("finishedAt"):
            return str(block["finishedAt"])
    return None


def container_terminated_in_status(cs: dict, cid: str) -> bool:
    """True iff Pod containerStatus independently proves exact `cid` has terminated (with a
    recorded `finishedAt` timestamp) and is NOT still reported as `running`."""
    return terminated_finished_at(cs, cid) is not None


def resolve_rt_cgroup_parent(cg_parent: Path, rt_run_dir: Path | None = None) -> Path:
    """Resolve the active `rustkube-rt --cgroup-parent` directory.

    Under `rustkube server --single-node --spawn-runtime`, `ManagedRuntime::spawn` creates an
    instance-owned subtree `<--rt-cgroup-parent>/rk-managed-<pid>-<nonce>` and writes
    `cgroup_path=<subtree>` into `<rt_run_dir>/.rustkube-managed.cgroup` before starting
    `rustkube-rt`. When `rt_run_dir` is provided and that record exists, return its validated
    `cgroup_path`; otherwise fall back to `cg_parent` (direct `rustkube-rt --cgroup-parent`).
    """
    if rt_run_dir is not None:
        rec_path = rt_run_dir / ".rustkube-managed.cgroup"
        try:
            raw = rec_path.read_text(encoding="utf-8")
        except OSError as exc:
            if exc.errno != errno.ENOENT:
                raise AssertionError(f"failed to read managed runtime record {rec_path}: {exc}") from exc
        else:
            recorded: Path | None = None
            for ln in raw.splitlines():
                if ln.startswith("cgroup_path="):
                    recorded = Path(ln.split("=", 1)[1].strip())
                    break
            expect(
                recorded is not None
                and recorded.is_absolute()
                and ".." not in recorded.parts
                and recorded.parent == cg_parent
                and recorded.name.startswith("rk-managed-")
                and len(recorded.name) > len("rk-managed-"),
                f"invalid cgroup_path in {rec_path}: {recorded!r} (expected direct rk-managed-* child of {cg_parent})",
            )
            return recorded
    return cg_parent


def container_cgroup_leaf(rt_cg_parent: Path, pod_uid: str, container_id: str) -> Path:
    """Container cgroup v2 leaf matching `crates/rustkube-rt/src/ids.rs::container_leaf`:
    `<rt_cg_parent>/pod-<uid>/ctr-<runtime-container-id>` (stripping `rustkube://`)."""
    cid = container_id.removeprefix("rustkube://")
    expect(
        bool(pod_uid) and "/" not in pod_uid and "\x00" not in pod_uid and pod_uid not in (".", ".."),
        f"invalid pod UID for cgroup leaf: {pod_uid!r}",
    )
    expect(
        bool(cid) and "/" not in cid and "\x00" not in cid and cid not in (".", ".."),
        f"invalid containerID for cgroup leaf: {container_id!r}",
    )
    return rt_cg_parent / f"pod-{pod_uid}" / f"ctr-{cid}"


def check_container_cgroup_exited(leaf: Path) -> tuple[bool, str]:
    """Synchronously check `<leaf>/cgroup.procs` at follower EOF with kernel-exact precision.

    Returns `(True, reason)` ONLY when `cgroup.procs` is empty (`""`) or absent (`ENOENT`,
    meaning `rustkube-rt` already removed the exited container's cgroup leaf).
    Returns `(False, detail)` if any live PID remains in `cgroup.procs` OR on any non-`ENOENT`
    `OSError` (fail-closed: e.g. `EACCES`, `EPERM`, `EISDIR`).
    """
    procs_path = leaf / "cgroup.procs"
    try:
        raw = procs_path.read_text(encoding="utf-8")
    except OSError as exc:
        if exc.errno == errno.ENOENT:
            return True, "cgroup removed (ENOENT)"
        return False, f"failed to read {procs_path}: {exc}"
    pids = raw.strip()
    if pids:
        return False, f"container cgroup {procs_path} still has live PID(s): {pids!r}"
    return True, "cgroup.procs empty"


def verify_exit_before_eof_order(
    *,
    cgroup_exited_at_eof: bool,
    exiting_at_eof: bool,
    exiting_boottime: float | None,
    eof_boottime: float,
    finished_at: str | None,
    eof_wall: float,
) -> bool:
    """Independently prove container exit occurred at or before `kubectl logs -f` EOF using:
    1. synchronous kernel cgroup check on `<rt_cg_parent>/pod-<uid>/ctr-<cid>/cgroup.procs`
       captured immediately at `kubectl` EOF (empty or `ENOENT`, fail-closed on errors);
    2. synchronous existence of `/ctrl/exiting-<n>` captured immediately at `kubectl` EOF
       (before any `follow.stderr()` or `kubectl get pod` RPC);
    3. container's `CLOCK_BOOTTIME` (`/proc/uptime`) written right before `exit 3` <= `eof_boottime`;
    4. Pod status `terminated.finishedAt` (UTC RFC3339 seconds) <= `eof_wall`.
    """
    if not cgroup_exited_at_eof:
        return False
    if not exiting_at_eof:
        return False
    if exiting_boottime is None or exiting_boottime > eof_boottime:
        return False
    if not finished_at:
        return False
    try:
        finished_epoch = _parse_rfc3339_utc(finished_at)
    except ValueError:
        return False
    return finished_epoch <= eof_wall


def verify_node_logs(
    follow0_lines: list[str],
    follow1_lines: list[str],
    stern_streams: dict[tuple[str, str], list[str]],
    prev_lines: list[str],
    *,
    pod_name: str,
    container: str,
    expected_runs: tuple[str, str],
    expected_prev_run: str,
    total_lines: int,
    exited_before_eof: tuple[bool, bool],
) -> tuple[list[tuple[str, int, int]], list[tuple[str, int, int]], list[tuple[str, int, int]]]:
    """Validate all real-container log streams strictly: exact run IDs, full `0..total_lines-1`
    on BOTH `kubectl logs -f` and `stern` for BOTH attempts, container exit verified before
    EOF, and `--previous` matched against `expected_prev_run`."""
    run0, run1 = expected_runs
    expect(exited_before_eof[0], "attempt 0: kubectl logs -f hit EOF before container exited")
    expect(exited_before_eof[1], "attempt 1: kubectl logs -f hit EOF before container exited")
    first = runs_of(follow0_lines)
    expect(
        first == [(run0, 0, total_lines - 1)],
        f"kubectl logs -f attempt 0: runs {first} (want [({run0!r}, 0, {total_lines - 1})])",
    )
    second = runs_of(follow1_lines)
    expect(
        second == [(run1, 0, total_lines - 1)],
        f"kubectl logs -f attempt 1: runs {second} (want [({run1!r}, 0, {total_lines - 1})])",
    )
    expect(set(stern_streams) == {(pod_name, container)}, f"stern streams {sorted(stern_streams)}")
    seen = runs_of(stern_streams[(pod_name, container)])
    expect(
        len(seen) >= 2 and seen[0] == (run0, 0, total_lines - 1) and seen[1] == (run1, 0, total_lines - 1),
        f"stern runs {seen} (want [({run0!r}, 0, {total_lines - 1}), ({run1!r}, 0, {total_lines - 1}), ...])",
    )
    prev = runs_of(prev_lines)
    expect(
        len(prev) == 1 and prev[0][0] == expected_prev_run and prev[0][2] == total_lines - 1,
        f"kubectl logs --previous: runs {prev} (want single run {expected_prev_run!r} ending at {total_lines - 1})",
    )
    return first, second, seen


def _self_test_mount_cleanup() -> None:
    """R7 finding 2: `/proc/mounts` octal decoding, deepest-first detach, both trees checked,
    surviving mount preserves directory and fails the gate."""
    # Spaces (\040), tabs (\011), and backslashes (\134) in mount paths.
    with tempfile.TemporaryDirectory(prefix="rk mount test ") as td:
        work = Path(td) / "sub\tdir"
        work.mkdir()
        escaped = str(work).replace("\\", "\\134").replace(" ", "\\040").replace("\t", "\\011")
        mounts_text = "\n".join(
            [
                f"tmpfs {escaped}/a tmpfs rw 0 0",
                f"overlay {escaped}/a/b/c overlay rw 0 0",
                f"proc {escaped}/a/b proc rw 0 0",
                f"tmpfs {escaped}-other/x tmpfs rw 0 0",
            ]
        )
        got = mounts_under_tree(work, mounts_text)
        expect(
            got == [f"{work}/a/b/c", f"{work}/a/b", f"{work}/a"],
            f"deepest-first decoded mounts mismatch: {got!r}",
        )

        # Case 1: all unmounts succeed and recheck is empty -> rmtree runs in deepest-first order.
        unmounted: list[str] = []
        state = {"mounts": mounts_text}
        rm_called: list[Path] = []

        def ok_unmount(mp: str) -> tuple[bool, str]:
            unmounted.append(mp)
            state["mounts"] = ""
            return True, ""

        errs = safe_remove_tree(
            work,
            read_mounts=lambda: state["mounts"],
            unmount_fn=ok_unmount,
            rmtree_fn=lambda p: rm_called.append(p),
        )
        expect(not errs, f"clean unmount failed: {errs}")
        expect(unmounted == [f"{work}/a/b/c", f"{work}/a/b", f"{work}/a"], f"unmount order: {unmounted}")
        expect(rm_called == [work], f"rmtree not called on clean tree: {rm_called}")

        # Case 2: unmount fails / mount survives -> rmtree MUST NOT be called, dir preserved, error returned.
        rm_called.clear()
        errs2 = safe_remove_tree(
            work,
            read_mounts=lambda: mounts_text,
            unmount_fn=lambda mp: (False, "target is busy"),
            rmtree_fn=lambda p: rm_called.append(p),
        )
        expect(errs2, "surviving mount did not fail cleanup")
        expect(not rm_called, f"rmtree was called across a surviving mount: {rm_called}")
        expect(work.exists(), "directory with surviving mount was not preserved")

        # Case 3: unmount claims success, but recheck still sees a mount -> still refuse rmtree & fail!
        rm_called.clear()
        errs3 = safe_remove_tree(
            work,
            read_mounts=lambda: mounts_text,
            unmount_fn=lambda mp: (True, ""),
            rmtree_fn=lambda p: rm_called.append(p),
        )
        expect(errs3 and "surviving mount" in errs3[0], f"recheck did not catch surviving mount: {errs3}")
        expect(not rm_called, f"rmtree was called when recheck saw surviving mount: {rm_called}")

        # Case 4 (R8 P0): vertical tab (\x0b) and Unicode line separator (\u2028) in mount paths
        # and source fields MUST NOT split `/proc/mounts` records (str.splitlines() bug).
        vt_dir = work / "vt\x0bpath"
        u2028_dir = work / "uni\u2028path"
        nl_dir = work / "lf\npath"
        escaped_b = os.fsencode(escaped)
        raw_mounts_bytes = (
            b"src\x0bdev " + escaped_b + b"/vt\x0bpath tmpfs rw 0 0\n"
            + b"src\xe2\x80\xa8dev " + escaped_b + b"/uni\xe2\x80\xa8path overlay rw 0 0\n"
            + b"tmpfs " + escaped_b + b"/lf\\012path tmpfs rw 0 0\n"
        )
        got_special = mounts_under_tree(work, raw_mounts_bytes)
        expect(
            set(got_special) == {str(vt_dir), str(u2028_dir), str(nl_dir)},
            f"VT / U+2028 / octal-LF mounts lost or misparsed: {got_special!r}",
        )
        unmounted.clear()
        rm_called.clear()
        state_b = {"mounts": raw_mounts_bytes}

        def ok_unmount_b(mp: str) -> tuple[bool, str]:
            unmounted.append(mp)
            state_b["mounts"] = b""
            return True, ""

        errs_b = safe_remove_tree(
            work,
            read_mounts=lambda: state_b["mounts"],
            unmount_fn=ok_unmount_b,
            rmtree_fn=lambda p: rm_called.append(p),
        )
        expect(not errs_b, f"special-char mount cleanup failed: {errs_b}")
        expect(set(unmounted) == {str(vt_dir), str(u2028_dir), str(nl_dir)}, f"special unmounts: {unmounted!r}")
        expect(rm_called == [work], f"rmtree not called after special-char unmounts: {rm_called}")

    # Case 5 (R8 P1): failed teardown (server stop failure, surviving cgroup proc, OR cgroup
    # inspection error) MUST skip recursive deletion and preserve BOTH rt_run_dir and workdir.
    with tempfile.TemporaryDirectory(prefix="rk-teardown-test-") as td:
        base = Path(td)
        rt_dir = base / "rt"
        wk_dir = base / "work"
        cg_dir = base / "cg"
        rt_dir.mkdir()
        wk_dir.mkdir()
        cg_dir.mkdir()
        (cg_dir / "cgroup.procs").write_text("", encoding="utf-8")
        (cg_dir / "cgroup.kill").write_text("", encoding="utf-8")

        rm_called: list[Path] = []
        errs_srv = cleanup_node_local(
            server_clean_exit=False,
            cg_parent=cg_dir,
            rt_run_dir=rt_dir,
            workdir=wk_dir,
            read_mounts=lambda: b"",
            unmount_fn=lambda mp: (True, ""),
            rmtree_fn=lambda p: rm_called.append(p),
            timeout_s=0.0,
            sleep_fn=lambda _: None,
        )
        expect(errs_srv and any("SIGTERM" in e for e in errs_srv), f"server stop failure not reported: {errs_srv}")
        expect(not rm_called, f"rmtree ran after failed server stop: {rm_called}")
        expect(rt_dir.exists() and wk_dir.exists(), "trees not preserved after failed server stop")

        # Surviving cgroup process -> skip recursive deletion, preserve both trees.
        cg_dir.mkdir(exist_ok=True)
        (cg_dir / "cgroup.procs").write_text("12345\n", encoding="utf-8")
        rm_called.clear()
        errs_cg = cleanup_node_local(
            server_clean_exit=True,
            cg_parent=cg_dir,
            rt_run_dir=rt_dir,
            workdir=wk_dir,
            read_mounts=lambda: b"",
            unmount_fn=lambda mp: (True, ""),
            rmtree_fn=lambda p: rm_called.append(p),
            timeout_s=0.0,
            sleep_fn=lambda _: None,
        )
        expect(errs_cg and any("live processes" in e for e in errs_cg), f"surviving cgroup proc not reported: {errs_cg}")
        expect(not rm_called, f"rmtree ran with surviving cgroup process: {rm_called}")

        # Cgroup inspection error (replacing `cgroup.procs` with a directory raises EISDIR even as root!).
        (cg_dir / "cgroup.procs").unlink()
        (cg_dir / "cgroup.procs").mkdir()
        rm_called.clear()
        errs_insp = cleanup_node_local(
            server_clean_exit=True,
            cg_parent=cg_dir,
            rt_run_dir=rt_dir,
            workdir=wk_dir,
            read_mounts=lambda: b"",
            unmount_fn=lambda mp: (True, ""),
            rmtree_fn=lambda p: rm_called.append(p),
            timeout_s=0.0,
            sleep_fn=lambda _: None,
        )
        expect(errs_insp and any("failed to read" in e for e in errs_insp), f"cgroup inspection error not surfaced: {errs_insp}")
        expect(not rm_called, f"rmtree ran despite cgroup inspection error: {rm_called}")
        (cg_dir / "cgroup.procs").rmdir()
        (cg_dir / "cgroup.procs").write_text("", encoding="utf-8")

        # Case 6 (R8 P1): `--keep-workdir` MUST still unmount and verify zero remaining mounts under workdir
        # while preserving workdir files (never calling rmtree on workdir) and removing rt_run_dir.
        empty_proc = base / "fake-proc-empty"
        empty_proc.mkdir()
        wk_mounts = b"tmpfs " + os.fsencode(wk_dir / "sub") + b" tmpfs rw 0 0\n"
        state_kw = {"mounts": wk_mounts}
        unmounted_kw: list[str] = []
        rm_called.clear()

        def ok_unmount_kw(mp: str) -> tuple[bool, str]:
            unmounted_kw.append(mp)
            state_kw["mounts"] = b""
            return True, ""

        errs_kw = cleanup_node_local(
            server_clean_exit=True,
            cg_parent=cg_dir,
            rt_run_dir=rt_dir,
            workdir=wk_dir,
            keep_workdir=True,
            read_mounts=lambda: state_kw["mounts"],
            unmount_fn=ok_unmount_kw,
            rmtree_fn=lambda p: rm_called.append(p),
            proc_root=empty_proc,
            timeout_s=0.0,
            sleep_fn=lambda _: None,
        )
        expect(not errs_kw, f"--keep-workdir clean unmount failed: {errs_kw}")
        expect(unmounted_kw == [str(wk_dir / "sub")], f"--keep-workdir did not unmount workdir: {unmounted_kw}")
        expect(rm_called == [rt_dir], f"--keep-workdir rmtree targets wrong (must not delete workdir): {rm_called}")
        expect(wk_dir.exists(), "--keep-workdir did not preserve workdir")

        # `--keep-workdir` with a surviving mount under workdir MUST fail cleanup!
        errs_kw_fail = cleanup_node_local(
            server_clean_exit=True,
            cg_parent=cg_dir,
            rt_run_dir=rt_dir,
            workdir=wk_dir,
            keep_workdir=True,
            read_mounts=lambda: wk_mounts,
            unmount_fn=lambda mp: (True, ""),
            rmtree_fn=lambda p: rm_called.append(p),
            proc_root=empty_proc,
            timeout_s=0.0,
            sleep_fn=lambda _: None,
        )
        expect(
            errs_kw_fail and any("surviving mount" in e for e in errs_kw_fail),
            f"--keep-workdir did not fail on surviving workdir mount: {errs_kw_fail}",
        )

        # Case 7 (R9 P1-1): a server killed by SIGKILL (negative returncode) MUST leave
        # `ReleaseServer.clean_exit == False` and skip recursive deletion!
        srv_kill = ReleaseServer(Path("/bin/true"), wk_dir, [], "127.0.0.1")
        expect(srv_kill.clean_exit is False, "ReleaseServer.clean_exit must initialize to False")
        srv_kill.cmd = [sys.executable, "-c", "import time; time.sleep(60)"]
        with srv_kill:
            expect(srv_kill.proc is not None, "mock server did not start")
            srv_kill.proc.send_signal(signal.SIGKILL)
            rc_kill = srv_kill.proc.wait(timeout=10)
            expect(rc_kill == -signal.SIGKILL, f"expected SIGKILL returncode, got {rc_kill}")
        expect(
            srv_kill.clean_exit is False and srv_kill.returncode == -signal.SIGKILL,
            f"SIGKILLed server falsely marked clean_exit={srv_kill.clean_exit} rc={srv_kill.returncode}",
        )
        cg_dir.mkdir(exist_ok=True)
        (cg_dir / "cgroup.procs").write_text("", encoding="utf-8")
        rm_called.clear()
        errs_kill = cleanup_node_local(
            server_clean_exit=srv_kill.clean_exit,
            cg_parent=cg_dir,
            rt_run_dir=rt_dir,
            workdir=wk_dir,
            read_mounts=lambda: b"",
            unmount_fn=lambda mp: (True, ""),
            rmtree_fn=lambda p: rm_called.append(p),
            timeout_s=0.0,
            sleep_fn=lambda _: None,
        )
        expect(errs_kill, "SIGKILLed server cleanup did not report errors")
        expect(not rm_called, f"rmtree ran after SIGKILLed server: {rm_called}")

        # Also verify clean SIGTERM exit 0 sets `clean_exit == True`, while non-zero SIGTERM exit sets False.
        srv_ok = ReleaseServer(Path("/bin/true"), wk_dir, [], "127.0.0.1")
        srv_ok.cmd = [
            sys.executable,
            "-c",
            "import signal, sys, time; signal.signal(signal.SIGTERM, lambda *_: sys.exit(0)); time.sleep(60)",
        ]
        with srv_ok:
            time.sleep(0.15)
        expect(srv_ok.clean_exit is True and srv_ok.returncode == 0, f"clean SIGTERM->0 server failed: {srv_ok.clean_exit} {srv_ok.returncode}")

        srv_nz = ReleaseServer(Path("/bin/true"), wk_dir, [], "127.0.0.1")
        srv_nz.cmd = [
            sys.executable,
            "-c",
            "import signal, sys, time; signal.signal(signal.SIGTERM, lambda *_: sys.exit(1)); time.sleep(60)",
        ]
        with srv_nz:
            time.sleep(0.15)
        expect(srv_nz.clean_exit is False and srv_nz.returncode == 1, f"SIGTERM->1 server falsely clean: {srv_nz.clean_exit} {srv_nz.returncode}")

        # Case 8 (R9 P1-1): independent managed-runtime check blocks deletion even if
        # `server_clean_exit=True` when `.rustkube-managed.cgroup`, a live `rt.sock`, or a
        # `/proc` process referencing `rt_run_dir` remains!
        cg_dir.mkdir(exist_ok=True)
        (cg_dir / "cgroup.procs").write_text("", encoding="utf-8")
        rec_file = rt_dir / ".rustkube-managed.cgroup"
        rec_file.write_text("rk-managed-cgroup v2\n", encoding="utf-8")
        rm_called.clear()
        errs_rec = cleanup_node_local(
            server_clean_exit=True,
            cg_parent=cg_dir,
            rt_run_dir=rt_dir,
            workdir=wk_dir,
            read_mounts=lambda: b"",
            unmount_fn=lambda mp: (True, ""),
            rmtree_fn=lambda p: rm_called.append(p),
            timeout_s=0.0,
            sleep_fn=lambda _: None,
        )
        expect(errs_rec and any("recovery record" in e for e in errs_rec), f"stale recovery record not caught: {errs_rec}")
        expect(not rm_called, f"rmtree ran with recovery record present: {rm_called}")
        rec_file.unlink()

        fake_proc = base / "fake-proc"
        (fake_proc / "999999").mkdir(parents=True)
        (fake_proc / "999999" / "cmdline").write_bytes(
            b"rustkube-rt\x00--run-dir\x00" + os.fsencode(str(rt_dir)) + b"\x00"
        )
        cg_dir.mkdir(exist_ok=True)
        (cg_dir / "cgroup.procs").write_text("", encoding="utf-8")
        rm_called.clear()
        errs_proc = cleanup_node_local(
            server_clean_exit=True,
            cg_parent=cg_dir,
            rt_run_dir=rt_dir,
            workdir=wk_dir,
            read_mounts=lambda: b"",
            unmount_fn=lambda mp: (True, ""),
            rmtree_fn=lambda p: rm_called.append(p),
            proc_root=fake_proc,
            timeout_s=0.0,
            sleep_fn=lambda _: None,
        )
        expect(errs_proc and any("still active" in e for e in errs_proc), f"live rt process not caught: {errs_proc}")
        expect(not rm_called, f"rmtree ran with live rt process: {rm_called}")

        # Case 9 (R9 P1-2): `EACCES` on cgroup `stat` (including via real `os.stat` on Python 3.14,
        # where `Path.exists()` suppresses `OSError`) MUST record an error and refuse deletion!
        cg_dir.mkdir(exist_ok=True)
        (cg_dir / "cgroup.procs").write_text("", encoding="utf-8")
        real_os_stat = os.stat

        def eacces_on_cg(path, *a, **kw):
            if str(path) == str(cg_dir):
                raise PermissionError(errno.EACCES, "Permission denied", str(path))
            return real_os_stat(path, *a, **kw)

        rm_called.clear()
        os.stat = eacces_on_cg  # type: ignore[assignment]
        try:
            errs_eacces = cleanup_node_local(
                server_clean_exit=True,
                cg_parent=cg_dir,
                rt_run_dir=rt_dir,
                workdir=wk_dir,
                read_mounts=lambda: b"",
                unmount_fn=lambda mp: (True, ""),
                rmtree_fn=lambda p: rm_called.append(p),
                timeout_s=0.0,
                sleep_fn=lambda _: None,
            )
        finally:
            os.stat = real_os_stat  # type: ignore[assignment]
        expect(
            errs_eacces and any("failed to inspect cgroup" in e and "Permission denied" in e for e in errs_eacces),
            f"EACCES on cgroup stat did not fail cleanup: {errs_eacces}",
        )
        expect(not rm_called, f"rmtree ran despite EACCES on cgroup stat: {rm_called}")
        expect(rt_dir.exists() and wk_dir.exists(), "trees not preserved after EACCES on cgroup stat")

        # Case 10 (R10 P1-2): `EACCES` on `os.stat(cgroup.kill)` with an empty `cgroup.procs`
        # MUST clear `teardown_confirmed`, report an error, and keep BOTH `rt_run_dir` and
        # `workdir` out of the deletion callback!
        cg_dir.mkdir(exist_ok=True)
        (cg_dir / "cgroup.procs").write_text("", encoding="utf-8")
        cg_kill_path = cg_dir / "cgroup.kill"

        def eacces_on_cg_kill(path, *a, **kw):
            if str(path) == str(cg_kill_path):
                raise PermissionError(errno.EACCES, "Permission denied", str(path))
            return real_os_stat(path, *a, **kw)

        rm_called.clear()
        os.stat = eacces_on_cg_kill  # type: ignore[assignment]
        try:
            errs_kill_stat = cleanup_node_local(
                server_clean_exit=True,
                cg_parent=cg_dir,
                rt_run_dir=rt_dir,
                workdir=wk_dir,
                read_mounts=lambda: b"",
                unmount_fn=lambda mp: (True, ""),
                rmtree_fn=lambda p: rm_called.append(p),
                proc_root=empty_proc,
                timeout_s=0.0,
                sleep_fn=lambda _: None,
            )
        finally:
            os.stat = real_os_stat  # type: ignore[assignment]
        expect(
            errs_kill_stat
            and any("cgroup.kill" in e and "Permission denied" in e for e in errs_kill_stat)
            and any("teardown not confirmed" in e for e in errs_kill_stat),
            f"EACCES on stat(cgroup.kill) did not block deletion: {errs_kill_stat}",
        )
        expect(not rm_called, f"rmtree ran despite EACCES on stat(cgroup.kill): {rm_called}")
        expect(rt_dir.exists() and wk_dir.exists(), "trees not preserved after EACCES on stat(cgroup.kill)")

        # Case 11 (R10 P1-1): `EACCES` / `EPERM` when reading `/proc/<pid>/cmdline` with
        # recovery record & socket absent MUST record an inspection error and block recursive
        # deletion, preserving both trees; only vanished PIDs (`ENOENT`, `ESRCH`, `ENOTDIR`)
        # may be skipped.
        unreadable_proc = base / "fake-proc-unreadable"
        unreadable_pid_dir = unreadable_proc / "888888"
        unreadable_pid_dir.mkdir(parents=True)
        target_cmdline = unreadable_pid_dir / "cmdline"
        target_cmdline.write_bytes(b"rustkube-rt\x00")
        expect(not (rt_dir / ".rustkube-managed.cgroup").exists(), "recovery record must be absent")
        expect(not (rt_dir / "rt.sock").exists(), "rt.sock must be absent")
        for err_no, err_msg in ((errno.EACCES, "Permission denied"), (errno.EPERM, "Operation not permitted")):
            cg_dir.mkdir(exist_ok=True)
            (cg_dir / "cgroup.procs").write_text("", encoding="utf-8")
            real_read_bytes = Path.read_bytes

            def _deny_cmdline(self: Path, _orig=real_read_bytes, _no=err_no, _msg=err_msg) -> bytes:
                if self == target_cmdline:
                    raise PermissionError(_no, _msg, str(self))
                return _orig(self)

            rm_called.clear()
            Path.read_bytes = _deny_cmdline  # type: ignore[method-assign]
            try:
                errs_perm = cleanup_node_local(
                    server_clean_exit=True,
                    cg_parent=cg_dir,
                    rt_run_dir=rt_dir,
                    workdir=wk_dir,
                    read_mounts=lambda: b"",
                    unmount_fn=lambda mp: (True, ""),
                    rmtree_fn=lambda p: rm_called.append(p),
                    proc_root=unreadable_proc,
                    timeout_s=0.0,
                    sleep_fn=lambda _: None,
                )
            finally:
                Path.read_bytes = real_read_bytes  # type: ignore[method-assign]
            expect(
                errs_perm
                and any("failed to read" in e and str(target_cmdline) in e for e in errs_perm)
                and any("teardown not confirmed" in e for e in errs_perm),
                f"errno={err_no} on /proc cmdline did not block recursive deletion: {errs_perm}",
            )
            expect(not rm_called, f"rmtree ran despite errno={err_no} on /proc cmdline: {rm_called}")
            expect(rt_dir.exists() and wk_dir.exists(), f"trees not preserved after errno={err_no} on /proc cmdline")

        for vanished_no in (errno.ENOENT, errno.ESRCH, errno.ENOTDIR):
            cg_dir.mkdir(exist_ok=True)
            (cg_dir / "cgroup.procs").write_text("", encoding="utf-8")
            real_read_bytes = Path.read_bytes

            def _vanished_cmdline(self: Path, _orig=real_read_bytes, _no=vanished_no) -> bytes:
                if self == target_cmdline:
                    raise OSError(_no, os.strerror(_no), str(self))
                return _orig(self)

            rm_called.clear()
            Path.read_bytes = _vanished_cmdline  # type: ignore[method-assign]
            try:
                errs_vanished = cleanup_node_local(
                    server_clean_exit=True,
                    cg_parent=cg_dir,
                    rt_run_dir=rt_dir,
                    workdir=wk_dir,
                    read_mounts=lambda: b"",
                    unmount_fn=lambda mp: (True, ""),
                    rmtree_fn=lambda p: rm_called.append(p),
                    proc_root=unreadable_proc,
                    timeout_s=0.0,
                    sleep_fn=lambda _: None,
                )
            finally:
                Path.read_bytes = real_read_bytes  # type: ignore[method-assign]
            expect(not errs_vanished, f"vanished PID errno={vanished_no} was not skipped: {errs_vanished}")
            expect(rm_called == [rt_dir, wk_dir], f"clean cleanup skipped deletion on vanished PID: {rm_called}")

        # Case 12 (R11 P1): when `cg_parent` is present with empty `cgroup.procs`, `ENOENT` on
        # EITHER `os.stat(cgroup.kill)` (Case A) OR `cgroup.kill.write_text("1")` (Case B) MUST
        # fail closed (record error, clear `teardown_confirmed`, skip `rmtree_fn` for BOTH
        # `rt_run_dir` and `workdir`, and preserve both trees on disk).
        # Case A: `cgroup.kill` absent -> `ENOENT` on `os.stat(cgroup.kill)`.
        cg_no_kill = base / "cg-no-kill"
        cg_no_kill.mkdir()
        (cg_no_kill / "cgroup.procs").write_text("", encoding="utf-8")
        expect(not (cg_no_kill / "cgroup.kill").exists(), "cgroup.kill must be absent for Case A")
        rm_called.clear()
        errs_kill_stat_enoent = cleanup_node_local(
            server_clean_exit=True,
            cg_parent=cg_no_kill,
            rt_run_dir=rt_dir,
            workdir=wk_dir,
            read_mounts=lambda: b"",
            unmount_fn=lambda mp: (True, ""),
            rmtree_fn=lambda p: rm_called.append(p),
            proc_root=empty_proc,
            timeout_s=0.0,
            sleep_fn=lambda _: None,
        )
        expect(
            errs_kill_stat_enoent
            and any("failed to stat" in e and "cgroup.kill" in e for e in errs_kill_stat_enoent)
            and any("teardown not confirmed" in e for e in errs_kill_stat_enoent),
            f"ENOENT on stat(cgroup.kill) did not block deletion: {errs_kill_stat_enoent}",
        )
        expect(not rm_called, f"rmtree ran despite ENOENT on stat(cgroup.kill): {rm_called}")
        expect(rt_dir.exists() and wk_dir.exists(), "trees not preserved after ENOENT on stat(cgroup.kill)")

        # Case B: `os.stat(cgroup.kill)` succeeds, then `write_text("1")` raises `FileNotFoundError(ENOENT)`.
        cg_write_enoent = base / "cg-write-enoent"
        cg_write_enoent.mkdir()
        (cg_write_enoent / "cgroup.procs").write_text("", encoding="utf-8")
        cg_write_kill = cg_write_enoent / "cgroup.kill"
        cg_write_kill.write_text("", encoding="utf-8")
        real_write_text = Path.write_text
        write_enoent_hit = False

        def _enoent_on_cg_kill_write(self: Path, *a, _orig=real_write_text, **kw):
            nonlocal write_enoent_hit
            if self == cg_write_kill:
                write_enoent_hit = True
                raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), str(self))
            return _orig(self, *a, **kw)

        rm_called.clear()
        Path.write_text = _enoent_on_cg_kill_write  # type: ignore[method-assign]
        try:
            errs_kill_write_enoent = cleanup_node_local(
                server_clean_exit=True,
                cg_parent=cg_write_enoent,
                rt_run_dir=rt_dir,
                workdir=wk_dir,
                read_mounts=lambda: b"",
                unmount_fn=lambda mp: (True, ""),
                rmtree_fn=lambda p: rm_called.append(p),
                proc_root=empty_proc,
                timeout_s=0.0,
                sleep_fn=lambda _: None,
            )
        finally:
            Path.write_text = real_write_text  # type: ignore[method-assign]
        expect(write_enoent_hit, "Case B did not reach cgroup.kill.write_text('1') after stat")
        expect(
            errs_kill_write_enoent
            and any("failed to write" in e and "cgroup.kill" in e for e in errs_kill_write_enoent)
            and any("teardown not confirmed" in e for e in errs_kill_write_enoent),
            f"ENOENT on write_text(cgroup.kill) did not block deletion: {errs_kill_write_enoent}",
        )
        expect(not rm_called, f"rmtree ran despite ENOENT on write_text(cgroup.kill): {rm_called}")
        expect(rt_dir.exists() and wk_dir.exists(), "trees not preserved after ENOENT on write_text(cgroup.kill)")

        # Clean shutdown where `cg_parent` itself was already removed skips `cg_kill` cleanly.
        cg_absent = base / "cg-already-removed"
        expect(not cg_absent.exists(), "cg_absent must not exist")
        rm_called.clear()
        errs_cg_absent = cleanup_node_local(
            server_clean_exit=True,
            cg_parent=cg_absent,
            rt_run_dir=rt_dir,
            workdir=wk_dir,
            read_mounts=lambda: b"",
            unmount_fn=lambda mp: (True, ""),
            rmtree_fn=lambda p: rm_called.append(p),
            proc_root=empty_proc,
            timeout_s=0.0,
            sleep_fn=lambda _: None,
        )
        expect(not errs_cg_absent, f"clean shutdown with absent cg_parent failed: {errs_cg_absent}")
        expect(rm_called == [rt_dir, wk_dir], f"clean shutdown with absent cg_parent skipped rmtree: {rm_called}")


def _self_test_websocket_validation() -> None:
    """R8 P2: WebSocket handshake must validate RFC 6455 `Sec-WebSocket-Accept`, require
    binary opcode (`0x2`), allow continuation (`0x0`) ONLY inside an active binary message,
    and reject text frames (`0x1`)."""
    ws_key = "dGhlIHNhbXBsZSBub25jZQ=="
    good_accept = ws_accept_key(ws_key)
    expect(good_accept == "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=", f"unexpected RFC 6455 accept key: {good_accept!r}")

    good_head = (
        "HTTP/1.1 101 Switching Protocols\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        f"Sec-WebSocket-Accept: {good_accept}\r\n"
        "Sec-WebSocket-Protocol: binary.k8s.io\r\n\r\n"
    )
    validate_ws_handshake(good_head, ws_key)

    for label, bad_head in {
        "wrong Sec-WebSocket-Accept": good_head.replace(good_accept, "AAAAAAAAAAAAAAAAAAAAAAAAAAA="),
        "missing Sec-WebSocket-Accept": good_head.replace(f"Sec-WebSocket-Accept: {good_accept}\r\n", ""),
        "wrong protocol": good_head.replace("binary.k8s.io", "base64.binary.k8s.io"),
    }.items():
        try:
            validate_ws_handshake(bad_head, ws_key)
        except AssertionError:
            continue
        raise AssertionError(f"validate_ws_handshake accepted {label}")

    def _frame(fin: bool, opcode: int, data: bytes) -> bytes:
        b0 = (0x80 if fin else 0x00) | (opcode & 0x0F)
        expect(len(data) < 126, "test helper supports <126 bytes")
        return bytes([b0, len(data)]) + data

    # Valid single binary frame + fragmented binary (`0x2 fin=0` -> `0x0 fin=0` -> `0x0 fin=1`) + close.
    ws_buf = bytearray(
        _frame(True, 0x2, b"hello ")
        + _frame(False, 0x2, b"wo")
        + _frame(False, 0x0, b"rl")
        + _frame(True, 0x0, b"d\n")
        + _frame(True, 0x8, struct.pack("!H", 1000))
    )
    out = bytearray()
    in_bin, closed, close_code = decode_ws_binary_frames(ws_buf, out, False, require_close_code=True)
    expect(
        not in_bin and closed and close_code == 1000 and out == b"hello world\n",
        f"binary decode mismatch: {in_bin} {closed} {close_code!r} {out!r}",
    )

    # Forbidden frame sequences MUST be rejected!
    for label, raw in {
        "text frame (0x1)": _frame(True, 0x1, b"text-not-allowed\n"),
        "stray continuation (0x0) outside binary": _frame(True, 0x0, b"orphan"),
        "continuation (0x0) after completed binary": _frame(True, 0x2, b"ok") + _frame(True, 0x0, b"bad"),
        "nested binary (0x2) during fragmented binary": _frame(False, 0x2, b"a") + _frame(True, 0x2, b"b"),
        "text frame (0x1) mid-fragmented binary": _frame(False, 0x2, b"a") + _frame(True, 0x1, b"b"),
        "non-normal close status (1011)": _frame(True, 0x2, b"ok") + _frame(True, 0x8, struct.pack("!H", 1011)),
    }.items():
        try:
            decode_ws_binary_frames(bytearray(raw), bytearray(), False)
        except AssertionError:
            continue
        raise AssertionError(f"decode_ws_binary_frames accepted forbidden {label}")

    # R9 P2-1: `consume_ws_binary_until` MUST NOT return early on an unfinished fragmented
    # binary message (`FIN=0`), even if `expected_line` is already inside the first fragment!
    unfinished_chunks = iter([_frame(False, 0x2, b"expected-line\n")])
    try:
        consume_ws_binary_until(lambda: next(unfinished_chunks, b""), "expected-line")
    except AssertionError:
        pass
    else:
        raise AssertionError("consume_ws_binary_until accepted unfinished fragmented binary frame (FIN=0)")

    # Completing the fragment with `FIN=1` succeeds ONLY after the final continuation frame is read.
    read_calls = {"n": 0}
    frag_seq = [_frame(False, 0x2, b"expected-line\n"), _frame(True, 0x0, b"tail\n")]

    def _recv_frag() -> bytes:
        idx = read_calls["n"]
        read_calls["n"] += 1
        return frag_seq[idx] if idx < len(frag_seq) else b""

    got_text = consume_ws_binary_until(_recv_frag, "expected-line")
    expect(read_calls["n"] == 2 and got_text == "expected-line\ntail\n", f"did not wait for FIN=1: calls={read_calls['n']} text={got_text!r}")

    # R10 P2-1: finite WebSocket requests (`require_normal_close=True`) MUST NOT return
    # immediately upon seeing `expected_line` (`FIN=1`); they MUST keep reading until the
    # server's normal `1000` Close frame arrives, rejecting a subsequent `1011` close frame,
    # an empty close frame, or premature EOF without a normal `1000` close!
    for label, seq in {
        "expected_line (FIN=1) followed by 1011 close frame on next read": [
            _frame(True, 0x2, b"expected-line\n"),
            _frame(True, 0x8, struct.pack("!H", 1011)),
        ],
        "expected_line (FIN=1) followed by premature EOF without close frame": [
            _frame(True, 0x2, b"expected-line\n"),
        ],
        "expected_line (FIN=1) followed by empty close frame (missing 1000 status)": [
            _frame(True, 0x2, b"expected-line\n"),
            _frame(True, 0x8, b""),
        ],
    }.items():
        chunks = iter(seq)
        try:
            consume_ws_binary_until(
                lambda _c=chunks: next(_c, b""),
                "expected-line",
                require_normal_close=True,
            )
        except AssertionError:
            continue
        raise AssertionError(f"finite consume_ws_binary_until(require_normal_close=True) accepted: {label}")

    # Finite request with `expected_line` (`FIN=1`) followed by normal `1000` Close succeeds
    # ONLY after reading the second chunk containing the Close frame.
    finite_reads = {"n": 0}
    finite_ok_seq = [
        _frame(True, 0x2, b"expected-line\n"),
        _frame(True, 0x8, struct.pack("!H", 1000)),
    ]

    def _recv_finite_ok() -> bytes:
        idx = finite_reads["n"]
        finite_reads["n"] += 1
        return finite_ok_seq[idx] if idx < len(finite_ok_seq) else b""

    got_finite = consume_ws_binary_until(_recv_finite_ok, "expected-line", require_normal_close=True)
    expect(
        finite_reads["n"] == 2 and got_finite == "expected-line\n",
        f"finite WS did not drain through 1000 close frame: calls={finite_reads['n']} text={got_finite!r}",
    )


def _self_test_node_logs_validation() -> None:
    """R7 finding 10: every false-pass mutation (single-line restarted follow, truncated stern,
    wrong run ID, wrong `--previous` run, premature EOF before container exit) MUST be rejected."""
    r0 = [seq_line("r0", i) for i in range(4)]
    r1 = [seq_line("r1", i) for i in range(4)]
    pod, ctr = "chatty-abc", CONTAINER
    base_kw = dict(
        follow0_lines=r0,
        follow1_lines=r1,
        stern_streams={(pod, ctr): r0 + r1},
        prev_lines=r1[2:],
        pod_name=pod,
        container=ctr,
        expected_runs=("r0", "r1"),
        expected_prev_run="r1",
        total_lines=4,
        exited_before_eof=(True, True),
    )
    verify_node_logs(**base_kw)

    mutations = {
        "follow1 only last line (seq 3)": {**base_kw, "follow1_lines": [r1[3]]},
        "stern attempt 1 only last line (seq 3)": {**base_kw, "stern_streams": {(pod, ctr): r0 + [r1[3]]}},
        "both restarted readers only seq 3 + wrong previous": {
            **base_kw,
            "follow1_lines": [r1[3]],
            "stern_streams": {(pod, ctr): r0 + [r1[3]]},
            "prev_lines": [seq_line("other", 3)],
        },
        "wrong follow1 run ID": {**base_kw, "follow1_lines": [seq_line("other", i) for i in range(4)]},
        "wrong stern run ID": {**base_kw, "stern_streams": {(pod, ctr): r0 + [seq_line("other", i) for i in range(4)]}},
        "wrong --previous run ID": {**base_kw, "prev_lines": [seq_line("other", 3)]},
        "--previous missing final line": {**base_kw, "prev_lines": r1[:3]},
        "premature EOF attempt 0 before exit": {**base_kw, "exited_before_eof": (False, True)},
        "premature EOF attempt 1 before exit": {**base_kw, "exited_before_eof": (True, False)},
    }
    for desc, kw in mutations.items():
        try:
            verify_node_logs(**kw)
        except AssertionError:
            continue
        raise AssertionError(f"verify_node_logs false-passed mutation: {desc}")

    # Also exercise NodeStage.test_logs() directly against in-memory responses (matching Astra's harness test).
    with tempfile.TemporaryDirectory(prefix="rk-nodestage-selftest-") as td:
        tdp = Path(td)

        class _FakeProc:
            def __init__(self, alive: bool) -> None:
                self._alive = alive

            def poll(self):
                return None if self._alive else 0

        class _FakeBg:
            def __init__(
                self,
                out: str,
                *,
                alive_before_exit: bool = True,
                on_wait_exit=None,
                exit_rc: int = 0,
                stderr_text: str = "",
                events: list[str] | None = None,
                tag: str = "",
            ) -> None:
                self._out = out
                self.proc = _FakeProc(alive_before_exit)
                self._on_wait_exit = on_wait_exit
                self._exit_rc = exit_rc
                self._stderr_text = stderr_text
                self._events = events
                self._tag = tag

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return None

            def wait_for(self, pred, *, desc: str = "", timeout: float = 5.0):
                expect(pred(self._out), f"fake bg wait_for failed: {desc}")

            def wait_exit(self, timeout: float = 5.0) -> int:
                if self._on_wait_exit is not None:
                    self._on_wait_exit()
                self.proc._alive = False
                if self._events is not None:
                    self._events.append(f"{self._tag}:wait_exit")
                return self._exit_rc

            def stdout(self) -> str:
                return self._out

            def stderr(self) -> str:
                if self._events is not None:
                    self._events.append(f"{self._tag}:stderr")
                return self._stderr_text

        class _FakeServer:
            def __init__(self, d: Path) -> None:
                self.data_dir = d
                self.log_root = d / "logs"
                self.kubelet_log_dir = self.log_root
                self.kubeconfig = d / "admin.kubeconfig"
                self.proc = None

            def tail(self) -> str:
                return ""

        def _run_mock_node_stage(
            *,
            f0: list[str],
            f1: list[str],
            stern_lines: list[str],
            prev0: list[str],
            prev1: list[str],
            alive0: bool = True,
            alive1: bool = True,
            container0_stays_alive_at_eof: bool = False,
            container1_stays_alive_at_eof: bool = False,
            cgroup0_stays_alive_at_eof: bool = False,
            cgroup1_stays_alive_at_eof: bool = False,
            cgroup0_removed_at_eof: bool = False,
            cgroup1_removed_at_eof: bool = False,
            cgroup0_error_at_eof: bool = False,
            write_exiting0: bool = True,
            write_exiting1: bool = True,
            kubectl_exits_before_container0: bool = False,
            kubectl_exits_before_container1: bool = False,
            exiting0_boottime: float = 100.00,
            eof0_boottime: float = 100.05,
            exiting1_boottime: float = 200.00,
            eof1_boottime: float = 200.05,
            finished0_at: str = "2026-01-01T00:00:01Z",
            finished1_at: str = "2026-01-01T00:00:02Z",
            eof0_wall: float = _parse_rfc3339_utc("2026-01-01T00:00:01Z") + 0.05,
            eof1_wall: float = _parse_rfc3339_utc("2026-01-01T00:00:02Z") + 0.05,
            status_lag_polls0: int = 0,
            use_managed_record: bool = True,
            events: list[str] | None = None,
        ) -> None:
            global REAL_LINES
            old_real = REAL_LINES
            REAL_LINES = 4
            try:
                srv = _FakeServer(tdp)
                uid = "11111111-1111-1111-1111-111111111111"
                pod = {"metadata": {"name": "chatty-0", "namespace": NS, "uid": uid}}
                ctrl = srv.data_dir / "kubelet" / "pods" / uid / "volumes" / "ctrl"
                ctrl.mkdir(parents=True, exist_ok=True)
                for p in ctrl.iterdir():
                    if p.is_dir():
                        shutil.rmtree(p)
                    else:
                        p.unlink()
                (ctrl / "attempt-0").mkdir()
                (ctrl / "attempt-1").mkdir()
                (ctrl / "wrote-0").write_text("ok", encoding="utf-8")
                (ctrl / "wrote-1").write_text("ok", encoding="utf-8")

                cg_dir = tdp / "cg-parent"
                rt_run = tdp / "rt-run"
                for d in (cg_dir, rt_run):
                    if d.exists():
                        shutil.rmtree(d)
                    d.mkdir(parents=True)
                if use_managed_record:
                    rt_cg = cg_dir / "rk-managed-4242-00000000000000000000000000000001"
                    rt_cg.mkdir(parents=True)
                    (rt_run / ".rustkube-managed.cgroup").write_text(
                        f"rk-managed-cgroup v2\ncgroup_path={rt_cg}\n", encoding="utf-8"
                    )
                else:
                    rt_cg = cg_dir
                leaf0 = rt_cg / f"pod-{uid}" / "ctr-cid-0"
                leaf1 = rt_cg / f"pod-{uid}" / "ctr-cid-1"
                leaf0.mkdir(parents=True)
                leaf1.mkdir(parents=True)
                (leaf0 / "cgroup.procs").write_text("42001\n", encoding="utf-8")
                (leaf1 / "cgroup.procs").write_text("42002\n", encoding="utf-8")

                st = NodeStage(
                    srv,
                    Path("/bin/true"),
                    "v1.37",
                    None,
                    tdp,
                    image="busybox:test",
                    cg_parent=cg_dir,
                    rt_run_dir=rt_run if use_managed_record else None,
                )
                st.ensure_ns = lambda ns: None
                st.ok = lambda *a, **k: ""
                st.wait_pods = lambda *a, **k: [pod]
                st.rotated = lambda p, att: [f"{att}.log.20260101-000001.000000001"]
                st.assert_websocket_logs = lambda name, exp: None
                phase = {"attempt": 0}
                prev_calls = {"n": 0}
                status_polls0 = {"n": 0}

                def fake_wait_for(desc: str, fn, timeout: float = 60.0):
                    for _ in range(8):
                        got = fn()
                        if got:
                            return got
                    raise AssertionError(f"mock wait_for timed out waiting for {desc}")

                st.wait_for = fake_wait_for

                def _boot_clk() -> float:
                    if events is not None:
                        events.append("boottime")
                    return eof1_boottime if (ctrl / "exit-1").exists() else eof0_boottime

                def _wall_clk() -> float:
                    if events is not None:
                        events.append("wall")
                    return eof1_wall if (ctrl / "exit-1").exists() else eof0_wall

                def _check_cg(leaf: Path) -> tuple[bool, str]:
                    if events is not None:
                        events.append(f"cgroup:{leaf.name}")
                    return check_container_cgroup_exited(leaf)

                st.boottime_clock = _boot_clk
                st.wall_clock = _wall_clk
                st.check_cgroup_exited = _check_cg

                def fake_wait_running(name: str, restarts: int = 0) -> dict:
                    phase["attempt"] = restarts
                    return {
                        "name": CONTAINER,
                        "restartCount": restarts,
                        "containerID": f"rustkube://cid-{restarts}",
                        "state": {"running": {}},
                    }

                def fake_app_status(name: str) -> dict:
                    if events is not None:
                        events.append("app_status")
                    a = phase["attempt"]
                    if (ctrl / "exit-1").exists():
                        if kubectl_exits_before_container1 and write_exiting1 and not (ctrl / "exiting-1").exists():
                            # Astra R8 mutation: container exits AFTER kubectl EOF, BEFORE Pod status read!
                            (ctrl / "exiting-1").write_text(f"{exiting1_boottime:.2f}\n", encoding="utf-8")
                            (leaf1 / "cgroup.procs").write_text("", encoding="utf-8")
                        if container1_stays_alive_at_eof:
                            return {
                                "name": CONTAINER,
                                "restartCount": 1,
                                "containerID": "rustkube://cid-1",
                                "state": {"running": {}},
                                "lastState": {
                                    "terminated": {
                                        "containerID": "rustkube://cid-0",
                                        "exitCode": 3,
                                        "finishedAt": finished0_at,
                                    }
                                },
                            }
                        return {
                            "name": CONTAINER,
                            "restartCount": 2,
                            "containerID": "rustkube://cid-2",
                            "state": {"running": {}},
                            "lastState": {
                                "terminated": {
                                    "containerID": "rustkube://cid-1",
                                    "exitCode": 3,
                                    "finishedAt": finished1_at,
                                }
                            },
                        }
                    if a == 1:
                        return {
                            "name": CONTAINER,
                            "restartCount": 1,
                            "containerID": "rustkube://cid-1",
                            "state": {"running": {}},
                            "lastState": {
                                "terminated": {
                                    "containerID": "rustkube://cid-0",
                                    "exitCode": 3,
                                    "finishedAt": finished0_at,
                                }
                            },
                        }
                    if (ctrl / "exit-0").exists():
                        if kubectl_exits_before_container0 and write_exiting0 and not (ctrl / "exiting-0").exists():
                            # Astra R8 mutation: container exits AFTER kubectl EOF, BEFORE Pod status read!
                            (ctrl / "exiting-0").write_text(f"{exiting0_boottime:.2f}\n", encoding="utf-8")
                            (leaf0 / "cgroup.procs").write_text("", encoding="utf-8")
                        status_polls0["n"] += 1
                        if container0_stays_alive_at_eof or status_polls0["n"] <= status_lag_polls0:
                            return {
                                "name": CONTAINER,
                                "restartCount": 0,
                                "containerID": "rustkube://cid-0",
                                "state": {"running": {}},
                            }
                        return {
                            "name": CONTAINER,
                            "restartCount": 0,
                            "containerID": "rustkube://cid-0",
                            "state": {
                                "terminated": {
                                    "containerID": "rustkube://cid-0",
                                    "exitCode": 3,
                                    "finishedAt": finished0_at,
                                }
                            },
                        }
                    return {
                        "name": CONTAINER,
                        "restartCount": 0,
                        "containerID": "rustkube://cid-0",
                        "state": {"running": {}},
                    }

                def fake_bg(label: str, *a, **k):
                    if label == "stern":
                        return _FakeBg("\n".join(f"chatty-0 {CONTAINER} {ln}" for ln in stern_lines) + "\n")
                    if label == "logs-f":
                        def _on_exit0():
                            if (ctrl / "exit-0").exists() and not kubectl_exits_before_container0:
                                if write_exiting0:
                                    (ctrl / "exiting-0").write_text(f"{exiting0_boottime:.2f}\n", encoding="utf-8")
                                if cgroup0_error_at_eof:
                                    (leaf0 / "cgroup.procs").unlink()
                                    (leaf0 / "cgroup.procs").mkdir()
                                elif not cgroup0_stays_alive_at_eof:
                                    if cgroup0_removed_at_eof:
                                        shutil.rmtree(leaf0)
                                    else:
                                        (leaf0 / "cgroup.procs").write_text("", encoding="utf-8")
                        return _FakeBg(
                            "\n".join(f0) + "\n",
                            alive_before_exit=alive0,
                            on_wait_exit=_on_exit0,
                            events=events,
                            tag="f0",
                        )
                    def _on_exit1():
                        if (ctrl / "exit-1").exists() and not kubectl_exits_before_container1:
                            if write_exiting1:
                                (ctrl / "exiting-1").write_text(f"{exiting1_boottime:.2f}\n", encoding="utf-8")
                            if not cgroup1_stays_alive_at_eof:
                                if cgroup1_removed_at_eof:
                                    shutil.rmtree(leaf1)
                                else:
                                    (leaf1 / "cgroup.procs").write_text("", encoding="utf-8")
                    return _FakeBg(
                        "\n".join(f1) + "\n",
                        alive_before_exit=alive1,
                        on_wait_exit=_on_exit1,
                        events=events,
                        tag="f1",
                    )

                def fake_logs(*a, **k):
                    prev_calls["n"] += 1
                    return prev0 if prev_calls["n"] == 1 else prev1

                st.wait_running = fake_wait_running
                st.app_status = fake_app_status
                st.bg = fake_bg
                st.logs = fake_logs
                st.test_logs()
            finally:
                REAL_LINES = old_real

        # Good runs pass NodeStage.test_logs():
        # - empty `cgroup.procs` at EOF (and managed `.rustkube-managed.cgroup` resolution)
        # - `ENOENT` (removed cgroup leaf) at EOF
        # - direct flat `cg_parent` without managed record
        # - Pod status lagging by 2 polls
        # Also explicitly verify call order: `follow.stderr()` is NEVER called on success, and
        # `boottime`, `wall`, and `cgroup` sampling ALL occur strictly AFTER `wait_exit` and
        # strictly BEFORE any post-EOF `app_status` RPC!
        trace_ok: list[str] = []
        _run_mock_node_stage(f0=r0, f1=r1, stern_lines=r0 + r1, prev0=r0[2:], prev1=r1[2:], events=trace_ok)
        expect(
            not any(ev.endswith(":stderr") for ev in trace_ok),
            f"follow.stderr() was called on successful exit: {trace_ok!r}",
        )
        f0_idx = trace_ok.index("f0:wait_exit")
        expect(
            trace_ok[f0_idx + 1 : f0_idx + 4] == ["boottime", "wall", "cgroup:ctr-cid-0"],
            f"EOF capture order wrong for attempt 0: {trace_ok[f0_idx : f0_idx + 6]!r}",
        )
        f1_idx = trace_ok.index("f1:wait_exit")
        expect(
            trace_ok[f1_idx + 1 : f1_idx + 4] == ["boottime", "wall", "cgroup:ctr-cid-1"],
            f"EOF capture order wrong for attempt 1: {trace_ok[f1_idx : f1_idx + 6]!r}",
        )
        _run_mock_node_stage(
            f0=r0,
            f1=r1,
            stern_lines=r0 + r1,
            prev0=r0[2:],
            prev1=r1[2:],
            cgroup0_removed_at_eof=True,
            cgroup1_removed_at_eof=True,
        )
        _run_mock_node_stage(
            f0=r0,
            f1=r1,
            stern_lines=r0 + r1,
            prev0=r0[2:],
            prev1=r1[2:],
            use_managed_record=False,
        )
        _run_mock_node_stage(f0=r0, f1=r1, stern_lines=r0 + r1, prev0=r0[2:], prev1=r1[2:], status_lag_polls0=2)

        # R10 P1-5 call-order check on non-zero `rc`: even when `follow.wait_exit()` fails,
        # `eof_boottime`, `eof_wall`, cgroup, and marker sampling MUST all run BEFORE `follow.stderr()`!
        err_trace: list[str] = []
        srv_ord = _FakeServer(tdp)
        cg_ord = tdp / "cg-order"
        cg_ord.mkdir(exist_ok=True)
        leaf_ord = cg_ord / "pod-u1" / "ctr-c1"
        leaf_ord.mkdir(parents=True, exist_ok=True)
        (leaf_ord / "cgroup.procs").write_text("", encoding="utf-8")
        ctrl_ord = tdp / "ctrl-order"
        ctrl_ord.mkdir(exist_ok=True)
        (ctrl_ord / "exiting-0").write_text("100.00\n", encoding="utf-8")
        st_ord = NodeStage(srv_ord, Path("/bin/true"), "v1.37", None, tdp, image="busybox:test", cg_parent=cg_ord)
        st_ord.boottime_clock = lambda: (err_trace.append("boottime"), 100.05)[1]
        st_ord.wall_clock = lambda: (err_trace.append("wall"), 1700000000.0)[1]
        st_ord.check_cgroup_exited = lambda lf: (err_trace.append("cgroup"), check_container_cgroup_exited(lf))[1]
        real_read_text = Path.read_text

        def _trace_read_text(self: Path, *a, **kw) -> str:
            if self == ctrl_ord / "exiting-0":
                err_trace.append("marker")
            return real_read_text(self, *a, **kw)

        bg_fail = _FakeBg("", exit_rc=1, stderr_text="boom", events=err_trace, tag="fail")
        Path.read_text = _trace_read_text  # type: ignore[method-assign]
        try:
            try:
                st_ord.wait_exit_and_verify_order(bg_fail, "chatty-0", "rustkube://c1", 0, ctrl_ord, leaf_ord)
            except AssertionError as exc:
                expect("boom" in str(exc), f"missing stderr in failure: {exc}")
            else:
                raise AssertionError("wait_exit_and_verify_order did not fail on non-zero rc")
        finally:
            Path.read_text = real_read_text  # type: ignore[method-assign]
        expect(
            err_trace == ["fail:wait_exit", "boottime", "wall", "cgroup", "marker", "fail:stderr"],
            f"follow.stderr() ran before EOF state capture: {err_trace!r}",
        )

        # False-pass cases MUST fail NodeStage.test_logs()!
        for label, overrides in {
            "restarted readers only seq 3 + wrong previous": {
                "f1": [r1[3]],
                "stern_lines": r0 + [r1[3]],
                "prev1": [seq_line("other", 3)],
            },
            "premature EOF attempt 0": {"alive0": False},
            "premature EOF attempt 1": {"alive1": False},
            "client EOF right after /ctrl/exit-0 while container 0 remains alive": {
                "container0_stays_alive_at_eof": True,
            },
            "client EOF right after /ctrl/exit-0 before exiting-0 marker": {
                "write_exiting0": False,
            },
            "client EOF right after /ctrl/exit-1 while container 1 remains alive": {
                "container1_stays_alive_at_eof": True,
            },
            "client EOF right after /ctrl/exit-1 before exiting-1 marker": {
                "write_exiting1": False,
            },
            # R10 P1-5: Astra's exact same-second mutation — container writes `/ctrl/exiting-$n`,
            # remains alive (non-empty `ctr-<cid>/cgroup.procs`) at follower EOF, and exits 50ms
            # later in the SAME wall-clock second (so whole-second `finishedAt <= eof_wall` passes)!
            "Astra R9 same-second mutation attempt 0 (exiting-0 written, cgroup still populated at EOF)": {
                "cgroup0_stays_alive_at_eof": True,
                "exiting0_boottime": 100.00,
                "eof0_boottime": 100.05,
                "finished0_at": "2026-01-01T00:00:01Z",
                "eof0_wall": _parse_rfc3339_utc("2026-01-01T00:00:01Z") + 0.05,
            },
            "Astra R9 same-second mutation attempt 1 (exiting-1 written, cgroup still populated at EOF)": {
                "cgroup1_stays_alive_at_eof": True,
                "exiting1_boottime": 200.00,
                "eof1_boottime": 200.05,
                "finished1_at": "2026-01-01T00:00:02Z",
                "eof1_wall": _parse_rfc3339_utc("2026-01-01T00:00:02Z") + 0.05,
            },
            "non-ENOENT OSError reading cgroup.procs at EOF (fail-closed)": {
                "cgroup0_error_at_eof": True,
            },
            # R9 P1-5: Astra's exact ordering mutation: kubectl exits first -> container exits
            # second -> Pod status read third!
            "Astra R8 ordering mutation attempt 0 (kubectl exits -> container exits -> Pod status read)": {
                "kubectl_exits_before_container0": True,
            },
            "Astra R8 ordering mutation attempt 1 (kubectl exits -> container exits -> Pod status read)": {
                "kubectl_exits_before_container1": True,
            },
            "monotonic clock inversion attempt 0 (container exit_boottime > kubectl eof_boottime)": {
                "exiting0_boottime": 100.50,
                "eof0_boottime": 100.40,
            },
            "finishedAt after kubectl EOF attempt 0": {
                "finished0_at": "2026-01-01T00:00:05Z",
                "eof0_wall": _parse_rfc3339_utc("2026-01-01T00:00:01Z"),
            },
            "wrong --previous run ID": {"prev1": [seq_line("other", 3)]},
        }.items():
            try:
                _run_mock_node_stage(
                    f0=overrides.get("f0", r0),
                    f1=overrides.get("f1", r1),
                    stern_lines=overrides.get("stern_lines", r0 + r1),
                    prev0=overrides.get("prev0", r0[2:]),
                    prev1=overrides.get("prev1", r1[2:]),
                    alive0=overrides.get("alive0", True),
                    alive1=overrides.get("alive1", True),
                    container0_stays_alive_at_eof=overrides.get("container0_stays_alive_at_eof", False),
                    container1_stays_alive_at_eof=overrides.get("container1_stays_alive_at_eof", False),
                    cgroup0_stays_alive_at_eof=overrides.get("cgroup0_stays_alive_at_eof", False),
                    cgroup1_stays_alive_at_eof=overrides.get("cgroup1_stays_alive_at_eof", False),
                    cgroup0_error_at_eof=overrides.get("cgroup0_error_at_eof", False),
                    write_exiting0=overrides.get("write_exiting0", True),
                    write_exiting1=overrides.get("write_exiting1", True),
                    kubectl_exits_before_container0=overrides.get("kubectl_exits_before_container0", False),
                    kubectl_exits_before_container1=overrides.get("kubectl_exits_before_container1", False),
                    exiting0_boottime=overrides.get("exiting0_boottime", 100.00),
                    eof0_boottime=overrides.get("eof0_boottime", 100.05),
                    exiting1_boottime=overrides.get("exiting1_boottime", 200.00),
                    eof1_boottime=overrides.get("eof1_boottime", 200.05),
                    finished0_at=overrides.get("finished0_at", "2026-01-01T00:00:01Z"),
                    finished1_at=overrides.get("finished1_at", "2026-01-01T00:00:02Z"),
                    eof0_wall=overrides.get("eof0_wall", _parse_rfc3339_utc("2026-01-01T00:00:01Z") + 0.05),
                    eof1_wall=overrides.get("eof1_wall", _parse_rfc3339_utc("2026-01-01T00:00:02Z") + 0.05),
                )
            except AssertionError:
                continue
            raise AssertionError(f"NodeStage.test_logs() false-passed: {label}")


def self_test() -> int:
    want = [seq_line("a", i) for i in range(6)]
    expect(not sequence_errors(list(want), want, "same"), "identical output rejected")
    seeded = {
        "swapped": [want[0], want[2], want[1], *want[3:]],
        "lost": want[:3] + want[4:],
        "duplicated": want[:3] + want[2:],
        "truncated": want[:5],
        "foreign": [*want, "noise"],
    }
    for what, got in seeded.items():
        expect(sequence_errors(got, want, what), f"sequence check accepted {what} lines")
    expect("reordered" in sequence_errors(seeded["swapped"], want, "s")[0], "swap not reported as reordered")
    expect(not tail_errors(want[2:], want, "tail"), "ordered tail rejected")
    for what, got in {"empty": [], "gap": [want[2], want[4], want[5]], "swapped": [want[5], want[4]]}.items():
        expect(tail_errors(got, want, what), f"tail check accepted {what}")
    two = want + [seq_line("b", i) for i in range(3)]
    expect(runs_of(two) == [("a", 0, 5), ("b", 0, 2)], repr(runs_of(two)))
    for what, got in {
        "swapped": seeded["swapped"],
        "lost": seeded["lost"],
        "duplicated": seeded["duplicated"],
        "foreign": seeded["foreign"],
        "run reappears": [*two, want[5]],
    }.items():
        try:
            runs_of(got)
        except AssertionError:
            continue
        raise AssertionError(f"runs_of accepted {what} lines")
    # stern's per-stream comparison (shared with the harness gate) rejects reordered lines.
    kp._self_test_stern_order()
    _self_test_mount_cleanup()
    _self_test_websocket_validation()
    _self_test_node_logs_validation()
    print("test-kubectl-krew-plugins/release: self-test OK", flush=True)
    return 0


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class ReleaseServer:
    """The shipped `rustkube server --single-node` binary as a child process."""

    def __init__(self, rustkube: Path, workdir: Path, extra: list[str], node_ip: str) -> None:
        self.data_dir = workdir / "data"
        self.kubeconfig = self.data_dir / "admin.kubeconfig"
        self.log_root = self.data_dir / "logs"
        self.kubelet_log_dir = self.log_root
        self.server_log = workdir / "server.log"
        self.api_port = free_port()
        self.cmd = [
            str(rustkube),
            "server",
            "--single-node",
            *extra,
            "--data-dir",
            str(self.data_dir),
            "--bind-addr",
            f"{'127.0.0.1' if node_ip == '127.0.0.1' else '0.0.0.0'}:{self.api_port}",
            "--advertise-host",
            "127.0.0.1",
            "--metrics-bind-addr",
            f"127.0.0.1:{free_port()}",
            "--node-name",
            NODE_NAME,
            "--node-ip",
            node_ip,
            "--wal-fdatasync",
            "--allow-volatile-wal",
        ]
        self.proc: subprocess.Popen[bytes] | None = None
        self.clean_exit: bool = False
        self.returncode: int | None = None

    def __enter__(self) -> ReleaseServer:
        self.clean_exit = False
        self.returncode = None
        with open(self.server_log, "wb") as out, kp.defer_signals():
            self.proc = subprocess.Popen(
                self.cmd, stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT, start_new_session=True
            )
            kp.register_child(self.proc, pgid=self.proc.pid)
        return self

    def tail(self) -> str:
        return self.server_log.read_text(encoding="utf-8", errors="replace")[-3000:]

    def __exit__(self, *exc) -> None:
        p = self.proc
        if p is None:
            return
        with kp.defer_signals():
            try:
                pre_rc = p.poll()
                if pre_rc is None:
                    p.send_signal(signal.SIGTERM)
                    try:
                        rc = p.wait(timeout=45)
                    except subprocess.TimeoutExpired:
                        self.clean_exit = False
                        kp.kill_process_group(p, signal.SIGKILL)
                        try:
                            p.wait(timeout=10)
                        except subprocess.TimeoutExpired:
                            pass
                        self.returncode = p.poll()
                    else:
                        self.returncode = rc
                        # `rustkube server --single-node` catches SIGTERM, drains kubelet &
                        # managed runtime, and exits 0 only on confirmed clean shutdown.
                        self.clean_exit = rc == 0
                else:
                    # Server already exited before `__exit__` (e.g. crash or SIGKILL): never clean!
                    self.returncode = pre_rc
                    self.clean_exit = False
            finally:
                kp.unregister_child(p)
                self.proc = None


class LogWriter:
    """One container attempt's stdout in sandbox mode, written by `crilog_writer`."""

    def __init__(self, writer_bin: Path, log_root: Path, path: Path) -> None:
        self.path = path
        self.rotations = 0
        self.proc = subprocess.Popen(
            [str(writer_bin), str(log_root), str(path), str(SANDBOX_MAX_LOG_BYTES), str(SANDBOX_MAX_LOG_FILES)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
            bufsize=1,
        )

    def write(self, msgs: list[str]) -> None:
        for m in msgs:
            self.proc.stdin.write(m + "\n")
            self.proc.stdin.flush()
            ack = self.proc.stdout.readline()
            expect(ack.strip().isdigit(), f"crilog_writer for {self.path} stopped (rc={self.proc.poll()})")
            self.rotations = int(ack)

    def close(self) -> None:
        if self.proc.poll() is None:
            self.proc.stdin.close()
            self.proc.wait(timeout=10)


class Stage(kp.Gate):
    """Checks shared by both modes; `self.server` is a `ReleaseServer`."""

    def wait_ready(self) -> None:
        deadline = time.monotonic() + STARTUP_TIMEOUT_S
        while True:
            p = self.server.proc
            expect(p is not None and p.poll() is None, f"rustkube server exited early:\n{self.server.tail()}")
            if self.server.kubeconfig.is_file() and self.server.kubeconfig.stat().st_size:
                res = self.kubectl("get", "--raw", "/readyz", timeout=10)
                if res.returncode == 0 and res.stdout.strip() == "ok":
                    return
            expect(time.monotonic() < deadline, f"server not ready after {STARTUP_TIMEOUT_S}s:\n{self.server.tail()}")
            time.sleep(0.25)

    def pod(self, name: str) -> dict:
        return self.get_json("pod", name, "-n", NS)

    def app_status(self, name: str) -> dict:
        for cs in self.pod(name).get("status", {}).get("containerStatuses", []):
            if cs["name"] == CONTAINER:
                return cs
        return {}

    def wait_for(self, desc: str, fn, timeout: float = 60.0):
        deadline = time.monotonic() + timeout
        while True:
            got = fn()
            if got:
                return got
            expect(time.monotonic() < deadline, f"timed out after {timeout:.0f}s waiting for {desc}:\n{self.server.tail()}")
            time.sleep(0.2)

    def wait_running(self, name: str, restarts: int = 0) -> dict:
        def running():
            cs = self.app_status(name)
            return cs if "running" in cs.get("state", {}) and cs.get("restartCount", 0) >= restarts else None

        return self.wait_for(f"{name}/{CONTAINER} running with restartCount >= {restarts}", running)

    def test_discovery(self) -> str:
        names = [r["name"] for r in json.loads(self.ok("get", "--raw", "/api/v1"))["resources"]]
        expect("pods/log" in names, f"pods/log is not in /api/v1 discovery: {sorted(n for n in names if '/' in n)}")
        node = self.get_json("node", NODE_NAME)
        port = node["status"]["daemonEndpoints"]["kubeletEndpoint"]["Port"]
        ip = next(a["address"] for a in node["status"]["addresses"] if a["type"] == "InternalIP")
        with socket.create_connection((ip, port), timeout=5):
            pass
        others = sorted(n for n in ("pods/exec", "pods/attach", "pods/portforward", "pods/proxy") if n in names)
        return f"pods/log in discovery; kubelet endpoint {ip}:{port} accepts connections; also advertised: {others or 'none'}"

    def logs(self, *args: str) -> list[str]:
        res = self.kubectl("logs", *args, "-n", NS, timeout=120)
        expect_ok(res, "kubectl logs " + " ".join(args))
        return lines_of(res.stdout)

    def stern_no_follow(self, want_by_pod: dict[str, list[str]]) -> None:
        res = self.kubectl("stern", "deployment/chatty", "-n", NS, "--color", "never", "--no-follow", timeout=180)
        expect_ok(res, "stern --no-follow")
        streams = kp.stern_streams(lines_of(res.stdout))
        expect(set(streams) == {(p, CONTAINER) for p in want_by_pod}, f"stern --no-follow streams {sorted(streams)}")
        for pod, want in want_by_pod.items():
            errs = tail_errors(streams[(pod, CONTAINER)], want, f"stern --no-follow {pod}")
            expect(not errs, errs)

    def assert_websocket_logs(self, pod_name: str, expected_line: str) -> None:
        """Verify WebSocket `pods/log` upgrade (`101`, `binary.k8s.io`) and frame delivery
        directly against the shipped release `rustkube-server-single` HTTPS listener."""
        kc_text = self.server.kubeconfig.read_text(encoding="utf-8")
        def _extract_b64(key: str) -> bytes:
            m = re.search(rf"{key}:\s*([A-Za-z0-9+/=]+)", kc_text)
            expect(m is not None, f"missing {key} in {self.server.kubeconfig}")
            return base64.b64decode(m.group(1))
        with tempfile.TemporaryDirectory(prefix="rk-ws-tls-") as td:
            tdp = Path(td)
            ca_p, cert_p, key_p = tdp / "ca.crt", tdp / "client.crt", tdp / "client.key"
            ca_p.write_bytes(_extract_b64("certificate-authority-data"))
            cert_p.write_bytes(_extract_b64("client-certificate-data"))
            key_p.write_bytes(_extract_b64("client-key-data"))
            ctx = ssl.create_default_context(cafile=str(ca_p))
            ctx.load_cert_chain(certfile=str(cert_p), keyfile=str(key_p))
            ctx.set_alpn_protocols(["http/1.1"])
            with socket.create_connection(("127.0.0.1", self.server.api_port), timeout=10) as raw_sock:
                with ctx.wrap_socket(raw_sock, server_hostname="localhost") as tls:
                    tls.settimeout(10.0)
                    ws_key = "dGhlIHNhbXBsZSBub25jZQ=="
                    path = f"/api/v1/namespaces/{NS}/pods/{pod_name}/log?container={CONTAINER}&tailLines=5"
                    req = (
                        f"GET {path} HTTP/1.1\r\n"
                        f"Host: 127.0.0.1:{self.server.api_port}\r\n"
                        "Connection: Upgrade\r\n"
                        "Upgrade: websocket\r\n"
                        "Sec-WebSocket-Version: 13\r\n"
                        f"Sec-WebSocket-Key: {ws_key}\r\n"
                        "Sec-WebSocket-Protocol: binary.k8s.io\r\n\r\n"
                    )
                    tls.sendall(req.encode("ascii"))
                    buf = bytearray()
                    while b"\r\n\r\n" not in buf:
                        chunk = tls.recv(4096)
                        expect(chunk, "TLS closed before WebSocket 101 headers")
                        buf.extend(chunk)
                    hdr_end = buf.index(b"\r\n\r\n") + 4
                    head = bytes(buf[:hdr_end]).decode("latin-1")
                    validate_ws_handshake(head, ws_key, expected_protocol="binary.k8s.io")

                    def _recv_tls() -> bytes:
                        try:
                            return tls.recv(4096)
                        except socket.timeout:
                            return b""

                    consume_ws_binary_until(
                        _recv_tls,
                        expected_line,
                        initial=bytes(buf[hdr_end:]),
                        timeout_s=10.0,
                        require_normal_close=True,
                    )


class SandboxStage(Stage):
    """`--fake-runtime`: this gate is the containers' stdout (through `crilog_writer`)."""

    def __init__(self, *args, writer_bin: Path, **kw) -> None:
        super().__init__(*args, **kw)
        self.writer_bin = writer_bin
        self.writers: dict[tuple[str, int], LogWriter] = {}
        self.written: dict[tuple[str, int], list[str]] = {}
        self.probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.probe.bind(("127.0.0.1", 0))
        self.probe.listen(64)
        self.probe_port = self.probe.getsockname()[1]

    def close(self) -> None:
        for w in self.writers.values():
            w.close()
        self.probe.close()

    def emit(self, pod: dict, attempt: int, count: int) -> None:
        name = pod["metadata"]["name"]
        key = (name, attempt)
        if key not in self.writers:
            self.writers[key] = LogWriter(self.writer_bin, self.server.log_root, self.log_file(pod, CONTAINER, attempt))
            self.written[key] = []
        start = len(self.written[key])
        msgs = [seq_line(f"{name[-5:]}-{attempt}", start + i) for i in range(count)]
        self.writers[key].write(msgs)
        self.written[key].extend(msgs)

    def stern_want(self, pods: list[dict]) -> list[str]:
        return [
            f"{name} {CONTAINER} {m}"
            for name in (p["metadata"]["name"] for p in pods)
            for (n, _), msgs in sorted(self.written.items())
            if n == name
            for m in msgs
        ]

    def test_logs(self) -> str:
        self.ensure_ns(NS)
        dep = self.deployment(NS, "chatty", 2)
        spec = dep["spec"]["template"]["spec"]
        del spec["nodeName"]  # the scheduler places the pods on the single node
        spec["containers"][0]["livenessProbe"] = {
            "tcpSocket": {"host": "127.0.0.1", "port": self.probe_port},
            "initialDelaySeconds": 8,
            "periodSeconds": 1,
            "timeoutSeconds": 1,
            "failureThreshold": 1,
        }
        self.ok("create", "-f", "-", stdin=dep)
        pods = self.wait_pods(NS, "app=chatty", 2, timeout=60)
        a, b = pods
        an, bn = a["metadata"]["name"], b["metadata"]["name"]
        for p in pods:
            self.wait_running(p["metadata"]["name"])
            self.emit(p, 0, 5)
        expect(self.logs(an) == self.written[(an, 0)], "kubectl logs of the first lines")
        expect(self.logs(an, "--tail=2") == self.written[(an, 0)][-2:], "kubectl logs --tail=2")

        def stern_all():
            return lambda t: not kp.stern_order_mismatches(lines_of(t), self.stern_want(pods))

        with self.bg("stern", "stern", "deployment/chatty", "-n", NS, "--color", "never") as stern, self.bg(
            "logs-f", "logs", "-f", an, "-n", NS
        ) as follow:
            stern.wait_for(stern_all(), desc="stern: first lines of both pods", timeout=60)
            follow.wait_for(lambda t: lines_of(t) == self.written[(an, 0)], desc="logs -f: first lines")

            # Rotations during the active follow (bursts, so files rotate under the readers).
            for _ in range(12):
                self.emit(a, 0, 40)
                self.emit(b, 0, 25)
                time.sleep(0.05)
            rotations_a, rotations_b = self.writers[(an, 0)].rotations, self.writers[(bn, 0)].rotations
            expect(rotations_a >= 5 and rotations_b >= 3, f"too few rotations: {rotations_a}, {rotations_b}")
            follow.wait_for(lambda t: len(lines_of(t)) >= len(self.written[(an, 0)]), desc="logs -f: lines across rotations")
            stern.wait_for(stern_all(), desc="stern: lines across rotations", timeout=60)

            # Container restart by the kubelet (liveness failure) during the active follow.
            self.emit(a, 0, 3)
            self.emit(b, 0, 3)
            self.probe.close()
            for p in pods:
                self.wait_running(p["metadata"]["name"], restarts=1)
            self.probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.probe.bind(("127.0.0.1", self.probe_port))
            self.probe.listen(64)
            attempts = {n: self.app_status(n)["restartCount"] for n in (an, bn)}
            expect(all(v >= 1 for v in attempts.values()), f"restart counts {attempts}")

            rc = follow.wait_exit(30)
            expect(rc == 0, f"kubectl logs -f did not end cleanly on restart: rc={rc} stderr={follow.stderr()!r}")
            errs = sequence_errors(lines_of(follow.stdout()), self.written[(an, 0)], "kubectl logs -f across rotations + restart")
            expect(not errs, errs)

            # The restarted attempts log; a few lines first so stern's new tail starts on them.
            self.emit(a, attempts[an], 4)
            self.emit(b, attempts[bn], 4)
            stern.wait_for(stern_all(), desc="stern: first lines after the restart", timeout=60)
            with self.bg("logs-f-restarted", "logs", "-f", an, "-n", NS) as follow2:
                follow2.wait_for(lambda t: lines_of(t) == self.written[(an, attempts[an])], desc="logs -f: restarted attempt")
                for _ in range(6):
                    self.emit(a, attempts[an], 40)
                    self.emit(b, attempts[bn], 10)
                    time.sleep(0.05)
                expect(self.writers[(an, attempts[an])].rotations >= 3, "restarted attempt did not rotate")
                follow2.wait_for(
                    lambda t: len(lines_of(t)) >= len(self.written[(an, attempts[an])]), desc="logs -f: restarted attempt across rotations"
                )
                errs = sequence_errors(lines_of(follow2.stdout()), self.written[(an, attempts[an])], "kubectl logs -f of the restarted attempt")
                expect(not errs, errs)
            stern.wait_for(stern_all(), desc="stern: all lines", timeout=60)
            time.sleep(1.0)
            stern_lines = lines_of(stern.stdout())

        errs = kp.stern_order_mismatches(stern_lines, self.stern_want(pods))
        expect(not errs, "stern across rotations + restart:\n" + "\n".join(errs))
        errs = tail_errors(self.logs(an, "--previous"), self.written[(an, 0)], "kubectl logs --previous")
        expect(not errs, errs)
        errs = tail_errors(self.logs(an), self.written[(an, attempts[an])], "kubectl logs after the restart")
        expect(not errs, errs)
        self.stern_no_follow({n: self.written[(n, attempts[n])] for n in (an, bn)})
        self.assert_websocket_logs(an, self.written[(an, attempts[an])][-1])
        total = sum(len(v) for v in self.written.values())
        return (
            f"{total} lines, {sum(w.rotations for w in self.writers.values())} rotations by the runtime's rotation code, "
            f"kubelet-made restarts {attempts}: kubectl logs -f ({len(self.written[(an, 0)])} + "
            f"{len(self.written[(an, attempts[an])])} lines), stern ({len(stern_lines)} lines), and WebSocket pods/log complete, in order, no duplicates"
        )

    def run_all(self) -> bool:
        self.check("discovery", self.test_discovery)
        self.check("logs-follow-rotation-restart", self.test_logs)
        return self.failed == 0


class NodeStage(Stage):
    """`--spawn-runtime`: real busybox containers write, the runtime rotates, the kubelet
    restarts the container when it exits."""

    def __init__(
        self,
        *args,
        image: str,
        cg_parent: Path,
        rt_run_dir: Path | None = None,
        **kw,
    ) -> None:
        super().__init__(*args, **kw)
        self.image = image
        self.cg_parent = cg_parent
        self.rt_run_dir = rt_run_dir
        self.boottime_clock = _boottime_now
        self.wall_clock = time.time
        self.check_cgroup_exited = check_container_cgroup_exited
        self.last_exit_order_detail = ""

    def rotated(self, pod: dict, attempt: int) -> list[str]:
        d = self.log_file(pod, CONTAINER, attempt).parent
        return sorted(p.name for p in d.iterdir() if p.name.startswith(f"{attempt}.log."))

    def ctrl_dir(self, pod: dict) -> Path:
        return self.server.data_dir / "kubelet" / "pods" / pod["metadata"]["uid"] / "volumes" / "ctrl"

    def container_leaf(self, pod: dict, container_id: str) -> Path:
        rt_cg = resolve_rt_cgroup_parent(self.cg_parent, self.rt_run_dir)
        return container_cgroup_leaf(rt_cg, pod["metadata"]["uid"], container_id)

    def wait_exit_and_verify_order(
        self,
        follow,
        pod_name: str,
        container_id: str,
        attempt: int,
        ctrl: Path,
        cgroup_leaf: Path,
    ) -> bool:
        """Wait for `kubectl logs -f` EOF, IMMEDIATELY snapshot kernel clocks, the container's
        kernel cgroup (`cgroup.procs`), and the local `/ctrl/exiting-<attempt>` marker BEFORE
        any `follow.stderr()` diagnostic I/O or Pod-status RPC, then wait boundedly for Pod
        status to record exact `container_id` terminated and prove exit <= EOF."""
        rc = follow.wait_exit(120)
        eof_boottime = self.boottime_clock()
        eof_wall = self.wall_clock()
        cgroup_exited_at_eof, cgroup_detail = self.check_cgroup_exited(cgroup_leaf)
        exiting_path = ctrl / f"exiting-{attempt}"
        exiting_at_eof = False
        exiting_boottime: float | None = None
        try:
            raw_exiting = exiting_path.read_text(encoding="utf-8")
            exiting_at_eof = True
        except OSError:
            raw_exiting = ""
        if exiting_at_eof:
            parts = raw_exiting.strip().split()
            if parts:
                with contextlib.suppress(ValueError):
                    exiting_boottime = float(parts[0])
        if rc != 0:
            raise AssertionError(f"attempt {attempt}: kubectl logs -f rc={rc} stderr={follow.stderr()[-800:]!r}")
        if not cgroup_exited_at_eof:
            self.last_exit_order_detail = cgroup_detail
            return False
        if not exiting_at_eof:
            self.last_exit_order_detail = f"missing {exiting_path} at follower EOF"
            return False
        finished_at = self.wait_for(
            f"attempt {attempt} ({container_id}) terminated in Pod status",
            lambda: terminated_finished_at(self.app_status(pod_name), container_id),
            timeout=30.0,
        )
        ok = verify_exit_before_eof_order(
            cgroup_exited_at_eof=cgroup_exited_at_eof,
            exiting_at_eof=exiting_at_eof,
            exiting_boottime=exiting_boottime,
            eof_boottime=eof_boottime,
            finished_at=finished_at,
            eof_wall=eof_wall,
        )
        self.last_exit_order_detail = (
            ""
            if ok
            else f"cgroup={cgroup_detail!r} exiting_boottime={exiting_boottime!r} eof_boottime={eof_boottime!r} finished_at={finished_at!r} eof_wall={eof_wall!r}"
        )
        return ok

    def test_logs(self) -> str:
        self.ensure_ns(NS)
        # Synchronized workload via an emptyDir mounted at `/ctrl`:
        # 1. Atomically claims attempt index `n` (`r0`, `r1`, ...) via `mkdir /ctrl/attempt-$n`.
        # 2. Prints `seq=0000000` so both `kubectl logs -f` and `stern` prove attachment on line 0.
        # 3. Waits for `/ctrl/go-$n` before emitting `seq=1..REAL_LINES-1` (~21 MiB, >=2 rotations).
        # 4. Signals `/ctrl/wrote-$n` and waits for `/ctrl/exit-$n`, then atomically writes the
        #    kernel `CLOCK_BOOTTIME` (`/proc/uptime`) to `/ctrl/exiting-$n` immediately before
        #    `exit 3`, so the gate independently proves exit-before-EOF ordering without clock skew.
        script = (
            "n=0; while ! /bin/busybox mkdir \"/ctrl/attempt-$n\" 2>/dev/null; do n=$((n + 1)); done; "
            "run=\"r$n\"; "
            '/bin/busybox awk -v r="$run" \'BEGIN { printf "run=%s seq=%07d %0160d\\n", r, 0, 0 }\'; '
            "while [ ! -f \"/ctrl/go-$n\" ]; do /bin/busybox sleep 0.05; done; "
            f"i=0; while [ $i -lt {REAL_BURSTS} ]; do "
            f'/bin/busybox awk -v r="$run" -v b=$i -v n={REAL_LINES_PER_BURST} '
            "'BEGIN { start = (b == 0 ? 1 : 0); for (j = start; j < n; j++) printf \"run=%s seq=%07d %0160d\\n\", r, b * n + j, 0 }'; "
            "i=$((i + 1)); /bin/busybox sleep 0.1; done; "
            ": > \"/ctrl/wrote-$n\"; "
            "while [ ! -f \"/ctrl/exit-$n\" ]; do /bin/busybox sleep 0.05; done; "
            "/bin/busybox awk '{ print $1 }' /proc/uptime > \"/ctrl/.exiting-$n.tmp\" "
            "&& /bin/busybox mv \"/ctrl/.exiting-$n.tmp\" \"/ctrl/exiting-$n\"; "
            "exit 3"
        )
        dep = self.deployment(NS, "chatty", 1)
        spec = dep["spec"]["template"]["spec"]
        del spec["nodeName"]
        spec["volumes"] = [{"name": "ctrl", "emptyDir": {}}]
        spec["containers"][0].update(
            {
                "image": self.image,
                "imagePullPolicy": "IfNotPresent",
                "command": ["/bin/sh", "-c"],
                "args": [script],
                "volumeMounts": [{"name": "ctrl", "mountPath": "/ctrl"}],
            }
        )
        self.ok("create", "-f", "-", stdin=dep)
        pod = self.wait_pods(NS, "app=chatty", 1, timeout=120)[0]
        name = pod["metadata"]["name"]
        ctrl = self.ctrl_dir(pod)
        self.wait_running(name)
        self.wait_for("attempt 0 ready marker", lambda: (ctrl / "attempt-0").is_dir(), timeout=60)
        attempt0_cid = self.app_status(name).get("containerID", "")
        expect(bool(attempt0_cid), "attempt 0 missing containerID in status")

        exited_before_eof_0 = False
        exited_before_eof_1 = False
        with self.bg("stern", "stern", "deployment/chatty", "-n", NS, "--color", "never") as stern, self.bg(
            "logs-f", "logs", "-f", name, "-n", NS
        ) as follow:
            # Wait for BOTH readers to receive attempt 0's seq 0 before unleashing the burst.
            follow.wait_for(lambda t: "run=r0 seq=0000000 " in t, desc="logs -f: attempt 0 seq 0", timeout=60)
            stern.wait_for(lambda t: "run=r0 seq=0000000 " in t, desc="stern: attempt 0 seq 0", timeout=60)
            (ctrl / "go-0").write_text("go\n", encoding="utf-8")
            self.wait_for("attempt 0 wrote marker", lambda: (ctrl / "wrote-0").is_file(), timeout=300)
            follow.wait_for(
                lambda t: f"run=r0 seq={REAL_LINES - 1:07d} " in t,
                desc="logs -f: attempt 0 final line before exit",
                timeout=120,
            )
            # Container is still alive waiting on `/ctrl/exit-0`: follower MUST stay open!
            time.sleep(0.5)
            expect(follow.proc.poll() is None, "attempt 0: kubectl logs -f hit EOF before container exited")
            cs0_pre = self.app_status(name)
            expect(
                "running" in cs0_pre.get("state", {}) and cs0_pre.get("containerID") == attempt0_cid,
                f"attempt 0 ({attempt0_cid}) exited before /ctrl/exit-0: {cs0_pre!r}",
            )
            leaf0 = self.container_leaf(pod, attempt0_cid)
            leaf0_exited_pre, leaf0_detail_pre = check_container_cgroup_exited(leaf0)
            expect(
                not leaf0_exited_pre and "live PID(s)" in leaf0_detail_pre,
                f"attempt 0 ({attempt0_cid}) cgroup {leaf0} not populated before /ctrl/exit-0: {leaf0_detail_pre}",
            )
            (ctrl / "exit-0").write_text("exit\n", encoding="utf-8")
            exited_before_eof_0 = self.wait_exit_and_verify_order(follow, name, attempt0_cid, 0, ctrl, leaf0)
            expect(
                exited_before_eof_0,
                f"attempt 0 ({attempt0_cid}): kubectl logs -f hit EOF before container exited ({self.last_exit_order_detail})",
            )
            follow0_lines = lines_of(follow.stdout())
            rotated0 = self.rotated(pod, 0)
            expect(rotated0, "attempt 0 was never rotated by the runtime")

            self.wait_running(name, restarts=1)
            self.wait_for("attempt 1 ready marker", lambda: (ctrl / "attempt-1").is_dir(), timeout=60)
            attempt1_cid = self.app_status(name).get("containerID", "")
            expect(bool(attempt1_cid), "attempt 1 missing containerID in status")
            # `--previous` during attempt 1 MUST match attempt 0 (`r0`).
            prev0 = runs_of(self.logs(name, "--previous"))
            expect(
                len(prev0) == 1 and prev0[0][0] == "r0" and prev0[0][2] == REAL_LINES - 1,
                f"kubectl logs --previous during attempt 1: runs {prev0}",
            )

            with self.bg("logs-f-restarted", "logs", "-f", name, "-n", NS) as follow2:
                # Wait for BOTH readers to receive attempt 1's seq 0 before releasing the burst.
                follow2.wait_for(lambda t: "run=r1 seq=0000000 " in t, desc="logs -f: attempt 1 seq 0", timeout=60)
                stern.wait_for(lambda t: "run=r1 seq=0000000 " in t, desc="stern: attempt 1 seq 0", timeout=60)
                (ctrl / "go-1").write_text("go\n", encoding="utf-8")
                self.wait_for("attempt 1 wrote marker", lambda: (ctrl / "wrote-1").is_file(), timeout=300)
                follow2.wait_for(
                    lambda t: f"run=r1 seq={REAL_LINES - 1:07d} " in t,
                    desc="logs -f: attempt 1 final line before exit",
                    timeout=120,
                )
                time.sleep(0.5)
                expect(follow2.proc is not None and follow2.proc.poll() is None, "attempt 1: kubectl logs -f hit EOF before container exited")
                cs1_pre = self.app_status(name)
                expect(
                    "running" in cs1_pre.get("state", {}) and cs1_pre.get("containerID") == attempt1_cid,
                    f"attempt 1 ({attempt1_cid}) exited before /ctrl/exit-1: {cs1_pre!r}",
                )
                leaf1 = self.container_leaf(pod, attempt1_cid)
                leaf1_exited_pre, leaf1_detail_pre = check_container_cgroup_exited(leaf1)
                expect(
                    not leaf1_exited_pre and "live PID(s)" in leaf1_detail_pre,
                    f"attempt 1 ({attempt1_cid}) cgroup {leaf1} not populated before /ctrl/exit-1: {leaf1_detail_pre}",
                )
                (ctrl / "exit-1").write_text("exit\n", encoding="utf-8")
                exited_before_eof_1 = self.wait_exit_and_verify_order(follow2, name, attempt1_cid, 1, ctrl, leaf1)
                expect(
                    exited_before_eof_1,
                    f"attempt 1 ({attempt1_cid}): kubectl logs -f hit EOF before container exited ({self.last_exit_order_detail})",
                )
                follow1_lines = lines_of(follow2.stdout())
                rotated1 = self.rotated(pod, 1)
                expect(rotated1, "attempt 1 was never rotated by the runtime")

            stern.wait_for(
                lambda t: f"run=r1 seq={REAL_LINES - 1:07d} " in t, desc="stern: last line of attempt 1", timeout=120
            )
            time.sleep(1.0)
            streams = kp.stern_streams(lines_of(stern.stdout()))

        # Wait for attempt 1's exact containerID to land in `lastState.terminated`
        # (whether in CrashLoopBackOff or after attempt 2 starts) so `--previous` targets `r1`.
        self.wait_for(
            f"attempt 1 ({attempt1_cid}) recorded in lastState.terminated",
            lambda: self.app_status(name).get("lastState", {}).get("terminated", {}).get("containerID") == attempt1_cid,
            timeout=60,
        )
        prev1_lines = self.logs(name, "--previous")
        _first, _second, seen = verify_node_logs(
            follow0_lines,
            follow1_lines,
            streams,
            prev1_lines,
            pod_name=name,
            container=CONTAINER,
            expected_runs=("r0", "r1"),
            expected_prev_run="r1",
            total_lines=REAL_LINES,
            exited_before_eof=(exited_before_eof_0, exited_before_eof_1),
        )
        # Verify WebSocket pods/log delivers frames through the shipped release binary too.
        self.assert_websocket_logs(name, "run=r")
        return (
            f"real containers: attempt 0 (r0, {REAL_LINES} lines, rotated {rotated0}) and attempt 1 "
            f"(r1, {REAL_LINES} lines, rotated {rotated1}) followed by kubectl logs -f and stern "
            f"completely 0..{REAL_LINES - 1}, in order, no duplicates, exit verified before EOF; "
            f"stern runs {seen[:2]}; WebSocket pods/log OK"
        )

    def run_all(self) -> bool:
        self.check("discovery", self.test_discovery)
        self.check("logs-follow-rotation-restart", self.test_logs)
        return self.failed == 0


def tools(args: argparse.Namespace, workdir: Path) -> tuple[Path, str, kp.KrewInstall]:
    pins = json.loads(kp.PINS_FILE.read_text(encoding="utf-8"))
    slot = pins["kubectl_slot"]
    version = kp.skew_install.load_versions()["kubectl"][slot]["version"]
    kubectl = kp.skew_install.resolve(args.kubectl_cache_dir, "kubectl", slot)
    krew = kp.KrewInstall(pins, args.cache_dir, kubectl, workdir)
    krew.install()
    return kubectl, version, krew


def finish(stage: Stage, mode: str, t0: float) -> int:
    print(
        f"==> [test-kubectl-krew-plugins/release] summary ({mode}): {stage.passed} passed, {stage.failed} failed "
        f"({time.monotonic() - t0:.1f}s)",
        flush=True,
    )
    for f in stage.failures:
        print("  -", f, file=sys.stderr)
    return 0 if stage.failed == 0 and stage.passed > 0 else 1


def run_sandbox(args: argparse.Namespace) -> int:
    bin_dir = Path(args.bin_dir).resolve()
    for b in SANDBOX_BINS:
        expect((bin_dir / b).is_file(), f"missing {bin_dir / b} (build with run-release.sh)")
    t0 = time.monotonic()
    with kp.SignalGuard(), tempfile.TemporaryDirectory(prefix="rk-krew-release-") as td:
        workdir = Path(td)
        kubectl, version, krew = tools(args, workdir)
        extra = ["--fake-runtime", "--no-proxy"]
        with ReleaseServer(bin_dir / "rustkube", workdir, extra, "127.0.0.1") as server:
            stage = SandboxStage(server, kubectl, version, krew, workdir, writer_bin=bin_dir / "examples" / "crilog_writer")
            try:
                stage.wait_ready()
                log(f"release rustkube server --single-node {' '.join(extra)} ready (kubectl {version})")
                stage.run_all()
            finally:
                stage.close()
                if stage.failed or args.keep_workdir:
                    keep = Path(tempfile.mkdtemp(prefix="rk-krew-release-kept-"))
                    shutil.copy(server.server_log, keep / "server.log")
                    log(f"server log kept at {keep / 'server.log'}")
    return finish(stage, "sandbox: --fake-runtime, logs written by the runtime's rotation code", t0)


def run_node_local(args: argparse.Namespace) -> int:
    """Real containers on this node (root). Node setup (busybox image, registry, CNI) is
    the CoreDNS gate's."""
    sys.path.insert(0, str(kp.REPO_ROOT / "tools" / "coredns-stock"))
    import pathlib

    import test_coredns_stock as cd

    expect(os.geteuid() == 0, "--node-local requires root (containers, CNI, cgroups)")
    bin_dir = Path(args.bin_dir).resolve()
    for b in NODE_BINS:
        expect((bin_dir / b).is_file(), f"missing required binary {bin_dir / b}")
    busybox = Path(shutil.which("busybox") or "/usr/bin/busybox")
    expect(busybox.is_file(), f"missing static busybox binary at {busybox}")
    base = Path(args.work_dir).resolve()
    base.mkdir(parents=True, exist_ok=True)
    workdir = Path(tempfile.mkdtemp(prefix="rk-krew-release-", dir=base))
    rt_run_dir = Path(f"/run/rkkr-{os.getpid()}")
    rt_run_dir.mkdir(mode=0o700)
    cg_parent = Path(f"/sys/fs/cgroup/rkkr-{os.getpid()}")
    cg_parent.mkdir()
    registry = None
    stage: Stage | None = None
    server_ref: ReleaseServer | None = None
    cleanup_errors: list[str] = []
    t0 = time.monotonic()
    try:
        with kp.SignalGuard():
            kubectl, version, krew = tools(args, workdir)
            cni_bin = cd.ensure_cni_plugins(pathlib.Path(workdir), pathlib.Path(args.cni_bin_dir) if args.cni_bin_dir else None)
            cni_conf, _ = cd.write_cni_config(pathlib.Path(workdir))
            cd.build_busybox_oci_layout(pathlib.Path(busybox), pathlib.Path(workdir / "busybox-oci"))
            registry, reg_port, _ = cd.start_local_oci_registry(pathlib.Path(workdir / "busybox-oci"))
            extra = [
                "--spawn-runtime", "--stop-runtime-on-exit",
                "--pod-cidr",
                cd.DEFAULT_POD_CIDR,
                "--runtime-socket",
                str(rt_run_dir / "rt.sock"),
                "--runtime-bin-dir",
                str(bin_dir),
                "--rt-cgroup-parent",
                str(cg_parent),
                "--cni-conf-dir",
                str(cni_conf),
                "--cni-bin-dir",
                str(cni_bin),
                "--insecure-registry",
                f"127.0.0.1:{reg_port}",
            ]
            server = ReleaseServer(bin_dir / "rustkube", workdir, extra, cd.detect_host_ipv4())
            server_ref = server
            with server:
                stage = NodeStage(
                    server,
                    kubectl,
                    version,
                    krew,
                    workdir,
                    image=f"127.0.0.1:{reg_port}/library/busybox:test",
                    cg_parent=cg_parent,
                    rt_run_dir=rt_run_dir,
                )
                stage.wait_ready()
                log(f"release rustkube server --single-node --spawn-runtime ready (kubectl {version})")
                stage.run_all()
                if stage.failed:
                    print(server.tail(), file=sys.stderr)
    finally:
        if registry is not None:
            registry.shutdown()
            registry.server_close()
        # Verify server & cgroup teardown before touching any mount or directory.
        # If teardown is not confirmed (or cgroup inspection errors), skip recursive deletion
        # and preserve both trees; with `--keep-workdir`, still unmount & verify workdir.
        cleanup_errors.extend(
            cleanup_node_local(
                server_clean_exit=server_ref is None or server_ref.clean_exit,
                cg_parent=cg_parent,
                rt_run_dir=rt_run_dir,
                workdir=workdir,
                keep_workdir=args.keep_workdir,
            )
        )
    expect(stage is not None, "stage did not start")
    if cleanup_errors:
        for err in cleanup_errors:
            stage.failures.append(f"cleanup: {err}")
        stage.failed += len(cleanup_errors)
    return finish(stage, "real containers: --spawn-runtime", t0)


def run_remote(args: argparse.Namespace) -> int:
    """Stage the binaries and the gate's tools on `--ssh-host` (exclusive 0700 directory,
    as the CoreDNS gate does) and run `--node-local` there under sudo."""
    sys.path.insert(0, str(kp.REPO_ROOT / "tools" / "coredns-stock"))
    import test_coredns_stock as cd

    host = cd.validate_ssh_host(args.ssh_host)
    bin_dir = Path(args.bin_dir).resolve()
    for b in NODE_BINS:
        expect((bin_dir / b).is_file(), f"missing local binary {bin_dir / b}")
    ssh = cd.build_ssh_base_cmd(host, args.ssh_config or None)

    def ssh_run(cmd: str, check: bool = True, **kw) -> subprocess.CompletedProcess:
        res = subprocess.run([*ssh, cmd], capture_output=kw.pop("capture", True), text=True, check=False, **kw)
        expect(not check or res.returncode == 0, f"remote command failed (rc={res.returncode}): {cmd}\n{res.stderr}")
        return res

    stage_dir = cd.validate_run_dir_under_base(ssh_run(cd.remote_stage_script(args.work_dir)).stdout.strip(), args.work_dir)
    try:
        log(f"staging binaries and gate onto {host}:{stage_dir}")
        tool_dirs = ["tools/kubectl-krew-plugins", "tools/coredns-stock", "tools/kubectl-skew-harness"]
        tar = subprocess.Popen(
            ["tar", "-C", str(kp.REPO_ROOT), "--exclude=__pycache__", "-cf", "-", *tool_dirs], stdout=subprocess.PIPE
        )
        untar = subprocess.run([*ssh, f"tar -C {shlex.quote(stage_dir)} -xf -"], stdin=tar.stdout, check=False)
        expect(tar.wait() == 0 and untar.returncode == 0, "staging the gate's tools failed")
        tar = subprocess.Popen(["tar", "-C", str(bin_dir), "-cf", "-", *NODE_BINS], stdout=subprocess.PIPE)
        untar = subprocess.run([*ssh, f"tar -C {shlex.quote(stage_dir)}/bin -xf -"], stdin=tar.stdout, check=False)
        expect(tar.wait() == 0 and untar.returncode == 0, "staging the binaries failed")
        remote = [
            "sudo",
            "python3",
            f"{stage_dir}/tools/kubectl-krew-plugins/test_release_server.py",
            "--node-local",
            "--bin-dir",
            f"{stage_dir}/bin",
            "--work-dir",
            args.work_dir,
        ]
        if args.cni_bin_dir:
            remote += ["--cni-bin-dir", args.cni_bin_dir]
        if args.keep_workdir:
            remote.append("--keep-workdir")
        log(f"running the release stage on {host}")
        return ssh_run(" ".join(shlex.quote(x) for x in remote), check=False, capture=False).returncode
    finally:
        if not args.keep_workdir:
            ssh_run(f"sudo rm -rf -- {shlex.quote(stage_dir)}", check=False)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(description="test-kubectl-krew-plugins: release rustkube-server-single stage")
    ap.add_argument("--bin-dir", default="target/release", help="Directory with the shipped binaries (run-release.sh builds them into target/gate/)")
    ap.add_argument("--node-local", action="store_true", help="Real containers on this node (requires root)")
    ap.add_argument("--ssh-host", default="", help="Run the real-container mode on this SSH host (never hardcoded)")
    ap.add_argument("--ssh-config", default="", help="Optional SSH config file (-F)")
    ap.add_argument("--work-dir", default="/tmp/rk-krew-release", help="Base work directory on the node")
    ap.add_argument("--cni-bin-dir", default="", help="Pre-installed CNI plugins directory on the node")
    ap.add_argument("--cache-dir", default=str(kp.default_cache_dir()), help="krew index/archive cache")
    ap.add_argument("--kubectl-cache-dir", default=str(kp.skew_install.default_cache_dir()), help="Pinned kubectl cache")
    ap.add_argument("--keep-workdir", action="store_true", help="Keep the work directory / server log")
    ap.add_argument("--self-test", action="store_true", help="Run the pure checks only")
    args = ap.parse_args(argv)
    if args.node_local and args.ssh_host:
        ap.error("--node-local and --ssh-host are mutually exclusive")
    args.cache_dir = Path(args.cache_dir).resolve()
    args.kubectl_cache_dir = Path(args.kubectl_cache_dir).resolve()
    return args


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if args.self_test:
        return self_test()
    self_test()
    try:
        if args.ssh_host:
            return run_remote(args)
        if args.node_local:
            return run_node_local(args)
        return run_sandbox(args)
    except kp.Interrupted as exc:
        kp.kill_children()
        return exc.exit_code


if __name__ == "__main__":
    sys.exit(main())
