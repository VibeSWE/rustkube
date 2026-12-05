"""Python-side helpers for pod-lifecycle steps (TTY, local HTTP, big files)."""

from __future__ import annotations

import concurrent.futures
import fcntl
import hashlib
import json
import os
import pty
import random
import select
import signal
import struct
import subprocess
import termios
import time
import urllib.request
from pathlib import Path

from .engine import Res
from .util import defer_signals, kill_process_group, register_child, unregister_child


def _winsize(fd: int, rows: int, cols: int) -> None:
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))


def pty_exec(ctx, args: list[str], size=(40, 120), resize_to=None, resize_after: float = 1.0, env=None, timeout: float = 60,
             verbose: bool = False) -> Res:
    """Run kubectl attached to a pseudo-terminal (so `-t` really allocates a TTY),
    optionally resizing the window mid-session (SIGWINCH -> TTY resize stream).
    kubectl's own stderr goes to a pipe so `-v=8` transport logs (``verbose``)
    stay out of the terminal output."""
    cmd = ctx.kubectl(*ctx.expand(args), verbose=verbose)
    master, slave = pty.openpty()
    _winsize(slave, *size)
    try:
        with defer_signals():
            p = subprocess.Popen(cmd, stdin=slave, stdout=slave, stderr=subprocess.PIPE, env=ctx.env(env), cwd=ctx.work,
                                 start_new_session=True, preexec_fn=lambda: fcntl.ioctl(0, termios.TIOCSCTTY, 0))
            register_child(p, pgid=p.pid)
    except BaseException:
        os.close(slave)
        os.close(master)
        raise
    os.close(slave)
    assert p.stderr is not None
    out, err = b"", b""
    t0 = time.monotonic()
    resized = resize_to is None
    master_open = True
    try:
        while True:
            if not resized and time.monotonic() - t0 >= resize_after:
                _winsize(master, *resize_to)
                os.killpg(p.pid, signal.SIGWINCH)
                resized = True
            fds = ([master] if master_open else []) + ([p.stderr] if not p.stderr.closed else [])
            r, _, _ = select.select(fds, [], [], 0.1) if fds else ([], [], [])
            for fh in r:
                if fh is master:
                    try:
                        chunk = os.read(master, 65536)
                    except OSError:
                        chunk = b""
                    if chunk:
                        out += chunk
                    elif p.poll() is not None:
                        master_open = False
                else:
                    chunk = os.read(p.stderr.fileno(), 65536)
                    if chunk:
                        err += chunk
                    else:
                        p.stderr.close()
            if not r and p.poll() is not None:
                break
            if not fds and p.poll() is not None:
                break
            if time.monotonic() - t0 > timeout:
                kill_process_group(p)
                break
        p.wait()
        if not p.stderr.closed:
            err += p.stderr.read()
    finally:
        kill_process_group(p)
        p.wait()
        unregister_child(p)
        os.close(master)
    return Res(p.returncode, out.decode("utf-8", "replace").replace("\r\n", "\n"), err.decode("utf-8", "replace"))


def make_file(name: str, size: int, seed: int = 42):
    def f(ctx) -> Res:
        path = Path(ctx.work) / name
        rnd = random.Random(seed)
        h = hashlib.sha256()
        with open(path, "wb") as out:
            left = size
            while left:
                n = min(left, 1 << 20)
                b = rnd.randbytes(n)
                h.update(b)
                out.write(b)
                left -= n
        ctx.vars[f"sha_{name.replace('.', '_')}"] = h.hexdigest()
        return Res(0, f"{name}: {size} bytes\n")
    return f


def sha256_of(name: str):
    def f(ctx) -> Res:
        path = Path(ctx.work) / name
        if not path.exists():
            return Res(1, "", f"{name} missing")
        h = hashlib.sha256()
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
        return Res(0, h.hexdigest() + "\n", data=None)
    return f


def local_get(port_var: str, path: str, n: int = 1, host: str = "127.0.0.1", timeout: float = 15):
    """GET http://host:${port}/path `n` times concurrently; stdout is a JSON
    summary of distinct (status, body) pairs so concurrency does not add noise."""
    def f(ctx) -> Res:
        url = f"http://{host}:{ctx.vars[port_var]}{ctx.expand(path)}"

        def one(_):
            try:
                with urllib.request.urlopen(url, timeout=timeout) as r:
                    return r.status, r.read().decode("utf-8", "replace").strip()
            except Exception as e:  # noqa: BLE001 - recorded as a result
                return 0, f"{type(e).__name__}"

        with concurrent.futures.ThreadPoolExecutor(max_workers=n) as ex:
            results = list(ex.map(one, range(n)))
        summary = {"requests": n, "ok": sum(1 for s, _ in results if s == 200),
                   "distinct": sorted({json.dumps([s, b]) for s, b in results})}
        return Res(0 if summary["ok"] == n else 1, json.dumps(summary), data=summary)
    return f


def attach_roundtrip(ctx, args: list[str], send: str, expect: str, env=None, timeout: float = 30, verbose: bool = False) -> Res:
    """`kubectl attach -i`: wait until the stream is up (kubectl prints its prompt hint on
    stderr), then write `send` and wait for `expect` on stdout; stdin stays open throughout."""
    with defer_signals():
        p = subprocess.Popen(ctx.kubectl(*ctx.expand(args), verbose=verbose), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, env=ctx.env(env), cwd=ctx.work, start_new_session=True)
        register_child(p, pgid=p.pid)
    out, err = b"", b""
    sent = False
    deadline = time.monotonic() + timeout
    assert p.stdin and p.stdout and p.stderr
    while time.monotonic() < deadline and expect.encode() not in out:
        r, _, _ = select.select([p.stdout, p.stderr], [], [], 0.2)
        for fh in r:
            chunk = os.read(fh.fileno(), 65536)
            if fh is p.stdout:
                out += chunk
            else:
                err += chunk
        if not sent and (b"press enter" in err or time.monotonic() > deadline - timeout + 3):
            p.stdin.write(send.encode())
            p.stdin.flush()
            sent = True
        if p.poll() is not None:
            break
    ok = expect.encode() in out
    try:
        os.killpg(p.pid, signal.SIGINT)
        p.wait(timeout=5)
    except (ProcessLookupError, subprocess.TimeoutExpired):
        kill_process_group(p)
        p.wait()
    unregister_child(p)
    # Drain what kubectl logged after the round trip (the -v=8 upgrade lines are early, but be complete).
    for fh, buf in ((p.stderr, "err"),):
        try:
            rest = fh.read()
        except (OSError, ValueError):
            rest = b""
        err += rest or b""
    return Res(0 if ok else 1, out.decode("utf-8", "replace"), err.decode("utf-8", "replace"))
