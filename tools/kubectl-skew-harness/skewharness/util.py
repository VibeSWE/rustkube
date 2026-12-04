"""Small shared helpers: atomic writes, child-process tracking and klog parsing."""

from __future__ import annotations

import os
import re
import signal
import subprocess
import sys
import tempfile
import threading
from contextlib import contextmanager
from pathlib import Path


def atomic_write_text(path: Path, text: str, mode: int | None = None) -> None:
    """Write `text` to `path` via a temp file in the same directory + os.replace,
    so a reader (or an interrupted run) never sees a half-written file."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(fd, "w") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        if mode is not None:
            os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


# ---- signals ------------------------------------------------------------------------


class Interrupted(BaseException):
    """Raised in the main thread by SIGTERM / SIGINT (BaseException so that no
    step-level ``except Exception`` swallows it)."""

    def __init__(self, signum: int):
        super().__init__(signal.Signals(signum).name)
        self.signum = signum

    @property
    def exit_code(self) -> int:
        return 128 + self.signum  # 143 for SIGTERM, 130 for SIGINT


_ACTIVE_GUARDS: list[SignalGuard] = []


class SignalGuard:
    """SIGTERM/SIGINT -> ``Interrupted`` once. Inside ``deferred()`` (cleanup or
    atomic spawn+register) the signal is held back and raised when the block
    ends, so cleanup of run-owned objects and child registration are never cut
    short; further signals are ignored."""

    SIGNALS = (signal.SIGTERM, signal.SIGINT)

    def __init__(self) -> None:
        self.received: int | None = None
        self._depth = 0
        self._raised = False
        self._old: dict = {}

    def _handler(self, signum, frame):
        if self.received is None:
            self.received = signum
        if self._raised or self._depth:
            print(f"kubectl-skew-harness: {signal.Signals(signum).name} received, cleaning up ...", file=sys.stderr)
            return
        self._raised = True
        raise Interrupted(signum)

    def __enter__(self) -> SignalGuard:
        for s in self.SIGNALS:
            self._old[s] = signal.signal(s, self._handler)
        _ACTIVE_GUARDS.append(self)
        return self

    def __exit__(self, *exc) -> None:
        if _ACTIVE_GUARDS and _ACTIVE_GUARDS[-1] is self:
            _ACTIVE_GUARDS.pop()
        elif self in _ACTIVE_GUARDS:
            _ACTIVE_GUARDS.remove(self)
        for s, h in self._old.items():
            signal.signal(s, h)

    @contextmanager
    def deferred(self):
        self._depth += 1
        try:
            yield
        finally:
            self._depth -= 1
            if not self._depth and self.received is not None and not self._raised:
                self._raised = True
                raise Interrupted(self.received)


@contextmanager
def defer_signals():
    """Defer SIGTERM/SIGINT across an atomic critical section (such as
    ``Popen`` + ``register_child``) when a ``SignalGuard`` is active on the
    main thread, raising any pending ``Interrupted`` immediately on exit."""
    guard = _ACTIVE_GUARDS[-1] if (_ACTIVE_GUARDS and threading.current_thread() is threading.main_thread()) else None
    if guard is None:
        yield
        return
    with guard.deferred():
        yield


# ---- child processes -----------------------------------------------------------
#
# Every long-lived child the harness starts in its own session (background
# kubectl, pty/attach helpers) is registered here, so a SIGTERM/SIGINT handler
# can terminate whole process groups before the run's cleanup deletes the
# namespaces they talk to. (subprocess.run() children are killed by
# subprocess.run itself when the interrupt exception propagates.)

_CHILDREN: set[subprocess.Popen] = set()
_LOCK = threading.Lock()


def _own_group(p: subprocess.Popen) -> int | None:
    """The child's process group id, or None when it shares ours (never killpg that)."""
    try:
        pgid = os.getpgid(p.pid)
    except (ProcessLookupError, PermissionError):
        return p.pid  # reaped already; every caller starts its children with start_new_session
    return None if pgid == os.getpgrp() else pgid


def register_child(p: subprocess.Popen, pgid: int | None = None) -> subprocess.Popen:
    """Track a child and remember its process group id *at spawn time*, so the
    whole group can still be signalled after the group leader has exited."""
    p._skew_pgid = pgid if pgid is not None else _own_group(p)  # type: ignore[attr-defined]
    with _LOCK:
        _CHILDREN.add(p)
    return p


def unregister_child(p: subprocess.Popen) -> None:
    with _LOCK:
        _CHILDREN.discard(p)


def child_pgid(p: subprocess.Popen) -> int | None:
    if hasattr(p, "_skew_pgid"):
        return p._skew_pgid  # type: ignore[attr-defined]
    pgid = _own_group(p)
    p._skew_pgid = pgid  # type: ignore[attr-defined]
    return pgid


def kill_process_group(p: subprocess.Popen, sig: int = signal.SIGKILL) -> None:
    """Signal the child's whole process group (the pgid recorded at spawn time),
    whether or not the group leader is still running: a worker the leader forked
    must not outlive an exited leader. Falls back to the leader alone only when
    the child shares the harness' own process group."""
    pgid = child_pgid(p)
    if pgid is not None:
        try:
            os.killpg(pgid, sig)
            return
        except ProcessLookupError:
            return  # nothing left in the group (the leader included)
        except PermissionError:
            pass
    if p.poll() is None:
        try:
            p.send_signal(sig)
        except ProcessLookupError:
            pass


def group_alive(pgid: int | None) -> bool:
    if pgid is None:
        return False
    try:
        os.killpg(pgid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def kill_children(grace: float = 2.0) -> int:
    """SIGTERM every registered child's process group (even when its leader has
    already exited), then SIGKILL whatever is left of each group. Returns how many
    leaders were still alive."""
    with _LOCK:
        procs = list(_CHILDREN)
        _CHILDREN.clear()
    alive = [p for p in procs if p.poll() is None]
    for p in procs:
        kill_process_group(p, signal.SIGTERM)
    for p in alive:
        try:
            p.wait(timeout=grace)
        except subprocess.TimeoutExpired:
            pass
    for p in procs:
        kill_process_group(p, signal.SIGKILL)  # stragglers, incl. workers of an exited leader
        try:
            p.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass
    return len(alive)


def run_in_group(cmd: list[str], input: str | None, timeout: float | None, env: dict, cwd) -> tuple[int | None, str, str]:
    """``subprocess.run`` for client commands, but in a session of its own: on a
    timeout or an interrupt the *whole process group* is killed (not just the
    leader, as ``subprocess.run`` does). Returns (rc or None on timeout, stdout, stderr)."""
    p: subprocess.Popen | None = None
    try:
        with defer_signals():
            p = subprocess.Popen(cmd, stdin=subprocess.PIPE if input is not None else None, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                 text=True, env=env, cwd=cwd, start_new_session=True)
            register_child(p, pgid=p.pid)
        try:
            out, err = p.communicate(input, timeout=timeout)
            return p.returncode, out, err
        except subprocess.TimeoutExpired:
            kill_process_group(p, signal.SIGKILL)
            try:
                out, err = p.communicate(timeout=5)
            except subprocess.TimeoutExpired:  # a grandchild escaped the group and holds the pipes
                p.kill()
                out, err = "", ""
            return None, out or "", err or ""
    except BaseException:
        if p is not None:
            kill_process_group(p, signal.SIGKILL)
            p.wait()
        raise
    finally:
        if p is not None:
            kill_process_group(p, signal.SIGKILL)  # workers of an exited leader
            for pipe in (p.stdin, p.stdout, p.stderr):
                if pipe is not None:
                    try:
                        pipe.close()
                    except OSError:
                        pass
            unregister_child(p)


# ---- klog (kubectl -v=N) ----------------------------------------------------------

KLOG_HEADER = re.compile(r"^[IWEF]\d{4} \d{2}:\d{2}:\d{2}\.\d{6}\s+\d+ [\w.-]+:\d+\] ")
_REQ = re.compile(r'"Request" verb="(?P<verb>\w+)" url="(?P<url>[^"]*)"')
_RESP = re.compile(r'"Response" status="(?P<status>[^"]*)"')
STREAM_SUBRESOURCES = ("/exec", "/attach", "/portforward")


def split_klog(text: str) -> tuple[list[str], str]:
    """Split kubectl stderr into klog entries (header line + tab-indented / ` >`
    continuation lines) and the remaining, non-log stderr."""
    entries: list[str] = []
    rest: list[str] = []
    cur: list[str] | None = None
    for line in text.split("\n"):
        if KLOG_HEADER.match(line):
            if cur is not None:
                entries.append("\n".join(cur))
            cur = [line]
        elif cur is not None and (line.startswith("\t") or line.startswith(" >")):
            cur.append(line)
        else:
            if cur is not None:
                entries.append("\n".join(cur))
                cur = None
            rest.append(line)
    if cur is not None:
        entries.append("\n".join(cur))
    return entries, "\n".join(rest)


def _headers(entry: str) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for line in entry.split("\n")[1:]:
        line = line.strip()
        if ":" in line and not line.startswith(">"):
            k, v = line.split(":", 1)
            out.setdefault(k.strip().lower(), []).append(v.strip())
    return out


def transport_evidence(stderr: str) -> dict:
    """What streaming transport kubectl really negotiated, from `-v=8` logs.

    kubectl silently falls back from WebSocket to SPDY when the upgrade fails,
    so a broken WebSocket server would otherwise pass every exec/attach/
    port-forward check. Each upgrade attempt on an exec/attach/portforward URL is
    recorded as {"offered": websocket|spdy, "status", "upgrade", "protocol"}."""
    entries, _ = split_klog(stderr)
    attempts: list[dict] = []
    pending: dict | None = None
    for e in entries:
        m = _REQ.search(e)
        if m:
            url = m.group("url").split("?")[0]
            if url.endswith(STREAM_SUBRESOURCES):
                h = _headers(e)
                offered = "websocket" if "sec-websocket-protocol" in h else ("spdy" if "x-stream-protocol-version" in h else "unknown")
                pending = {"subresource": url.rsplit("/", 1)[-1], "offered": offered,
                           "offered_protocols": h.get("sec-websocket-protocol") or h.get("x-stream-protocol-version") or []}
                attempts.append(pending)
            else:
                pending = None
            continue
        m = _RESP.search(e)
        if m and pending is not None and "status" not in pending:
            h = _headers(e)
            pending["status"] = m.group("status")
            upgrade = (h.get("upgrade") or [""])[0]
            pending["upgrade"] = "websocket" if upgrade.lower() == "websocket" else upgrade
            pending["protocol"] = (h.get("sec-websocket-protocol") or h.get("x-stream-protocol-version") or [""])[0]
            pending = None
    for a in attempts:
        a.setdefault("status", "<no response>")
        a.setdefault("upgrade", "")
        a.setdefault("protocol", "")
    ok = [a for a in attempts if a["status"].startswith("101")]
    negotiated = None
    if ok:
        negotiated = "websocket" if ok[-1]["upgrade"] == "websocket" else ("spdy" if ok[-1]["upgrade"].upper().startswith("SPDY") else ok[-1]["upgrade"])
    return {
        "negotiated": negotiated,
        "protocol": ok[-1]["protocol"] if ok else None,
        "attempts": [{k: a[k] for k in ("subresource", "offered", "status", "upgrade", "protocol")} for a in attempts],
        "fallback": len(attempts) > 1 and attempts[0]["offered"] != attempts[-1]["offered"],
    }


def strip_klog(stderr: str) -> str:
    return split_klog(stderr)[1]
