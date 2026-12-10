#!/usr/bin/env python3
"""Supervised release build + hand-over for the release kubectl gates' `run.sh`
(`test-kubectl-logs`, `test-kubectl-exec-attach-cp`,
`test-kubectl-port-forward-proxy`).

    rk_release_build.py --gate <name> --repo-root <dir> -- <driver.py> [driver args...]

`run.sh` `exec`s this, so the caller-visible PID of `run.sh` IS this
supervisor for the whole build:

  0. Inherited signal state is never trusted (`reset_inherited_signals`):
     SIGCHLD is reset to SIG_DFL (an inherited SIG_IGN would make the kernel
     auto-reap Cargo -> `ChildProcessError`), and SIGTERM / SIGINT / SIGHUP /
     SIGCHLD are UNBLOCKED (an inherited blocked SIGTERM would let the build
     finish after a cancel) -- after our handlers are installed, so a signal
     already pending is delivered to them and cancels before Cargo starts.
     Cargo itself starts with default dispositions and an empty signal mask.
  1. SIGINT / SIGTERM (and SIGHUP unless inherited as ignored, e.g. `nohup`)
     handlers (+ `set_wakeup_fd`) and PR_SET_CHILD_SUBREAPER are in place
     BEFORE Cargo is spawned; Cargo runs in its own session.
  2. A signal (to this PID alone, or to the caller's process group) is
     forwarded to Cargo's whole process group while the Cargo leader is still
     unreaped (its PGID cannot be recycled), escalated to SIGKILL after
     `TERM_GRACE_S`, and only then is the leader reaped; every remaining
     descendant (adopted via the subreaper, e.g. a build script that
     `setsid()`ed) is killed and reaped until ECHILD. Exit 130 / 143.
  3. After a successful build, SIGINT / SIGTERM are BLOCKED (a late signal
     stays pending across `execve`) and this process `exec`s
     `python3 <driver.py> [driver args...] --bin-dir <target>/release`, whose
     `rk_release.main_for` installs its handlers and only then unblocks them.

Runtime verdicts never rely on Python `assert` (safe under PYTHONOPTIMIZE).
"""

from __future__ import annotations

import ctypes
import fcntl
import os
import select
import signal
import subprocess
import sys
import time

PR_SET_CHILD_SUBREAPER = 36
#: Signals whose inherited mask / disposition the supervisor resets before Cargo.
UNBLOCK_SIGNALS = frozenset({signal.SIGTERM, signal.SIGINT, signal.SIGHUP, signal.SIGCHLD})
#: Reset to SIG_DFL in Cargo (between fork and exec), whatever was inherited.
CHILD_DEFAULT_SIGNALS = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP, signal.SIGCHLD, signal.SIGQUIT, signal.SIGPIPE)
TERM_GRACE_S = 5.0
KILL_WAIT_S = 5.0
#: The release binaries every mode of the gates may need.
PACKAGES = ("rustkube-server-single", "rustkube-anchor", "rustkube-rt")


def cargo_argv() -> list[str]:
    argv = ["cargo", "build", "--release", "--locked"]
    for p in PACKAGES:
        argv += ["-p", p]
    return [*argv, "--bins"]


class Supervisor:
    def __init__(self) -> None:
        self.sig = 0
        self.r_sig, self.w_sig = os.pipe()
        for fd in (self.r_sig, self.w_sig):
            fcntl.fcntl(fd, fcntl.F_SETFL, fcntl.fcntl(fd, fcntl.F_GETFL) | os.O_NONBLOCK)
        signal.set_wakeup_fd(self.w_sig, warn_on_full_buffer=False)
        # SIGCHLD=SIG_IGN (inherited) would auto-reap Cargo: waitpid -> ChildProcessError.
        signal.signal(signal.SIGCHLD, signal.SIG_DFL)
        signal.signal(signal.SIGINT, self._on_sig)
        signal.signal(signal.SIGTERM, self._on_sig)
        if signal.getsignal(signal.SIGHUP) != signal.SIG_IGN:  # keep `nohup` semantics
            signal.signal(signal.SIGHUP, self._on_sig)
        # Handlers first, THEN unblock: a signal pending from an inherited blocked
        # mask is delivered to `_on_sig` and cancels before Cargo is spawned.
        signal.pthread_sigmask(signal.SIG_UNBLOCK, UNBLOCK_SIGNALS)
        libc = ctypes.CDLL(None, use_errno=True)
        if libc.prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) != 0:
            err = ctypes.get_errno()
            raise OSError(err, f"prctl(PR_SET_CHILD_SUBREAPER) failed: {os.strerror(err)}")

    def _on_sig(self, signum: int, _frame: object) -> None:
        if not self.sig:
            self.sig = signum

    def pause(self, timeout: float) -> None:
        if timeout > 0:
            try:
                select.select([self.r_sig], [], [], timeout)
            except InterruptedError:
                pass
        try:
            os.read(self.r_sig, 1024)
        except OSError:
            pass


def leader_exited(pid: int) -> bool:
    """Exited (unreaped: `WNOWAIT`), or already gone."""
    try:
        r = os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
    except ChildProcessError:
        return True
    return r is not None and r.si_pid != 0


def _stat_fields(pid: int) -> list[bytes] | None:
    try:
        with open(f"/proc/{pid}/stat", "rb") as fh:
            raw = fh.read()
        return raw[raw.rindex(b")") + 2 :].split(b" ")
    except (OSError, ValueError):
        return None


def live_pids(pred) -> list[int]:  # noqa: ANN001 - (pid, ppid, pgid) -> bool
    out = []
    try:
        names = os.listdir("/proc")
    except OSError:
        return out
    for name in names:
        if not name.isdigit():
            continue
        f = _stat_fields(int(name))
        if not f or len(f) < 3 or f[0] in (b"Z", b"X"):
            continue
        try:
            if pred(int(name), int(f[1]), int(f[2])):
                out.append(int(name))
        except ValueError:
            continue
    return out


def group_live(pgid: int) -> bool:
    """The leader still runs, or (exited, unreaped) a member of its group does."""
    return not leader_exited(pgid) or bool(live_pids(lambda p, _pp, g: g == pgid and p != pgid))


def killpg_quiet(pgid: int, sig: int) -> None:
    try:
        os.killpg(pgid, sig)
    except (ProcessLookupError, PermissionError):
        pass


def _child_signal_defaults() -> None:
    """Between fork and exec of Cargo: default dispositions, empty mask."""
    for s in CHILD_DEFAULT_SIGNALS:
        signal.signal(s, signal.SIG_DFL)
    signal.pthread_sigmask(signal.SIG_SETMASK, set())


def run_build(sup: Supervisor, argv: list[str], cwd: str) -> int | None:
    """Run the build in its own session; its exit code, or None if cancelled."""
    if sup.sig:
        return None
    proc = subprocess.Popen(argv, cwd=cwd, stdin=subprocess.DEVNULL, start_new_session=True, preexec_fn=_child_signal_defaults)
    pid = proc.pid
    while not sup.sig and not leader_exited(pid):
        sup.pause(0.05)
    # The leader is still unreaped here: its PGID is pinned while we signal it.
    if sup.sig or group_live(pid):
        killpg_quiet(pid, sup.sig or signal.SIGTERM)
        deadline = time.monotonic() + TERM_GRACE_S
        while group_live(pid) and time.monotonic() < deadline:
            sup.pause(0.05)
        deadline = time.monotonic() + KILL_WAIT_S
        while group_live(pid) and time.monotonic() < deadline:
            killpg_quiet(pid, signal.SIGKILL)
            time.sleep(0.01)
    _wpid, status = os.waitpid(pid, 0)
    proc.returncode = os.waitstatus_to_exitcode(status)
    if sup.sig:
        return None
    rc = proc.returncode
    return 128 - rc if rc < 0 else rc


def reap_all_descendants() -> None:
    """Kill (TERM, then KILL after 0.5 s) and reap every remaining adopted
    descendant until ECHILD (never blocking on one adopted later)."""
    me = os.getpid()
    sent_term: set[int] = set()
    term_deadline = time.monotonic() + 0.5
    while True:
        try:
            wpid, _status = os.waitpid(-1, os.WNOHANG)
        except ChildProcessError:
            return
        if wpid > 0:
            continue
        now = time.monotonic()
        for cp in live_pids(lambda _p, pp, _g: pp == me):
            if now < term_deadline and cp in sent_term:
                continue
            sig = signal.SIGKILL if now >= term_deadline else signal.SIGTERM
            sent_term.add(cp)
            try:
                os.kill(cp, sig)
            except (ProcessLookupError, PermissionError):
                pass
        time.sleep(0.01)


def release_bin_dir(repo_root: str) -> str:
    target = os.environ.get("CARGO_TARGET_DIR") or "target"
    return os.path.join(repo_root, target, "release")  # an absolute CARGO_TARGET_DIR wins in join


def parse(argv: list[str]) -> tuple[str, str, str, list[str]]:
    if "--" not in argv:
        raise SystemExit("usage: rk_release_build.py --gate <name> --repo-root <dir> -- <driver.py> [args...]")
    head, tail = argv[: argv.index("--")], argv[argv.index("--") + 1 :]
    opts = dict(zip(head[::2], head[1::2]))
    if len(head) % 2 or set(opts) != {"--gate", "--repo-root"} or not tail:
        raise SystemExit("usage: rk_release_build.py --gate <name> --repo-root <dir> -- <driver.py> [args...]")
    return opts["--gate"], opts["--repo-root"], tail[0], tail[1:]


def main(argv: list[str]) -> int:
    gate, repo_root, driver, driver_args = parse(argv)
    sup = Supervisor()
    try:
        cmd = cargo_argv()
        print(f"==> [{gate}] building release {', '.join(PACKAGES)} (supervised: {' '.join(cmd)})", file=sys.stderr, flush=True)
        rc = run_build(sup, cmd, repo_root)
    finally:
        reap_all_descendants()
    if rc is None or sup.sig:
        return 128 + (sup.sig or signal.SIGTERM)
    if rc != 0:
        return rc
    # Hand over to the driver. Blocked signals stay pending across execve; the
    # driver installs its handlers and only then unblocks (rk_release.main_for).
    signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGINT, signal.SIGTERM})
    if sup.sig:
        return 128 + sup.sig
    signal.set_wakeup_fd(-1)
    signal.signal(signal.SIGINT, signal.SIG_DFL)
    signal.signal(signal.SIGTERM, signal.SIG_DFL)
    if signal.getsignal(signal.SIGHUP) == sup._on_sig:
        signal.signal(signal.SIGHUP, signal.SIG_DFL)
    os.execv(sys.executable, [sys.executable, driver, *driver_args, "--bin-dir", release_bin_dir(repo_root)])
    return 127  # not reached


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
