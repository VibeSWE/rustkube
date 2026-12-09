#!/usr/bin/env python3
"""Phase-3 gate `test-upgrade-rollback-format`: RustKube N -> N+1 upgrade and rollback on one
data directory with on-disk format compatibility, driven through the shipped release
`rustkube-server-single` binary.

    boot 1  N    fresh data-dir: Namespace, ConfigMaps (enough bytes to recycle the WAL ring
                 and force checkpoints), Secrets, ServiceAccount, Role/RoleBinding,
                 ClusterRole/ClusterRoleBinding, a CRD + CRs, a Deployment -> SIGTERM (exit 0)
    boot 2  N+1  same data-dir: every object, UID and resourceVersion intact, CRD still
                 Established and serving its CRs, a watch resumed from N's last list
                 resourceVersion delivers N's last pre-stop write and N+1's first write in
                 order -> new writes (create, update, delete, new CR) -> SIGTERM (exit 0)
    boot 3  N    same data-dir (rollback): everything N+1 wrote is there, watch continuity
                 again, new writes succeed with higher resourceVersions -> SIGTERM (exit 0)
    then         on copies of the final data-dir: a WAL segment header and a checkpoint of a
                 future (unsupported) format version, and a bit-rotted segment header, each
                 make N exit non-zero with an actionable message and leave every byte of the
                 data-dir untouched; a compatible minor WAL revision still boots and serves all.

After every clean stop the store is inspected offline (`format_inspect.py`): every WAL
segment records format v2, the frame chain is gap-free with valid CRCs, and every
checkpoint verifies. `--bin-dir-n1` defaults to `--bin-dir-n` (self-upgrade compatibility);
pass an older release as `--bin-dir-n` to qualify a real N -> N+1 pair.

    tools/upgrade-rollback-format/run.sh --bin-dir-n target/release [--bin-dir-n1 <dir>]

Prints `PASS test-upgrade-rollback-format ...` and writes `report.json` on success.
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import errno
import hashlib
import http.client
import json
import os
import pathlib
import re
import secrets
import shutil
import signal
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Iterator

HERE = pathlib.Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import format_inspect as fi  # noqa: E402

GATE = "test-upgrade-rollback-format"
NS = "urf"
NODE_NAME = "urf-node"
CRD_GROUP = "urf.example.com"
CRD_PLURAL = "widgets"
CRD_NAME = f"{CRD_PLURAL}.{CRD_GROUP}"
SERVER_BIN = "rustkube-server-single"


class GateError(RuntimeError):
    """A gate check failed."""


class SignalInterrupt(GateError):
    """SIGTERM or SIGINT received; unwinds through finally for process-group cleanup."""

    def __init__(self, signum: int) -> None:
        super().__init__(f"interrupted by signal {signum}")
        self.signum = signum


_DEFER_DEPTH = 0
_PENDING_SIGNAL: int | None = None


def _handle_signal(signum: int, _frame: Any) -> None:
    global _PENDING_SIGNAL
    if _DEFER_DEPTH > 0:
        if _PENDING_SIGNAL is None:
            _PENDING_SIGNAL = signum
        return
    raise SignalInterrupt(signum)


@contextlib.contextmanager
def defer_signals(*, reraise: bool = True) -> Iterator[None]:
    """Defer SIGTERM/SIGINT interruption across a critical section (such as spawning and
    registering a child process in `Boot.start` or running teardown cleanup).

    Uses handler-level deferral (never `SIG_BLOCK` across `Popen`, which would leave
    `SIGTERM` blocked in the spawned server) so signals cannot interrupt between `Popen`
    and `self.proc` registration or abort `Boot.kill()` / teardown.
    """
    global _DEFER_DEPTH, _PENDING_SIGNAL
    _DEFER_DEPTH += 1
    try:
        yield
    finally:
        _DEFER_DEPTH -= 1
        if _DEFER_DEPTH == 0 and reraise and _PENDING_SIGNAL is not None:
            sig = _PENDING_SIGNAL
            _PENDING_SIGNAL = None
            raise SignalInterrupt(sig)


@contextlib.contextmanager
def install_signal_handlers() -> Iterator[None]:
    """Ensure SIGTERM and SIGINT raise SignalInterrupt so finally cleans up server pgrps."""
    global _PENDING_SIGNAL
    prev_pending = _PENDING_SIGNAL
    _PENDING_SIGNAL = None
    prev_term = signal.signal(signal.SIGTERM, _handle_signal)
    prev_int = signal.signal(signal.SIGINT, _handle_signal)
    try:
        yield
    finally:
        signal.signal(signal.SIGTERM, prev_term)
        signal.signal(signal.SIGINT, prev_int)
        _PENDING_SIGNAL = prev_pending


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        written = os.write(fd, view)
        if written <= 0:
            raise OSError("short write")
        view = view[written:]


def validate_report_out(dest: pathlib.Path) -> None:
    """Refuse symlink or directory targets for --report-out before starting servers."""
    if dest.is_symlink():
        raise GateError(f"--report-out must not be a symlink: {dest}")
    if dest.exists() and dest.is_dir():
        raise GateError(f"--report-out must not be a directory: {dest}")
    if dest.parent.is_symlink():
        raise GateError(f"--report-out parent must not be a symlink: {dest.parent}")


def atomic_write_json(dest: pathlib.Path, report: dict[str, Any]) -> None:
    """Write JSON to `dest` via an exclusive 0600 temp file + fsync + atomic os.replace,
    refusing symlinks on the target and its parent directory."""
    validate_report_out(dest)
    parent = dest.parent
    if not parent.exists():
        parent.mkdir(parents=True, exist_ok=True)
    if parent.is_symlink():
        raise GateError(f"--report-out parent must not be a symlink: {parent}")
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0)
    try:
        dir_fd = os.open(parent, dir_flags)
    except OSError as e:
        raise GateError(f"cannot open report parent directory {parent}: {e}") from None
    tmp_name: str | None = None
    try:
        _refuse_non_regular_target(dest.name, dir_fd, dest)
        payload = (json.dumps(report, indent=2) + "\n").encode("utf-8")
        open_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        fd = -1
        for _ in range(16):
            candidate = f".{dest.name}.{os.getpid()}.{secrets.token_hex(8)}.tmp"
            try:
                fd = os.open(candidate, open_flags, 0o600, dir_fd=dir_fd)
                tmp_name = candidate
                break
            except FileExistsError:
                continue
        if fd < 0 or tmp_name is None:
            raise GateError(f"failed to create exclusive temp file for {dest}")
        try:
            _write_all(fd, payload)
            os.fsync(fd)
        finally:
            os.close(fd)
        _refuse_non_regular_target(dest.name, dir_fd, dest)
        os.replace(tmp_name, dest.name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        tmp_name = None
        os.fsync(dir_fd)
    except OSError as e:
        raise GateError(f"failed to write report {dest}: {e}") from None
    finally:
        if tmp_name is not None:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass
        os.close(dir_fd)


PASSING_RESULTS = ("PASS", "PASS_SCOPED")
# Report files that currently hold a passing verdict, and the report object they hold. Any
# non-zero gate exit retracts them (`retract_published_pass`), so a passing report never
# survives beside a failing exit status.
_PUBLISHED_PASS: list[pathlib.Path] = []
_PUBLISHED_REPORT: dict[str, Any] | None = None


def _mark_fail(report: dict[str, Any], reason: str) -> None:
    report["result"] = "FAIL"
    report["counts_for_gate"] = False
    report.setdefault("error", reason)


@contextlib.contextmanager
def _signals_blocked() -> Iterator[None]:
    """Block SIGTERM/SIGINT at the OS level for a short, child-free critical section (never
    across `Popen`), so a default-disposition signal cannot kill us mid-retraction."""
    sigs = {signal.SIGTERM, signal.SIGINT}
    mask = getattr(signal, "pthread_sigmask", None)
    old = mask(signal.SIG_BLOCK, sigs) if mask is not None else None
    try:
        yield
    finally:
        if mask is not None and old is not None:
            mask(signal.SIG_SETMASK, old)


def retract_published_pass(reason: str) -> None:
    """Downgrade every report file published with a passing verdict to `FAIL` (`reason`);
    a file that cannot be rewritten is unlinked so no passing verdict survives."""
    global _PUBLISHED_REPORT
    with _signals_blocked():
        report = _PUBLISHED_REPORT
        paths = list(_PUBLISHED_PASS)
        _PUBLISHED_PASS.clear()
        _PUBLISHED_REPORT = None
        if report is None or not paths:
            return
        _mark_fail(report, reason)
        for path in paths:
            try:
                atomic_write_json(path, report)
                continue
            except (GateError, OSError) as e:
                log(f"CLEANUP ERROR: cannot downgrade passing report {path}: {e}; unlinking it")
            try:
                os.unlink(path)
            except FileNotFoundError:
                pass
            except OSError as e:
                log(f"CLEANUP ERROR: cannot unlink passing report {path}: {e}")


def publish_reports(report: dict[str, Any], targets: list[pathlib.Path]) -> list[str]:
    """Write `report` to each target in order (`--report-out` first, then the work-dir copy).

    If a write fails while the verdict is passing, the verdict is downgraded to `FAIL`
    BEFORE any later target is written, and every target already holding the passing
    verdict is retracted, so no report file ever keeps a passing verdict beside a failing
    exit. Returns the write errors (never raises)."""
    global _PUBLISHED_REPORT
    errors: list[str] = []
    for path in targets:
        try:
            atomic_write_json(path, report)
        except (GateError, OSError) as e:
            msg = f"cannot write report {path}: {e}"
            log(f"CLEANUP ERROR: {msg}")
            errors.append(msg)
            if report.get("result") in PASSING_RESULTS:
                report["cleanup_errors"] = list(errors)
                _mark_fail(report, msg)
                retract_published_pass(msg)
            continue
        if report.get("result") in PASSING_RESULTS:
            _PUBLISHED_REPORT = report
            _PUBLISHED_PASS.append(path)
    return errors


def _refuse_non_regular_target(name: str, dir_fd: int, display: pathlib.Path) -> None:
    try:
        st = os.lstat(name, dir_fd=dir_fd)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(st.st_mode):
        raise GateError(f"refusing to overwrite symlink report target: {display}")
    if not stat.S_ISREG(st.st_mode):
        raise GateError(f"refusing to overwrite non-regular report target: {display}")


MIXED_QUORUM_SCOPE = "mixed-version-quorum"


def mixed_quorum_credit(path: pathlib.Path, binaries: dict[str, Any]) -> str | None:
    """None when the `test_mixed_quorum.py` report at `path` proves the mixed-version
    quorum for THIS run's N / N+1 pair (same sha256s), else why it does not."""
    try:
        rep = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        return f"unreadable: {e}"
    if not isinstance(rep, dict):
        return "not a JSON object"
    if rep.get("gate") != GATE or rep.get("scope") != MIXED_QUORUM_SCOPE:
        return f"not a {GATE} {MIXED_QUORUM_SCOPE} report"
    if rep.get("result") != "PASS" or rep.get("counts_for_gate") is not True:
        return f"result {rep.get('result')}, counts_for_gate {rep.get('counts_for_gate')}"
    theirs = rep.get("binaries") if isinstance(rep.get("binaries"), dict) else {}
    for k in ("n", "n1"):
        want = (binaries.get(k) or {}).get("sha256")
        got = (theirs.get(k) or {}).get("sha256") if isinstance(theirs.get(k), dict) else None
        if not want or got != want:
            return f"binary {k} sha256 {got} does not match this run's {want}"
    return None


def gate_eligibility(args: argparse.Namespace, *, crd_served: bool,
                     binaries: dict[str, Any] | None = None) -> tuple[bool, list[str]]:
    """Determine whether this run qualifies for full Phase-3 gate credit.

    `test-upgrade-rollback-format` also requires a 3-voter HA mixed-version quorum rolling
    upgrade/downgrade (`test_mixed_quorum.py`): without a passing `--mixed-quorum-report`
    for the same N / N+1 binaries this single-node harness reports `counts_for_gate:
    false`, and any scoped/partial opt-out (`--allow-no-crd-api`, `--skip-negative`,
    `--allow-volatile-wal`) is also recorded explicitly.
    """
    reasons: list[str] = []
    mixed = getattr(args, "mixed_quorum_report", None)
    if mixed is None:
        reasons.append("single-node-only: three-node-ha mixed-version quorum not exercised "
                       "(pass --mixed-quorum-report)")
    else:
        why = mixed_quorum_credit(mixed, binaries or {})
        if why is not None:
            reasons.append(f"mixed-quorum-report rejected: {why}")
    if not crd_served:
        reasons.append("crd-api-not-served: apiextensions.k8s.io/v1 skipped via --allow-no-crd-api")
    elif args.allow_no_crd_api:
        reasons.append("allow-no-crd-api: flag enabled")
    if args.skip_negative:
        reasons.append("skip-negative: fail-closed negative boots skipped")
    if args.allow_volatile_wal:
        reasons.append("allow-volatile-wal: durable filesystem check disabled")
    return len(reasons) == 0, reasons


def _unescape_mountinfo(raw: str) -> str:
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), raw)


def find_leaked_mounts(root: pathlib.Path, mountinfo: pathlib.Path = pathlib.Path("/proc/self/mountinfo")) -> list[str]:
    """Return any mount points mounted at or underneath `root`.
    Raises GateError (fail closed) if the mount table cannot be inspected."""
    try:
        if not mountinfo.is_file():
            raise GateError(f"mount table is not a readable file: {mountinfo}")
        lines = mountinfo.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError as e:
        raise GateError(f"cannot read mount table {mountinfo}: {e}") from None
    resolved = os.path.realpath(str(root))
    prefix = resolved.rstrip("/") + "/"
    leaked: list[str] = []
    for line in lines:
        parts = line.split(" ")
        if len(parts) < 5:
            continue
        mp = _unescape_mountinfo(parts[4])
        if mp == resolved or mp.startswith(prefix):
            leaked.append(mp)
    return sorted(leaked)


def safe_rmtree(path: pathlib.Path, *, mountinfo: pathlib.Path = pathlib.Path("/proc/self/mountinfo")) -> None:
    """Recursively remove `path` ONLY after verifying no mount exists at or underneath it.
    Retains `path` and raises GateError if mount inspection fails or any mount is present."""
    leaked = find_leaked_mounts(path, mountinfo=mountinfo)
    if leaked:
        raise GateError(f"refusing to remove {path}: leaked mounts detected: {leaked}")
    try:
        shutil.rmtree(path)
    except OSError as e:
        raise GateError(f"failed to remove directory {path}: {e}") from None


def pgrp_alive(pgid: int) -> bool:
    """Return True if any process in process group `pgid` still exists."""
    try:
        os.killpg(pgid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError as e:
        return e.errno != errno.ESRCH


def log(msg: str) -> None:
    sys.stderr.write(f"[{time.strftime('%H:%M:%S')}] [upgrade-rollback] {msg}\n")
    sys.stderr.flush()


def check(cond: bool, msg: str) -> None:
    """`assert` that survives `PYTHONOPTIMIZE`."""
    if not cond:
        raise GateError(msg)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def default_work_root() -> pathlib.Path:
    env = os.environ.get("RK_URF_WORK_ROOT")
    if env:
        return pathlib.Path(env)
    return pathlib.Path.home() / ".cache" / "rustkube" / "upgrade-rollback-format"


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    desc = __doc__ or f"Phase-3 gate {GATE}: single-node N -> N+1 upgrade/rollback format check."
    p = argparse.ArgumentParser(description=desc, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--bin-dir-n", type=pathlib.Path, default=None,
                   help="dir holding release N rustkube-server-single (default: $RK_URF_BIN_DIR_N or target/release)")
    p.add_argument("--bin-dir-n1", type=pathlib.Path, default=None,
                   help="dir holding release N+1 (default: same as --bin-dir-n: self-upgrade check)")
    p.add_argument("--work-root", type=pathlib.Path, default=None,
                   help="parent of the per-run work dir (default: $RK_URF_WORK_ROOT or ~/.cache/rustkube/upgrade-rollback-format)")
    p.add_argument("--configmaps", type=int, default=96, help="ConfigMaps written by N (default 96)")
    p.add_argument("--configmap-bytes", type=int, default=48 * 1024, help="data bytes per ConfigMap (default 48 KiB)")
    p.add_argument("--wal-segment-mib", type=int, default=1)
    p.add_argument("--wal-slots", type=int, default=3)
    p.add_argument("--allow-volatile-wal", action="store_true", help="pass --allow-volatile-wal (work root on tmpfs)")
    p.add_argument("--ready-timeout", type=float, default=120.0)
    p.add_argument("--stop-timeout", type=float, default=60.0)
    p.add_argument("--negative-timeout", type=float, default=60.0)
    p.add_argument("--allow-no-crd-api", action="store_true",
                   help="if N does not serve apiextensions.k8s.io/v1, skip CRDs/CRs instead of failing "
                        "(reported as crd=not-served with counts_for_gate=false)")
    p.add_argument("--negative-against", choices=("n", "n1"), default="n",
                   help="binary that must fail closed on the faulted copies (default n; use n1 when N "
                        "predates the format guards)")
    p.add_argument("--skip-negative", action="store_true", help="skip the fail-closed boots (debugging only)")
    p.add_argument("--mixed-quorum-report", type=pathlib.Path, default=None,
                   help="passing test_mixed_quorum.py report for the same N / N+1 binaries "
                        "(required for counts_for_gate)")
    p.add_argument("--report-out", type=pathlib.Path, default=None,
                   help="optional path to write JSON report atomically (0600, refuses symlinks)")
    p.add_argument("--keep", action="store_true", help="keep the work dir after success")
    args = p.parse_args(argv)
    return finalize_args(args)


def finalize_args(args: argparse.Namespace) -> argparse.Namespace:
    if args.bin_dir_n is None:
        env = os.environ.get("RK_URF_BIN_DIR_N")
        args.bin_dir_n = pathlib.Path(env) if env else HERE.parent.parent / "target" / "release"
    if args.bin_dir_n1 is None:
        env = os.environ.get("RK_URF_BIN_DIR_N1")
        args.bin_dir_n1 = pathlib.Path(env) if env else args.bin_dir_n
    if args.work_root is None:
        args.work_root = default_work_root()
    if args.configmaps < 1 or args.configmap_bytes < 1:
        raise GateError("--configmaps and --configmap-bytes must be >= 1")
    if args.wal_segment_mib < 1 or args.wal_slots < 2:
        raise GateError("the server needs --wal-segment-mib >= 1 and --wal-slots >= 2")
    return args


def server_binary(bin_dir: pathlib.Path) -> pathlib.Path:
    path = bin_dir / SERVER_BIN
    if not path.is_file() or not os.access(path, os.X_OK):
        raise GateError(
            f"{path} is not an executable file; build it with "
            f"`tools/lib/build-rk.sh --default-profile gate` (prints the bin dir)"
        )
    return path.resolve()


def binary_identity(path: pathlib.Path) -> dict[str, str]:
    out = subprocess.run([str(path), "--version"], capture_output=True, text=True, timeout=30)
    check(out.returncode == 0, f"{path} --version failed (rc={out.returncode}): {(out.stderr or out.stdout).strip()}")
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    return {"path": str(path), "version": (out.stdout or out.stderr).strip(), "sha256": digest}


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


# ---------------------------------------------------------------------------
# HTTPS mTLS client (stdlib only)
# ---------------------------------------------------------------------------


def kubeconfig_tls(kubeconfig: pathlib.Path, out_dir: pathlib.Path) -> tuple[str, int, pathlib.Path, pathlib.Path, pathlib.Path]:
    text = kubeconfig.read_text()
    m = re.search(r"^\s*server:\s*[\"']?https://([^:/\"']+):(\d+)", text, re.M)
    if not m:
        raise GateError(f"no https server URL in {kubeconfig}")
    out_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(out_dir, 0o700)
    paths = []
    for key, name in (("certificate-authority-data", "ca.crt"), ("client-certificate-data", "client.crt"),
                      ("client-key-data", "client.key")):
        km = re.search(r"^\s*" + key + r":\s*[\"']?([A-Za-z0-9+/=]+)", text, re.M)
        if not km:
            raise GateError(f"{key} missing from {kubeconfig}")
        dest = out_dir / name
        if dest.is_symlink():
            raise GateError(f"refusing to write TLS material through symlink: {dest}")
        fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            _write_all(fd, base64.b64decode(km.group(1)))
        finally:
            os.close(fd)
        paths.append(dest)
    return m.group(1), int(m.group(2)), paths[0], paths[1], paths[2]


class Client:
    def __init__(self, host: str, port: int, ca: pathlib.Path, cert: pathlib.Path, key: pathlib.Path) -> None:
        self.host, self.port = host, port
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.load_verify_locations(cafile=str(ca))
        ctx.load_cert_chain(certfile=str(cert), keyfile=str(key))
        self.ctx = ctx

    def conn(self, timeout: float) -> http.client.HTTPSConnection:
        return http.client.HTTPSConnection(self.host, self.port, context=self.ctx, timeout=timeout)

    def request(self, method: str, path: str, body: Any = None, timeout: float = 30.0) -> tuple[int, Any]:
        c = self.conn(timeout)
        try:
            headers = {"Accept": "application/json"}
            payload = None
            if body is not None:
                payload = json.dumps(body, separators=(",", ":")).encode()
                headers["Content-Type"] = "application/json"
            c.request(method, path, body=payload, headers=headers)
            r = c.getresponse()
            data = r.read()
            try:
                doc = json.loads(data) if data else {}
            except ValueError:
                doc = {"raw": data.decode("utf-8", "replace")}
            return r.status, doc
        finally:
            c.close()

    def ok(self, method: str, path: str, body: Any = None, want: tuple[int, ...] = (200, 201)) -> dict[str, Any]:
        st, doc = self.request(method, path, body)
        if st not in want:
            raise GateError(f"{method} {path}: HTTP {st}: {json.dumps(doc)[:600]}")
        return doc

    def watch(self, path: str, rv: str, until: Callable[[list[dict[str, Any]]], bool],
              timeout_s: float = 30.0) -> list[dict[str, Any]]:
        """Streams `?watch=1&resourceVersion=rv` until `until(events)` or the server timeout."""
        sep = "&" if "?" in path else "?"
        q = f"{path}{sep}watch=1&resourceVersion={rv}&allowWatchBookmarks=false&timeoutSeconds={int(timeout_s)}"
        c = self.conn(timeout_s + 10)
        events: list[dict[str, Any]] = []
        try:
            c.request("GET", q, headers={"Accept": "application/json"})
            r = c.getresponse()
            if r.status != 200:
                raise GateError(f"watch {q}: HTTP {r.status}: {r.read()[:400]!r}")
            deadline = time.monotonic() + timeout_s
            while time.monotonic() < deadline:
                line = r.readline()
                if not line:
                    break
                line = line.strip()
                if not line:
                    continue
                events.append(json.loads(line))
                if until(events):
                    break
        finally:
            c.close()
        return events


# ---------------------------------------------------------------------------
# Server process
# ---------------------------------------------------------------------------


@dataclass
class Boot:
    label: str
    binary: pathlib.Path
    data_dir: pathlib.Path
    port: int
    log_path: pathlib.Path
    args: argparse.Namespace
    proc: subprocess.Popen[bytes] | None = None

    def command(self) -> list[str]:
        cmd = [
            str(self.binary), "server", "--single-node",
            "--data-dir", str(self.data_dir),
            "--bind-addr", f"127.0.0.1:{self.port}",
            "--no-metrics", "--node-name", NODE_NAME,
            "--fake-runtime", "--no-proxy",
            "--wal-segment-mib", str(self.args.wal_segment_mib),
            "--wal-slots", str(self.args.wal_slots),
            "--wal-fdatasync",
        ]
        if self.args.allow_volatile_wal:
            cmd.append("--allow-volatile-wal")
        return cmd

    def start(self) -> None:
        log(f"[{self.label}] start {self.binary.name} on {self.data_dir}")
        with open(self.log_path, "ab") as f:
            with defer_signals():
                if _PENDING_SIGNAL is not None:
                    return
                self.proc = subprocess.Popen(self.command(), stdout=f, stderr=subprocess.STDOUT,
                                             stdin=subprocess.DEVNULL, start_new_session=True)

    def log_text(self) -> str:
        try:
            return self.log_path.read_text(errors="replace")
        except OSError:
            return ""

    def wait_ready(self, tls_dir: pathlib.Path) -> Client:
        kubeconfig = self.data_dir / "admin.kubeconfig"
        deadline = time.monotonic() + self.args.ready_timeout
        last = "not started"
        client: Client | None = None
        while time.monotonic() < deadline:
            if self.proc is None or self.proc.poll() is not None:
                rc = None if self.proc is None else self.proc.returncode
                raise GateError(f"[{self.label}] server exited during startup (rc={rc}):\n{self.log_text()[-3000:]}")
            try:
                if client is None and kubeconfig.is_file() and kubeconfig.stat().st_size:
                    client = Client(*kubeconfig_tls(kubeconfig, tls_dir))
                if client is not None:
                    st, _ = client.request("GET", "/readyz", timeout=3)
                    if st == 200:
                        st, node = client.request("GET", f"/api/v1/nodes/{NODE_NAME}", timeout=3)
                        conds = {c.get("type"): c.get("status")
                                 for c in ((node.get("status") or {}).get("conditions") or [])} if st == 200 else {}
                        if conds.get("Ready") == "True":
                            log(f"[{self.label}] ready")
                            return client
                        last = f"node Ready={conds.get('Ready')!r} (HTTP {st})"
                    else:
                        last = f"/readyz HTTP {st}"
            except (OSError, ssl.SSLError, http.client.HTTPException, ValueError) as e:
                last = repr(e)
            time.sleep(0.2)
        raise GateError(f"[{self.label}] not ready after {self.args.ready_timeout}s (last: {last})")

    def stop_clean(self) -> None:
        check(self.proc is not None, f"[{self.label}] not started")
        proc = self.proc
        if proc.poll() is not None:
            raise GateError(f"[{self.label}] server died before stop (rc={proc.returncode}):\n{self.log_text()[-3000:]}")
        proc.send_signal(signal.SIGTERM)
        try:
            rc = proc.wait(timeout=self.args.stop_timeout)
        except subprocess.TimeoutExpired:
            self.kill()
            raise GateError(f"[{self.label}] no clean stop within {self.args.stop_timeout}s of SIGTERM") from None
        check(rc == 0, f"[{self.label}] SIGTERM exit status {rc} (want 0):\n{self.log_text()[-3000:]}")
        deadline = time.monotonic() + 2.0
        while pgrp_alive(proc.pid) and time.monotonic() < deadline:
            time.sleep(0.05)
        if pgrp_alive(proc.pid):
            self.kill()
            raise GateError(f"[{self.label}] process group {proc.pid} left surviving processes after clean SIGTERM")
        log(f"[{self.label}] stopped cleanly (exit 0)")

    def kill(self) -> list[str]:
        """Terminate the entire server process group and fail closed if any process survives."""
        errs: list[str] = []
        with defer_signals(reraise=False):
            if self.proc is None:
                return errs
            pgid = self.proc.pid
            if self.proc.poll() is None or pgrp_alive(pgid):
                try:
                    os.killpg(pgid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                except OSError as e:
                    errs.append(f"[{self.label}] killpg({pgid}, SIGKILL) failed: {e}")
            if self.proc.poll() is None:
                try:
                    self.proc.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    errs.append(f"[{self.label}] server pid {pgid} did not exit within 15s of SIGKILL")
            deadline = time.monotonic() + 5.0
            while pgrp_alive(pgid) and time.monotonic() < deadline:
                try:
                    os.killpg(pgid, signal.SIGKILL)
                except ProcessLookupError:
                    break
                except OSError:
                    pass
                time.sleep(0.05)
            if pgrp_alive(pgid):
                errs.append(f"[{self.label}] process group {pgid} still alive after SIGKILL")
        return errs

    def run_expect_refusal(self) -> tuple[int, str]:
        """Starts the server and waits for it to exit on its own (a refused open)."""
        self.start()
        if self.proc is None:
            raise GateError(f"[{self.label}] did not start")
        try:
            try:
                rc = self.proc.wait(timeout=self.args.negative_timeout)
            except subprocess.TimeoutExpired:
                raise GateError(f"[{self.label}] server kept running on an unsupported data-dir "
                                f"(must fail closed):\n{self.log_text()[-3000:]}") from None
            return rc, self.log_text()
        finally:
            kill_errs = self.kill()
            if kill_errs and sys.exc_info()[1] is None:
                raise GateError("; ".join(kill_errs))


# ---------------------------------------------------------------------------
# Objects
# ---------------------------------------------------------------------------


def cm_data(i: int, size: int, tag: str) -> dict[str, str]:
    seed = hashlib.sha256(f"{tag}-{i}".encode()).hexdigest()
    blob = (seed * (size // len(seed) + 1))[:size]
    return {"index": str(i), "tag": tag, "blob": blob}


def crd_manifest() -> dict[str, Any]:
    return {
        "apiVersion": "apiextensions.k8s.io/v1", "kind": "CustomResourceDefinition",
        "metadata": {"name": CRD_NAME},
        "spec": {
            "group": CRD_GROUP, "scope": "Namespaced",
            "names": {"plural": CRD_PLURAL, "singular": "widget", "kind": "Widget", "listKind": "WidgetList"},
            "versions": [{
                "name": "v1", "served": True, "storage": True,
                "schema": {"openAPIV3Schema": {"type": "object", "properties": {
                    "spec": {"type": "object", "properties": {
                        "size": {"type": "integer"}, "color": {"type": "string"}}}}}},
            }],
        },
    }


def widget(name: str, size: int, color: str) -> dict[str, Any]:
    return {"apiVersion": f"{CRD_GROUP}/v1", "kind": "Widget",
            "metadata": {"name": name, "namespace": NS}, "spec": {"size": size, "color": color}}


def deployment() -> dict[str, Any]:
    labels = {"app": "urf-web"}
    return {
        "apiVersion": "apps/v1", "kind": "Deployment",
        "metadata": {"name": "urf-web", "namespace": NS, "labels": labels},
        "spec": {"replicas": 1, "selector": {"matchLabels": labels}, "template": {
            "metadata": {"labels": labels},
            "spec": {"serviceAccountName": "urf-sa", "containers": [
                {"name": "web", "image": "registry.invalid/urf/web:1", "command": ["sleep", "3600"]}]}}},
    }


def cm_path(name: str = "") -> str:
    return f"/api/v1/namespaces/{NS}/configmaps" + (f"/{name}" if name else "")


def secret_path(name: str = "") -> str:
    return f"/api/v1/namespaces/{NS}/secrets" + (f"/{name}" if name else "")


def widget_path(name: str = "") -> str:
    return f"/apis/{CRD_GROUP}/v1/namespaces/{NS}/{CRD_PLURAL}" + (f"/{name}" if name else "")


# Objects controllers may legitimately touch after a restart (status, generation-neutral
# metadata): identity + spec must survive, resourceVersion may only grow.
IDENTITY_ONLY = ("deployment", "customresourcedefinition", "namespace", "node")


@dataclass
class Tracked:
    kind: str
    path: str


@dataclass
class State:
    """What the cluster must hold: every tracked object's full JSON and the deleted paths."""
    objects: dict[str, dict[str, Any]] = field(default_factory=dict)
    kinds: dict[str, str] = field(default_factory=dict)
    deleted: set[str] = field(default_factory=set)
    crd: bool = True
    cm_names: list[str] = field(default_factory=list)

    def max_rv(self) -> int:
        return max(int(o["metadata"]["resourceVersion"]) for o in self.objects.values())


def strip_volatile(obj: dict[str, Any]) -> dict[str, Any]:
    """The identity-only view: everything but status and resourceVersion/managedFields."""
    meta = dict(obj.get("metadata") or {})
    for k in ("resourceVersion", "managedFields"):
        meta.pop(k, None)
    out = {k: v for k, v in obj.items() if k not in ("status", "metadata")}
    out["metadata"] = meta
    return out


def compare_object(kind: str, path: str, want: dict[str, Any], got: dict[str, Any]) -> list[str]:
    errs: list[str] = []
    wm, gm = want.get("metadata") or {}, got.get("metadata") or {}
    if wm.get("uid") != gm.get("uid"):
        errs.append(f"{path}: uid {gm.get('uid')} != {wm.get('uid')}")
    if wm.get("creationTimestamp") != gm.get("creationTimestamp"):
        errs.append(f"{path}: creationTimestamp changed")
    if kind in IDENTITY_ONLY:
        if int(gm.get("resourceVersion", "0")) < int(wm.get("resourceVersion", "0")):
            errs.append(f"{path}: resourceVersion regressed {gm.get('resourceVersion')} < {wm.get('resourceVersion')}")
        if strip_volatile(want) != strip_volatile(got):
            errs.append(f"{path}: spec/metadata changed across the boot")
    elif want != got:
        if wm.get("resourceVersion") != gm.get("resourceVersion"):
            errs.append(f"{path}: resourceVersion {gm.get('resourceVersion')} != {wm.get('resourceVersion')}")
        else:
            errs.append(f"{path}: object content changed at the same resourceVersion")
    return errs


def capture(client: Client, tracked: dict[str, Tracked], deleted: set[str], crd: bool) -> State:
    st = State(deleted=set(deleted), crd=crd)
    for path, t in tracked.items():
        if path in deleted:
            continue
        st.objects[path] = client.ok("GET", path, want=(200,))
        st.kinds[path] = t.kind
    st.cm_names = cm_names(client)
    return st


def cm_names(client: Client) -> list[str]:
    lst = client.ok("GET", cm_path(), want=(200,))
    return sorted(i["metadata"]["name"] for i in lst.get("items") or [])


def verify_state(client: Client, label: str, want: State) -> None:
    errs: list[str] = []
    for path, obj in want.objects.items():
        code, got = client.request("GET", path)
        if code != 200:
            errs.append(f"{path}: HTTP {code} (lost object)")
            continue
        errs.extend(compare_object(want.kinds[path], path, obj, got))
    for path in sorted(want.deleted):
        code, _ = client.request("GET", path)
        if code != 404:
            errs.append(f"{path}: deleted object is back (HTTP {code})")
    names = cm_names(client)
    if names != want.cm_names:
        extra, lost = sorted(set(names) - set(want.cm_names)), sorted(set(want.cm_names) - set(names))
        errs.append(f"ConfigMap list differs: lost {lost[:10]}, unexpected {extra[:10]}")
    if want.crd:
        crd = client.ok("GET", f"/apis/apiextensions.k8s.io/v1/customresourcedefinitions/{CRD_NAME}", want=(200,))
        conds = {c.get("type"): c.get("status") for c in ((crd.get("status") or {}).get("conditions") or [])}
        if conds.get("Established") != "True":
            errs.append(f"CRD {CRD_NAME} not Established after boot: {conds}")
        lst = client.ok("GET", widget_path(), want=(200,))
        n_cr = sum(1 for k in want.kinds.values() if k == "widget")
        if len(lst.get("items") or []) != n_cr:
            errs.append(f"{CRD_PLURAL} list has {len(lst.get('items') or [])} items, want {n_cr}")
    if errs:
        raise GateError(f"[{label}] state verification failed ({len(errs)}):\n  " + "\n  ".join(errs[:40]))
    log(f"[{label}] verified {len(want.objects)} objects (uid, resourceVersion, content), "
        f"{len(want.deleted)} deletions, {len(want.cm_names)} ConfigMaps listed"
        + (", CRD Established + CRs served" if want.crd else ", CRDs not served (--allow-no-crd-api)"))


def wait_crd_established(client: Client, timeout_s: float = 60.0) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        code, crd = client.request("GET", f"/apis/apiextensions.k8s.io/v1/customresourcedefinitions/{CRD_NAME}")
        conds = {c.get("type"): c.get("status") for c in ((crd.get("status") or {}).get("conditions") or [])}
        if code == 200 and conds.get("Established") == "True":
            code, _ = client.request("GET", widget_path())
            if code == 200:
                return
        time.sleep(0.2)
    raise GateError(f"CRD {CRD_NAME} not Established/serving within {timeout_s}s")


def crd_api_served(client: Client, args: argparse.Namespace) -> bool:
    code, _ = client.request("GET", "/apis/apiextensions.k8s.io/v1")
    if code == 200:
        return True
    if not args.allow_no_crd_api:
        raise GateError(
            f"N does not serve apiextensions.k8s.io/v1 (HTTP {code}); CRDs + CRs are part of this gate. "
            "Pass --allow-no-crd-api only for a binary that predates CRD serving")
    log("WARNING: apiextensions.k8s.io/v1 not served by N: CRDs/CRs skipped (--allow-no-crd-api)")
    return False


def populate(client: Client, args: argparse.Namespace, tracked: dict[str, Tracked], crd: bool) -> None:
    def create(kind: str, coll: str, body: dict[str, Any]) -> None:
        doc = client.ok("POST", coll, body)
        name = doc["metadata"]["name"]
        tracked[f"{coll}/{name}"] = Tracked(kind, f"{coll}/{name}")

    create("namespace", "/api/v1/namespaces", {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": NS}})
    create("serviceaccount", f"/api/v1/namespaces/{NS}/serviceaccounts",
           {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": "urf-sa", "namespace": NS}})
    rbac = "/apis/rbac.authorization.k8s.io/v1"
    create("role", f"{rbac}/namespaces/{NS}/roles", {
        "apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role",
        "metadata": {"name": "urf-reader", "namespace": NS},
        "rules": [{"apiGroups": [""], "resources": ["configmaps"], "verbs": ["get", "list", "watch"]}]})
    create("rolebinding", f"{rbac}/namespaces/{NS}/rolebindings", {
        "apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding",
        "metadata": {"name": "urf-reader", "namespace": NS},
        "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "urf-reader"},
        "subjects": [{"kind": "ServiceAccount", "name": "urf-sa", "namespace": NS}]})
    create("clusterrole", f"{rbac}/clusterroles", {
        "apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole", "metadata": {"name": "urf-widgets"},
        "rules": [{"apiGroups": [CRD_GROUP], "resources": [CRD_PLURAL], "verbs": ["*"]}]})
    create("clusterrolebinding", f"{rbac}/clusterrolebindings", {
        "apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding",
        "metadata": {"name": "urf-widgets"},
        "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "urf-widgets"},
        "subjects": [{"kind": "ServiceAccount", "name": "urf-sa", "namespace": NS}]})
    for i in range(5):
        create("secret", secret_path(), {
            "apiVersion": "v1", "kind": "Secret", "type": "Opaque",
            "metadata": {"name": f"urf-secret-{i}", "namespace": NS},
            "data": {"token": base64.b64encode(f"secret-{i}".encode()).decode()}})
    if crd:
        create("customresourcedefinition", "/apis/apiextensions.k8s.io/v1/customresourcedefinitions", crd_manifest())
        wait_crd_established(client)
        for i in range(4):
            create("widget", widget_path(), widget(f"widget-{i}", i, "blue"))
    create("deployment", f"/apis/apps/v1/namespaces/{NS}/deployments", deployment())
    t0 = time.monotonic()
    for i in range(args.configmaps):
        create("configmap", cm_path(), {"apiVersion": "v1", "kind": "ConfigMap",
                                        "metadata": {"name": f"cm-{i:04d}", "namespace": NS},
                                        "data": cm_data(i, args.configmap_bytes, "n")})
    # Rewrite every ConfigMap once: twice the bytes through the WAL ring.
    for i in range(args.configmaps):
        path = cm_path(f"cm-{i:04d}")
        cur = client.ok("GET", path, want=(200,))
        cur["data"] = cm_data(i, args.configmap_bytes, "n-rewrite")
        client.ok("PUT", path, cur, want=(200,))
    mib = 2 * args.configmaps * args.configmap_bytes / (1 << 20)
    log(f"populated {len(tracked)} objects; {mib:.1f} MiB of ConfigMap writes in {time.monotonic() - t0:.1f}s")


def bump_configmap(client: Client, name: str, tag: str) -> int:
    path = cm_path(name)
    cur = client.ok("GET", path, want=(200,))
    cur.setdefault("data", {})["phase"] = tag
    doc = client.ok("PUT", path, cur, want=(200,))
    return int(doc["metadata"]["resourceVersion"])


def list_rv(client: Client) -> str:
    return str(client.ok("GET", cm_path(), want=(200,))["metadata"]["resourceVersion"])


def check_watch_continuity(client: Client, label: str, from_rv: str, expect: list[tuple[str, int]]) -> None:
    """A watch resumed at `from_rv` (the previous boot's list RV) must deliver exactly the
    expected ConfigMap writes, in order, all above `from_rv` (no 410, no gap, no replay)."""
    want_names = [n for n, _ in expect]
    events = client.watch(cm_path(), from_rv, lambda ev: len(ev) >= len(expect), timeout_s=20)
    got = []
    for ev in events:
        obj = ev.get("object") or {}
        if ev.get("type") == "ERROR":
            raise GateError(f"[{label}] watch from resourceVersion {from_rv} failed: {json.dumps(obj)[:400]}")
        meta = obj.get("metadata") or {}
        got.append((ev.get("type"), meta.get("name"), int(meta.get("resourceVersion", "0"))))
    check([g[1] for g in got] == want_names and all(g[0] == "MODIFIED" for g in got),
          f"[{label}] watch from {from_rv}: got {got}, want MODIFIED {want_names}")
    rvs = [g[2] for g in got]
    check(rvs == [rv for _, rv in expect] and rvs == sorted(rvs) and rvs[0] > int(from_rv),
          f"[{label}] watch resourceVersions {rvs} not the expected increasing {expect} above {from_rv}")
    log(f"[{label}] watch resumed at rv={from_rv} delivered {got}")


# ---------------------------------------------------------------------------
# Store inspection and data-dir hashing
# ---------------------------------------------------------------------------


def inspect(label: str, data_dir: pathlib.Path) -> fi.StoreReport:
    try:
        rep = fi.inspect_store(data_dir / "store")
    except fi.FormatError as e:
        raise GateError(f"[{label}] on-disk integrity check failed: {e}") from None
    check(bool(rep.segments), f"[{label}] no activated WAL segments found")
    check(all(s.version == fi.WAL_FORMAT_VERSION for s in rep.segments),
          f"[{label}] a segment does not record WAL format v{fi.WAL_FORMAT_VERSION}")
    check(all(c.version == fi.CHECKPOINT_WRITE_VERSION for c in rep.checkpoints),
          f"[{label}] a checkpoint is not format v{fi.CHECKPOINT_WRITE_VERSION}")
    log(f"[{label}] store ok: {rep.summary()}")
    return rep


def tree_digest(root: pathlib.Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for name in sorted(filenames):
            p = pathlib.Path(dirpath) / name
            rel = str(p.relative_to(root))
            if p.is_symlink():
                out[rel] = "symlink:" + os.readlink(p)
            elif p.is_file():
                out[rel] = hashlib.sha256(p.read_bytes()).hexdigest()
        for d in dirnames:
            out[str((pathlib.Path(dirpath) / d).relative_to(root)) + "/"] = "dir"
    return out


def diff_digest(before: dict[str, str], after: dict[str, str]) -> list[str]:
    keys = sorted(set(before) | set(after))
    return [f"{k}: {before.get(k, '<absent>')[:12]} -> {after.get(k, '<absent>')[:12]}"
            for k in keys if before.get(k) != after.get(k)]


# ---------------------------------------------------------------------------
# Negative / compatibility boots on copies
# ---------------------------------------------------------------------------


@dataclass
class Fault:
    name: str
    mutate: Callable[[pathlib.Path], None]
    expect: tuple[str, ...]


def verify_private_path(root: pathlib.Path, target: pathlib.Path) -> pathlib.Path:
    """Verify `target` and every component from `root` down to `target` is symlink-free
    and resolves strictly inside `root`."""
    if root.is_symlink() or not root.is_dir():
        raise GateError(f"private copy root must be a non-symlink directory: {root}")
    root_real = root.resolve(strict=True)
    try:
        rel = target.relative_to(root)
    except ValueError:
        raise GateError(f"fault target {target} is outside private copy {root}") from None
    cur = root
    for part in rel.parts:
        cur = cur / part
        if cur.is_symlink():
            raise GateError(f"refusing symlink component inside private copy: {cur}")
    try:
        target_real = target.resolve(strict=True)
    except OSError as e:
        raise GateError(f"cannot resolve fault target {target}: {e}") from None
    try:
        target_real.relative_to(root_real)
    except ValueError:
        raise GateError(
            f"fault target {target} resolves outside private copy {root_real}: {target_real}"
        ) from None
    if target_real == root_real:
        raise GateError(f"fault target must be strictly inside private copy {root_real}")
    return target_real


def verify_private_store_copy(d: pathlib.Path) -> pathlib.Path:
    """Verify `d/store`, its subdirectories, and every WAL/checkpoint entry contain no
    symlinks and resolve strictly inside `d`."""
    store = d / "store"
    verify_private_path(d, store)
    wal_dir = store / "wal"
    verify_private_path(d, wal_dir)
    if not wal_dir.is_dir():
        raise GateError(f"copied WAL dir missing: {wal_dir}")
    for entry in sorted(wal_dir.iterdir()):
        if entry.name.startswith("."):
            continue
        verify_private_path(d, entry)
    ck_dir = store / "checkpoints"
    if ck_dir.exists() or ck_dir.is_symlink():
        verify_private_path(d, ck_dir)
        if ck_dir.is_dir():
            for entry in sorted(ck_dir.iterdir()):
                if entry.name.startswith("."):
                    continue
                verify_private_path(d, entry)
    return store


def faults() -> list[Fault]:
    def wal_future(d: pathlib.Path) -> None:
        verify_private_store_copy(d)
        try:
            seg = fi.newest_segment_path(d / "store")
        except fi.FormatError as e:
            raise GateError(str(e)) from None
        verify_private_path(d, seg)
        fi.rewrite_segment_header(seg, version=fi.WAL_FORMAT_VERSION_LARGE + 1)

    def ckpt_future(d: pathlib.Path) -> None:
        verify_private_store_copy(d)
        ck_dir = d / "store" / "checkpoints"
        verify_private_path(d, ck_dir)
        cks = sorted(ck_dir.glob("checkpoint-*.chk"))
        check(bool(cks), "no checkpoint to corrupt")
        verify_private_path(d, cks[-1])
        fi.rewrite_checkpoint_header(cks[-1], version=fi.CHECKPOINT_WRITE_VERSION + 1)

    def wal_rot(d: pathlib.Path) -> None:
        verify_private_store_copy(d)
        try:
            seg = fi.newest_segment_path(d / "store")
        except fi.FormatError as e:
            raise GateError(str(e)) from None
        verify_private_path(d, seg)
        fi.rewrite_segment_header(seg, flip_epoch_bit=True, reseal=False)

    return [
        Fault("wal-segment-future-major", wal_future,
              ("unsupported-format", "newer RustKube", f"format v{fi.WAL_FORMAT_VERSION_LARGE + 1}", "nothing modified")),
        Fault("checkpoint-future-version", ckpt_future,
              ("unsupported-format", f"unsupported version {fi.CHECKPOINT_WRITE_VERSION + 1}", "nothing modified")),
        Fault("wal-segment-header-bitrot", wal_rot, ("corrupt", "nothing modified")),
    ]


def copy_data_dir(src: pathlib.Path, dst: pathlib.Path) -> None:
    shutil.copytree(src, dst, symlinks=True)


def run_negative(args: argparse.Namespace, binary: pathlib.Path, final_dir: pathlib.Path,
                 work: pathlib.Path, port: int, boots: list[Boot] | None = None) -> list[dict[str, Any]]:
    results = []
    for f in faults():
        d = work / f"neg-{f.name}"
        copy_data_dir(final_dir, d)
        verify_private_store_copy(d)
        f.mutate(d)
        before = tree_digest(d)
        boot = Boot(f"neg:{f.name}", binary, d, port, work / f"server-neg-{f.name}.log", args)
        if boots is not None:
            boots.append(boot)
        rc, text = boot.run_expect_refusal()
        check(rc != 0, f"[{f.name}] server exited 0 on an unsupported data-dir")
        missing = [s for s in f.expect if s not in text]
        check(not missing, f"[{f.name}] refusal lacks {missing}; log tail:\n{text[-2000:]}")
        changed = diff_digest(before, tree_digest(d))
        check(not changed, f"[{f.name}] refused boot modified the data-dir:\n  " + "\n  ".join(changed[:20]))
        line = next((ln for ln in text.splitlines() if "unsupported-format" in ln or "corrupt" in ln), "")
        log(f"[{f.name}] refused: exit {rc}, data-dir byte-identical ({len(before)} entries): {line[:300]}")
        results.append({"fault": f.name, "exit": rc, "message": line[:500], "entries": len(before)})
        safe_rmtree(d)
    return results


def run_compatible_minor(args: argparse.Namespace, binary: pathlib.Path, final_dir: pathlib.Path,
                         work: pathlib.Path, port: int, want: State,
                         boots: list[Boot] | None = None) -> dict[str, Any]:
    d = work / "compat-minor"
    copy_data_dir(final_dir, d)
    verify_private_store_copy(d)
    for seg in sorted((d / "store" / "wal").glob("seg-*.wal")):
        verify_private_path(d, seg)
        with open(seg, "rb") as fh:
            magic = fh.read(4)
        if magic == fi.SEGMENT_MAGIC:
            fi.rewrite_segment_header(seg, minor=1)
    boot = Boot("compat:minor", binary, d, port, work / "server-compat-minor.log", args)
    if boots is not None:
        boots.append(boot)
    boot.start()
    try:
        client = boot.wait_ready(work / "tls-compat")
        verify_state(client, "compat:minor", want)
        boot.stop_clean()
    finally:
        kill_errs = boot.kill()
        if kill_errs and sys.exc_info()[1] is None:
            raise GateError("; ".join(kill_errs))
    safe_rmtree(d)
    return {"minor": 1, "objects": len(want.objects)}


# ---------------------------------------------------------------------------
# Main flow
# ---------------------------------------------------------------------------


def run(args: argparse.Namespace) -> dict[str, Any]:
    if args.report_out is not None:
        validate_report_out(args.report_out)
    bin_n, bin_n1 = server_binary(args.bin_dir_n), server_binary(args.bin_dir_n1)
    ids = {"n": binary_identity(bin_n), "n1": binary_identity(bin_n1)}
    log(f"N   = {ids['n']['version']} ({ids['n']['sha256'][:12]})")
    log(f"N+1 = {ids['n1']['version']} ({ids['n1']['sha256'][:12]})")
    args.work_root.mkdir(parents=True, exist_ok=True)
    work = pathlib.Path(tempfile.mkdtemp(prefix="run-", dir=args.work_root))
    data_dir = work / "data"
    port = free_port()
    report: dict[str, Any] = {
        "gate": GATE,
        "scope": "single-node-format",
        "counts_for_gate": False,
        "binaries": ids,
        "work_dir": str(work),
        "phases": [],
    }
    tracked: dict[str, Tracked] = {}
    deleted: set[str] = set()
    boots: list[Boot] = []
    single_node_complete = False
    run_exc: BaseException | None = None
    with install_signal_handlers():
        try:
            # ---- boot 1: N on a fresh data-dir ----
            b1 = Boot("boot1:N", bin_n, data_dir, port, work / "server-1-n.log", args)
            boots.append(b1)
            b1.start()
            c1 = b1.wait_ready(work / "tls-1")
            crd = crd_api_served(c1, args)
            report["crd"] = "served" if crd else "not-served"
            populate(c1, args, tracked, crd)
            rv_list_1 = list_rv(c1)
            pre_stop_1 = bump_configmap(c1, "cm-0000", "pre-stop-1")
            state_1 = capture(c1, tracked, deleted, crd)
            b1.stop_clean()
            rep1 = inspect("boot1:N", data_dir)
            check(bool(rep1.checkpoints), "boot1: no checkpoint was taken; raise --configmaps/--configmap-bytes")
            check(rep1.max_epoch > args.wal_slots,
                  f"boot1: WAL ring never recycled (max epoch {rep1.max_epoch} <= {args.wal_slots} slots): "
                  f"no compaction exercised; raise --configmaps/--configmap-bytes")
            report["phases"].append({"boot": "N", "objects": len(state_1.objects), "store": rep1.summary()})

            # ---- boot 2: N+1 on the same data-dir (upgrade) ----
            b2 = Boot("boot2:N+1", bin_n1, data_dir, port, work / "server-2-n1.log", args)
            boots.append(b2)
            b2.start()
            c2 = b2.wait_ready(work / "tls-2")
            verify_state(c2, "boot2:N+1", state_1)
            post_2 = bump_configmap(c2, "cm-0001", "post-upgrade")
            check(post_2 > state_1.max_rv(), f"boot2: new write rv {post_2} not above {state_1.max_rv()}")
            check_watch_continuity(c2, "boot2:N+1", rv_list_1, [("cm-0000", pre_stop_1), ("cm-0001", post_2)])
            # New writes by N+1: create, update, delete, new CR.
            doc = c2.ok("POST", cm_path(), {"apiVersion": "v1", "kind": "ConfigMap",
                                           "metadata": {"name": "cm-n1-new", "namespace": NS},
                                           "data": cm_data(0, 4096, "n1")})
            tracked[cm_path("cm-n1-new")] = Tracked("configmap", cm_path("cm-n1-new"))
            check(int(doc["metadata"]["resourceVersion"]) > post_2, "boot2: create rv not increasing")
            c2.ok("DELETE", secret_path("urf-secret-4"), want=(200, 202))
            deleted.add(secret_path("urf-secret-4"))
            if crd:
                c2.ok("POST", widget_path(), widget("widget-n1", 41, "green"))
                tracked[widget_path("widget-n1")] = Tracked("widget", widget_path("widget-n1"))
                w0 = c2.ok("GET", widget_path("widget-0"), want=(200,))
                w0["spec"]["color"] = "red"
                c2.ok("PUT", widget_path("widget-0"), w0, want=(200,))
            rv_list_2 = list_rv(c2)
            pre_stop_2 = bump_configmap(c2, "cm-0002", "pre-stop-2")
            state_2 = capture(c2, tracked, deleted, crd)
            b2.stop_clean()
            rep2 = inspect("boot2:N+1", data_dir)
            check(rep2.durable_index > rep1.durable_index, "boot2: WAL did not advance")
            report["phases"].append({"boot": "N+1", "objects": len(state_2.objects), "store": rep2.summary()})

            # ---- boot 3: N again on the same data-dir (rollback) ----
            b3 = Boot("boot3:N-rollback", bin_n, data_dir, port, work / "server-3-n.log", args)
            boots.append(b3)
            b3.start()
            c3 = b3.wait_ready(work / "tls-3")
            verify_state(c3, "boot3:N-rollback", state_2)
            post_3 = bump_configmap(c3, "cm-0003", "post-rollback")
            check(post_3 > state_2.max_rv(), f"boot3: new write rv {post_3} not above {state_2.max_rv()}")
            check_watch_continuity(c3, "boot3:N-rollback", rv_list_2, [("cm-0002", pre_stop_2), ("cm-0003", post_3)])
            c3.ok("POST", cm_path(), {"apiVersion": "v1", "kind": "ConfigMap",
                                     "metadata": {"name": "cm-rollback-new", "namespace": NS},
                                     "data": cm_data(0, 4096, "rollback")})
            tracked[cm_path("cm-rollback-new")] = Tracked("configmap", cm_path("cm-rollback-new"))
            if crd:
                c3.ok("DELETE", widget_path("widget-n1"), want=(200, 202))
                deleted.add(widget_path("widget-n1"))
            state_3 = capture(c3, tracked, deleted, crd)
            b3.stop_clean()
            rep3 = inspect("boot3:N-rollback", data_dir)
            check(rep3.durable_index > rep2.durable_index, "boot3: WAL did not advance")
            report["phases"].append({"boot": "N-rollback", "objects": len(state_3.objects), "store": rep3.summary()})

            # ---- fail-closed and compatible-minor boots on copies ----
            if not args.skip_negative:
                neg_bin = bin_n if args.negative_against == "n" else bin_n1
                report["negative_against"] = args.negative_against
                report["negative"] = run_negative(args, neg_bin, data_dir, work, port, boots=boots)
                report["compatible_minor"] = run_compatible_minor(
                    args, neg_bin, data_dir, work, port, state_3, boots=boots
                )
            else:
                log("WARNING: --skip-negative: fail-closed boots not exercised (not a gate pass)")
            # The real data-dir still boots on N after all of it.
            b4 = Boot("boot4:N-final", bin_n, data_dir, port, work / "server-4-n.log", args)
            boots.append(b4)
            b4.start()
            c4 = b4.wait_ready(work / "tls-4")
            verify_state(c4, "boot4:N-final", state_3)
            b4.stop_clean()
            inspect("boot4:N-final", data_dir)
            counts_for_gate, disqualifications = gate_eligibility(
                args, crd_served=crd, binaries=report["binaries"])
            report["counts_for_gate"] = counts_for_gate
            report["gate_disqualifications"] = disqualifications
            single_node_complete = (not args.skip_negative) and crd
            if not single_node_complete:
                report["result"] = "INCOMPLETE"
            elif counts_for_gate:
                report["result"] = "PASS"
            else:
                report["result"] = "PASS_SCOPED"
            return report
        except BaseException as exc:
            run_exc = exc
            raise
        finally:
            global _PENDING_SIGNAL
            cleanup_errors: list[str] = []
            teardown_sig: int | None = None
            with defer_signals(reraise=False):
                for b in boots:
                    cleanup_errors.extend(b.kill())
                mount_check_ok = False
                try:
                    leaked_mounts = find_leaked_mounts(work)
                    if leaked_mounts:
                        cleanup_errors.append(f"leaked mounts under {work}: {leaked_mounts}")
                    else:
                        mount_check_ok = True
                except GateError as e:
                    cleanup_errors.append(str(e))
                if run_exc is None and _PENDING_SIGNAL is not None:
                    teardown_sig = _PENDING_SIGNAL
                    _PENDING_SIGNAL = None
                if (
                    run_exc is None
                    and teardown_sig is None
                    and mount_check_ok
                    and single_node_complete
                    and not args.keep
                    and not cleanup_errors
                ):
                    try:
                        safe_rmtree(work)
                    except GateError as e:
                        cleanup_errors.append(str(e))
                else:
                    log(f"work dir kept: {work}")
                if cleanup_errors:
                    for ce in cleanup_errors:
                        log(f"CLEANUP ERROR: {ce}")
                if run_exc is not None or teardown_sig is not None or cleanup_errors:
                    report["result"] = "FAIL"
                    report["counts_for_gate"] = False
                    if run_exc is not None:
                        report["error"] = str(run_exc)
                    elif teardown_sig is not None:
                        report["error"] = f"interrupted by signal {teardown_sig}"
                    if cleanup_errors:
                        report["cleanup_errors"] = list(cleanup_errors)
                # Publish `--report-out` FIRST, then the work-dir copy; signals stay deferred
                # across publication and are re-checked AFTER it, so a signal delivered at any
                # point before the verdict is sealed fails the gate and retracts a published
                # passing verdict.
                targets: list[pathlib.Path] = []
                if args.report_out is not None:
                    targets.append(args.report_out)
                if work.exists():
                    targets.append(work / "report.json")
                publish_errors = publish_reports(report, targets)
                cleanup_errors.extend(publish_errors)
                if run_exc is None and teardown_sig is None and _PENDING_SIGNAL is not None:
                    teardown_sig = _PENDING_SIGNAL
                    _PENDING_SIGNAL = None
                    reason = f"interrupted by signal {teardown_sig} during report publication"
                    log(f"FAIL: {reason}")
                    _mark_fail(report, reason)
                    retract_published_pass(reason)
                # Raise while signals are still deferred: no window between the final check
                # and the failing exit.
                if run_exc is None:
                    if teardown_sig is not None:
                        raise SignalInterrupt(teardown_sig)
                    if cleanup_errors:
                        raise GateError("cleanup failed:\n  " + "\n  ".join(cleanup_errors))


def main(argv: list[str] | None = None) -> int:
    global _PUBLISHED_REPORT
    _PUBLISHED_PASS.clear()
    _PUBLISHED_REPORT = None
    try:
        args = parse_args(argv)
        t0 = time.monotonic()
        report = run(args)
    except SignalInterrupt as e:
        retract_published_pass(str(e))
        log(f"FAIL: {e}")
        print(f"FAIL {GATE}: {e}")
        return 128 + e.signum
    except GateError as e:
        retract_published_pass(str(e))
        log(f"FAIL: {e}")
        print(f"FAIL {GATE}: {str(e).splitlines()[0]}")
        return 1
    neg = ",".join(r["fault"] for r in report.get("negative", []))
    counts = "true" if report.get("counts_for_gate") else "false"
    print(f"{report['result']} {GATE}: N={report['binaries']['n']['sha256'][:12]} "
          f"N+1={report['binaries']['n1']['sha256'][:12]} boots=N,N+1,N,N "
          f"refused-by-{report.get('negative_against', '-')}=[{neg}] compat-minor={'yes' if 'compatible_minor' in report else 'no'} "
          f"crd={report.get('crd', '?')} counts_for_gate={counts} "
          f"in {time.monotonic() - t0:.0f}s")
    return 0 if report["result"] in ("PASS", "PASS_SCOPED") else 1


if __name__ == "__main__":
    sys.exit(main())
