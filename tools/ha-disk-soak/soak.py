#!/usr/bin/env python3
"""Disk-backed write soak for three real RustKube HA voters on one host.

Each voter writes its own fdatasync WAL under --work-dir, so the result includes the
latency of the disk and of anything else using it. Eight clients patch 48 ConfigMaps
through all three voters at a capped rate. Every patch must return the data it sent, and
at the end every voter must list exactly the last acknowledged value of every key.

    tools/ha-disk-soak/run.sh --profile preflight --work-dir /var/tmp/rk-preflight
    tools/ha-disk-soak/run.sh --profile sustain --work-dir /var/tmp/rk-sustain

The voters run in a bubblewrap sandbox with only a loopback interface, and they see
neither a kubeconfig nor another RustKube data directory. The disk and memory are shared
with the host. On a host that does other work, also cap the run, for example:

    systemd-run --user --pipe --wait -p CPUQuota=180% -p MemoryMax=3G -p IOWeight=20 ...

The run makes one attempt and stops at the first error. A 3 s client timeout is an error:
the outcome of that write is unknown. Exit 0 pass, 1 fail, 2 usage, 3 stopped by a host
guard (memory or disk space), which says nothing about RustKube.

Output in --work-dir: report.json, host.csv, memory.csv, raft.csv, writes-<n>.csv and
voter-<id>.log. Voter data is deleted. This is a measurement tool: it writes no RC evidence.
"""

from __future__ import annotations

import argparse
import contextlib
import csv
import http.client
import json
import math
import os
import re
import secrets
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Iterator, Sequence

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import guard  # noqa: E402

EXIT_OK, EXIT_FAIL, EXIT_USAGE, EXIT_GUARD = 0, 1, 2, 3
SCHEMA = "rk-ha-disk-soak/1"
VOTERS = (1, 2, 3)
API_PORT, PEER_PORT = 18440, 19440
CONFIGMAPS = "/api/v1/namespaces/default/configmaps"
WRITERS = 8
KEYS = 48
WRITES_PER_S = 100
CLIENT_TIMEOUT_S = 3
MAX_COMMIT_SPREAD = 250
MIN_FREE_BYTES = 15 * 1024**3
VOLATILE_FS = ("tmpfs", "ramfs")
SANDBOX_BIN = "/rk/rustkube"
SANDBOX_TOOL = "/rk/tool"


@dataclass(frozen=True)
class Profile:
    warm_s: int
    write_s: int
    cooldown_s: int


PROFILES = {"preflight": Profile(2, 4, 4), "sustain": Profile(30, 600, 120)}


class SoakError(RuntimeError):
    """RustKube or the harness failed a check."""


class GuardStop(RuntimeError):
    """The host ran short of memory or disk space."""


def check(ok: object, why: str) -> None:
    """Explicit check, so it also runs under `python3 -O`."""
    if not ok:
        raise SoakError(why)


# Pure helpers


def key_name(key: int) -> str:
    return f"soak-{key:02d}"


def key_data(key: int, seq: int) -> dict[str, str]:
    """A 2 KiB value that is unique to this key and sequence number."""
    return {"seq": str(seq), "blob": (f"{key:02d}:{seq:09d}|" * 158)[:2048]}


def writer_key(writer: int, n: int) -> int:
    """The key for a writer's nth patch. Writers never share a key."""
    return writer + (n % (KEYS // WRITERS)) * WRITERS


def percentile(values: Sequence[float], pct: float) -> float | None:
    """Nearest-rank percentile."""
    if not values:
        return None
    return sorted(values)[max(0, math.ceil(len(values) * pct / 100) - 1)]


def raft_view(status: Sequence[dict[str, Any]]) -> list[tuple[Any, ...]]:
    return [(s["id"], s["role"], s["term"], s["leader"]) for s in status]


def raft_ok(status: Sequence[dict[str, Any]]) -> bool:
    """One term, one leader that all voters name, and no poisoned voter."""
    leader = status[0]["leader"]
    return (
        leader in VOTERS
        and len({s["term"] for s in status}) == 1
        and all(
            s["id"] == i
            and s["leader"] == leader
            and not s["poisoned"]
            and s["role"] == ("leader" if i == leader else "follower")
            for i, s in zip(VOTERS, status, strict=True)
        )
    )


def slow_wal(log: str) -> dict[str, int | None]:
    ms = [int(v) for v in re.findall(r"event=wal_slow_persist .*?fsync_ms=(\d+)", log)]
    return {"count": len(ms), "max_ms": max(ms, default=None)}


def sandbox_argv(binary: Path, work: Path, profile: str, root: Path = Path("/")) -> list[str]:
    """Bubblewrap command. `--unshare-all` leaves only a private loopback interface."""
    argv = ["bwrap", "--unshare-all", "--die-with-parent", "--new-session", "--clearenv"]
    for name, value in (("HOME", "/tmp"), ("PATH", "/usr/bin"), ("LANG", "C.UTF-8"), ("TOKIO_WORKER_THREADS", "2")):
        argv += ["--setenv", name, value]
    argv += ["--ro-bind", "/usr", "/usr", "--ro-bind-try", "/etc/ld.so.cache", "/etc/ld.so.cache"]
    for name in ("bin", "lib", "lib64"):
        path = root / name
        if path.is_symlink():
            argv += ["--symlink", os.readlink(path), f"/{name}"]
        elif path.is_dir():
            argv += ["--ro-bind", f"/{name}", f"/{name}"]
    argv += ["--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp"]
    argv += ["--ro-bind", str(binary), SANDBOX_BIN, "--ro-bind", str(HERE), SANDBOX_TOOL]
    argv += ["--bind", str(work), "/work", "--chdir", "/work"]
    return [*argv, "/usr/bin/python3", "-B", f"{SANDBOX_TOOL}/soak.py", "--inside", "--profile", profile]


# Inside the sandbox


class Api:
    """One keep-alive mTLS connection per thread and voter."""

    def __init__(self, pki: Path) -> None:
        self._ctx = ssl.create_default_context(cafile=str(pki / "ca.crt"))
        self._ctx.load_cert_chain(str(pki / "admin.crt"), str(pki / "admin.key"))
        self._local = threading.local()

    def call(self, voter: int, method: str, path: str, body: object = None) -> bytes:
        conns = self._local.__dict__.setdefault("conns", {})
        if voter not in conns:
            conns[voter] = http.client.HTTPSConnection(
                "127.0.0.1", API_PORT + voter, timeout=CLIENT_TIMEOUT_S, context=self._ctx
            )
        kind = "application/merge-patch+json" if method == "PATCH" else "application/json"
        try:
            conns[voter].request(
                method,
                path,
                body=None if body is None else json.dumps(body).encode(),
                headers={"Accept": "application/json", "Content-Type": kind},
            )
            response = conns[voter].getresponse()
            raw = response.read()
        except (OSError, http.client.HTTPException) as e:
            conns.pop(voter).close()
            raise SoakError(f"voter {voter} {method} {path}: {type(e).__name__}: {e}") from e
        check(
            response.status in (200, 201),
            f"voter {voter} {method} {path}: HTTP {response.status} {raw[:150].decode(errors='replace')}",
        )
        return raw

    def status(self) -> list[dict[str, Any]]:
        return [json.loads(self.call(i, "GET", "/raft/status")) for i in VOTERS]

    def ready(self) -> bool:
        return all(self.call(i, "GET", "/readyz").strip() == b"ok" for i in VOTERS)

    def verify(self, latest: Sequence[int]) -> None:
        """Every voter must list exactly the last acknowledged value of every key."""
        want = {key_name(k): key_data(k, seq) for k, seq in enumerate(latest)}
        for i in VOTERS:
            items = json.loads(self.call(i, "GET", CONFIGMAPS))["items"]
            got = {o["metadata"]["name"]: o["data"] for o in items if o["metadata"]["name"].startswith("soak-")}
            bad = sorted(k for k in want.keys() | got.keys() if want.get(k) != got.get(k))
            check(not bad, f"voter {i} does not hold the acknowledged data for {bad[:5]}")


def kib_fields(path: str) -> dict[str, int]:
    rows = (line.partition(":") for line in Path(path).read_text().splitlines())
    return {k: int(v.split()[0]) for k, _, v in rows if v.endswith(" kB")}


@contextlib.contextmanager
def cluster(work: Path) -> Iterator[tuple[Api, dict[int, subprocess.Popen[bytes]], list[dict[str, Any]]]]:
    procs: dict[int, subprocess.Popen[bytes]] = {}
    with tempfile.TemporaryDirectory(prefix="data-", dir=work) as data, tempfile.TemporaryDirectory() as private:
        kms, pki = Path(private) / "kms.key", Path(private) / "pki"
        kms.write_bytes(os.urandom(32))
        kms.chmod(0o600)
        subprocess.run(
            [SANDBOX_BIN, "ha-pki", "--out", str(pki), "--voters", ",".join(map(str, VOTERS))],
            check=True,
            stdout=subprocess.DEVNULL,
        )
        api = Api(pki)
        cluster_id = "soak-" + secrets.token_hex(8)
        peers = ",".join(f"{i}=127.0.0.1:{PEER_PORT + i}" for i in VOTERS)
        try:
            for i in VOTERS:
                argv = [SANDBOX_BIN, "server", "--ha-cluster", "--disable-agent", "--no-coredns", "--no-default-cni"]
                argv += ["--no-metrics", "--wal-fdatasync", "--wal-segment-mib", "16", "--wal-slots", "8"]
                argv += ["--cluster-id", cluster_id, "--node-id", str(i), "--node-name", f"cp-{i}"]
                argv += ["--initial-cluster", peers, "--bind-addr", f"127.0.0.1:{API_PORT + i}"]
                argv += ["--data-dir", f"{data}/cp-{i}", "--pki-dir", str(pki), "--kms-key-file", str(kms)]
                with (work / f"voter-{i}.log").open("xb") as log:
                    procs[i] = subprocess.Popen(argv, stdout=log, stderr=subprocess.STDOUT)
            deadline = time.monotonic() + 35
            while True:
                check(all(p.poll() is None for p in procs.values()), "a voter exited during startup")
                with contextlib.suppress(SoakError):
                    status = api.status()
                    if raft_ok(status) and api.ready():
                        break
                check(time.monotonic() < deadline, "no leader or not ready after 35 s")
                time.sleep(0.25)
            yield api, procs, status
        finally:
            for p in procs.values():
                if p.poll() is None:
                    p.send_signal(signal.SIGTERM)
            for p in procs.values():
                try:
                    p.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait()
    codes = {i: p.returncode for i, p in procs.items()}
    check(not any(codes.values()), f"unclean voter shutdown: {codes}")


class Load:
    """Rate-capped writers. The first error stops them all."""

    def __init__(self, work: Path, api: Api, leader: int, begin: float, end: float) -> None:
        followers = [i for i in VOTERS if i != leader]
        self.targets = [leader, followers[0], leader, followers[1]]
        self.work, self.api, self.begin, self.end = work, api, begin, end
        self.latest = [0] * KEYS
        self.acks = [0] * WRITERS
        self.latency_ms: list[list[float]] = [[] for _ in range(WRITERS)]
        self.errors: list[str] = []
        self.halt = threading.Event()
        self.threads = [threading.Thread(target=self._guarded, args=(w,)) for w in range(WRITERS)]

    def start(self) -> None:
        for t in self.threads:
            t.start()

    def join(self) -> None:
        for t in self.threads:
            t.join()

    def _guarded(self, writer: int) -> None:
        try:
            self._write(writer)
        except Exception as e:  # any failure, including a timeout, ends the run
            self.errors.append(f"writer {writer}: {type(e).__name__}: {e}")
            self.halt.set()

    def _write(self, writer: int) -> None:
        voter = self.targets[writer % len(self.targets)]
        slot = self.begin + writer / WRITES_PER_S
        with (self.work / f"writes-{writer}.csv").open("x", newline="") as f:
            rows = csv.writer(f)
            rows.writerow(["since_load_s", "voter", "key", "seq", "latency_ms", "resource_version"])
            while slot < self.end:
                if self.halt.wait(max(0.0, slot - time.monotonic())) or time.monotonic() >= self.end:
                    return
                key = writer_key(writer, self.acks[writer])
                seq = self.latest[key] + 1
                data = key_data(key, seq)
                sent = time.monotonic()
                reply = json.loads(self.api.call(voter, "PATCH", f"{CONFIGMAPS}/{key_name(key)}", {"data": data}))
                done = time.monotonic()
                meta = reply["metadata"]
                check(reply["data"] == data and meta["name"] == key_name(key), "the reply does not match the patch")
                self.latest[key] = seq
                self.acks[writer] += 1
                ms = round((done - sent) * 1000, 3)
                self.latency_ms[writer].append(ms)
                rows.writerow([round(done - self.begin, 4), voter, key, seq, ms, meta["resourceVersion"]])
                slot = max(slot + WRITERS / WRITES_PER_S, done)


def soak(work: Path, profile: Profile, report: dict[str, Any]) -> None:
    with cluster(work) as (api, procs, initial):
        leader = initial[0]["leader"]
        report.update(leader=leader, term=initial[0]["term"])
        for k in range(KEYS):
            body = {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": key_name(k)}, "data": key_data(k, 0)}
            api.call(leader, "POST", CONFIGMAPS, body)
        start = time.monotonic()
        begin = start + profile.warm_s
        load = Load(work, api, leader, begin, begin + profile.write_s)
        load.start()
        try:
            sample(work, profile, report, api, procs, initial, load, start)
        finally:
            load.halt.set()
            load.join()
            flat = [ms for writer in load.latency_ms for ms in writer]
            report.update(
                acknowledged=sum(load.acks),
                latency_ms={f"p{p}": percentile(flat, p) for p in (50, 95, 99, 100)},
            )
        check(not load.errors, "; ".join(load.errors))
        check(all(load.acks), "a writer made no progress")
        api.verify(load.latest)
        report["verified"] = True


def sample(
    work: Path,
    profile: Profile,
    report: dict[str, Any],
    api: Api,
    procs: dict[int, subprocess.Popen[bytes]],
    initial: list[dict[str, Any]],
    load: Load,
    start: float,
) -> None:
    """Samples the host and voters every second and Raft every five, until the cooldown ends."""
    pressure = guard.PressureGuard()
    writes_end = profile.warm_s + profile.write_s
    progress: list[int] = []
    report.update(peak_memory_psi_pct=0.0, max_commit_spread=0, peak_voter_rss_kib=0)
    with contextlib.ExitStack() as stack:
        host, memory, raft = (
            csv.writer(stack.enter_context((work / name).open("x", buffering=1, newline="")))
            for name in ("host.csv", "memory.csv", "raft.csv")
        )
        host.writerow(["t_s", "stage", "acks", "available_kib", "memory_full_psi10", "evidence", *guard.COUNTERS])
        memory.writerow(["t_s", "voter", "rss_kib", "anon_kib", "swap_kib", "cpu_s"])
        raft.writerow(["t_s", "term", "leader", *(f"applied_{i}" for i in VOTERS), "commit_spread"])
        for t in range(writes_end + profile.cooldown_s + 1):
            if load.halt.wait(max(0.0, start + t - time.monotonic())):
                return
            stage = "warm-up" if t < profile.warm_s else "writes" if t < writes_end else "cooldown"
            psi, counters = guard.read_host()
            available = kib_fields("/proc/meminfo")["MemAvailable"]
            held = 0
            for i, p in procs.items():
                check(p.poll() is None, f"voter {i} exited")
                m = kib_fields(f"/proc/{p.pid}/status")
                ticks = Path(f"/proc/{p.pid}/stat").read_text().rpartition(")")[2].split()[11:13]
                held += m["RssAnon"] + m["VmSwap"]
                report["peak_voter_rss_kib"] = max(report["peak_voter_rss_kib"], m["VmHWM"])
                cpu = sum(map(int, ticks)) / os.sysconf("SC_CLK_TCK")
                memory.writerow([t, i, m["VmRSS"], m["RssAnon"], m["VmSwap"], cpu])
            reason, found = pressure.check(psi, counters, held, available)
            host.writerow([t, stage, sum(load.acks), available, psi, "+".join(sorted(found)), *counters.values()])
            report["peak_memory_psi_pct"] = max(report["peak_memory_psi_pct"], psi)
            report.update(stage=stage, elapsed_s=t)
            if reason:
                raise GuardStop(reason)
            if shutil.disk_usage(work).free < MIN_FREE_BYTES:
                raise GuardStop("less than 15 GiB of disk space left")
            if t % 5 == 0:
                status = api.status()
                spread = max(s["commit"] for s in status) - min(s["applied"] for s in status)
                raft.writerow([t, status[0]["term"], status[0]["leader"], *(s["applied"] for s in status), spread])
                report["max_commit_spread"] = max(report["max_commit_spread"], spread)
                check(raft_ok(status) and raft_view(status) == raft_view(initial), "Raft term or leadership changed")
                check(spread < MAX_COMMIT_SPREAD, f"a voter is {spread} entries behind")
                check(api.ready(), "a voter is not ready")
                progress.append(sum(load.acks))
                if profile.warm_s + 10 <= t < writes_end:
                    check(progress[-1] > progress[-3], "no write was acknowledged in 10 s")


def inside(name: str) -> int:
    work = Path("/work")
    check([n for _, n in socket.if_nameindex()] == ["lo"] and Path.cwd() == work, "not in the loopback-only sandbox")
    check(not os.environ.get("KUBECONFIG") and not Path("/var/lib/rustkube").exists(), "host state is visible")
    report: dict[str, Any] = {
        "schema": SCHEMA,
        "outcome": "fail",
        "profile": name,
        **asdict(PROFILES[name]),
        "rate_cap": WRITES_PER_S,
        "verified": False,
    }
    code = EXIT_FAIL
    try:
        soak(work, PROFILES[name], report)
        report["outcome"], code = "pass", EXIT_OK
    except GuardStop as e:
        report.update(outcome="host-guard", error=str(e))
        code = EXIT_GUARD
    except Exception as e:
        report["error"] = f"{type(e).__name__}: {e}"
    report["slow_wal"] = {
        str(i): slow_wal(log.read_text(errors="replace")) for i in VOTERS if (log := work / f"voter-{i}.log").exists()
    }
    (work / "report.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))
    return code


# Outside the sandbox


def filesystem(path: Path) -> str:
    return subprocess.run(
        ["stat", "-f", "-c", "%T", str(path)], check=True, capture_output=True, text=True
    ).stdout.strip()


def launch(bin_dir: str | None, work_dir: str, profile: str) -> int:
    for tool in ("bwrap", "/usr/bin/python3"):
        check(shutil.which(tool), f"{tool} is required")
    check(bin_dir, "pass --bin-dir or use tools/ha-disk-soak/run.sh")
    binary = (Path(str(bin_dir)) / "rustkube").resolve()
    check(binary.is_file() and os.access(binary, os.X_OK), f"no rustkube binary in {bin_dir}")
    work = Path(work_dir).absolute()
    check(not os.path.lexists(work), f"{work} already exists. Each run needs a new --work-dir")
    check(work.parent.is_dir(), f"{work.parent} does not exist")
    fs = filesystem(work.parent)
    check(fs not in VOLATILE_FS, f"{work.parent} is {fs}. The WAL must be on a disk")
    work.mkdir(mode=0o700)
    print(f"[ha-disk-soak] {profile} on {fs}, output in {work}", file=sys.stderr)
    return subprocess.run(sandbox_argv(binary, work, profile), check=False).returncode


def main(argv: Sequence[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--profile", choices=sorted(PROFILES), default="preflight")
    ap.add_argument("--bin-dir", default=os.environ.get("RK_HA_DISK_SOAK_BIN_DIR"))
    ap.add_argument("--work-dir", help="new directory on the disk under test")
    ap.add_argument("--inside", action="store_true", help=argparse.SUPPRESS)
    args = ap.parse_args(argv)
    os.umask(0o077)
    if args.inside:
        return inside(args.profile)
    if not args.work_dir:
        ap.error("--work-dir is required")
    try:
        return launch(args.bin_dir, args.work_dir, args.profile)
    except SoakError as e:
        print(f"[ha-disk-soak] {e}", file=sys.stderr)
        return EXIT_USAGE


if __name__ == "__main__":
    sys.exit(main())
