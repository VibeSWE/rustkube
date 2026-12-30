#!/usr/bin/env python3
"""Record which functions an idle RustKube server calls, for link-time ordering.

    trace_idle.py --bin <unstripped rustkube> --out idle.order [--settle 35] [--seconds 65]
    trace_idle.py --bin <rustkube> --verify

scripts/build-release.sh runs this between its two passes, then `--verify` on the
result: a list that matches nothing still links, so only the finished binary shows
whether the order took effect. `--check` reports how much of a list a binary contains.

Starts one loopback server with the fake runtime, waits until the first
executable trim is over, then plants a one-shot breakpoint on every function.
Each function is listed once, in first-call order, so the output is what
`ld.lld --symbol-ordering-file` expects. The binary must keep its symbols
(RUSTFLAGS=-Cstrip=none). Linux x86_64 only; needs no root because
the server is a child of this process.
"""
from __future__ import annotations

import argparse
import contextlib
import ctypes
import os
import pathlib
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time

PTRACE_CONT, PTRACE_GETREGS, PTRACE_SETREGS = 7, 12, 13
PTRACE_SEIZE, PTRACE_INTERRUPT = 0x4206, 0x4207
PTRACE_O_TRACECLONE = 1 << 3
WALL = 0x40000000
RIP = 16  # index in user_regs_struct
INT3 = 0xCC


class TraceError(RuntimeError):
    pass


def functions(elf: bytes) -> tuple[dict[int, list[str]], list[tuple[int, int, int]]]:
    """Function names by link address, and executable segments (vaddr, offset, size)."""
    if elf[:6] != b"\x7fELF\x02\x01" or struct.unpack_from("<H", elf, 18)[0] != 62:
        raise TraceError("expected a little-endian x86_64 ELF file")
    phoff, shoff = struct.unpack_from("<QQ", elf, 32)
    phentsize, phnum, shentsize, shnum = struct.unpack_from("<4H", elf, 54)
    segments = []
    for i in range(phnum):
        kind, flags, off, vaddr, _, filesz = struct.unpack_from("<IIQQQQ", elf, phoff + i * phentsize)
        if kind == 1 and flags & 1:
            segments.append((vaddr, off, filesz))
    sections = [struct.unpack_from("<IIQQQQIIQQ", elf, shoff + i * shentsize) for i in range(shnum)]
    names: dict[int, list[str]] = {}
    for sec in sections:
        if sec[1] != 2:  # SHT_SYMTAB
            continue
        strings = sections[sec[6]][4]
        for at in range(sec[4], sec[4] + sec[5], 24):
            name, info, _, shndx, value, _ = struct.unpack_from("<IBBHQQ", elf, at)
            if info & 15 != 2 or shndx == 0 or not any(v <= value < v + n for v, _, n in segments):
                continue
            start = strings + name
            names.setdefault(value, []).append(elf[start:elf.index(b"\0", start)].decode())
    if not names:
        raise TraceError("no function symbols: build with RUSTFLAGS=-Cstrip=none")
    return names, segments


class Tracer:
    def __init__(self, pid: int, binary: pathlib.Path) -> None:
        self.pid = pid
        self.libc = ctypes.CDLL(None, use_errno=True)
        self.libc.ptrace.argtypes = [ctypes.c_long, ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p]
        self.libc.ptrace.restype = ctypes.c_long
        self.elf = binary.read_bytes()
        self.names, self.segments = functions(self.elf)
        self.base = self.load_base(str(binary))
        self.armed: set[int] = set()
        self.hits: dict[int, None] = {}
        self.regs = (ctypes.c_ulonglong * 27)()

    def load_base(self, path: str) -> int:
        for line in pathlib.Path(f"/proc/{self.pid}/maps").read_text().splitlines():
            fields = line.split(None, 5)
            if len(fields) == 6 and fields[5] == path and "x" in fields[1]:
                start, off = int(fields[0].split("-")[0], 16), int(fields[2], 16)
                for vaddr, seg_off, size in self.segments:
                    if seg_off // 4096 * 4096 <= off < seg_off + size:
                        return start - (vaddr - seg_off + off)
        raise TraceError(f"{path} is not mapped in process {self.pid}")

    def ptrace(self, request: int, tid: int, data: int | ctypes.Array = 0) -> bool:
        """False if the thread is already gone."""
        arg = data if isinstance(data, int) else ctypes.addressof(data)
        if self.libc.ptrace(request, tid, None, arg) == -1:
            err = ctypes.get_errno()
            if err == 3:  # ESRCH
                return False
            raise TraceError(f"ptrace({request:#x}, {tid}): {os.strerror(err)}")
        return True

    def stop_all(self) -> set[int]:
        """Seize every thread, including ones that start meanwhile, and stop them."""
        seen: set[int] = set()
        while new := {int(t) for t in os.listdir(f"/proc/{self.pid}/task")} - seen:
            for tid in new:
                seen.add(tid)
                if self.ptrace(PTRACE_SEIZE, tid, PTRACE_O_TRACECLONE):
                    self.ptrace(PTRACE_INTERRUPT, tid)
        return seen

    def run(self, seconds: float) -> None:
        waiting = self.stop_all()
        held: list[tuple[int, int]] = []
        while waiting:
            tid, status = os.waitpid(-1, WALL)
            waiting.discard(tid)
            if os.WIFSTOPPED(status):
                event, sig = status >> 16, os.WSTOPSIG(status)
                held.append((tid, 0 if event else sig))
        with open(f"/proc/{self.pid}/mem", "r+b", buffering=0) as mem:
            for vaddr, _, size in self.segments:
                mem.seek(self.base + vaddr)
                code = bytearray(mem.read(size))
                for addr in self.names:
                    if vaddr <= addr < vaddr + size:
                        code[addr - vaddr] = INT3
                        self.armed.add(addr)
                mem.seek(self.base + vaddr)
                if mem.write(code) != size:
                    raise TraceError("could not plant every breakpoint")
            for tid, sig in held:
                self.ptrace(PTRACE_CONT, tid, sig)
            deadline = time.monotonic() + seconds
            signal.signal(signal.SIGALRM, lambda *_: None)
            signal.setitimer(signal.ITIMER_REAL, seconds, 0.5)
            signal.siginterrupt(signal.SIGALRM, True)
            while time.monotonic() < deadline:
                self.step(mem)
            signal.setitimer(signal.ITIMER_REAL, 0)

    def step(self, mem) -> None:
        # WNOHANG first, so a busy server cannot starve the deadline check.
        tid, status = os.waitpid(-1, WALL | os.WNOHANG)
        if tid == 0:
            time.sleep(0.0002)
            return
        if not os.WIFSTOPPED(status):
            if tid == self.pid:
                raise TraceError(f"the server ended while it was traced (status {status:#x})")
            return
        sig, event = os.WSTOPSIG(status), status >> 16
        if event:
            sig = 0
        elif sig == signal.SIGTRAP and self.ptrace(PTRACE_GETREGS, tid, self.regs):
            addr = self.regs[RIP] - 1 - self.base
            if addr in self.names:
                if addr in self.armed:
                    self.armed.discard(addr)
                    self.hits[addr] = None
                    mem.seek(self.base + addr)
                    mem.write(self.original(addr))
                self.regs[RIP] -= 1
                self.ptrace(PTRACE_SETREGS, tid, self.regs)
                sig = 0
        self.ptrace(PTRACE_CONT, tid, sig)

    def original(self, addr: int) -> bytes:
        for vaddr, off, size in self.segments:
            if vaddr <= addr < vaddr + size:
                return self.elf[off + addr - vaddr:off + addr - vaddr + 1]
        raise TraceError(f"{addr:#x} is outside the code segments")

    def order(self) -> list[str]:
        # Forge numbers its outlined helpers per build, so their names never match again.
        return [n for addr in self.hits for n in sorted(self.names[addr]) if not n.startswith("forge_cold_")]


def reap() -> None:
    """Collect every traced thread: the server only counts as ended once all are."""
    while True:
        try:
            os.waitpid(-1, WALL)
        except ChildProcessError:
            return


def coverage(binary: pathlib.Path, order: pathlib.Path) -> int:
    present = {n for names in functions(binary.read_bytes())[0].values() for n in names}
    wanted = order.read_text().split()
    found = sum(n in present for n in wanted)
    print(f"{found} of {len(wanted)} listed functions are in {binary} ({100 * found / max(1, len(wanted)):.1f}%)")
    return 0 if wanted and found >= 0.9 * len(wanted) else 1


def free_ports(count: int) -> list[int]:
    held = [socket.create_server(("127.0.0.1", 0)) for _ in range(count)]
    ports = [s.getsockname()[1] for s in held]
    for s in held:
        s.close()
    return ports


@contextlib.contextmanager
def idle_server(binary: pathlib.Path, settle: float):
    """A loopback server that has been idle for `settle` seconds."""
    api, metrics, kubelet = free_ports(3)
    with tempfile.TemporaryDirectory(prefix="rk-idle-layout-", dir="/var/tmp") as data:
        server = subprocess.Popen(
            [str(binary), "server", "--fake-runtime", "--no-coredns", "--no-proxy", "--no-local-csi",
             "--wal-fdatasync", "--data-dir", data, "--bind-addr", f"127.0.0.1:{api}",
             "--metrics-bind-addr", f"127.0.0.1:{metrics}", "--kubelet-port", str(kubelet),
             "--eviction-hard=memory.available<10Mi"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            time.sleep(settle)
            if server.poll() is not None:
                raise TraceError(f"the server ended early with {server.returncode}")
            yield server
        finally:
            # Traced threads cannot run a clean shutdown; the data directory is disposable.
            if server.returncode is None:
                server.kill()
                reap()
                server.wait()


def resident(smaps: str, path: str) -> int:
    """KiB of `path` that are mapped in."""
    total, ours = 0, False
    for line in smaps.splitlines():
        fields = line.split(None, 5)
        if not fields[0].endswith(":"):
            ours = len(fields) == 6 and fields[5] == path
        elif ours and fields[0] == "Rss:":
            total += int(fields[1])
    return total


def verify(pid: int, binary: pathlib.Path) -> int:
    """An unordered binary has ~70% of itself mapped here, an ordered one ~15%."""
    mapped = resident(pathlib.Path(f"/proc/{pid}/smaps").read_text(), str(binary))
    size = binary.stat().st_size // 1024
    share = 100 * mapped / size
    print(f"an idle server maps {mapped / 1024:.1f} of {size / 1024:.1f} MiB of {binary.name} ({share:.0f}%)", file=sys.stderr)
    if not mapped:
        raise TraceError("the binary is not mapped at all: cannot judge the layout")
    if share > 35:
        raise TraceError("the idle layout did not take effect: were the two passes built with different symbol names?")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--bin", required=True, type=pathlib.Path)
    ap.add_argument("--out", type=pathlib.Path)
    ap.add_argument("--verify", action="store_true", help="fail if an idle server still maps much of --bin after its first trim")
    ap.add_argument("--settle", type=float, default=35, help="seconds before tracing (first trim: 30 s)")
    ap.add_argument("--seconds", type=float, default=65, help="traced seconds (longest idle resync: 60 s)")
    ap.add_argument("--min-functions", type=int, default=2000, help="fail below this: the server was not doing its idle work")
    ap.add_argument("--check", action="store_true", help="only report how much of --out is still in --bin; fail below 90%%")
    args = ap.parse_args()
    binary = args.bin.resolve()
    if args.check:
        if args.out is None:
            ap.error("--check needs --out")
        return coverage(binary, args.out)
    if args.verify:
        with idle_server(binary, 45) as server:
            return verify(server.pid, binary)
    if args.out is None:
        ap.error("--out is required")
    with idle_server(binary, args.settle) as server:
        tracer = Tracer(server.pid, binary)
        tracer.run(args.seconds)
    names = tracer.order()
    if len(tracer.hits) < args.min_functions:
        raise TraceError(f"only {len(tracer.hits)} functions called, expected at least {args.min_functions}")
    args.out.write_text("".join(f"{n}\n" for n in names))
    print(f"{len(tracer.hits)} of {len(tracer.names)} functions called, {len(names)} names -> {args.out}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except TraceError as exc:
        print(f"trace_idle: {exc}", file=sys.stderr)
        sys.exit(1)
