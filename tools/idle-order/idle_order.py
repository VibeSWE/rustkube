#!/usr/bin/env python3
"""List the functions an idle `rustkube server` runs, for lld's --symbol-ordering-file.

An idle server runs about 2 MB of its code, but that code is scattered over the
whole executable, and every page fault also maps the unused pages around it. Linked
next to each other, the same functions keep far fewer executable pages resident.

  CARGO_PROFILE_RELEASE_STRIP=none scripts/build-release.sh --bin rustkube
  tools/idle-order/idle_order.py target/<triple>/release/rustkube target/idle-order.txt
  RUSTKUBE_SYMBOL_ORDER=target/idle-order.txt scripts/build-release.sh --bin rustkube

The list holds mangled names, so make it from a build of the same revision, target
and flags. The linker ignores names it does not know: a stale list only loses part
of the saving, and never changes what the program does.

The server runs unprivileged on loopback with --fake-runtime and a temporary data
directory. Once startup has settled, a breakpoint on every function records its
first call and is then removed. The window covers the 30 s and 60 s timers.
Linux x86_64 only.
"""
import argparse
import ctypes
import os
from pathlib import Path
import platform
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time

PTRACE_CONT, PTRACE_GETREGS, PTRACE_SETREGS = 7, 12, 13
PTRACE_SEIZE, PTRACE_INTERRUPT = 0x4206, 0x4207
TRACE_FORK_VFORK_CLONE = 0x2 | 0x4 | 0x8
WALL = 0x40000000
RIP = 16  # index in x86_64 user_regs_struct
BREAKPOINT = 0xCC
SETTLE_S, WINDOW_S = 40.0, 70.0


def functions(elf):
    """`(.text address, .text size, {offset in .text: name})` of an x86_64 ELF image."""
    if elf[:6] != b'\x7fELF\x02\x01' or struct.unpack_from('<H', elf, 18)[0] != 62:
        raise ValueError('not a little-endian x86_64 ELF file')
    shoff, = struct.unpack_from('<Q', elf, 40)
    shentsize, shnum, shstrndx = struct.unpack_from('<HHH', elf, 58)
    # name, type, flags, addr, offset, size, link, info, align, entsize
    sections = [struct.unpack_from('<IIQQQQIIQQ', elf, shoff + i * shentsize) for i in range(shnum)]

    def text_at(offset):
        return elf[offset:elf.index(b'\0', offset)].decode()

    names = [text_at(sections[shstrndx][4] + s[0]) for s in sections]
    symtab = next((s for s in sections if s[1] == 2), None)
    if symtab is None:
        raise ValueError('no symbol table: build with CARGO_PROFILE_RELEASE_STRIP=none')
    text = names.index('.text')
    addr, size = sections[text][3], sections[text][5]
    strings = sections[symtab[6]][4]
    found = {}
    for name, info, _other, section, value, length in struct.iter_unpack(
            '<IBBHQQ', elf[symtab[4]:symtab[4] + symtab[5]]):
        # STT_FUNC with a size: never a data table that assembly keeps in .text.
        if info & 0xF == 2 and section == text and length and 0 <= value - addr < size:
            found.setdefault(value - addr, text_at(strings + name))
    return addr, size, found


class Tracer:
    """Records the first call of each function in every thread of a child process."""

    def __init__(self, process, exe):
        self.process, self.exe = process, os.path.realpath(exe)
        self.libc = ctypes.CDLL(None, use_errno=True)
        self.libc.ptrace.argtypes = [ctypes.c_long, ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p]
        self.libc.ptrace.restype = ctypes.c_long
        self.addr, self.size, self.names = functions(Path(self.exe).read_bytes())

    def ptrace(self, request, tid, data=None):
        if self.libc.ptrace(request, tid, None, data) < 0:
            raise OSError(ctypes.get_errno(), f'ptrace {request:#x}')

    def resume(self, tid, sig=0):
        try:
            self.ptrace(PTRACE_CONT, tid, sig)
        except ProcessLookupError:
            pass  # killed while stopped

    def memory(self, tid, address, data):
        fd = os.open(f'/proc/{tid}/mem', os.O_RDWR)
        try:
            if isinstance(data, int):
                return os.pread(fd, data, address)
            if os.pwrite(fd, data, address) != len(data):
                raise OSError(f'short write at {address:#x}')
        finally:
            os.close(fd)

    def load_base(self):
        for line in Path(f'/proc/{self.process.pid}/maps').read_text().splitlines():
            if line.endswith(self.exe):
                return int(line.split('-')[0], 16)
        raise RuntimeError('the server exited before tracing started')

    def hit(self, tid):
        """Handles a SIGTRAP stop: the .text offset of our breakpoint, or None."""
        regs = (ctypes.c_ulonglong * 27)()
        self.ptrace(PTRACE_GETREGS, tid, regs)
        offset = regs[RIP] - 1 - self.text
        if offset not in self.names:
            return None
        self.memory(tid, self.text + offset, self.original[offset:offset + 1])
        regs[RIP] -= 1
        self.ptrace(PTRACE_SETREGS, tid, regs)
        return offset

    def run(self, seconds):
        """Names of the functions called within `seconds`, in order of their first call."""
        pid = self.process.pid
        self.text = self.load_base() + self.addr
        for tid in map(int, os.listdir(f'/proc/{pid}/task')):
            try:
                self.ptrace(PTRACE_SEIZE, tid, TRACE_FORK_VFORK_CLONE)
            except ProcessLookupError:
                continue  # an idle pool thread that just ended
            self.ptrace(PTRACE_INTERRUPT, tid)
        # Threads stop at once. Collect the stops, then patch the code they share.
        stopped = [os.waitpid(int(t), WALL)[0] for t in os.listdir(f'/proc/{pid}/task')]
        self.original = self.memory(pid, self.text, self.size)
        patched = bytearray(self.original)
        for offset in self.names:
            patched[offset] = BREAKPOINT
        self.memory(pid, self.text, bytes(patched))
        for tid in stopped:
            self.resume(tid)
        order = {}
        self.pump(time.monotonic() + seconds, order)
        self.memory(pid, self.text, self.original)
        self.process.send_signal(signal.SIGTERM)
        if not self.pump(time.monotonic() + 20, {}, until_exit=True):
            self.process.kill()
        return [self.names[o] for o in order]

    def pump(self, deadline, order, until_exit=False):
        """Serves ptrace stops until `deadline`; True once the process has exited."""
        while time.monotonic() < deadline:
            tid, status = os.waitpid(-1, WALL | os.WNOHANG)
            if tid == 0:
                time.sleep(0.0005)
            elif not os.WIFSTOPPED(status):
                if tid == self.process.pid:
                    self.process.returncode = os.waitstatus_to_exitcode(status)
                    if until_exit:
                        return True
                    raise RuntimeError(f'the server exited while traced ({self.process.returncode})')
            else:
                sig = os.WSTOPSIG(status)
                if status >> 16:
                    sig = 0  # a ptrace event, not a signal
                elif sig == signal.SIGTRAP:
                    offset = self.hit(tid)
                    if offset is not None:
                        order.setdefault(offset)
                        sig = 0
                self.resume(tid, sig)
        return False


def free_ports(count):
    sockets = [socket.create_server(('127.0.0.1', 0)) for _ in range(count)]
    ports = [s.getsockname()[1] for s in sockets]
    for s in sockets:
        s.close()
    return ports


def server_command(binary, data_dir):
    api, kubelet, metrics = free_ports(3)
    return [str(binary), 'server', '--single-node', '--fake-runtime', '--no-coredns', '--no-proxy',
            '--no-local-csi', '--data-dir', str(data_dir), f'--bind-addr=127.0.0.1:{api}',
            '--node-ip=127.0.0.1', f'--kubelet-port={kubelet}', f'--metrics-bind-addr=127.0.0.1:{metrics}']


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('binary', type=Path, help='rustkube executable with symbols')
    parser.add_argument('out', type=Path, help='order file to write')
    opts = parser.parse_args(argv)
    if sys.platform != 'linux' or platform.machine() != 'x86_64':
        raise SystemExit('idle_order.py needs Linux on x86_64')
    # Beside the output: the server refuses a WAL on tmpfs, which /tmp often is.
    with tempfile.TemporaryDirectory(prefix='.rkidle-', dir=opts.out.resolve().parent) as tmp:
        log = Path(tmp) / 'server.log'
        with log.open('w') as sink:
            process = subprocess.Popen(server_command(opts.binary, Path(tmp) / 'data'),
                                       stdout=sink, stderr=sink)
            try:
                tracer = Tracer(process, opts.binary)
                time.sleep(SETTLE_S)
                if process.poll() is not None or 'ready in' not in log.read_text():
                    raise RuntimeError('the server did not become ready')
                order = tracer.run(WINDOW_S)
            except (RuntimeError, ValueError) as e:
                raise SystemExit(f'{e}\n{log.read_text()[-2000:]}') from e
            finally:
                if process.returncode is None:
                    process.kill()
                    process.wait()
    opts.out.write_text('\n'.join(order) + '\n')
    print(f'{opts.out}: {len(order):,} of {len(tracer.names):,} functions')


if __name__ == '__main__':
    main()
