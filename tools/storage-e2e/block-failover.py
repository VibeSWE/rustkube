#!/usr/bin/env python3
"""Single-authority, active/passive NBD writer for isolated Linux guests.

Run on the physical storage host with a private ext4 image from
prepare-lab-disk.sh and two --peer SSH_HOST PRIVATE_DIRECTORY arguments.
Each peer provides stream.py and guest.sh EPOCH MIN_SEQUENCE. The guest
attaches EPOCH.nbd, checks its recovered sequence before writing and emits one
RK-COMMIT EPOCH SEQUENCE line per durable write. No host power operations.
The storage machine is the sole arbiter and must remain available. This
fences access to the volume, not unrelated guest network services.
"""
import argparse
import fcntl
import json
import os
from pathlib import Path
import re
import selectors
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
import uuid


def event(kind, **fields):
    print(json.dumps(dict(event=kind, time=time.time(), **fields)), flush=True)


def fence(exporter, disk, timeout):
    # Do not grant another writer on timeout, flush error or failed reap.
    # A disconnected client cannot reopen a previous session on the new socket.
    if exporter.poll() is None:
        exporter.terminate()
    exporter.wait(timeout=timeout)
    os.fdatasync(disk)


def observe(stream, epoch, start, timeout, floor):
    deadline = time.monotonic() + start
    pending = b""
    recovered = False
    with selectors.DefaultSelector() as sel:
        sel.register(stream, selectors.EVENT_READ)
        while time.monotonic() < deadline and sel.select(deadline - time.monotonic()):
            chunk = os.read(stream.fileno(), 4096)
            if not chunk:
                return "disconnect", floor
            pending += chunk
            *lines, pending = pending.split(b"\n")
            if len(pending) > 8192:
                raise RuntimeError("unbounded guest output")
            for line in lines:
                parts = line.decode(errors="replace").split()
                if len(parts) == 4 and parts[:2] == ["RK-RECOVER", epoch]:
                    seq = int(parts[3])
                    if recovered or not floor <= seq < 2**64:
                        raise RuntimeError("invalid or stale recovery")
                    event("recovered", epoch=epoch, previous=parts[2], sequence=seq)
                    floor, recovered = seq, True
                elif len(parts) == 3 and parts[:2] == ["RK-COMMIT", epoch]:
                    seq = int(parts[2])
                    if not recovered or seq != floor + 1:
                        raise RuntimeError("nonconsecutive commit")
                    deadline, floor = time.monotonic() + timeout, seq
                    event("commit", epoch=epoch, sequence=seq)
                elif line:
                    print(line[:512].decode(errors="replace"), file=sys.stderr, flush=True)
    return "heartbeat-timeout", floor


def attempt(image, disk, peer, args, floor):
    host, directory = peer
    epoch = uuid.uuid4().hex
    with tempfile.TemporaryDirectory(dir=image.parent) as tmp:
        sock = Path(tmp) / "export.sock"
        if max(len(os.fsencode(sock)), len(directory.encode()) + 37) > 100:
            raise ValueError("use shorter private paths for UNIX sockets")
        exporter = subprocess.Popen([
            "setpriv", "--pdeathsig", "TERM", "qemu-nbd", "--shared=1",
            "--format=raw", "--cache=none", "--aio=native", "--discard=ignore",
            f"--socket={sock}", "--", str(image)], pass_fds=(disk,))
        client = None
        try:
            subprocess.run(["wakeon", "file", str(sock), "--timeout", "10"], check=True,
                           stdout=subprocess.DEVNULL)
            with socket.socket(socket.AF_UNIX) as link:
                link.connect(str(sock))
                client = subprocess.Popen([
                    "ssh", "-T", "-oBatchMode=yes", "-oControlMaster=no",
                    "-oControlPath=none", "-oConnectTimeout=10", "--", host,
                    f"cd {directory} && exec python3 -IB stream.py {epoch} {floor}"],
                    stdin=link, stdout=link, stderr=subprocess.PIPE)
            event("starting", host=host, epoch=epoch, transport=client.pid)
            reason, floor = observe(client.stderr, epoch, args.startup, args.timeout, floor)
            event("lost", epoch=epoch, reason=reason)
            return floor
        finally:
            fence(exporter, disk, args.timeout)
            event("fenced", host=host, epoch=epoch)
            if client is not None:
                if client.poll() is None:
                    client.kill()
                client.wait()
                client.stderr.close()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("image", type=Path)
    p.add_argument("--peer", action="append", nargs=2, required=True)
    p.add_argument("--timeout", type=int, default=15)
    p.add_argument("--startup", type=int, default=60)
    p.add_argument("--max-attempts", type=int, default=0, help="0 keeps serving")
    args = p.parse_args()
    if len({host for host, _ in args.peer}) != len(args.peer) or len(args.peer) < 2:
        p.error("supply at least two distinct hosts")
    for host, directory in args.peer:
        if not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.@-]*", host) or not re.fullmatch(r"/[a-zA-Z0-9_./-]+", directory):
            p.error("invalid peer")
    if min(args.timeout, args.startup) < 2 or args.max_attempts < 0:
        p.error("invalid time limits or attempt count")
    os.umask(0o077)
    image = args.image.absolute()
    disk = os.open(image, os.O_RDWR | os.O_NOFOLLOW)
    if not stat.S_ISREG(os.fstat(disk).st_mode):
        p.error("expected a private raw image file")
    try:
        fcntl.flock(disk, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        p.error("volume already owned by another controller")
    label = subprocess.check_output(["blkid", "-p", "-s", "LABEL", "-o", "value", str(image)])
    if label.strip() != b"rk-lab-data":
        p.error("expected a dedicated rk-lab-data filesystem")
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    count = floor = 0
    while not args.max_attempts or count < args.max_attempts:
        floor = attempt(image, disk, args.peer[count % len(args.peer)], args, floor)
        count += 1
    return 1


if __name__ == "__main__":
    sys.exit(main())
