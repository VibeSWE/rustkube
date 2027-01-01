#!/usr/bin/env python3
"""Exercise the real controller on two disposable KVM peers.

Pass IMAGE --peer HOST1 DIR1 --peer HOST2 DIR2. Use a fresh dedicated
prepare-lab-disk.sh image and stage pack.sh outputs on each peer first.
Only the guest matching the controller's current unique epoch can be killed.
"""
import argparse
import fcntl
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile


CONTROLLER = Path(__file__).resolve().parents[1] / "block-failover.py"
CRASH = """
import json, os, signal, socket, struct, sys
directory, epoch = sys.argv[1:]
s = socket.socket(socket.AF_UNIX)
s.settimeout(5)
s.connect(f"{directory}/{epoch}.qmp")
pid, uid, _ = struct.unpack("3i", s.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
fd = os.pidfd_open(pid)
reader = s.makefile("rb")
def command(name):
    s.sendall(json.dumps({"execute": name}).encode()+b"\\n")
    for line in reader:
        reply = json.loads(line)
        if "return" in reply:
            return reply["return"]
        if "event" not in reply:
            raise RuntimeError(reply)
    raise RuntimeError("QMP closed")
if "QMP" not in json.loads(reader.readline()) or uid != os.getuid():
    raise RuntimeError("wrong endpoint")
command("qmp_capabilities")
if command("query-name")["name"] != "rk-block-" + epoch:
    raise RuntimeError("wrong VM")
signal.pidfd_send_signal(fd, signal.SIGKILL)
"""


def require(value, reason):
    if not value:
        raise RuntimeError(reason)


def exercise(proc, command, peers):
    faults = ["crash", "partition", "partition", "crash"]
    last = active = recovered = lost = None
    index = 0
    commits = 0
    for line in proc.stdout:
        print(line.rstrip(), flush=True)
        entry = json.loads(line)
        kind, epoch = entry["event"], entry["epoch"]
        if kind == "starting":
            require(active is None, "promotion before fencing")
            require(entry["host"] == peers[index % 2][0], "unexpected host")
            active, recovered, commits, lost = entry, False, 0, None
            continue
        require(active and active["epoch"] == epoch, "unexpected active epoch")
        if kind == "recovered":
            if last:
                require(entry["previous"] == last["epoch"], "wrong volume owner")
                require(entry["sequence"] >= last["sequence"], "acknowledged data lost")
            recovered = True
        elif kind == "lost":
            require(commits >= 2, "guest failed before fault injection")
            lost = entry
        elif kind == "fenced":
            require(lost and index < len(faults), "unplanned fencing")
            expected = "disconnect" if faults[index] == "crash" else "heartbeat-timeout"
            require(lost["reason"] == expected, "unexpected failover reason")
            active = None
            index += 1
        elif kind == "commit":
            require(recovered, "commit without recovery")
            if last:
                require(entry["sequence"] > last["sequence"], "duplicate sequence")
            last = entry
            commits += 1
            if commits != 2:
                continue
            if index == len(faults):
                return last
            if index == 0:
                other = subprocess.run(command, capture_output=True, text=True, timeout=10)
                require(other.returncode != 0 and "already owned" in other.stderr,
                        "second controller did not reject active image")
            host, directory = peers[index % 2]
            if faults[index] == "crash":
                subprocess.run(["ssh", "-oBatchMode=yes", "--", host, "python3", "-IB", "-",
                                directory, epoch], input=CRASH, text=True, check=True, timeout=15)
            else:
                pid = active["transport"]
                fd = os.pidfd_open(pid)
                try:
                    require(epoch.encode() in Path(f"/proc/{pid}/cmdline").read_bytes(),
                            "transport identity changed")
                    signal.pidfd_send_signal(fd, signal.SIGSTOP)
                finally:
                    os.close(fd)
    raise RuntimeError("controller exited before completing the drill")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    parser.add_argument("--peer", nargs=2, action="append", required=True)
    args = parser.parse_args()
    require(len(args.peer) == 2, "expected two compute hosts")
    command = [sys.executable, "-IB", str(CONTROLLER), str(args.image),
               "--timeout", "6", "--startup", "30", "--max-attempts", "5"]
    for peer in args.peer:
        command.extend(["--peer", *peer])
    proc = subprocess.Popen(command, stdout=subprocess.PIPE, text=True)
    try:
        last = exercise(proc, command, args.peer)
    finally:
        proc.terminate()
        proc.wait(timeout=15)
    require(proc.returncode == 0, "failed to fence final guest")
    # debugfs alone reads checkpointed metadata and ignores acknowledged
    # updates still in the journal after an abrupt power loss.
    with tempfile.TemporaryDirectory(dir=args.image.absolute().parent) as tmp:
        copy = Path(tmp) / "replay.raw"
        with args.image.open("rb") as image, copy.open("xb") as out:
            fcntl.flock(image, fcntl.LOCK_EX | fcntl.LOCK_NB)
            shutil.copyfileobj(image, out)
        subprocess.run(["e2fsck", "-p", "-E", "journal_only", copy], check=True, stdout=sys.stderr)
        subprocess.run(["e2fsck", "-fn", copy], check=True, stdout=sys.stderr)
        data = subprocess.check_output(["debugfs", "-R", "cat /commit", copy], text=True)
    owner, seq = data.split()
    require(owner == last["epoch"] and int(seq) >= last["sequence"], "offline data mismatch")
    print(json.dumps(dict(event="verified", crashes=2, partitions=2, sequence=int(seq))))


if __name__ == "__main__":
    main()
