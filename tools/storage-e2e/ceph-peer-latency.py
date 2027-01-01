#!/usr/bin/env python3
"""Run 'begin' on each isolated peer before ceph-latency.py, then 'end'.

Run from the private staging directory with -qmp unix:peer.sock,server=on,wait=off.
Histograms measure the peer's virtual disks, excluding unrelated host processes.
A bin at a boundary includes requests taking at least that many milliseconds.
"""
import argparse
import json
import os
import socket
import stat

LIMITS_MS = (1, 2, 5, 10, 20, 50, 100, 200, 500, 1000, 2000, 5000, 10000)
LIMITS_NS = [ms * 1_000_000 for ms in LIMITS_MS]


def report(rows):
    result = {}
    for row in rows:
        device = row["device"]
        result[device] = {}
        for operation in ("wr", "flush", "rd"):
            hist = row["stats"].get(operation + "_latency_histogram")
            if not hist or hist["boundaries"] != LIMITS_NS or len(hist["bins"]) != len(LIMITS_MS) + 1:
                raise ValueError("missing peer histogram, run begin after each boot")
            counts = hist["bins"]
            result[device][operation] = {
                "count": sum(counts),
                "at_least_ms": {ms: sum(counts[i:]) for i, ms in enumerate(LIMITS_MS, 1)},
            }
    return result


def measure(call, begin):
    call("qmp_capabilities")
    if call("query-name")["name"] != "rkpeer":
        raise ValueError("unexpected VM identity")
    drives = call("query-block")
    if {d["device"] for d in drives} != {"osd", "mon", "blue"}:
        raise ValueError("expected a dedicated raw BlueStore disk")
    if begin:
        for drive in drives:
            call("block-latency-histogram-set", id=drive["qdev"], boundaries=LIMITS_NS)
        return
    result = report(call("query-blockstats"))
    if set(result) != {"osd", "mon", "blue"}:
        raise ValueError("incomplete peer disk statistics")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("begin", "end"))
    args = parser.parse_args()
    here = os.stat(".")
    if here.st_uid != os.getuid() or stat.S_IMODE(here.st_mode) != 0o700:
        raise SystemExit("expected private guest staging directory")
    if not stat.S_ISSOCK(os.lstat("peer.sock").st_mode):
        raise SystemExit("expected a local QMP socket")
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(20)
        sock.connect("peer.sock")
        with sock.makefile("r") as stream:
            if "QMP" not in json.loads(stream.readline()):
                raise ValueError("missing QMP greeting")

            def call(command, **arguments):
                request = {"execute": command, "arguments": arguments}
                sock.sendall(json.dumps(request).encode() + b"\n")
                for line in stream:
                    reply = json.loads(line)
                    if "error" in reply:
                        raise RuntimeError(reply["error"])
                    if "return" in reply:
                        return reply["return"]
                raise ConnectionError(command)

            result = measure(call, args.action == "begin")
            if result is not None:
                print(json.dumps(result))


if __name__ == "__main__":
    main()
