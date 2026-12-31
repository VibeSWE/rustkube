#!/usr/bin/env python3
"""Simulate power loss via a dedicated lab guest's private QMP socket."""
import argparse
import json
import os
import socket
import stat


def stop(guest):
    if guest not in ("rkB", "rkC", "peer"):
        raise ValueError("unknown guest")
    here = os.stat(".")
    if here.st_uid != os.getuid() or stat.S_IMODE(here.st_mode) != 0o700:
        raise ValueError("expected private guest staging directory")
    path = guest + ".sock"
    if not stat.S_ISSOCK(os.lstat(path).st_mode):
        raise ValueError("expected a local QMP socket")
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(60)
        sock.connect(path)
        with sock.makefile("r") as stream:
            if "QMP" not in json.loads(stream.readline()):
                raise ValueError("missing QMP greeting")

            def execute(command):
                sock.sendall(json.dumps({"execute": command}).encode() + b"\n")
                for line in stream:
                    reply = json.loads(line)
                    if "event" not in reply:
                        return reply["return"]
                raise ConnectionError(command)

            execute("qmp_capabilities")
            expected = "rkpeer" if guest == "peer" else "rk-compute-" + guest
            if execute("query-name")["name"] != expected:
                raise ValueError("unexpected VM identity")
            execute("quit")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("guest", choices=("rkB", "rkC", "peer"))
    stop(parser.parse_args().guest)
