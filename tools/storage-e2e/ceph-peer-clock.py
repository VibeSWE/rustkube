#!/usr/bin/env python3
"""Boot clock on the private bridge. Use --samples 7 with updated peer images."""
import argparse
import socket
import subprocess
import time

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("index", type=int, choices=range(3), nargs="?", default=2)
parser.add_argument("--samples", type=int, choices=range(1, 10), default=1)
args = parser.parse_args()
index = args.index
suffix = f" {args.samples}" if args.samples > 1 else ""
if socket.gethostname() != "rkextlab":
    raise SystemExit("isolated lab only")
addr = subprocess.check_output(["ip", "-4", "-o", "addr", "show", "br-rk"], text=True)
ip = next(line.split()[3].split("/")[0] for line in addr.splitlines() if ".1/24" in line)
with socket.socket() as server:
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((ip, 47775 + index))
    server.listen(1)
    deadline = time.monotonic() + 90
    for _ in range(args.samples):
        server.settimeout(max(0, deadline - time.monotonic()))
        conn, peer = server.accept()
        with conn:
            if peer[0] != ip[:-1] + str(2 + index):
                raise SystemExit("unexpected peer")
            conn.sendall(f"{time.time()}{suffix}".encode())
