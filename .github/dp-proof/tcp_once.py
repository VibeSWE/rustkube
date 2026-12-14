#!/usr/bin/env python3
"""tcp_once.py <ip> <port>: up to 5 tries (1 s connect + 1 s read each, 0.5 s apart) of a TCP connect, "ping\\n"
and a read; print the first non-empty reply, or T (refused / timed out / closed without data)."""
import socket
import sys
import time

ip, port = sys.argv[1], int(sys.argv[2])
r = "T"
for _ in range(5):
    try:
        with socket.create_connection((ip, port), timeout=1.0) as s:
            s.settimeout(1.0)
            try:
                s.sendall(b"ping\n")
            except OSError:
                pass
            data = s.recv(512)
            r = data.decode(errors="replace").strip() or "T"
    except OSError:
        r = "T"
    if r != "T":
        break
    time.sleep(0.5)
print(r)
