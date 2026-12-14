#!/usr/bin/env python3
"""udp_flow.py <vip> <src-port> once|loop [<dst-port> [<src-addr>]]: one UDP flow (fixed source port, so one conntrack
tuple) to <vip>:<dst-port> (default 5353), from <src-addr> when given (default: the routing choice).
once: print the first reply (5 tries of 0.5 s), or T.  loop: every 0.5 s print "<epoch> <reply|T>"."""
import socket
import sys
import time

vip, sport, mode = sys.argv[1], int(sys.argv[2]), sys.argv[3]
dport = int(sys.argv[4]) if len(sys.argv) > 4 else 5353
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind((sys.argv[5] if len(sys.argv) > 5 else "0.0.0.0", sport))
s.settimeout(0.5)
tries = 0
while True:
    t = time.time()
    try:
        s.sendto(b"ping\n", (vip, dport))
        data, _ = s.recvfrom(512)
        r = data.decode(errors="replace").strip() or "empty"
    except OSError:
        r = "T"
    tries += 1
    if mode == "once":
        if r != "T" or tries >= 5:
            print(r)
            break
        continue
    print(int(t), r, flush=True)
    time.sleep(max(0.0, 0.5 - (time.time() - t)))
