#!/usr/bin/env python3
"""ratelimit.py <bytes_per_sec> : copy stdin to stdout at most at the given rate (backpressure limiter,
used instead of `scp -l` for gboat pulls; 2500000 B/s == scp -l 20000)."""
import sys, time
rate = int(sys.argv[1]); chunk = 65536
inp, out = sys.stdin.buffer, sys.stdout.buffer
start = time.monotonic(); sent = 0
while True:
    b = inp.read(chunk)
    if not b:
        break
    out.write(b); sent += len(b)
    ahead = sent / rate - (time.monotonic() - start)
    if ahead > 0:
        time.sleep(ahead)
out.flush()
