#!/usr/bin/env bash
# guard.sh : load guard for an operator host that also runs a K3s server (or any systemd unit whose
# journal logs etcd-style "took too long" slow applies). nightly.sh runs it on the LOCAL host before
# every slice and every 5 min, so a nightly run never starves a live control plane next to it.
#
# Env:
#   RK_NIGHTLY_GUARD_UNIT     systemd unit to watch (default: k3s)
#   NR_BASE                   unit NRestarts recorded at the start of the run (default: current value)
#   RK_GUARD_PAUSE_SLOW       pause when slow applies in the last 5 min exceed this (default: 300)
#   RK_GUARD_STOP_APPLY_SECS  STOP when any apply in the last 5 min took >= this many seconds (default: 10)
#
# Prints "slow5m=<n> maxapply=<secs> nrestarts=<n> base=<n>" and exits:
#   0 = ok; 10 = pause (caller waits until slow5m < RK_GUARD_RESUME_SLOW);
#   20 = STOP (an apply >= RK_GUARD_STOP_APPLY_SECS, or NRestarts > NR_BASE).
UNIT=${RK_NIGHTLY_GUARD_UNIT:-k3s}
PAUSE=${RK_GUARD_PAUSE_SLOW:-300}
STOP_SECS=${RK_GUARD_STOP_APPLY_SECS:-10}
case "$1" in -h|--help) awk 'NR > 1 && /^#/ { sub(/^# ?/, ""); print; next } NR > 1 { exit }' "$0"; exit 0 ;; esac
[[ "$PAUSE" =~ ^[0-9]+$ ]] && [[ "$STOP_SECS" =~ ^[0-9]+(\.[0-9]+)?$ ]] || { echo "bad RK_GUARD_* value"; exit 2; }
J=$(journalctl -u "$UNIT" --since -5m --no-pager 2>/dev/null | grep 'took too long')
c=$(printf '%s\n' "$J" | grep -c 'took too long')
max=$(printf '%s\n' "$J" | grep -o '"took":"[^"]*"' | python3 -I -c '
import re, sys
U = {"h": 3600, "m": 60, "s": 1, "ms": 1e-3, "us": 1e-6, "µs": 1e-6, "ns": 1e-9}
best = 0.0
for line in sys.stdin:
    v = line.split(":", 1)[1].strip().strip("\"")
    t = sum(float(n) * U[u] for n, u in re.findall(r"([0-9.]+)(h|ms|us|µs|ns|m|s)", v))
    best = max(best, t)
print(f"{best:.3f}")')
nr=$(systemctl show "$UNIT" -p NRestarts --value 2>/dev/null)
base=${NR_BASE:-${nr:-0}}
echo "slow5m=$c maxapply=${max}s nrestarts=${nr:-?} base=$base"
if python3 -I -c "import sys; sys.exit(0 if float('${max:-0}') >= float('$STOP_SECS') else 1)" || [ "${nr:-0}" -gt "$base" ]; then exit 20; fi
[ "$c" -gt "$PAUSE" ] && exit 10
exit 0
