#!/bin/sh
# collect-unit-logs.sh <run-id> <role> [<remote-base>] - POSIX sh, run as root ON a two-node cluster node
# (nightly-2n.sh debug_capture streams it over ssh: `sudo -n sh -s -- RID ROLE | gzip -1`).
# Prints the last 256 MiB of every unit log file in <remote-base>/rk2n-<run-id>-<role>/ (server.log, agent.log,
# rt.log; the units log via StandardOutput=append:, not the journal), each after a `=== <name>` header.
# Never silent: a missing run dir or no *.log files prints one `NO_LOGS: <why>` line instead (F-080).
set -u
rid=${1:?run id}; role=${2:?role}; base=${3:-/var/lib/rk-two-node}
case "$rid" in *[!a-z0-9]* | "") echo "NO_LOGS: bad run id '$rid'"; exit 2 ;; esac
case "$role" in server | agent | agent[2-9]) ;; *) echo "NO_LOGS: bad role '$role'"; exit 2 ;; esac
d=$base/rk2n-$rid-$role
[ -d "$d" ] || { echo "NO_LOGS: run dir $d missing"; exit 0; }
n=0
for f in "$d"/*.log; do
  [ -f "$f" ] || continue # unmatched glob stays literal in sh (no nullglob)
  n=$((n + 1))
  echo "=== ${f##*/}"
  tail -c 268435456 "$f"
done
[ "$n" -gt 0 ] || echo "NO_LOGS: no *.log files in $d"
exit 0
