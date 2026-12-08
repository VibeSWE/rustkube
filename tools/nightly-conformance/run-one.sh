#!/usr/bin/env bash
# Root, detached (sudo -n setsid -f ...): run-one.sh <slice> : fresh cluster (reset + node-up), then
# run-slice.sh <slice>, save pod logs, reset. Never touches k3s.
# Env: RK_BIN (binaries), RK_SLICES (regex dir), RK_OUT (output root), RK_TAG (log/pid name tag).
set -uo pipefail
C=/var/tmp/rk-conf-nightly
SL=$1
export RK_BIN=${RK_BIN:?} RK_SLICES=${RK_SLICES:-$C/slices} RK_OUT=${RK_OUT:?}
TAG=${RK_TAG:-rr}
LOG=$C/progress-$TAG.log
echo $$ > "$C/$TAG-$SL.pid"
exec >>"$LOG" 2>&1
say() { echo "[$(date -u +%FT%TZ)] $*"; }
mkdir -p "$RK_OUT" "$C/podlogs"
say "== $SL reset (bin=$RK_BIN slices=$RK_SLICES)"
bash "$C/node-reset.sh"
ok=0
for a in 1 2 3; do
  out=$(bash "$C/node-up.sh" 2>&1); echo "$out" | tail -2
  if echo "$out" | grep -q NODE_UP_OK; then ok=1; break; fi
  say "node-up attempt $a failed"; cp "$C/work/server.log" "$RK_OUT/$SL.nodeup-fail-$a.server.log" 2>/dev/null
  bash "$C/node-reset.sh"
done
[ $ok = 1 ] || { say "$SL GIVEUP node-up"; say "DONE $TAG $SL"; exit 1; }
say "$SL run start"
bash "$C/run-slice.sh" "$SL"
say "$SL run end: $(grep -o 'Ran [0-9]* of [0-9]* Specs in [0-9.]* seconds' "$RK_OUT/$SL/ginkgo.log" | tail -1) $(tail -1 "$RK_OUT/$SL/ginkgo.log")"
tar czf "$C/podlogs/podlogs-$TAG-$SL.tgz" -C "${RK_DATA:-/var/lib/rk-conf/data}" logs 2>/dev/null || true
bash "$C/node-reset.sh"
say "DONE $TAG $SL"
