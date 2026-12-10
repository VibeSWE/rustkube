#!/usr/bin/env bash
# RC staggered soak leg (boat small, disposable VM; public-repo content only, no credentials).
#   soak.sh <single|ha> <bin-dir> <out-dir> <minutes> [kill-every-minutes, default 360]
# single: one `rustkube server --single-node --fake-runtime --no-proxy`.
# ha:     three co-resident `--ha-cluster --disable-agent` voters on loopback (ha-pki, KMS key, bootstrap token).
# A light client workload runs throughout (ConfigMap create/update/delete + list every 30 s, a watch held open).
# Every 5 min: readyz per server, process alive, RSS/PSS, WAL size, workload error count -> samples.tsv.
# HA leg also SIGKILLs one voter (rotating 1,2,3) every kill interval and requires all 3 ready again within 60 s.
# RESULT (PASS/FAIL + reasons) is written at the end: every server alive and ready in every sample (HA: a quorum
# ready, and after each kill all 3 ready again), zero workload errors outside kill windows, RSS growth (last-hour
# median vs hour-1 median) < 50 %.
set -uo pipefail
MODE=$1; B=$2; O=$3; MINS=$4; KILL_EVERY=${5:-360}; SAMPLE=${SAMPLE_SECS:-300}
mkdir -p "$O"; W=$(mktemp -d /var/tmp/rk-soak.XXXX); END=$(( $(date +%s) + MINS*60 ))
log() { echo "$(date -u +%FT%TZ) $*" | tee -a "$O/soak.log"; }
"$B/rustkube" --version > "$O/version.txt" 2>&1; sha256sum "$B/rustkube" > "$O/SHA256SUMS"
declare -A PID PORT
start_single() {
  "$B/rustkube" server --single-node --fake-runtime --no-proxy --wal-fdatasync --data-dir "$W/d1" \
    --bind-addr 127.0.0.1:16443 --node-name rk-soak > "$O/server-1.log" 2>&1 & PID[1]=$!; PORT[1]=16443
}
start_voter() {
  local v=$1 ic="1=127.0.0.1:17101,2=127.0.0.1:17102,3=127.0.0.1:17103"
  "$B/rustkube" server --ha-cluster --disable-agent --no-metrics --wal-fdatasync \
    --node-id "$v" --node-name "cp-$v" --initial-cluster "$ic" --bind-addr "127.0.0.1:1644$v" \
    --data-dir "$W/d$v" --pki-dir "$W/pki" --kms-key-file "$W/kms.key" --bootstrap-token-file "$W/tokens" \
    >> "$O/server-$v.log" 2>&1 & PID[$v]=$!; PORT[$v]=1644$v
}
if [ "$MODE" = single ]; then IDS="1"; start_single
else
  IDS="1 2 3"; head -c 32 /dev/urandom > "$W/kms.key"; chmod 600 "$W/kms.key"
  printf '# soak\n%s.%s\n' "$(tr -dc a-z0-9 </dev/urandom | head -c6)" "$(tr -dc a-z0-9 </dev/urandom | head -c16)" > "$W/tokens"; chmod 600 "$W/tokens"
  "$B/rustkube" ha-pki --out "$W/pki" --voters 1,2,3 > "$O/ha-pki.log" 2>&1 || { log "ha-pki failed"; echo FAIL ha-pki > "$O/RESULT"; exit 1; }
  for v in 1 2 3; do start_voter "$v"; done
fi
KC=$W/d1/admin.kubeconfig
for i in $(seq 1 300); do [ -s "$KC" ] && [ "$(kubectl --kubeconfig "$KC" get --raw /readyz 2>/dev/null)" = ok ] && break; sleep 1; done
[ "$(kubectl --kubeconfig "$KC" get --raw /readyz 2>/dev/null)" = ok ] || { log "never ready"; echo "FAIL never-ready" > "$O/RESULT"; exit 1; }
log "ready mode=$MODE ids=$IDS"
K=(kubectl --kubeconfig "$KC" --request-timeout=20s)
"${K[@]}" create namespace soak >/dev/null
( "${K[@]}" -n soak get configmaps --watch -o name > "$W/watch.out" 2>&1 ) & WATCH=$!
# Workload: errors are counted, and timestamps kept so kill windows can be excluded.
( n=0; while :; do n=$((n+1)); ts=$(date +%s)
    printf 'apiVersion: v1\nkind: ConfigMap\nmetadata: {name: c%s, namespace: soak}\ndata: {v: "%s"}\n' "$((n % 50))" "$n" \
      | "${K[@]}" apply -f - >/dev/null 2>&1 || echo "$ts apply c$((n % 50))" >> "$O/workload-errors.txt"
    "${K[@]}" -n soak get configmaps -o name >/dev/null 2>&1 || echo "$ts list" >> "$O/workload-errors.txt"
    [ $((n % 3)) = 0 ] && { "${K[@]}" -n soak delete configmap "c$(((n+25) % 50))" --ignore-not-found >/dev/null 2>&1 || echo "$ts delete" >> "$O/workload-errors.txt"; }
    sleep 30; done ) & WL=$!
printf 'ts\tid\talive\treadyz\trss_kb\tpss_kb\tdata_mb\tround\n' > "$O/samples.tsv"; ROUND=0
: > "$O/kills.txt"; NEXT_KILL=$(( $(date +%s) + KILL_EVERY*60 )); KV=0; fail=""
sample() {
  ROUND=$((ROUND+1))
  for v in $IDS; do
    local p=${PID[$v]} alive=0 rz=- rss=- pss=- dm
    kill -0 "$p" 2>/dev/null && alive=1
    rz=$(kubectl --kubeconfig "$KC" --server "https://127.0.0.1:${PORT[$v]}" --request-timeout=5s get --raw /readyz 2>/dev/null || echo err)
    [ "$alive" = 1 ] && { rss=$(awk '/VmRSS/{print $2}' /proc/$p/status); pss=$(awk '/^Pss:/{print $2}' /proc/$p/smaps_rollup 2>/dev/null); }
    dm=$(du -sm "$W/d$v" 2>/dev/null | cut -f1)
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$(date +%s)" "$v" "$alive" "$rz" "$rss" "$pss" "$dm" "$ROUND" >> "$O/samples.tsv"
  done
}
while [ "$(date +%s)" -lt "$END" ]; do
  sample
  if [ "$MODE" = ha ] && [ "$(date +%s)" -ge "$NEXT_KILL" ]; then
    KV=$(( KV % 3 + 1 )); L=$KV; t0=$(date +%s); kill -9 "${PID[$L]}"; log "SIGKILL voter cp-$L"
    sleep 5; start_voter "$L"; ok=0
    for i in $(seq 1 60); do r=0; for v in 1 2 3; do [ "$(kubectl --kubeconfig "$KC" --server "https://127.0.0.1:${PORT[$v]}" --request-timeout=3s get --raw /readyz 2>/dev/null)" = ok ] && r=$((r+1)); done; [ "$r" = 3 ] && { ok=1; break; }; sleep 1; done
    echo "$t0 cp-$L recovered=$ok after=$(( $(date +%s) - t0 ))s" | tee -a "$O/kills.txt"
    [ "$ok" = 1 ] || fail="$fail kill-recovery-cp-$L"; NEXT_KILL=$(( $(date +%s) + KILL_EVERY*60 ))
  fi
  sleep "$SAMPLE"
done
sample; kill "$WL" "$WATCH" 2>/dev/null
for v in $IDS; do kill -TERM "${PID[$v]}" 2>/dev/null; done; sleep 10
python3 - "$O" "$MODE" "$fail" <<'PY' | tee "$O/RESULT"
import sys, statistics
o, mode, fail = sys.argv[1], sys.argv[2], sys.argv[3].split()
rows = [l.rstrip("\n").split("\t") for l in open(f"{o}/samples.tsv")][1:]
kills = [int(l.split()[0]) for l in open(f"{o}/kills.txt") if l.strip()]
inkill = lambda t: any(k <= t <= k + 90 for k in kills)
bad = [r for r in rows if not inkill(int(r[0])) and (r[2] != "1" or r[3] != "ok")]
if bad: fail.append(f"not-alive-or-ready x{len(bad)} (first {bad[0]})")
try: errs = [int(l.split()[0]) for l in open(f"{o}/workload-errors.txt") if l.strip()]
except FileNotFoundError: errs = []
errs = [t for t in errs if not inkill(t)]
if errs: fail.append(f"workload-errors x{len(errs)}")
# RSS growth is judged on the combined RSS of all servers per sample round (HA leadership moves memory
# between voters after a kill, so per-voter growth is not meaningful); per-server figures are informational.
rounds = {}
for r in rows:
    if r[4] not in ("-", ""): rounds.setdefault(int(r[7]), []).append((int(r[0]), int(r[4])))
nsrv = max(len(v) for v in rounds.values())
by = {"combined": [(max(t for t, _ in v), sum(x for _, x in v)) for k, v in sorted(rounds.items()) if len(v) == nsrv]}
for r in rows:
    if r[4] not in ("-", ""): by.setdefault(r[1], []).append((int(r[0]), int(r[4])))
for v, s in by.items():
    win = min(3600, max(60, (s[-1][0] - s[0][0]) // 4)); t0 = s[0][0]
    first = [x for t, x in s if t - t0 <= win]; last = [x for t, x in s if s[-1][0] - t <= win]
    g = statistics.median(last) / max(1, statistics.median(first)) - 1
    print(f"rss cp/node {v}: hour1 {statistics.median(first)} kB, last hour {statistics.median(last)} kB, growth {g:.1%}")
    if v == "combined" and g >= 0.5: fail.append(f"rss-growth-combined {g:.0%}")
print(f"samples {len(rows)} kills {len(kills)} mode {mode}")
print("PASS" if not fail else "FAIL " + " ".join(fail))
PY
