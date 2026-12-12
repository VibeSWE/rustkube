#!/usr/bin/env bash
# run-cl2.sh - one clusterloader2 run against a cluster brought up by rk_cluster.py or
# kind-cluster.sh, with the same measurement plumbing on both sides:
#   1. an external Prometheus (--tools/prometheus) scraping <work>/scrape.json every --interval,
#      with clusterloader2's apiserver 1m recording rules (cl2report.py prom-config);
#   2. a /proc sampler of the control-plane and simulated-node processes (cl2report.py sample);
#   3. clusterloader2 (--provider=kind, --enable-prometheus-server=false) on the pinned upstream
#      testing/<config>/config.yaml with overrides/gha.yaml (+ --overrides);
#   4. cl2report.py evaluate: clusterloader2's own PromQL over the run window plus its JSON
#      summaries, junit steps, metric-name/label gaps and process usage -> <out>/result.json.
# Optional: --perf-pid P records a 99 Hz CPU profile of P (sudo perf) for the whole clusterloader2 run.
#
# Usage: run-cl2.sh --tools <dir> --work <dir> --config load|density --nodes N --target rustkube|upstream
#                   --out <dir> [--overrides <yaml>] [--timeout-min M] [--interval 5s]
#                   [--perf-pid P]
# Exit: clusterloader2's failure code, 2 usage, 4 setup failure, 5 failed/incomplete measurement.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
TOOLS=""; WORK=""; CONFIG=""; NODES=""; TARGET=""; OUT=""; EXTRA=""; TM=150; INTERVAL=5s
PERF_PID=""
while [ $# -gt 0 ]; do
  case "$1" in
    --tools) TOOLS=$2; shift 2 ;;
    --work) WORK=$2; shift 2 ;;
    --config) CONFIG=$2; shift 2 ;;
    --nodes) NODES=$2; shift 2 ;;
    --target) TARGET=$2; shift 2 ;;
    --out) OUT=$2; shift 2 ;;
    --overrides) EXTRA=$2; shift 2 ;;
    --timeout-min) TM=$2; shift 2 ;;
    --interval) INTERVAL=$2; shift 2 ;;
    --perf-pid) PERF_PID=$2; shift 2 ;;
    -h|--help) sed -n '2,18p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown arg $1"; exit 2 ;;
  esac
done
case "$CONFIG" in load|density) ;; *) echo "--config load|density"; exit 2 ;; esac
case "$TARGET" in rustkube|upstream) ;; *) echo "--target rustkube|upstream"; exit 2 ;; esac
[[ "$NODES" =~ ^[1-9][0-9]{0,3}$ ]] && [[ "$TM" =~ ^[1-9][0-9]{0,3}$ ]] || { echo "bad --nodes/--timeout-min"; exit 2; }
[ -n "$TOOLS" ] && [ -n "$WORK" ] && [ -n "$OUT" ] && [ -s "$WORK/scrape.json" ] || { echo "need --tools, --out and a --work with scrape.json"; exit 2; }
mkdir -p "$OUT"
if [ -e "$OUT/prom" ] || [ -e "$OUT/cl2" ] || [ -e "$OUT/result.json" ]; then
  echo "use a fresh --out directory for each run" >&2
  exit 4
fi
TOOLS=$(cd "$TOOLS" && pwd); WORK=$(cd "$WORK" && pwd); OUT=$(cd "$OUT" && pwd)
R=(python3 -I "$HERE/cl2report.py")
say() { echo "[$(date +%FT%T)] $*"; }

"${R[@]}" check-rules --upstream-rules "$TOOLS/prometheus-rules.yaml" 2> "$OUT/rules-drift.txt" \
  || { echo "::error::recording rules differ from pinned clusterloader2 rules (see rules-drift.txt)"; exit 4; }
"${R[@]}" prom-config --scrape "$WORK/scrape.json" --out "$OUT/prom" --interval "$INTERVAL" || exit 4
"$TOOLS/promtool" check config "$OUT/prom/prometheus.yml" > "$OUT/prom/check.txt" 2>&1 || { cat "$OUT/prom/check.txt"; exit 4; }
stop_perf() {
  if [ -n "${PERF_RECORDER:-}" ]; then
    # Signal only this run's sudo process, which forwards TERM to perf.
    sudo kill -TERM "$PERF_RECORDER" 2>/dev/null || true
    wait "$PERF_RECORDER" 2>/dev/null || true
    PERF_RECORDER=""
  fi
}
cleanup() {
  stop_perf
  if [ -n "${SAMPLER_PID:-}" ]; then
    kill "$SAMPLER_PID" 2>/dev/null || true
    wait "$SAMPLER_PID" 2>/dev/null || true
  fi
  if [ -n "${PROM_PID:-}" ]; then
    kill "$PROM_PID" 2>/dev/null || true
    wait "$PROM_PID" 2>/dev/null || true
  fi
}
trap cleanup EXIT
PORT=19090
"$TOOLS/prometheus" --config.file="$OUT/prom/prometheus.yml" --storage.tsdb.path="$OUT/prom/data" \
  --web.listen-address="127.0.0.1:$PORT" --storage.tsdb.retention.time=2d > "$OUT/prom/prometheus.log" 2>&1 &
PROM_PID=$!
PROM=http://127.0.0.1:$PORT
curl -fsS --retry-connrefused --retry 60 --retry-delay 1 --retry-max-time 60 --max-time 5 \
  "$PROM/-/ready" >/dev/null || { tail -20 "$OUT/prom/prometheus.log"; exit 4; }
kill -0 "$PROM_PID" 2>/dev/null || { tail -20 "$OUT/prom/prometheus.log"; exit 4; }
"${R[@]}" sample --out "$OUT/samples.jsonl" --interval 10 &
SAMPLER_PID=$!
# Two scrapes before the window opens, so the first rate() has a baseline.
sleep 12
"${R[@]}" dump-metrics --scrape "$WORK/scrape.json" --out "$OUT/metrics-start" || true

ov=(--testoverrides "$HERE/overrides/gha.yaml")
[ -n "$EXTRA" ] && ov+=(--testoverrides "$EXTRA")
PERF_ON=false
if [ -n "$PERF_PID" ] && command -v perf >/dev/null 2>&1; then
  # shellcheck disable=SC2024 # the runner owns the log directory
  sudo perf record -F 99 -p "$PERF_PID" -o "$OUT/perf.data" > "$OUT/perf-record.log" 2>&1 &
  PERF_RECORDER=$!
  PERF_ON=true
fi
START=$(date +%s.%N)
say "clusterloader2 $CONFIG on $TARGET ($NODES nodes, timeout ${TM}m)"
rc=0
# Neither loopback cluster supports SSH. The kind provider uses a registered
# scheduler pod when available. Both sides also have external Prometheus.
TZ=UTC timeout -k 60 "${TM}m" "$TOOLS/clusterloader" --kubeconfig="$WORK/kubeconfig" --provider=kind \
  --nodes="$NODES" --testconfig="$TOOLS/testing/$CONFIG/config.yaml" "${ov[@]}" \
  --report-dir="$OUT/cl2" --enable-prometheus-server=false --alsologtostderr --v=2 \
  > "$OUT/clusterloader.log" 2>&1 || rc=$?
END=$(date +%s.%N)
say "clusterloader2 exit $rc"
echo "$rc" > "$OUT/cl2-exit"
if $PERF_ON; then
  stop_perf
  sudo perf report -i "$OUT/perf.data" --stdio --no-children --sort symbol 2>/dev/null | head -200 > "$OUT/perf-top.txt" || true
  sudo perf report -i "$OUT/perf.data" --stdio --no-children --sort comm,dso 2>/dev/null | head -40 > "$OUT/perf-dso.txt" || true
  sudo rm -f "$OUT/perf.data"
fi
grep -E "Test Finished|Status:|^E[0-9]{4}|violat|Timeout|failed" "$OUT/clusterloader.log" | tail -40 || true
sleep 12
"${R[@]}" dump-metrics --scrape "$WORK/scrape.json" --out "$OUT/metrics-end" || true
evaluation=0
"${R[@]}" evaluate --prom "$PROM" --start "$START" --end "$END" --target "$TARGET" --config "$CONFIG" \
  --cl2-exit "$rc" --cl2-report "$OUT/cl2" --samples "$OUT/samples.jsonl" --cluster "$WORK/cluster.json" \
  --execution-log "$OUT/clusterloader.log" --metrics-dir "$OUT/metrics-end" --out "$OUT/result.json" || evaluation=$?
if (( rc != 0 )); then exit "$rc"; fi
exit "$evaluation"
