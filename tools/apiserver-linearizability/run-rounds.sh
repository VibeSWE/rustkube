#!/usr/bin/env bash
# Repeats run-release-smoke.sh (JSON, protobuf and mixed histories against a fresh server)
# with one seed per round and a heavier workload, and writes one JSON report.
#
# Usage: run-rounds.sh --rounds N --seed S --report-out PATH   (RK_SERVER_BIN, RK_LINCHECK_BIN)
# A round fails unless Porcupine and the watch validator accept all three histories; every
# round runs, and any failed round fails the script. LINCHECK_* override the workload.
set -uo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
rounds=10 seed=1 report=
while [[ $# -gt 0 ]]; do
  case "$1" in
    --rounds) rounds=$2; shift 2 ;;
    --seed) seed=$2; shift 2 ;;
    --report-out) report=$2; shift 2 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
[[ "$rounds" =~ ^[1-9][0-9]*$ && "$seed" =~ ^[0-9]+$ && -n "$report" ]] \
  || { sed -n '5p' "$0" >&2; exit 2; }

export LINCHECK_WORKERS=${LINCHECK_WORKERS:-8} LINCHECK_OPS_PER_WORKER=${LINCHECK_OPS_PER_WORKER:-50}
export LINCHECK_KEYS=${LINCHECK_KEYS:-6} LINCHECK_WATCHES=${LINCHECK_WATCHES:-4}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
for ((i = 0; i < rounds; i++)); do
  s=$((seed + i))
  mkdir -p "$work/$s"
  RELEASE_SMOKE_OUT_DIR="$work/$s" LINCHECK_SEED=$s "$here/run-release-smoke.sh"
  echo $? > "$work/$s/exit"
  echo "round $((i + 1))/$rounds seed=$s exit=$(cat "$work/$s/exit")"
done
python3 -I - "$work" "$report" <<'PY'
import json, pathlib, sys

rows, ops, events = [], 0, 0
for d in sorted(pathlib.Path(sys.argv[1]).iterdir(), key=lambda p: int(p.name)):
    row = {"seed": int(d.name), "exit": int((d / "exit").read_text()), "formats": {}}
    for f in sorted(d.glob("report-*.json")):
        r = json.loads(f.read_text())
        linear = isinstance(r.get("porcupine"), dict) and "Linearizable" in r["porcupine"]
        watch = r.get("watch_validation") or {}
        n = len(r.get("operations") or [])
        e = (watch.get("Ok") or {}).get("total_events", 0)
        ops, events = ops + n, events + e
        row["formats"][f.stem.removeprefix("report-")] = {
            "operations": n, "linearizable": linear, "watch_ok": "Ok" in watch, "watch_events": e}
    row["passed"] = row["exit"] == 0 and len(row["formats"]) == 3 and all(
        x["linearizable"] and x["watch_ok"] for x in row["formats"].values())
    rows.append(row)
ok = bool(rows) and all(r["passed"] for r in rows)
out = {"schema": 1, "passed": ok, "rounds": len(rows), "rounds_passed": sum(r["passed"] for r in rows),
       "histories": sum(len(r["formats"]) for r in rows), "operations": ops, "watch_events": events,
       "results": rows}
pathlib.Path(sys.argv[2]).write_text(json.dumps(out, indent=1) + "\n")
print(json.dumps({k: v for k, v in out.items() if k != "results"}))
sys.exit(0 if ok else 1)
PY
