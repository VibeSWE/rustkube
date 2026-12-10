#!/usr/bin/env bash
# F-087 same-venue capture, workstation side: ONE fresh privileged gboat VM per run (structure of the
# rc-ha-driver.sh verifier drivers). Stages tools (git archive of --tools-rev) [+ RC-verified RustKube
# binaries + manifest], pushes, launches run-venue.sh detached (setsid), polls in <= 3500 s windows,
# pulls the result tarball and ALWAYS deletes the VM (trap). Preemption / no result => INCOMPLETE.
#
#   orchestrate.sh --mode single-k3s|three-k3s --out DIR [OPTIONS]
#   orchestrate.sh --mode single-rustkube|three-rustkube --rc <manifest.json> --bin-dir <dir> --out DIR [OPTIONS]
# OPTIONS (defaults; keep them IDENTICAL for the K3s and the RustKube run of a pair):
#   --duration 30m --interval 30s --pods-per-node 10 --rate 10 --warmup 60 --settle 60 --idle-window 60
#   --k3s-version v1.37.2+k3s1 --tools-rev HEAD --repo <this checkout> --ttl 10800 --name-suffix a1
#   --vm-type large --image rustkube-dev-v10-h
#   --server-env KEY=VAL (one per run, RustKube modes only): INFORMATIONAL A/B runs (e.g. MALLOC_ARENA_MAX=2)
#     set in the rustkube-server-single unit env; RESULT says EXPERIMENT and the run is never gate evidence.
# Exit: 0 OK, 1 FAIL, 2 INCOMPLETE (preempted / no result), 64 usage.
# Result: OUT/rkvenue-<mode>.tgz, unpacked into OUT/rkvenue-out (RESULT, reports/, logs/, commands.txt, ...).
# compare_baseline inputs after a three-k3s and a three-rustkube run:
#   ../run.sh --baseline-node-report <k3s>/rkvenue-out/reports/k3s-rkn{1,2,3}.json
#     --rustkube-node-report <rk>/rkvenue-out/reports/rustkube-rkn{1,2,3}.json
#     --server-version-json <rk>/rkvenue-out/kubectl-version.json --report-out <comparison.json>
# The single-node pair cannot pass this 3-node gate (topology parity is hard): compare it with measure.py --diff.
set -euo pipefail
script_dir=$(cd "$(dirname "$0")" && pwd)
MODE="" OUT="" RC="" BIN_DIR="" DURATION=30m INTERVAL=30s PODS=10 RATE=10 WARMUP=60 SETTLE=60 IDLE_WINDOW=60
K3S_VERSION=v1.37.2+k3s1 TOOLS_REV=HEAD REPO=$(cd "$script_dir/../../.." && pwd) TTL=10800 SUFFIX=a1
VM_TYPE=large IMAGE=rustkube-dev-v10-h SERVER_ENV=""
usage() { awk 'NR > 1 && !/^#/ {exit} NR > 1 {sub(/^# ?/, ""); print}' "$0" >&2; exit 64; }
while [ $# -gt 0 ]; do
  [ $# -ge 2 ] || usage
  case $1 in
    --mode) MODE=$2 ;; --out) OUT=$2 ;; --rc) RC=$2 ;; --bin-dir) BIN_DIR=$2 ;; --duration) DURATION=$2 ;;
    --interval) INTERVAL=$2 ;; --pods-per-node) PODS=$2 ;; --rate) RATE=$2 ;; --warmup) WARMUP=$2 ;;
    --settle) SETTLE=$2 ;; --idle-window) IDLE_WINDOW=$2 ;; --k3s-version) K3S_VERSION=$2 ;; --tools-rev) TOOLS_REV=$2 ;;
    --repo) REPO=$2 ;; --ttl) TTL=$2 ;; --name-suffix) SUFFIX=$2 ;; --vm-type) VM_TYPE=$2 ;; --image) IMAGE=$2 ;;
    --server-env) [ -z "$SERVER_ENV" ] || { echo "one --server-env per experiment" >&2; exit 64; }; SERVER_ENV=$2 ;;
    *) echo "unknown option $1" >&2; usage ;;
  esac
  shift 2
done
[ -n "$OUT" ] || { echo "--out is required" >&2; exit 64; }
[[ $SUFFIX =~ ^[a-z0-9-]{1,16}$ && $TTL =~ ^[0-9]+$ && $IMAGE =~ ^[a-z0-9-]+$ ]] || { echo "bad --name-suffix/--ttl/--image" >&2; exit 64; }
case $MODE in
  *-rustkube) [ -f "$RC" ] && [ -d "$BIN_DIR" ] || { echo "$MODE needs --rc <manifest.json> and --bin-dir <dir>" >&2; exit 64; } ;;
  *) [ -z "$RC$BIN_DIR" ] || { echo "--rc/--bin-dir are RustKube-only" >&2; exit 64; } ;;
esac
TOOLS_COMMIT=$(git -C "$REPO" rev-parse --verify "$TOOLS_REV^{commit}")
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
STAGE=$(mktemp -d "${TMPDIR:-/tmp}/rkvenue-$MODE-XXXXXX")
SBX=""
cleanup() {
  local rc=$?
  set +e
  if [ -n "$SBX" ]; then echo "==> deleting $SBX"; gboat rm "$SBX" </dev/null >/dev/null || true; fi
  rm -rf "$STAGE"
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP

git -C "$REPO" archive "$TOOLS_COMMIT" tools | tar -x -C "$STAGE"
[ -f "$STAGE/tools/bench-vs-k3s-baseline/venue/run-venue.sh" ] || { echo "tools at $TOOLS_COMMIT lack the venue driver (commit it first)" >&2; exit 64; }
for k in MODE DURATION INTERVAL PODS RATE WARMUP SETTLE IDLE_WINDOW K3S_VERSION VM_TYPE TOOLS_COMMIT SERVER_ENV; do
  printf '%s=%q\n' "$k" "${!k}"
done >"$STAGE/params.env"
V=$STAGE/tools/bench-vs-k3s-baseline/venue
python3 -I "$V/venue.py" check-params "$STAGE/params.env" || exit 64
if [[ $MODE == *-rustkube ]]; then
  mkdir -p "$STAGE/bin" "$STAGE/rc"
  if python3 -I -c 'import json,sys; sys.exit(0 if "multicall_aliases" in json.load(open(sys.argv[1])) else 1)' "$RC"; then
    # Single executable (rc2+): ship ONE `rustkube`; the historical names are argv[0] aliases (symlinks).
    cp "$BIN_DIR/rustkube" "$STAGE/bin/rustkube"
    for b in rustkube-server-single rustkube-anchor rustkube-rt rustkube-launch; do ln -s rustkube "$STAGE/bin/$b"; done
  else
    for b in rustkube-server-single rustkube rustkube-anchor rustkube-rt rustkube-launch; do cp "$BIN_DIR/$b" "$STAGE/bin/"; done
  fi
  cp "$RC" "$STAGE/rc/manifest.json"
  # Fail closed BEFORE spending a VM; run-venue.sh re-verifies the pushed copies on the VM.
  python3 -I "$V/venue.py" rc-verify --rc "$STAGE/rc/manifest.json" --bin-dir "$STAGE/bin" --out "$OUT/rc-verify.local.json" || exit 1
fi

cat >"$STAGE/launch.sh" <<'LAUNCH'
#!/usr/bin/env bash
sudo -n rm -f /var/tmp/rkvenue.rc /var/tmp/rkvenue.log /var/tmp/rkvenue-result.tgz
# Detached past the 600 s exec cap; the root-owned log is opened by root (bash -c under sudo).
sudo -n setsid nohup bash -c 'exec bash /tmp/rkvenue/tools/bench-vs-k3s-baseline/venue/run-venue.sh /tmp/rkvenue >/var/tmp/rkvenue.log 2>&1' \
  </dev/null >/dev/null 2>&1 &
echo $! >/tmp/rkvenue.pid
sleep 5
sudo -n head -n 5 /var/tmp/rkvenue.log 2>/dev/null || true
LAUNCH
cat >"$STAGE/wait.sh" <<'WAIT'
#!/usr/bin/env bash
# Waits <= 3400 s; /proc (not kill -0: the run is root's) tells whether the detached run is alive.
pid=$(cat /tmp/rkvenue.pid 2>/dev/null || echo 0)
end=$((SECONDS + 3400))
while [ ! -f /var/tmp/rkvenue.rc ] && [ -d "/proc/$pid" ] && [ "$SECONDS" -lt "$end" ]; do sleep 15; done
sudo -n tail -n 3 /var/tmp/rkvenue.log 2>/dev/null || true
if [ -f /var/tmp/rkvenue.rc ]; then echo "FINISHED rc=$(cat /var/tmp/rkvenue.rc)"
elif [ -d "/proc/$pid" ]; then echo RUNNING
else echo EXITED_WITHOUT_RC; fi
WAIT
chmod +x "$STAGE"/*.sh

TYPE_ARGS=(--type "$VM_TYPE" --privileged)
NEW_OUT=$(gboat new "${TYPE_ARGS[@]}" --from "$IMAGE" --no-snapshots --ttl "$TTL" \
  --name "rkvenue-$MODE-$SUFFIX" --wait --wait-timeout 300 </dev/null 2>&1) || true
SBX=$(echo "$NEW_OUT" | grep -oE 'bx_[a-z0-9]+' | head -n 1 || true)
[ -n "$SBX" ] || { echo "$NEW_OUT"; echo "no sandbox id: INCOMPLETE"; exit 2; }
echo "==> VM $SBX ($MODE, tools ${TOOLS_COMMIT:0:12})"
gboat push "$SBX" "$STAGE" --to /tmp/rkvenue </dev/null >/dev/null
gboat ssh "$SBX" --ttl 120 -- bash /tmp/rkvenue/launch.sh </dev/null
state=""
for _window in 1 2 3; do
  state=$(gboat ssh "$SBX" --ttl 3500 -- bash /tmp/rkvenue/wait.sh </dev/null 2>&1 || true)
  echo "$state" | tail -n 4
  echo "$state" | grep -qE '^(FINISHED|EXITED_WITHOUT_RC)' && break
  if ! gboat info "$SBX" </dev/null 2>/dev/null | grep -qiE "ready|running"; then
    echo "==> PREEMPTED: $SBX -> INCOMPLETE"; exit 2
  fi
done
gboat scp "$SBX:/var/tmp/rkvenue-result.tgz" "$OUT/rkvenue-$MODE.tgz" </dev/null >/dev/null \
  || { echo "==> no result tarball ($state): INCOMPLETE"; exit 2; }
tar -xzf "$OUT/rkvenue-$MODE.tgz" -C "$OUT"
echo "==> $(cat "$OUT/rkvenue-out/RESULT" 2>/dev/null || echo 'no RESULT') -> $OUT/rkvenue-out"
echo "$state" | grep -q '^FINISHED rc=0$' && grep -q '^OK ' "$OUT/rkvenue-out/RESULT" && exit 0
echo "$state" | grep -q '^FINISHED' || { echo "==> run ended without rc: INCOMPLETE"; exit 2; }
exit 1
