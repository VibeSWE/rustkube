#!/usr/bin/env bash
# pair.sh <order: k3s-first|rk-first> <res-dir> : bench-tail probe (scratch branch, never merged).
# Runs three-k3s and three-rustkube BACK TO BACK ON THIS ONE RUNNER (same disk, same CPU), with the RC tools,
# RC-verified bytes (downloaded to ./dl/rustkube) and the rc-bench params (DURATION overridden). Adds:
#   disk facts + fsync_probe.py bench (before), fsync_probe.py sampler (whole job), bpftrace durability-syscall
#   histograms per run, filtered /metrics dumps (apiserver configmaps + etcd_* + rk_*; K3s embedded etcd :2381)
#   every 30 s per node, and compare_baseline on the pair. Workload and measurement are untouched.
set -uo pipefail
ORDER=$1; RES=$(mkdir -p "$2" && cd "$2" && pwd)
WF=$(pwd)/wf; RC=$(pwd)/rc; DL=$(pwd)/dl
P=$WF/.github/bench-tail-probe
. "$WF/.github/rc-bench/params.env"
DURATION=${PROBE_DURATION:-10m}
log() { echo "[$(date -u +%FT%TZ)] $*"; }

# ---- disk facts + baseline fsync patterns (venue filesystem: /var/lib/machines)
sudo mkdir -p /var/lib/machines /var/tmp/fsprobe
{
  echo "## lsblk"; lsblk -o NAME,SIZE,ROTA,TYPE,MODEL,TRAN,FSTYPE,MOUNTPOINTS
  echo "## findmnt /var/lib/machines"; findmnt -T /var/lib/machines -o TARGET,SOURCE,FSTYPE,OPTIONS
  echo "## findmnt /var/tmp"; findmnt -T /var/tmp -o TARGET,SOURCE,FSTYPE,OPTIONS
  for q in /sys/block/*/queue; do d=${q%/queue}; d=${d##*/}; case $d in loop*|ram*) continue;; esac
    echo "## $d write_cache=$(cat $q/write_cache 2>/dev/null) fua=$(cat $q/fua 2>/dev/null) rotational=$(cat $q/rotational) scheduler=$(cat $q/scheduler) nr_requests=$(cat $q/nr_requests) model=$(cat /sys/block/$d/device/model 2>/dev/null)"; done
  echo "## dmi"; cat /sys/class/dmi/id/product_name /sys/class/dmi/id/sys_vendor 2>/dev/null
  echo "## cpu"; grep -m1 'model name' /proc/cpuinfo; nproc; uname -r
  echo "## df"; df -hT / /var/lib/machines /mnt 2>/dev/null
} >"$RES/disk-facts.txt" 2>&1
cat "$RES/disk-facts.txt"
log "fsync pattern bench (before the venue runs)"
sudo python3 -I "$P/fsync_probe.py" bench /var/lib/machines/fsprobe-bench "$RES/fsync-bench.json" "${PROBE_BENCH_SECS:-20}" || log "fsync bench failed"
sudo rm -rf /var/lib/machines/fsprobe-bench
sudo bash -c "nohup python3 -I '$P/fsync_probe.py' sample /var/lib/machines/fsprobe-sampler '$RES/fsync-sampler.tsv' >/dev/null 2>&1 &"

# ---- background /metrics scraper
cat >/tmp/scrape.sh <<'EOS'
#!/usr/bin/env bash
RES=$1; IPS=(10.77.0.11 10.77.0.12 10.77.0.13); NODES=(rkn1 rkn2 rkn3)
while true; do
  L=$(cat /var/tmp/probe-label 2>/dev/null || echo none); ts=$(date +%s); mkdir -p "$RES/metrics/$L"
  for i in 0 1 2; do m=${NODES[$i]}; C=/var/lib/machines/$m/opt/rkbench/creds
    [ -s "$C/cert.pem" ] || continue
    curl -s -m 10 --cacert "$C/ca.pem" --cert "$C/cert.pem" --key "$C/key.pem" "https://${IPS[$i]}:6443/metrics" \
      | grep -E '^(etcd_|rk_|apiserver_request_duration_seconds_(bucket|count|sum)\{.*resource="configmaps")' \
      | gzip -c >"$RES/metrics/$L/$m-$ts.api.prom.gz"
    case $L in *k3s*) lp=$(machinectl show "$m" -p Leader --value 2>/dev/null)
      [ -n "$lp" ] && nsenter -t "$lp" -n curl -s -m 10 http://127.0.0.1:2381/metrics \
        | grep -E '^etcd_(disk|server_(proposals|leader|slow|apply)|network_peer_round_trip|mvcc_db_total)' \
        | gzip -c >"$RES/metrics/$L/$m-$ts.etcd.prom.gz";; esac
  done
  sleep 30
done
EOS
chmod +x /tmp/scrape.sh
sudo bash -c "nohup /tmp/scrape.sh '$RES' >/dev/null 2>&1 &"

stage() { # <mode>: same staging as rc-bench.yml
  local MODE=$1 ST=/tmp/rkvenue V NS
  sudo rm -rf "$ST"; mkdir -p "$ST"
  git -C "$RC" archive "$RC_COMMIT" tools | tar -x -C "$ST"
  NS=$ST/tools/bench-vs-k3s-baseline/venue/nspawn-setup.sh
  if ! grep -q 'RK_NSPAWN_DNS' "$NS" && grep -q 'DNS=169.254.169.254' "$NS"; then
    sed -i 's/DNS=169\.254\.169\.254/DNS=1.1.1.1\\nDNS=8.8.8.8/' "$NS"
    echo "nspawn-setup.sh: node resolver -> 1.1.1.1 8.8.8.8 in the staged copy (venue only)" >"$ST/harness_override"
  fi
  V=$ST/tools/bench-vs-k3s-baseline/venue
  TOOLS_COMMIT=$RC_COMMIT; VM_TYPE=gha-ubuntu-24-04; SERVER_ENV=
  for k in MODE DURATION INTERVAL PODS RATE WARMUP SETTLE IDLE_WINDOW K3S_VERSION VM_TYPE TOOLS_COMMIT SERVER_ENV; do
    printf '%s=%q\n' "$k" "${!k}"; done >"$ST/params.env"
  python3 -I "$V/venue.py" check-params "$ST/params.env" || return 1
  if [[ $MODE == *-rustkube ]]; then
    mkdir -p "$ST/bin" "$ST/rc"; install -m 0755 "$DL/rustkube" "$ST/bin/rustkube"
    for b in rustkube-server-single rustkube-anchor rustkube-rt rustkube-launch; do ln -s rustkube "$ST/bin/$b"; done
    cp "$WF/.github/rc-bench/manifest.json" "$ST/rc/manifest.json"
  fi
}

run_mode() { # <mode>
  local MODE=$1 BT
  log "=== $MODE"; echo "$MODE" | sudo tee /var/tmp/probe-label >/dev/null
  stage "$MODE" || { log "stage failed"; return 1; }
  BT=""
  if command -v bpftrace >/dev/null; then
    sudo bash -c "BPFTRACE_MAP_KEYS_MAX=65536 nohup bpftrace '$P/fsync.bt' >'$RES/bpftrace-$MODE.txt' 2>&1 & echo \$! >/var/tmp/bt.pid"
    BT=$(cat /var/tmp/bt.pid)
  fi
  sudo rm -f /var/tmp/rkvenue.rc /var/tmp/rkvenue.log /var/tmp/rkvenue-result.tgz
  sudo env RK_NSPAWN_DNS="1.1.1.1 8.8.8.8" bash -c 'exec bash /tmp/rkvenue/tools/bench-vs-k3s-baseline/venue/run-venue.sh /tmp/rkvenue >/var/tmp/rkvenue.log 2>&1'
  local rc=$?
  [ -n "$BT" ] && { sudo kill -INT "$BT"; sleep 5; }
  log "run-venue $MODE rc=$rc"; sudo tail -n 15 /var/tmp/rkvenue.log
  mkdir -p "$RES/$MODE"; sudo cp /var/tmp/rkvenue-result.tgz /var/tmp/rkvenue.log "$RES/$MODE/" 2>/dev/null
  sudo chown -R "$(id -u)" "$RES"; tar -xzf "$RES/$MODE/rkvenue-result.tgz" -C "$RES/$MODE" 2>/dev/null
  echo "### $ORDER $MODE: $(cat "$RES/$MODE/rkvenue-out/RESULT" 2>/dev/null || echo 'no RESULT') (rc=$rc)" >>"$GITHUB_STEP_SUMMARY"
  return $rc
}

if [ "$ORDER" = k3s-first ]; then MODES=(three-k3s three-rustkube); else MODES=(three-rustkube three-k3s); fi
for m in "${MODES[@]}"; do run_mode "$m"; done
echo done | sudo tee /var/tmp/probe-label >/dev/null
sudo pkill -f '/tmp/scrape.sh' ; sudo pkill -f 'fsync_probe.py sample'
sudo chown -R "$(id -u)" "$RES"

K=$RES/three-k3s/rkvenue-out; R=$RES/three-rustkube/rkvenue-out
if ls "$K/reports"/k3s-rkn*.json "$R/reports"/rustkube-rkn*.json >/dev/null 2>&1; then
  bash "$RC/tools/bench-vs-k3s-baseline/run.sh" \
    --baseline-node-report "$K/reports/k3s-rkn1.json" --baseline-node-report "$K/reports/k3s-rkn2.json" --baseline-node-report "$K/reports/k3s-rkn3.json" \
    --rustkube-node-report "$R/reports/rustkube-rkn1.json" --rustkube-node-report "$R/reports/rustkube-rkn2.json" --rustkube-node-report "$R/reports/rustkube-rkn3.json" \
    --server-version-json "$R/kubectl-version.json" --report-out "$RES/comparison.json" >"$RES/compare.log" 2>&1
  echo "compare rc=$?"; cat "$RES/compare.log"
fi
exit 0
