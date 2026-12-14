#!/usr/bin/env bash
# run-venue.sh <stage-dir> : ONE F-087 same-venue capture, as root on a fresh privileged gboat VM.
# Launched detached (setsid) by orchestrate.sh; reads <stage-dir>/params.env (MODE single-k3s |
# single-rustkube | three-k3s | three-rustkube). Every mode runs the identical workload and the identical
# measure.py flags; everything is packed into /var/tmp/rkvenue-result.tgz, then /var/tmp/rkvenue.rc is
# written (last). Fails closed: any unverifiable binary, broken venue or unmeasurable metric => FAIL.
# Steps: venue prep, verified installs, bring-up, pods + workload, capture, idle probe, pack. Workload and
# measurement sources: venue.py docstring. Usage and compare_baseline inputs: orchestrate.sh header.
#
# Modes (one fresh privileged gboat VM of the same type per run; K3s v1.37.2+k3s1 vs RC-verified RustKube):
#   single-k3s / single-rustkube  the VM itself: `k3s server` / `rustkube-server-single server --single-node
#                                 --spawn-runtime`
#   three-k3s                     3 systemd-nspawn nodes rkn1..3 on one VM: 3 K3s servers, embedded etcd
#                                 (--cluster-init + 2 joins)
#   three-rustkube                same nspawn venue: 3 HA voters `server --ha-cluster --disable-agent` +
#                                 `rustkube agent` + `rustkube-rt` per node
# Both three-* modes end with the same F-095 idle probe and write three-node-measurement.json.
# nspawn-setup.sh builds the 3-node venue: the two-node conformance venue plus a third node and a /dev/kmsg
# bind, keeping the cpu-delegation, /proc/sys, apt-timer and mirror fixes; it fails closed with VENUE_BROKEN.
# Disk (rc17 bench tail): before bring-up every mode writes disk-facts.json (venue.py disk-facts: mount, backing
# disk, queue settings, lsblk, a python write+fdatasync baseline and, when installable, fio's etcd-style check)
# for the directory holding the node data, so a storage-latency gap can be told apart from the runner's disk.
# A three-* run stops its nspawn nodes when it ends (after the logs are collected), so a second run on the same
# host (the GitHub-runner pair job: three-k3s then three-rustkube on ONE runner) starts from an idle venue.
#
# Identical on both systems, on every node at once after a warm-up:
#   measure.py --target <k3s|rustkube> --kubeconfig <node admin kc> --kubectl-bin <pinned kubectl 1.37>
#     --node-name <node> --metrics-url https://127.0.0.1:6443/metrics --metrics-{cacert,cert,key} <admin creds>
#     --duration D --interval I --no-samples-file
# The pod count is kubectl_node_scoped with pod_count_node_name = the node's hostname (valid for zero-shim
# RustKube, where a shim count would be 0). K3s runs with traefik, servicelb, metrics-server, local-storage
# and coredns disabled. RustKube runs no DNS or add-ons: rc2+ servers create a built-in CoreDNS add-on unless
# `--no-coredns`, so it is passed whenever `server --help` lists it (older RCs have neither the add-on nor the
# flag); commands.txt records which. Both sides run their service proxy and CNI. kernel.sched_schedstats=1 on
# both, so measure.py's wakeups come from real nr_wakeups.
set -euo pipefail
case ${1:-} in -h | --help) awk 'NR > 1 && !/^#/ {exit} NR > 1 {sub(/^# ?/, ""); print}' "$0"; exit 0 ;; esac
S=$(cd "${1:?usage: run-venue.sh <stage-dir>}" && pwd)
V=$S/tools/bench-vs-k3s-baseline/venue
MEASURE=$S/tools/baseline-harness/measure.py
OUT=/var/tmp/rkvenue-out
W=/var/tmp/rkvenue-work
NODES=(rkn1 rkn2 rkn3)
IPS=(10.77.0.11 10.77.0.12 10.77.0.13)
RK_BINS=(rustkube-server-single rustkube rustkube-anchor rustkube-rt rustkube-launch)
K3S_COMMON=(server --disable=traefik,servicelb,metrics-server,local-storage,coredns --write-kubeconfig-mode=0600
            --token-file=/etc/rkbench/k3s-token)
rm -rf "$OUT" "$W" /var/tmp/rkvenue-result.tgz
mkdir -p "$OUT/reports" "$OUT/logs" "$W"

log() { echo "[$(date -u +%FT%TZ)] $*"; }
q() { printf '%q ' "$@"; }
run() { echo "$(q "$@")" >>"$OUT/commands.txt"; "$@"; }
venue() { python3 -I "$V/venue.py" "$@"; }
fail() { echo "FAIL $*" >"$OUT/RESULT"; log "FAIL: $*"; exit 1; }
in_node() { # <machine> <bash script>: root inside the nspawn node (pinned-key ssh from nspawn-setup.sh)
  echo "[$1] $2" >>"$OUT/commands.txt"
  ssh -o BatchMode=yes "$1" 'sudo -n bash -euo pipefail -s' <<<"$2"
}
wait_for() { # <timeout-s> <what> <cmd...>
  local end=$((SECONDS + $1)) what=$2; shift 2
  until "$@" >/dev/null 2>&1; do [ "$SECONDS" -lt "$end" ] || fail "timeout ($1 s): $what"; sleep 3; done
  log "ok: $what"
}
secs() { local v=${1%[smh]}; case ${1: -1} in s) echo "$v" ;; m) echo $((v * 60)) ;; h) echo $((v * 3600)) ;; esac; }
three() { [[ $MODE == three-* ]]; }
kc() { if three; then in_node rkn1 "$(q kubectl --kubeconfig "$KC_IN" "$@")"; else kubectl --kubeconfig "$KC" "$@"; fi; }
node_ready() { [ "$(kc get node "$1" -o 'jsonpath={.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null)" = True ]; }
pods_running() {
  [ "$(kc get pods -n default -l rkbench=pause --field-selector "spec.nodeName=$1,status.phase=Running" -o name 2>/dev/null | grep -c .)" -eq "$PODS" ]
}
collect_logs() {
  if three; then
    for m in "${NODES[@]}"; do in_node "$m" 'journalctl --no-pager -u "rkbench-*" | tail -n 4000' >"$OUT/logs/$m.journal" 2>&1; done
  else
    journalctl --no-pager -u 'rkbench-*' | tail -n 4000 >"$OUT/logs/host.journal" 2>&1
  fi
}
finish() {
  local rc=$?
  set +e
  [ -s "$OUT/RESULT" ] || echo "FAIL exit=$rc" >"$OUT/RESULT"
  [ -n "${WL_PID:-}" ] && kill -TERM "$WL_PID" 2>/dev/null
  collect_logs
  if three; then for m in "${NODES[@]}"; do machinectl terminate "$m" 2>/dev/null; done; fi
  cp /var/tmp/rkvenue.log "$OUT/run.log" 2>/dev/null
  tar -C /var/tmp -czf /var/tmp/rkvenue-result.tgz rkvenue-out && chmod 0644 /var/tmp/rkvenue-result.tgz
  echo "$rc" >/var/tmp/rkvenue.rc
}
trap finish EXIT

run venue check-params "$S/params.env" || fail "invalid params.env"
# shellcheck disable=SC1091  # validated just above (fixed keys, plain values)
. "$S/params.env"
cp "$S/params.env" "$OUT/params.env"
case $MODE in *-k3s) TARGET=k3s ;; *) TARGET=rustkube ;; esac
# Informational A/B only: extra env for the rustkube-server-single unit (validated by check-params).
SETENV=()
[ -z "${SERVER_ENV:-}" ] || SETENV=("--setenv=$SERVER_ENV")
[ -z "${SERVER_ENV:-}" ] || log "EXPERIMENT: rustkube-server-single env $SERVER_ENV (informational, not gate evidence)"
log "F-087 venue run: $MODE (target $TARGET, duration $DURATION, interval $INTERVAL, $PODS pods/node, $RATE cycles/s/node)"

# Venue prep for every mode (F-066): no package upgrade may restart anything mid-run.
systemctl stop apt-daily.timer apt-daily-upgrade.timer unattended-upgrades.service 2>/dev/null || true
systemctl mask apt-daily.timer apt-daily-upgrade.timer apt-daily.service apt-daily-upgrade.service unattended-upgrades.service >/dev/null 2>&1 || true
# BPF-map measurement tool for the 3-node idle probe (F-095 ruling 2), identical for BOTH systems. Order:
#  a) a bpftool that really runs (`bpftool version`): on PATH or inside /usr/lib/linux-tools*/ (the image ships
#     linux-tools-<kernel> while the Ubuntu wrapper may not find it), then apt linux-tools-$(uname -r), then
#     linux-tools-gcp; b) the pinned static libbpf/bpftool release (sha256-verified; a mismatch FAILS the run);
#  c) none: the probe measures /proc fdinfo memlock + pinned maps without bpftool. "Not measured" never happens:
#     if c) fails too, the probe fails. $OUT/bpftool.json records which tool (source, version, sha256) was used.
bpftool_locate() { venue bpftool-locate --dest-dir "$W/bpftool" --out "$OUT/bpftool.json" "$@" 2>>"$OUT/logs/bpftool-install.log"; }
BT_RC=0; bpftool_locate --local-only || BT_RC=$?
if [ "$BT_RC" = 3 ]; then
  apt-get update -q >>"$OUT/logs/bpftool-install.log" 2>&1 || true
  for pkg in "linux-tools-$(uname -r)" linux-tools-gcp; do
    apt-get install -y -q linux-tools-common "$pkg" >>"$OUT/logs/bpftool-install.log" 2>&1 || true
    BT_RC=0; bpftool_locate --local-only || BT_RC=$?
    [ "$BT_RC" = 3 ] || break
  done
fi
if [ "$BT_RC" = 3 ]; then BT_RC=0; bpftool_locate || BT_RC=$?; fi
case $BT_RC in
  0) log "bpftool: $(python3 -I -c 'import json, sys; d = json.load(open(sys.argv[1])); print(d["source"], d["path"], d["version"], d["sha256"])' "$OUT/bpftool.json")" ;;
  3) log "no working bpftool (see logs/bpftool-install.log): the idle probe uses method c (fdinfo memlock + pinned maps)" ;;
  *) fail "bpftool locate/verify failed (static release sha256 mismatch?) - see logs/bpftool-install.log" ;;
esac
# Real per-task nr_wakeups for measure.py AND the idle probe, identically on both systems.
sysctl -qw kernel.sched_schedstats=1 && [ "$(cat /proc/sys/kernel/sched_schedstats)" = 1 ] || fail "cannot enable kernel.sched_schedstats"
run venue facts --mode "$MODE" --vm-type "$VM_TYPE" --measure-py "$MEASURE" --tools-commit "$TOOLS_COMMIT" --out "$OUT/venue-facts.json"
# Disk under the node data + fsync baseline, identical for both systems, on an idle venue (before bring-up).
FIO=$(command -v fio || true)
if [ -z "$FIO" ]; then apt-get install -y -q fio >>"$OUT/logs/fio-install.log" 2>&1 || true; FIO=$(command -v fio || true); fi
if three; then DISK_DIR=/var/lib/machines; else DISK_DIR=/var/lib; fi
mkdir -p "$DISK_DIR"
run venue disk-facts --dir "$DISK_DIR" ${FIO:+--fio "$FIO"} --out "$OUT/disk-facts.json" || fail "disk facts / fsync baseline failed"
run venue fetch kubectl --dest "$W/kubectl" || fail "pinned kubectl download/sha256 failed"
if [ "$TARGET" = k3s ]; then
  run venue k3s-fetch --version "$K3S_VERSION" --dest "$W/k3s" --out "$OUT/k3s-verify.json" || fail "K3s $K3S_VERSION download / sha256 verification failed"
else
  run venue rc-verify --rc "$S/rc/manifest.json" --bin-dir "$S/bin" --out "$OUT/rc-verify.json" || fail "RustKube binaries do not match the RC manifest"
  # Fairness (K3s runs without coredns, see header): detect --no-coredns on the verified binary.
  NO_DNS=() DNS_STATE="not passed: server --help lacks --no-coredns (pre-rc2: no add-on)"
  RK_HELP=$(timeout 60 "$S/bin/rustkube-server-single" server --help 2>&1) || true
  if [[ $RK_HELP == *--no-coredns* ]]; then NO_DNS=(--no-coredns) DNS_STATE="disabled (--no-coredns)"; fi
  echo "# rustkube built-in CoreDNS add-on: $DNS_STATE" >>"$OUT/commands.txt"; log "rustkube CoreDNS add-on: $DNS_STATE"
  run venue fetch cni --dest "$W/cni.tgz" || fail "CNI plugins download/sha256 failed"
fi
new_token() { head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n'; }
stage_rk_root() { # <root> <pod-subnet>: RustKube binaries, CNI plugins + conflist under <root>
  install -d -m 0755 "$1/opt/rkbench/bin" "$1/opt/rkbench/cni" "$1/var/lib/rkbench-cni/net.d" "$1/var/lib/rkbench-cni/ipam"
  # Single executable: an alias staged as a symlink, or byte-identical to `rustkube` (a transfer that dereferenced
  # the link), is installed as `<alias> -> rustkube` so every role shares ONE file's pages, as in production
  # (separate copies would inflate PSS). Separate binaries (pre-multicall RCs) install as before.
  install -m 0755 "$S/bin/rustkube" "$1/opt/rkbench/bin/rustkube"
  for b in "${RK_BINS[@]}"; do
    [ "$b" = rustkube ] && continue
    if [ -L "$S/bin/$b" ] || cmp -s "$S/bin/$b" "$S/bin/rustkube"; then ln -sfn rustkube "$1/opt/rkbench/bin/$b"
    else install -m 0755 "$S/bin/$b" "$1/opt/rkbench/bin/$b"; fi
  done
  install -D -m 0755 "$S/bin/rustkube" "$1/usr/local/bin/rustkube"  # measure.py target.version probe
  tar -xzf "$W/cni.tgz" -C "$1/opt/rkbench/cni"
  venue cni-conf --subnet "$2" --ipam-dir /var/lib/rkbench-cni/ipam >"$1/var/lib/rkbench-cni/net.d/10-rkbench.conflist"
  install -d -m 0700 "$1/var/lib/rkbench"
}

# ------------------------------------------------------------------ bring-up
if ! three; then
  NODE=$(hostname -s | tr '[:upper:]' '[:lower:]')
  IP=$(ip -4 route get 1.1.1.1 | awk '{for (i = 1; i < NF; i++) if ($i == "src") { print $(i + 1); exit }}')
  install -m 0755 "$W/kubectl" /usr/local/bin/kubectl
  if [ "$TARGET" = k3s ]; then
    install -m 0755 "$W/k3s/k3s" /usr/local/bin/k3s
    install -d -m 0700 /etc/rkbench && (umask 077; new_token >/etc/rkbench/k3s-token)
    run systemd-run --unit=rkbench-k3s --property=Delegate=yes --property=LimitNOFILE=1048576 -- \
      /usr/local/bin/k3s "${K3S_COMMON[@]}" --node-name "$NODE" --node-ip "$IP"
    KC=/etc/rancher/k3s/k3s.yaml
  else
    stage_rk_root "" 10.244.0.0/24
    install -d -m 0700 /var/lib/rkbench/data /run/rkbench-rt && mkdir -p /sys/fs/cgroup/rkbench
    run systemd-run --unit=rkbench-rk --property=Delegate=yes "${SETENV[@]}" -- /opt/rkbench/bin/rustkube-server-single server \
      --single-node --spawn-runtime --stop-runtime-on-exit "${NO_DNS[@]}" --data-dir /var/lib/rkbench/data --bind-addr 127.0.0.1:6443 --node-name "$NODE" \
      --node-ip "$IP" --pod-cidr 10.244.0.0/16 --runtime-socket /run/rkbench-rt/rt.sock --runtime-bin-dir /opt/rkbench/bin \
      --rt-cgroup-parent /sys/fs/cgroup/rkbench --cni-conf-dir /var/lib/rkbench-cni/net.d --cni-bin-dir /opt/rkbench/cni
    KC=/var/lib/rkbench/data/admin.kubeconfig
  fi
  wait_for 300 "apiserver /readyz" kubectl --kubeconfig "$KC" --request-timeout=5s get --raw /readyz
  MEMBERS=("$NODE")
else
  bash "$V/nspawn-setup.sh" >"$OUT/logs/nspawn-setup.log" 2>&1 || true
  grep -q '^SETUP_NSPAWN_OK' "$OUT/logs/nspawn-setup.log" \
    || fail "nspawn venue setup: $(grep -m1 VENUE_BROKEN "$OUT/logs/nspawn-setup.log" || tail -n 1 "$OUT/logs/nspawn-setup.log")"
  for m in "${NODES[@]}"; do
    R=/var/lib/machines/$m
    install -D -m 0755 "$W/kubectl" "$R/usr/local/bin/kubectl"
    mkdir -p "$R/opt/rkbench/out" && cp -a "$S/tools" "$R/opt/rkbench/tools"
  done
  if [ "$TARGET" = k3s ]; then
    TOKEN=$(new_token)
    for m in "${NODES[@]}"; do
      install -D -m 0755 "$W/k3s/k3s" "/var/lib/machines/$m/usr/local/bin/k3s"
      (umask 077; mkdir -p "/var/lib/machines/$m/etc/rkbench"; echo "$TOKEN" >"/var/lib/machines/$m/etc/rkbench/k3s-token")
    done
    KC_IN=/etc/rancher/k3s/k3s.yaml
    for i in 0 1 2; do  # embedded-etcd HA: rkn1 initialises, rkn2/rkn3 join one at a time
      join=(--cluster-init); [ "$i" = 0 ] || join=(--server=https://${IPS[0]}:6443)
      in_node "${NODES[$i]}" "$(q systemd-run --unit=rkbench-k3s --property=Delegate=yes --property=LimitNOFILE=1048576 -- \
        /usr/local/bin/k3s "${K3S_COMMON[@]}" --node-name "${NODES[$i]}" --node-ip "${IPS[$i]}" \
        --advertise-address "${IPS[$i]}" --flannel-iface=host0 --kube-proxy-arg=conntrack-max-per-core=0 "${join[@]}")"
      wait_for 600 "k3s server ${NODES[$i]} /readyz" in_node "${NODES[$i]}" "test -s $KC_IN && kubectl --kubeconfig $KC_IN --request-timeout=5s get --raw /readyz"
    done
  else
    P=$W/pki
    run "$S/bin/rustkube-server-single" ha-pki --out "$P" --voters 1,2,3 \
      --san "${IPS[0]}" --san "${IPS[1]}" --san "${IPS[2]}" --san rkn1 --san rkn2 --san rkn3
    BT=$(new_token)
    (umask 077; printf '# rkbench\n%s.%s\n' "${BT:0:6}" "${BT:6:16}" >"$W/bootstrap-tokens")
    IC="1=${IPS[0]}:2380,2=${IPS[1]}:2380,3=${IPS[2]}:2380"
    KC_IN=/var/lib/rkbench/data/admin.kubeconfig
    for i in 0 1 2; do
      m=${NODES[$i]}; R=/var/lib/machines/$m
      stage_rk_root "$R" "10.244.$((i + 1)).0/24"
      cp -a "$P" "$R/var/lib/rkbench/pki" && chmod 0700 "$R/var/lib/rkbench/pki"
      install -m 0600 "$W/bootstrap-tokens" "$R/var/lib/rkbench/bootstrap-tokens"
      in_node "$m" "$(q systemd-run --unit=rkbench-voter --property=Delegate=yes "${SETENV[@]}" -- /opt/rkbench/bin/rustkube-server-single \
        server --ha-cluster --disable-agent "${NO_DNS[@]}" --node-id $((i + 1)) --node-name "cp-$m" --initial-cluster "$IC" \
        --bind-addr 0.0.0.0:6443 --advertise-host "${IPS[$i]}" --data-dir /var/lib/rkbench/data \
        --pki-dir /var/lib/rkbench/pki --bootstrap-token-file /var/lib/rkbench/bootstrap-tokens)"
    done
    for m in "${NODES[@]}"; do
      wait_for 300 "voter $m /readyz" in_node "$m" "test -s $KC_IN && kubectl --kubeconfig $KC_IN --request-timeout=5s get --raw /readyz"
    done
    for i in 0 1 2; do
      m=${NODES[$i]}; R=/var/lib/machines/$m
      (umask 077; venue bootstrap-kubeconfig --server "https://${IPS[$i]}:6443" --ca "$P/ca.crt" \
        --token-file "$W/bootstrap-tokens" >"$R/var/lib/rkbench/bootstrap.kubeconfig")
      in_node "$m" "install -d -m 0700 /run/rkbench-rt /var/lib/rkbench/agent && mkdir -p /sys/fs/cgroup/rkbench /var/lib/rkbench/agent/logs /var/lib/rkbench/agent/kubelet/pods
        $(q systemd-run --unit=rkbench-rt --property=Delegate=yes -- /opt/rkbench/bin/rustkube-anchor --socket "rkbench-$m" -- \
          /opt/rkbench/bin/rustkube-rt --anchor "rkbench-$m" --run-dir /run/rkbench-rt --launch /opt/rkbench/bin/rustkube-launch \
          --log-root /var/lib/rkbench/agent/logs --volume-root /var/lib/rkbench/agent/kubelet/pods \
          --allow-host-path /var/lib/rkbench/agent/kubelet --cgroup-parent /sys/fs/cgroup/rkbench)"
      wait_for 120 "rustkube-rt socket on $m" in_node "$m" "test -S /run/rkbench-rt/rt.sock"
      in_node "$m" "$(q systemd-run --unit=rkbench-agent --property=Delegate=yes -- /opt/rkbench/bin/rustkube agent \
        --bootstrap-kubeconfig /var/lib/rkbench/bootstrap.kubeconfig --node-name "$m" --node-ip "${IPS[$i]}" \
        --data-dir /var/lib/rkbench/agent --pod-cidr "10.244.$((i + 1)).0/24" --runtime-socket /run/rkbench-rt/rt.sock \
        --cgroup-parent /sys/fs/cgroup/rkbench --cni-conf-dir /var/lib/rkbench-cni/net.d --cni-bin-dir /opt/rkbench/cni)"
    done
  fi
  MEMBERS=("${NODES[@]}")
fi

# ------------------------------------------------------------------ identical workload on both systems
for m in "${MEMBERS[@]}"; do wait_for 600 "node $m Ready" node_ready "$m"; done
# Pods are rejected until the ServiceAccount controller has created default/default (single-k3s smoke failure).
wait_for 120 "serviceaccount default/default" kc get serviceaccount default -n default
for m in "${MEMBERS[@]}"; do
  if three; then
    venue pods --node "$m" --count "$PODS" >"/var/lib/machines/rkn1/opt/rkbench/pods-$m.json"
    run kc apply -f "/opt/rkbench/pods-$m.json" >/dev/null
  else
    venue pods --node "$m" --count "$PODS" >"$W/pods-$m.json"
    run kc apply -f "$W/pods-$m.json" >/dev/null
  fi
done
for m in "${MEMBERS[@]}"; do wait_for 900 "$PODS pause pods Running on $m" pods_running "$m"; done
run kc version -o json >"$OUT/kubectl-version.json" || fail "kubectl version -o json failed"

ENDPOINTS=()
if three; then
  for i in 0 1 2; do
    m=${NODES[$i]}
    in_node "$m" "$(q python3 -I /opt/rkbench/tools/bench-vs-k3s-baseline/venue/venue.py creds --kubeconfig "$KC_IN" --out-dir /opt/rkbench/creds)" >/dev/null
    ENDPOINTS+=(--endpoint "$m=/var/lib/machines/$m/opt/rkbench/creds@https://${IPS[$i]}:6443")
  done
else
  SERVER=$(venue creds --kubeconfig "$KC" --out-dir "$W/creds")
  ENDPOINTS+=(--endpoint "$NODE=$W/creds@$SERVER")
fi
D_S=$(secs "$DURATION")
WL=(python3 -I "$V/venue.py" workload "${ENDPOINTS[@]}" --rate "$RATE" --max-seconds $((WARMUP + D_S + 900)) --out "$OUT/workload.json")
echo "$(q "${WL[@]}")" >>"$OUT/commands.txt"
"${WL[@]}" >"$OUT/logs/workload.log" 2>&1 &  # direct child: $! is the workload itself (SIGTERM stops it)
WL_PID=$!
log "workload pid $WL_PID: warm-up ${WARMUP}s"
sleep "$WARMUP"
kill -0 "$WL_PID" 2>/dev/null || fail "workload exited during warm-up (see logs/workload.log)"

measure_argv() { # <measure.py> <node> <kubeconfig> <creds-dir> <out>: the SAME flags for K3s and RustKube
  MARGV=(python3 -I "$1" --target "$TARGET" --kubeconfig "$3" --kubectl-bin /usr/local/bin/kubectl --node-name "$2"
    --metrics-url https://127.0.0.1:6443/metrics --metrics-cacert "$4/ca.pem" --metrics-cert "$4/cert.pem"
    --metrics-key "$4/key.pem" --duration "$DURATION" --interval "$INTERVAL" --no-samples-file -o "$5")
}
log "measure.py on ${MEMBERS[*]} for $DURATION"
MPIDS=()
for m in "${MEMBERS[@]}"; do
  if three; then
    measure_argv /opt/rkbench/tools/baseline-harness/measure.py "$m" "$KC_IN" /opt/rkbench/creds /opt/rkbench/out/report.json
    in_node "$m" "$(q "${MARGV[@]}")" >"$OUT/logs/measure-$m.log" 2>&1 &
  else
    measure_argv "$MEASURE" "$m" "$KC" "$W/creds" "$OUT/reports/$TARGET-$m.json"
    run "${MARGV[@]}" >"$OUT/logs/measure-$m.log" 2>&1 &
  fi
  MPIDS+=($!)
done
for p in "${MPIDS[@]}"; do wait "$p" || fail "measure.py failed (see logs/measure-*.log)"; done
kill -TERM "$WL_PID"
wait "$WL_PID" || fail "workload verdict FAIL: $(tail -n 1 "$OUT/logs/workload.log")"
WL_PID=
if three; then
  for m in "${NODES[@]}"; do cp "/var/lib/machines/$m/opt/rkbench/out/report.json" "$OUT/reports/$TARGET-$m.json"; done
fi

# ------------------------------------------------------------------ three-node idle probe + measurement (BOTH systems)
# F-095: the same idle probe (scope = voter + agent | k3s server, see venue.py SCOPE_DOC) runs after the workload
# stopped with the same settle, window and pods, so the rc2 gate can compare RustKube <= K3s per node.
if three; then
  log "idle ($TARGET): settle ${SETTLE}s, then wakeups + sched_yield windows of ${IDLE_WINDOW}s"
  sleep "$SETTLE"
  command -v strace >/dev/null || apt-get install -y -q strace >/dev/null || fail "strace unavailable"
  run venue idle-probe --target "$TARGET" --machines rkn1,rkn2,rkn3 --window "$IDLE_WINDOW" --bpftool "$OUT/bpftool.json" \
    --out "$OUT/idle-probe.json" || fail "idle probe could not measure"
  if [ "$TARGET" = k3s ]; then VERIFY=$OUT/k3s-verify.json; else VERIFY=$OUT/rc-verify.json; fi
  run venue three-node-file --target "$TARGET" --verify "$VERIFY" --idle "$OUT/idle-probe.json" --facts "$OUT/venue-facts.json" \
    --pods "$PODS" --settle "$SETTLE" --report "rkn1=$OUT/reports/$TARGET-rkn1.json" --report "rkn2=$OUT/reports/$TARGET-rkn2.json" \
    --report "rkn3=$OUT/reports/$TARGET-rkn3.json" --out "$OUT/three-node-measurement.json" || fail "three-node measurement not buildable"
  run venue validate-three-node "$OUT/three-node-measurement.json" || fail "three-node measurement invalid"
fi
if [ -n "${SERVER_ENV:-}" ]; then echo "OK EXPERIMENT $MODE env=$SERVER_ENV (informational, not gate evidence)" >"$OUT/RESULT"; else echo "OK $MODE" >"$OUT/RESULT"; fi
log "DONE $MODE"
