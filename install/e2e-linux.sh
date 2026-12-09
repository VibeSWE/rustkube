#!/usr/bin/env bash
# Checks are functions invoked indirectly through `check DESC FUNC`.
# shellcheck disable=SC2329
# E2E of install/install.sh + `rustkube uninstall` on a disposable Linux test VM:
#   install -> pod -> reinstall/upgrade -> uninstall --keep-data -> reinstall
#   (cluster resumes) -> uninstall --dry-run (changes nothing) -> uninstall,
# then asserts that nothing RustKube created is left (mounts, cgroups, nft
# tables, iptables rules, routes, interfaces, files, units, processes) by diffing
# against a snapshot taken before the install, and that K3s state (if any)
# is untouched.
#
# Needs: root, systemd, cgroup v2, the CNI plugins (ptp, host-local,
# portmap), kubectl, and registry access for the test image. Refuses to run
# on a host that already has RustKube installed.
#
#   sudo bash install/e2e-linux.sh --binary ./rustkube [--upgrade-binary ./rustkube-new]
#        [--image docker.io/library/busybox:1.36] [--no-cleanup] [--skip-keep-data]
#
# Prints one PASS/FAIL line per check and `E2E RESULT: PASS|FAIL`; exit 0 on PASS.
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
BIN1=
BIN2=
IMAGE=docker.io/library/busybox:1.36
CLEANUP=1
KEEP_DATA_PHASE=1
while [ $# -gt 0 ]; do
  case $1 in
    --binary) BIN1=$2; shift 2 ;;
    --upgrade-binary) BIN2=$2; shift 2 ;;
    --image) IMAGE=$2; shift 2 ;;
    --no-cleanup) CLEANUP=0; shift ;;
    --skip-keep-data) KEEP_DATA_PHASE=0; shift ;;
    -h | --help) sed -n "4,19p" "$0"; exit 0 ;;
    *) echo "unknown option $1" >&2; exit 2 ;;
  esac
done
[ -n "$BIN1" ] || { echo "--binary PATH is required" >&2; exit 2; }
BIN2=${BIN2:-$BIN1}
[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 2; }
command -v kubectl >/dev/null || { echo "kubectl is required" >&2; exit 2; }
[ -d /run/systemd/system ] || { echo "systemd is required" >&2; exit 2; }

RK=/usr/local/bin/rustkube
KC=/var/lib/rustkube/admin.kubeconfig
export KUBECONFIG=$KC
WORK=$(mktemp -d /var/tmp/rk-install-e2e.XXXXXX)
FAILS=0
CHECKS=0
INSTALLED=0

pass() { CHECKS=$((CHECKS + 1)); echo "PASS $*"; }
fail() { CHECKS=$((CHECKS + 1)); FAILS=$((FAILS + 1)); echo "FAIL $*"; }
check() {
  local desc=$1
  shift
  if "$@"; then pass "$desc"; else fail "$desc"; fi
}
phase() { echo; echo "=== $* ==="; }

for p in "$RK" /etc/rustkube /var/lib/rustkube /etc/systemd/system/rustkube.service; do
  if [ -e "$p" ]; then
    echo "refusing: $p exists (RustKube is installed here; uninstall it first)" >&2
    exit 2
  fi
done

finish() {
  local rc=$?
  if [ "$INSTALLED" = 1 ] && [ "$CLEANUP" = 1 ] && [ -x "$RK" ]; then
    echo "cleanup: rustkube uninstall"
    "$RK" uninstall >"$WORK/cleanup-uninstall.log" 2>&1 || true
  fi
  echo "logs: $WORK"
  exit "$rc"
}
trap finish EXIT

# --- host state snapshots ------------------------------------------------------
snapshot() {
  local s=$WORK/$1
  awk '{print $5}' /proc/self/mountinfo | sort >"$s.mounts"
  find /sys/fs/cgroup -mindepth 1 -maxdepth 1 -type d | sort >"$s.cgroups"
  find /sys/class/net -mindepth 1 -maxdepth 1 -printf '%f\n' | sort >"$s.links"
  (nft list tables 2>/dev/null || true) | sort >"$s.nft"
  # Host-gw pod network routes (rtm_protocol 82; multi-node only).
  (ip -4 route show table main proto 82 2>/dev/null || true) | sort >"$s.routes"
  { iptables-save 2>/dev/null || true; ip6tables-save 2>/dev/null || true; } |
    grep -c -i rustkube >"$s.ipt" || true
  for p in /var/lib/rancher /etc/rancher /var/lib/kubelet /etc/cni /opt/cni /var/lib/cni; do
    # Names and types only: a running K3s legitimately changes contents.
    [ -e "$p" ] && find "$p" -xdev -maxdepth 2 -printf '%p %y\n' 2>/dev/null
  done | sort >"$s.k3s" || true
  systemctl list-unit-files --no-legend 'k3s*' 2>/dev/null | sort >"$s.k3sunits" || true
  { pgrep -c '^rustkube' || true; } >"$s.procs"
}

same() { cmp -s "$WORK/$1" "$WORK/$2"; }
absent() { [ ! -e "$1" ] && [ ! -L "$1" ]; }
mounts_below() { awk -v r="$1/" 'index($5, r) == 1 {n++} END {print n + 0}' /proc/self/mountinfo; }
managed_cgroups() { find /sys/fs/cgroup/rustkube -mindepth 1 -maxdepth 1 -type d -name 'rk-managed-*' 2>/dev/null | wc -l; }
ipt_rk_rules() {
  { iptables-save 2>/dev/null || true; ip6tables-save 2>/dev/null || true; } | grep -c -i rustkube || true
}
unit_cgroup_gone() { absent /sys/fs/cgroup/system.slice/rustkube.service; }
stays_active() { sleep "$1"; unit_active && ! journalctl -u rustkube --since "-$(($1 + 60))s" --no-pager 2>/dev/null | grep -q 'startup cancelled'; }
nft_rk_tables() { (nft list tables 2>/dev/null || true) | grep -c ' rustkube_' || true; }
unit_active() { systemctl is-active --quiet rustkube.service; }

kill_mode_matches_features() {
  local want=control-group
  "$RK" features | grep -qx 'runtime-detach-adopt=true' && want=process
  [ "$(systemctl show -p KillMode --value rustkube.service)" = "$want" ]
}

# The API server may still be (re)starting: a refused connection makes
# `kubectl wait` fail at once, so wait for /readyz first (up to 120s).
api_up() {
  local deadline=$((SECONDS + 120))
  while [ "$SECONDS" -lt "$deadline" ]; do
    kubectl get --raw=/readyz >/dev/null 2>&1 && return 0
    sleep 2
  done
  echo "  /readyz never answered" >&2
  return 1
}

node_ready() { api_up && kubectl wait --for=condition=Ready node --all --timeout=300s >/dev/null; }

workload() {
  kubectl apply -f - >/dev/null <<EOF
apiVersion: apps/v1
kind: Deployment
metadata: {name: rk-e2e, namespace: default}
spec:
  replicas: 1
  selector: {matchLabels: {app: rk-e2e}}
  template:
    metadata: {labels: {app: rk-e2e}}
    spec:
      terminationGracePeriodSeconds: 5
      containers:
      - name: web
        image: $IMAGE
        command: [sh, -c, 'echo ok >/www/index.html && exec httpd -f -p 8080 -h /www']
        ports: [{containerPort: 8080, hostPort: 18080}]
        volumeMounts: [{name: www, mountPath: /www}]
      volumes: [{name: www, emptyDir: {}}]
EOF
}

rolled_out() { api_up && kubectl rollout status deploy/rk-e2e --timeout=300s >/dev/null; }

pod_serves() {
  local ip
  ip=$(kubectl get pods -l app=rk-e2e -o jsonpath='{.items[0].status.podIP}')
  [ -n "$ip" ] || return 1
  if command -v curl >/dev/null; then
    curl -fsS --max-time 10 "http://$ip:8080/" | grep -qx ok
  else
    wget -qO- -T 10 "http://$ip:8080/" | grep -qx ok
  fi
}

container_started() {
  api_up 2>/dev/null || true
  kubectl get pods -l app=rk-e2e \
    -o jsonpath='{.items[0].metadata.uid}/{.items[0].status.containerStatuses[0].state.running.startedAt}'
}

same_container() { [ -n "$1" ] && [ "$(container_started)" = "$1" ]; }

no_restarts_for() {
  sleep "$1"
  unit_active && [ "$(systemctl show -p NRestarts --value rustkube.service)" = 0 ]
}

nothing_left() {
  local ok=0 p
  for p in "$RK" /usr/local/bin/rustkube-uninstall.sh /etc/rustkube /var/lib/rustkube \
    /var/lib/rustkube-agent /run/rustkube /sys/fs/cgroup/rustkube /sys/fs/bpf/rustkube-proxy \
    /etc/systemd/system/rustkube.service /etc/systemd/system/rustkube-agent.service \
    /etc/systemd/system/rustkube-agent-rt.service; do
    if ! absent "$p"; then echo "  left: $p"; ok=1; fi
  done
  return "$ok"
}

report_diff() {
  if ! same "$1" "$2"; then
    diff "$WORK/$1" "$WORK/$2" | sed 's/^/  /' | head -20
    return 1
  fi
}

# --- run -----------------------------------------------------------------------
snapshot base

phase "install ($BIN1)"
INSTALLED=1
check "install.sh exits 0" sh "$HERE/install.sh" --binary "$BIN1" --wait 300
check "rustkube.service active" unit_active
check "KillMode matches \`rustkube features\`" kill_mode_matches_features
check "uninstall wrapper installed" test -x /usr/local/bin/rustkube-uninstall.sh
check "node Ready" node_ready

phase "workload"
check "deployment applied" workload
check "deployment rolled out" rolled_out
check "pod serves over the pod network" pod_serves
check "pod mounts exist below the data dir" test "$(mounts_below /var/lib/rustkube)" -gt 0
check "one rk-managed cgroup" test "$(managed_cgroups)" -eq 1
check "rustkube_* nft table exists" test "$(nft_rk_tables)" -ge 1

phase "reinstall / upgrade ($BIN2)"
DETACH=0
"$RK" features | grep -qx 'runtime-detach-adopt=true' && DETACH=1
START_BEFORE=$(container_started)
check "install.sh (upgrade) exits 0" sh "$HERE/install.sh" --binary "$BIN2" --wait 300
check "rustkube.service active after upgrade" unit_active
check "node Ready after upgrade" node_ready
check "deployment rolled out after upgrade" rolled_out
check "pod serves after upgrade" pod_serves
check "exactly one rk-managed cgroup after restart" test "$(managed_cgroups)" -eq 1
check "no restart loop for 20s (no orphan runtime refusal)" no_restarts_for 20
if [ "$DETACH" = 1 ]; then
  check "detach-adopt: the container survived the upgrade" same_container "$START_BEFORE"
else
  echo "note: binary has no runtime-detach-adopt: the upgrade restarted the pods (expected)"
fi

if [ "$KEEP_DATA_PHASE" = 1 ]; then
  phase "uninstall --keep-data, reinstall resumes the cluster"
  check "uninstall --keep-data exits 0" /usr/local/bin/rustkube-uninstall.sh --keep-data
  check "service gone" absent /etc/systemd/system/rustkube.service
  check "binary gone" absent "$RK"
  check "data dir kept" test -s /var/lib/rustkube/admin.kubeconfig
  check "config kept" test -f /etc/rustkube/config.yaml
  check "no mounts below the data dir" test "$(mounts_below /var/lib/rustkube)" -eq 0
  check "runtime cgroup removed" absent /sys/fs/cgroup/rustkube
  check "no rustkube_* nft tables" test "$(nft_rk_tables)" -eq 0
  check "hostport rules swept (iptables as before install)" test "$(ipt_rk_rules)" -eq "$(cat "$WORK/base.ipt")"
  check "unit cgroup released" unit_cgroup_gone
  # Immediately, as a user would: the reinstall must not race the uninstall.
  check "reinstall exits 0" sh "$HERE/install.sh" --binary "$BIN2" --wait 300
  check "service stays up after the reinstall (no stop during startup)" stays_active 15
  check "node Ready after reinstall" node_ready
  check "deployment survived (same store)" kubectl get deploy rk-e2e
  check "deployment rolled out after reinstall" rolled_out
fi

phase "uninstall --dry-run changes nothing"
"$RK" uninstall --dry-run -o json >"$WORK/dry-run.json"
check "dry-run plans cgroup kill + data removal" \
  grep -q '"action":"kill-cgroup"' "$WORK/dry-run.json"
check "dry-run plan never names K3s paths" \
  sh -c "! grep -Eq 'rancher|/var/lib/kubelet|k3s' '$WORK/dry-run.json'"
check "service still active after dry-run" unit_active

phase "uninstall"
set +e
/usr/local/bin/rustkube-uninstall.sh -o json >"$WORK/uninstall.json" 2>"$WORK/uninstall.err"
RC=$?
set -e
INSTALLED=0
check "uninstall exits 0" test "$RC" -eq 0
check "unit cgroup released after uninstall" unit_cgroup_gone
check "uninstall reports ok and nothing left" \
  grep -q '^{"ok":true,.*"left":\[\]' "$WORK/uninstall.json"

phase "nothing left"
sleep 2
snapshot after
check "no RustKube files, units or dirs" nothing_left
check "mounts as before install" report_diff base.mounts after.mounts
check "top-level cgroups as before install" report_diff base.cgroups after.cgroups
check "interfaces as before install" report_diff base.links after.links
check "nft tables as before install" report_diff base.nft after.nft
check "iptables rustkube rules as before install" report_diff base.ipt after.ipt
check "pod network routes (proto 82) as before install" report_diff base.routes after.routes
check "no rustkube processes" report_diff base.procs after.procs
check "K3s / shared kubelet+CNI paths untouched" report_diff base.k3s after.k3s
check "K3s units untouched" report_diff base.k3sunits after.k3sunits

echo
if [ "$FAILS" -eq 0 ]; then
  echo "E2E RESULT: PASS ($CHECKS checks)"
  exit 0
fi
echo "E2E RESULT: FAIL ($FAILS of $CHECKS checks failed)"
exit 1
