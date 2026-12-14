#!/usr/bin/env bash
# f340-proof leg A: container start after a node reboot when the runtime run dir is PERSISTENT (--runtime-socket under
# /var/lib, the shape that hit "launcher setup failed: Invalid argument (os error 22)" on rc16, run 49275230856).
# A RELEASE rustkube single-node server runs as a systemd unit inside ONE booted systemd-nspawn node (rkn1 of
# tools/bench-vs-k3s-baseline/venue/nspawn-setup.sh; KillMode=process, enabled at boot, no --stop-runtime-on-exit).
# Workload: two bare restartPolicy=Always pods (f340-a, f340-b) and a 1-replica Deployment (f340-d), each appending
# "<epoch> <boot_id> <pod>" to a hostPath file every 2 s, plus the server's own coredns.
#   reboot.sh <bin-dir> <side> <out-dir>
# Reboot 1 (COUNTED) is UNGRACEFUL: `machinectl terminate` (SIGKILL of the whole node, no logind inhibitor = power cut),
# then `machinectl start`. Cases (`CASE <id> PASS|FAIL <why>` in <out>/cases.txt), clocks start when /readyz is back:
#   f340_a_every_container_starts      every f340 pod and coredns has a container running on the NEW boot (new-boot
#                                      heartbeats from f340-a/b/d) within 120 s, no "launcher setup failed" line
#   f340_a_bare_pods_restart_in_place  f340-a/f340-b keep their uid and run again (ungraceful: no Failed/Terminated)
#   f340_a_no_stale_running            the API stops reporting a pre-boot running container (state.running.startedAt
#                                      before the reboot, ready=true) within 40 s of /readyz
#   f340_a_restart_evidence            restartCount >= 1, a new containerID and lastState.terminated (exitCode 255, reason
#                                      Unknown) on f340-a/f340-b (upstream after a node reboot; coordinator ruling)
# Reboot 2 (INFO only): graceful `machinectl poweroff` + start; f340_b_graceful_info records the pod outcome.
# Timeline (supervisor ask, INFO, thresholds unchanged): f340_a_timeline_info / f340_b_timeline_info + timeline-<n>.txt give
# separate epochs/offsets from the cut for: guest boot (PID 1 start), SSH up, rkf340 service start and its "ready in" line,
# first successful /readyz seen from OUTSIDE (readyz-samples-<n>.txt: a sampler started at the cut, concurrent with SSH
# startup), Node Ready with no unreachable/not-ready taint, each pod's first new-boot heartbeat, CoreDNS container start and
# Ready, and the first successful in-pod DNS lookup (dns-samples-<n>.txt). Failed/missing API samples are logged as MISSING
# and never count as fresh: f340_a_no_stale_running needs a VALID non-stale observation after the last stale one.
# Evidence (coordinator ask): rt/launcher stderr ("rustkube-launch:" / "launcher setup failed" lines), mountinfo inside
# the node, ls -la of the run dir and its sandboxes/, the cgroup subtree, rt ps/pods and the API pod view, per boot.
# Exit 0 after the cases are written, 4 on a setup failure.
# shellcheck disable=SC2329  # cleanup (trap) and the until_true predicates are invoked indirectly
set -euo pipefail
B=$1; SIDE=$2; O=$3
mkdir -p "$O"; : >"$O/cases.txt"
HERE=$(cd "$(dirname "$0")" && pwd); REPO=$(cd "$HERE/../.." && pwd)
N=rkn1; IP=10.77.0.11; NR=/var/lib/machines/$N
W=/var/tmp/rk-f340; rm -rf "${W:?}"; mkdir -p "$W"; chmod 0700 "$W"
KC=$W/admin.kubeconfig
BUSY="docker.io/library/busybox:1.37.0@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec"
RUN=/var/lib/rkf340/rt; HB=/var/lib/rkf340-hb; CG=/sys/fs/cgroup/rkf340
CASES_A="f340_a_every_container_starts f340_a_bare_pods_restart_in_place f340_a_no_stale_running f340_a_restart_evidence"
log() { echo "$(date -u +%FT%TZ) $*" | tee -a "$O/reboot.log"; }
case_line() { echo "CASE $1 $2 ${*:3}" | tee -a "$O/cases.txt"; }
die() { log "SETUP FAILED: $*"; local c; for c in $CASES_A; do grep -q "^CASE $c " "$O/cases.txt" || case_line "$c" FAIL "setup: $*"; done; exit 4; }
on() { echo "[$N] $1" >>"$O/commands.txt"; ssh -o BatchMode=yes -o ConnectTimeout=10 "$N" 'sudo -n bash -uo pipefail -s' <<<"$1"; }
until_true() { local n=$1; shift; for _ in $(seq 1 "$n"); do "$@" >/dev/null 2>&1 && return 0; sleep 1; done; return 1; }
kc() { kubectl --kubeconfig "$KC" --request-timeout=10s "$@"; }
SAMPLER_PIDS=""
cleanup() { rc=$?; set +e   # never let a dead server change the exit code here
  touch "$W/stop-1" "$W/stop-2"; for sp in $SAMPLER_PIDS; do kill "$sp" 2>/dev/null; done
  on "for b in -2 -1 0; do echo \"=== boot \$b\"; journalctl -u rkf340.service --no-pager -b \$b 2>/dev/null | tail -c 400000; done" >"$O/server.log" 2>&1 || true
  [ -s "$KC" ] && { kc get nodes,pods -A -o wide >"$O/objects.txt" 2>&1; kc get events -A --sort-by=.lastTimestamp >"$O/events.txt" 2>&1; }
  rm -f "$KC"; exit "$rc"; }
trap cleanup EXIT

log "[0] $SIDE: $(sha256sum "$B/rustkube" | cut -c1-64), nspawn venue"
env RK_NSPAWN_DNS="1.1.1.1 8.8.8.8" bash "$REPO/tools/bench-vs-k3s-baseline/venue/nspawn-setup.sh" >"$O/nspawn-setup.log" 2>&1 || true
grep -q '^SETUP_NSPAWN_OK' "$O/nspawn-setup.log" || die "nspawn venue: $(grep -m1 VENUE_BROKEN "$O/nspawn-setup.log" || tail -n 1 "$O/nspawn-setup.log")"
for m in rkn2 rkn3; do machinectl poweroff "$m" >/dev/null 2>&1 || true; done   # one node is the subject
KV=v1.37.3; curl -fsSLo /usr/local/bin/kubectl "https://dl.k8s.io/release/$KV/bin/linux/amd64/kubectl"
echo "$(curl -fsSL "https://dl.k8s.io/release/$KV/bin/linux/amd64/kubectl.sha256")  /usr/local/bin/kubectl" | sha256sum -c --quiet - || die "kubectl sha"
chmod 0755 /usr/local/bin/kubectl
install -D -m 0755 "$B/rustkube" "$NR/usr/local/bin/rustkube"
for a in rustkube-server-single rustkube-anchor rustkube-rt rustkube-launch; do ln -sfn rustkube "$NR/usr/local/bin/$a"; done
install -d -m 0755 "$NR/opt/rkf340/cni/bin" "$NR/etc/rkf340/net.d"
curl -fsSL https://github.com/containernetworking/plugins/releases/download/v1.6.2/cni-plugins-linux-amd64-v1.6.2.tgz | tar -xz -C "$NR/opt/rkf340/cni/bin"
cat >"$NR/etc/rkf340/net.d/10-rkf340.conflist" <<EOC
{"cniVersion": "1.0.0", "name": "rkf340", "plugins": [
  {"type": "ptp", "ipMasq": true, "ipam": {"type": "host-local", "dataDir": "/var/lib/rkf340/cni-ipam", "ranges": [[{"subnet": "10.244.0.0/24"}]], "routes": [{"dst": "0.0.0.0/0"}]}},
  {"type": "portmap", "capabilities": {"portMappings": true}, "snat": true}]}
EOC
cat >"$NR/etc/systemd/system/rkf340.service" <<EOU
[Unit]
Description=RustKube single-node server (f340-proof leg A, persistent runtime run dir)
After=network-online.target
[Service]
ExecStartPre=/bin/mount --make-rshared /
ExecStartPre=/bin/mkdir -p $CG /var/lib/rkf340
ExecStartPre=/usr/bin/install -d -m 0700 $RUN
ExecStart=/usr/local/bin/rustkube-server-single server --single-node --spawn-runtime --data-dir /var/lib/rkf340/data --kubeconfig /var/lib/rkf340/admin.kubeconfig --bind-addr 0.0.0.0:6443 --advertise-host $IP --metrics-bind-addr 127.0.0.1:10259 --node-name $N --node-ip $IP --pod-cidr 10.244.0.0/16 --runtime-socket $RUN/rt.sock --runtime-bin-dir /usr/local/bin --rt-cgroup-parent $CG --cni-conf-dir /etc/rkf340/net.d --cni-bin-dir /opt/rkf340/cni/bin
KillMode=process
Restart=on-failure
RestartSec=3
[Install]
WantedBy=multi-user.target
EOU
on "mkdir -p /var/log/journal; systemd-tmpfiles --create --prefix /var/log/journal >/dev/null 2>&1; journalctl --flush >/dev/null 2>&1; true" >/dev/null 2>&1 || true
on "systemctl daemon-reload && systemctl enable --now rkf340.service" >"$O/unit.log" 2>&1 || { cat "$O/unit.log"; die "rkf340.service"; }
srv_ready() { [ -s "$NR/var/lib/rkf340/admin.kubeconfig" ] || return 1
  sed "s#server: https://[^ ]*#server: https://$IP:6443#" "$NR/var/lib/rkf340/admin.kubeconfig" >"$KC.tmp" && chmod 0600 "$KC.tmp" && mv -f "$KC.tmp" "$KC"
  kc get --raw=/readyz >/dev/null 2>&1; }
node_ready() { [ "$(kc get node "$N" -o 'jsonpath={.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null)" = True ]; }
until_true 300 srv_ready || die "server readyz"
until_true 300 node_ready || die "node Ready"
until_true 120 kc get serviceaccount default -n default || die "no default ServiceAccount"
log "[1] server ready in $N"

beat() { printf '["sh", "-c", "while true; do echo \\"$(date +%%s) $(cat /proc/sys/kernel/random/boot_id) %s\\" >> /hb/beats; sleep 2; done"]' "$1"; }
for p in f340-a f340-b; do kc apply -f - >/dev/null <<EOF || die "pod $p"
apiVersion: v1
kind: Pod
metadata: {name: $p, namespace: default, labels: {f340: bare}}
spec:
  terminationGracePeriodSeconds: 2
  containers: [{name: beat, image: "$BUSY", command: $(beat "$p"), volumeMounts: [{name: hb, mountPath: /hb}]}]
  volumes: [{name: hb, hostPath: {path: $HB/$p, type: DirectoryOrCreate}}]
EOF
done
kc apply -f - >/dev/null <<EOF || die "deployment"
apiVersion: apps/v1
kind: Deployment
metadata: {name: f340-d, namespace: default}
spec:
  replicas: 1
  selector: {matchLabels: {app: f340-d}}
  template:
    metadata: {labels: {app: f340-d, f340: deploy}}
    spec:
      terminationGracePeriodSeconds: 2
      containers: [{name: beat, image: "$BUSY", command: $(beat f340-d), volumeMounts: [{name: hb, mountPath: /hb}]}]
      volumes: [{name: hb, hostPath: {path: $HB/f340-d, type: DirectoryOrCreate}}]
EOF
allrun() { [ "$(kc get pods -A -o jsonpath='{range .items[*]}{.status.containerStatuses[0].ready}{"\n"}{end}' | grep -vc '^true$' || true)" = 0 ] \
  && [ "$(kc get pods -l f340 --no-headers 2>/dev/null | wc -l)" = 3 ]; }
until_true 240 allrun || { kc get pods -A -o wide >&2; die "workload not Ready"; }
sleep 6

bootid() { on 'cat /proc/sys/kernel/random/boot_id' 2>/dev/null | tr -d '\n'; }
podview() { kc get pods -A -o json | python3 -I -c 'import json, sys
for p in json.load(sys.stdin)["items"]:
    cs = (p["status"].get("containerStatuses") or [{}])[0]
    run = (cs.get("state") or {}).get("running") or {}
    term = (cs.get("lastState") or {}).get("terminated") or {}
    print("|".join([p["metadata"]["name"], p["metadata"]["uid"], p["status"].get("phase", ""), str(cs.get("ready")), str(cs.get("restartCount")),
                    cs.get("containerID", ""), run.get("startedAt", ""), str(term.get("exitCode", "")), term.get("reason", ""), p["status"].get("reason", "")]))'; }
evidence() { # <tag>: the coordinator's evidence bundle for this boot
  on "echo '== boot'; cat /proc/sys/kernel/random/boot_id; uptime
    echo '== launcher/rt lines'; journalctl -u rkf340.service --no-pager -b 0 | grep -E 'rustkube-launch:|launcher setup failed|launch failed|recovery_done|recovered|adopt|stale|withheld' | tail -60
    echo '== mountinfo'; cat /proc/self/mountinfo
    echo '== run dir'; ls -la $RUN $RUN/sandboxes 2>&1; ls -la $RUN/sandboxes/* 2>&1 | head -60
    echo '== cgroup subtree'; find $CG -maxdepth 4 -type d 2>&1 | head -80
    echo '== rt ps'; /usr/local/bin/rustkube ctl ps --runtime-socket $RUN/rt.sock 2>&1
    echo '== rt pods'; /usr/local/bin/rustkube ctl pods --runtime-socket $RUN/rt.sock 2>&1" >"$O/evidence-$1.txt" 2>&1 || true
  { echo "== API pod view"; podview 2>&1; echo "== pods yaml"; kc get pods -A -o yaml 2>&1; } >>"$O/evidence-$1.txt"; }
nb_count() { local c; c=$(on "grep -c '$2' $HB/$1/beats 2>/dev/null || echo 0" 2>/dev/null | tail -1); echo "${c:-0}"; }
now() { date +%s.%N | cut -c1-14; }
off() { [ -n "$1" ] && awk -v a="$1" -v b="$2" 'BEGIN{printf "%+.1fs", a-b}' || echo never; }
# outside /readyz sampler (started at the cut, runs concurrently with the node boot and SSH startup): "<start> <end> ok|fail"
rz_sampler() { local f="$O/readyz-samples-$1.txt" end=$(( $(date +%s) + 480 )) t0; : >"$f"
  while [ "$(date +%s)" -lt "$end" ] && [ ! -e "$W/stop-$1" ]; do t0=$(now)
    if timeout 4 kubectl --kubeconfig "$KC" --request-timeout=3s get --raw=/readyz >/dev/null 2>&1; then echo "$t0 $(now) ok"; else echo "$t0 $(now) fail"; fi >>"$f"
    sleep 0.5; done; }
# in-pod DNS probe through the cluster DNS service, until the first success: "<start> <end> ok|fail <pod> <detail>"
dns_sampler() { local f="$O/dns-samples-$1.txt" end=$(( $(date +%s) + 480 )) t0 p r; : >"$f"
  while [ "$(date +%s)" -lt "$end" ] && [ ! -e "$W/stop-$1" ]; do t0=$(now)
    p=$(timeout 6 kubectl --kubeconfig "$KC" --request-timeout=5s get pods -l f340 --field-selector=status.phase=Running -o name 2>/dev/null | head -1) || p=""
    if [ -n "$p" ] && r=$(timeout 12 kubectl --kubeconfig "$KC" --request-timeout=10s exec "${p#pod/}" -- nslookup kubernetes.default.svc.cluster.local 2>&1) && grep -q '^Name:' <<<"$r"; then
      echo "$t0 $(now) ok ${p#pod/}" >>"$f"; break; fi
    echo "$t0 $(now) fail ${p:-no-running-pod} $(tr '\n' ' ' <<<"${r:-}" | cut -c1-120)" >>"$f"; r=""; sleep 1; done; }
start_samplers() { rm -f "$W/stop-$1"; rz_sampler "$1" & SAMPLER_PIDS+=" $!"; dns_sampler "$1" & SAMPLER_PIDS+=" $!"; }
stop_samplers() { touch "$W/stop-$1"; local sp; for sp in $SAMPLER_PIDS; do kill "$sp" 2>/dev/null || true; done; SAMPLER_PIDS=""; }
# node state: "True|<taint keys>" ; ok when Ready=True and no unreachable/not-ready taint
node_state() { kc get node "$N" -o json 2>/dev/null | python3 -I -c 'import json, sys
n = json.load(sys.stdin); r = [c["status"] for c in n["status"].get("conditions", []) if c["type"] == "Ready"]
print((r[0] if r else "none") + "|" + ",".join(t["key"] + ":" + t["effect"] for t in n["spec"].get("taints") or []))'; }
node_ok_state() { case "$1" in True\|*node.kubernetes.io/unreachable*|True\|*node.kubernetes.io/not-ready*) return 1;; True\|*) return 0;; *) return 1;; esac; }
# coredns: epoch of the running container's startedAt (empty if none) and its ready flag, from a podview
coredns_start() { local l st; l=$(grep '^coredns' <<<"$1" | head -1); st=$(cut -d'|' -f7 <<<"$l")
  [ -n "$st" ] && echo "$(date -u -d "$st" +%s) $(cut -d'|' -f4 <<<"$l")"; }
timeline() { # <n> <boot> <cut-epoch> <ssh-epoch> <node-ok-epoch> <coredns-ready-epoch>
  local n=$1 b=$2 cut=$3 gb ss sr starts rz hb dns cds f out p
  gb=$(on 'date -d "$(ps -o lstart= -p 1)" +%s' 2>/dev/null | tail -1)
  f=$(on "journalctl -b 0 -u rkf340.service -o short-unix --no-pager 2>/dev/null" 2>/dev/null || true)
  ss=$(grep -m1 -E 'Start(ing|ed) ' <<<"$f" | awk '{print $1}'); sr=$(grep -m1 'ready in' <<<"$f" | awk '{print $1}')
  starts=$(grep -c 'Started ' <<<"$f" || true)
  rz=$(awk '$3=="fail"{seen=1} seen && $3=="ok"{print $2; exit}' "$O/readyz-samples-$n.txt" 2>/dev/null)
  dns=$(awk '$3=="ok"{print $2; exit}' "$O/dns-samples-$n.txt" 2>/dev/null)
  cds=$(coredns_start "$(cat "$O/podview-$n.txt" 2>/dev/null)" | awk '{print $1}'); [ -n "$cds" ] && [ "${cds%.*}" -lt "${cut%.*}" ] && cds="pre-cut:$cds"
  out="cut $cut boot $b; guest_boot $(off "$gb" "$cut"); ssh_up $(off "$4" "$cut"); service_start $(off "$ss" "$cut") (starts this boot: ${starts:-0}); service_ready_log $(off "$sr" "$cut"); first_readyz_outside $(off "$rz" "$cut") ($(grep -c ' ok$' "$O/readyz-samples-$n.txt" 2>/dev/null || true) ok / $(grep -c ' fail$' "$O/readyz-samples-$n.txt" 2>/dev/null || true) fail samples); node_ready_untainted $(off "$5" "$cut")"
  for p in f340-a f340-b f340-d; do hb=$(on "awk -v b='$b' '\$2==b{print \$1; exit}' $HB/$p/beats 2>/dev/null" 2>/dev/null | tail -1); out+="; first_beat_$p $(off "$hb" "$cut")"; done
  case "$cds" in pre-cut:*) out+="; coredns_start pre-cut (stale)";; *) out+="; coredns_start $(off "$cds" "$cut")";; esac
  out+="; coredns_ready $(off "$6" "$cut"); first_dns_ok $(off "$dns" "$cut") ($(grep -c ' fail ' "$O/dns-samples-$n.txt" 2>/dev/null || true) failed probes)"
  echo "$out" | tr ';' '\n' | sed 's/^ //' >"$O/timeline-$n.txt"; echo "$out"; }

B0=$(bootid); podview >"$O/podview-0.txt"; evidence 0
log "[2] reboot 1: ungraceful machinectl terminate + start (boot $B0)"
T_CUT=$(date -u +%FT%TZ); T_CUT_E=$(now); machinectl terminate "$N" >/dev/null 2>&1 || true
start_samplers 1
for _ in $(seq 1 60); do machinectl show "$N" >/dev/null 2>&1 || break; sleep 1; done
machinectl start "$N" || die "machinectl start after terminate"
for _ in $(seq 1 90); do ssh -o BatchMode=yes -o ConnectTimeout=3 "$N" true 2>/dev/null && break; sleep 2; done
T_SSH1=$(now)
on 'grep -qw cpu /sys/fs/cgroup/cgroup.subtree_control || echo +cpu > /sys/fs/cgroup/cgroup.subtree_control; true' >/dev/null 2>&1 || true
B1=$(bootid); [ -n "$B1" ] && [ "$B1" != "$B0" ] || die "no new boot id after terminate ($B0 -> ${B1:-none})"
until_true 300 srv_ready || die "server readyz after reboot 1"
T_RZ=$(date +%s); log "[3] /readyz back on boot $B1"
# sample every 2 s for up to 180 s. A sample is VALID only when the pod list came back and holds f340-a; anything else is
# logged as MISSING and never counts as fresh (8a9023545 counted a failed sample as "no stale").
stale_last=-1; fresh_at=""; gap_miss=0; miss=0; valid=0; all_at=""; node_ok_e=""; node_first=""; cd_ready_e=""; : >"$O/samples-1.txt"
while [ $(( $(date +%s) - T_RZ )) -le 180 ]; do
  el=$(( $(date +%s) - T_RZ )); pv=$(podview 2>/dev/null) || pv=""
  ns=$(node_state || true); [ -z "$node_first" ] && [ -n "$ns" ] && node_first="+${el}s $ns"
  [ -z "$node_ok_e" ] && node_ok_state "$ns" && node_ok_e=$(now)
  stale=ERR; grep -q '^f340-a|' <<<"$pv" && stale=$(python3 -I -c 'import sys
from datetime import datetime, timezone
cut = datetime.strptime(sys.argv[1], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
n = 0
for l in sys.stdin:
    f = l.rstrip("\n").split("|")
    if len(f) >= 7 and f[3] == "True" and f[6]:
        if datetime.strptime(f[6], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc) < cut: n += 1
print(n)' "$T_CUT" <<<"$pv" 2>/dev/null || echo ERR)
  if ! [[ "$stale" =~ ^[0-9]+$ ]]; then miss=$((miss + 1)); [ -z "$fresh_at" ] && gap_miss=$((gap_miss + 1))
    echo "+${el}s MISSING (no valid pod list) node=$ns" >>"$O/samples-1.txt"
  else valid=$((valid + 1)); echo "+${el}s stale=$stale node=$ns $(tr '\n' ' ' <<<"$pv")" >>"$O/samples-1.txt"
    if [ "$stale" -gt 0 ]; then stale_last=$el; fresh_at=""; gap_miss=0; elif [ -z "$fresh_at" ]; then fresh_at=$el; fi
    if [ -z "$cd_ready_e" ]; then read -r cde cdr <<<"$(coredns_start "$pv")"; [ -n "${cde:-}" ] && [ "${cdr:-}" = True ] && [ "$cde" -ge "${T_CUT_E%.*}" ] && cd_ready_e=$(now); fi
  fi
  if [ -z "$all_at" ]; then ok=1; for p in f340-a f340-b f340-d; do [ "$(nb_count "$p" "$B1")" -ge 2 ] || ok=0; done
    [ $ok = 1 ] && grep -q '^coredns.*|True|' <<<"$pv" && all_at=$el; fi
  [ -n "$all_at" ] && [ -n "$fresh_at" ] && [ "$stale_last" -lt "$el" ] && [ -n "$node_ok_e" ] && [ $(( el - all_at )) -ge 10 ] && break
  sleep 2
done
podview >"$O/podview-1.txt"; evidence 1
for _ in $(seq 1 30); do grep -q ' ok ' "$O/dns-samples-1.txt" 2>/dev/null && break; sleep 2; done   # bounded: first DNS success
stop_samplers 1
case_line f340_a_timeline_info INFO "$(timeline 1 "$B1" "$T_CUT_E" "$T_SSH1" "$node_ok_e" "$cd_ready_e"); node first seen ${node_first:-never}; samples valid $valid missing $miss"
lf=$(grep -cE 'launcher setup failed|launch failed' "$O/evidence-1.txt" || true)
why=""; [ -n "$all_at" ] && [ "$all_at" -le 120 ] || why+=" not every container running on boot $B1 within 120 s (all_at=${all_at:-never});"
[ "$lf" = 0 ] || why+=" $lf launcher failure line(s): $(grep -m1 -E 'launcher setup failed|launch failed' "$O/evidence-1.txt" | cut -c1-200);"
nbs=""; for p in f340-a f340-b f340-d; do nbs+="$p=$(nb_count "$p" "$B1") "; done
ev="boot $B0 -> $B1; /readyz back; all running at +${all_at:-never}s; new-boot beats: $nbs; launcher failures: $lf (evidence-1.txt)"
[ -z "$why" ] && case_line f340_a_every_container_starts PASS "$ev" || case_line f340_a_every_container_starts FAIL "$why :: $ev"
# bare pods: same uid, Running, not Failed
why=""; bev=""
for p in f340-a f340-b; do u0=$(grep "^$p|" "$O/podview-0.txt" | cut -d'|' -f2); l1=$(grep "^$p|" "$O/podview-1.txt" || true)
  IFS='|' read -r _ u1 ph1 rd1 rc1 cid1 st1 tx1 tr1 pr1 <<<"$l1"
  bev+="$p uid ${u1:-gone} phase ${ph1:-?} ready ${rd1:-?} restarts ${rc1:-?} cid ${cid1:-?} started ${st1:-?} last ${tx1:-}/${tr1:-} reason ${pr1:-}; "
  [ -n "$l1" ] && [ "$u1" = "$u0" ] || why+=" $p uid changed or gone;"
  [ "$ph1" = Running ] && [ "$rd1" = True ] || why+=" $p not Running+ready ($ph1/$rd1${pr1:+ reason $pr1});"
done
[ -z "$why" ] && case_line f340_a_bare_pods_restart_in_place PASS "$bev" || case_line f340_a_bare_pods_restart_in_place FAIL "$why :: $bev"
# stale Running
# PASS needs: last stale report <= 40 s, a VALID non-stale observation after it, and if samples went MISSING between the two,
# that first valid fresh observation itself within 40 s (the stale window is only bounded by it then).
sev="last valid pre-boot running+ready report at +${stale_last}s after /readyz (-1 = never), first valid fresh observation after it at +${fresh_at:-never}s, $gap_miss missing sample(s) in between; samples valid $valid missing $miss (samples-1.txt)"
if [ "$stale_last" -le 40 ] && [ -n "$fresh_at" ] && { [ "$gap_miss" = 0 ] || [ "$fresh_at" -le 40 ]; }; then case_line f340_a_no_stale_running PASS "$sev"
elif [ "$stale_last" -gt 40 ]; then case_line f340_a_no_stale_running FAIL "pre-boot running+ready still reported (limit 40 s) :: $sev"
else case_line f340_a_no_stale_running FAIL "freshness not proven by a valid observation within 40 s :: $sev"; fi
# restart evidence
why=""
for p in f340-a f340-b; do c0=$(grep "^$p|" "$O/podview-0.txt" | cut -d'|' -f6); l1=$(grep "^$p|" "$O/podview-1.txt" || true)
  IFS='|' read -r _ _ _ _ rc1 cid1 _ tx1 tr1 _ <<<"$l1"
  [ "${rc1:-0}" -ge 1 ] 2>/dev/null || why+=" $p restartCount ${rc1:-?};"
  [ -n "$cid1" ] && [ "$cid1" != "$c0" ] || why+=" $p containerID unchanged ($c0);"
  [ "$tx1" = 255 ] && [ "$tr1" = Unknown ] || why+=" $p lastState.terminated ${tx1:-none}/${tr1:-none}, want 255/Unknown;"
done
[ -z "$why" ] && case_line f340_a_restart_evidence PASS "$bev" || case_line f340_a_restart_evidence FAIL "$why :: $bev"

log "[4] reboot 2 (INFO): graceful machinectl poweroff + start"
T_CUT2_E=$(now); machinectl poweroff "$N" >/dev/null 2>&1 || true
start_samplers 2
for _ in $(seq 1 90); do machinectl show "$N" >/dev/null 2>&1 || break; sleep 1; done
if machinectl show "$N" >/dev/null 2>&1 || ! machinectl start "$N"; then
  case_line f340_b_graceful_info INFO "NOT_COVERED: poweroff/start failed"
else
  for _ in $(seq 1 90); do ssh -o BatchMode=yes -o ConnectTimeout=3 "$N" true 2>/dev/null && break; sleep 2; done
  T_SSH2=$(now)
  on 'grep -qw cpu /sys/fs/cgroup/cgroup.subtree_control || echo +cpu > /sys/fs/cgroup/cgroup.subtree_control; true' >/dev/null 2>&1 || true
  B2=$(bootid); until_true 300 srv_ready || true
  n2_ok=""; cd2=""; for _ in $(seq 1 30); do
    [ -z "$n2_ok" ] && node_ok_state "$(node_state || true)" && n2_ok=$(now)
    if [ -z "$cd2" ]; then read -r cde cdr <<<"$(coredns_start "$(podview 2>/dev/null || true)")"; [ -n "${cde:-}" ] && [ "${cdr:-}" = True ] && [ "$cde" -ge "${T_CUT2_E%.*}" ] && cd2=$(now); fi
    sleep 2; done
  podview >"$O/podview-2.txt"; evidence 2; stop_samplers 2
  case_line f340_b_timeline_info INFO "$(timeline 2 "${B2:-x}" "$T_CUT2_E" "$T_SSH2" "$n2_ok" "$cd2")"
  nbs=""; for p in f340-a f340-b f340-d; do nbs+="$p=$(nb_count "$p" "${B2:-x}") "; done
  case_line f340_b_graceful_info INFO "boot ${B2:-?}; 60 s after /readyz: $(cut -d'|' -f1,3,4,5,10 "$O/podview-2.txt" | tr '\n' ' '); new-boot beats: $nbs; launcher failures: $(grep -cE 'launcher setup failed|launch failed' "$O/evidence-2.txt" || true)"
fi
log "done"
