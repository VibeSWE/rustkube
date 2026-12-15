#!/usr/bin/env bash
# f340-proof leg A: container start after a node reboot when the runtime run dir is PERSISTENT (--runtime-socket under
# /var/lib, the shape that hit "launcher setup failed: Invalid argument (os error 22)" on rc16, run 49275230856).
# A RELEASE rustkube single-node server runs as a systemd unit inside ONE booted systemd-nspawn node (rkn1 of
# tools/bench-vs-k3s-baseline/venue/nspawn-setup.sh; KillMode=process, enabled at boot, no --stop-runtime-on-exit).
# Workload: two bare restartPolicy=Always pods (f340-a, f340-b) and a 1-replica Deployment (f340-d), each appending
# "<epoch> <node boot id> <pod>" to a hostPath file every 2 s, plus the server's own coredns. The boot id comes from a
# per-boot marker (/run/rkf340-mark/boot, written by the unit's ExecStartPre from the NODE's boot_id on the node's /run
# tmpfs, mounted read-only into the pods): a pod's own /proc shows the host kernel's boot_id, not nspawn's per-boot one.
#   reboot.sh <bin-dir> <side> <out-dir>
# Reboot 1 (COUNTED) is UNGRACEFUL: `machinectl terminate` (SIGKILL of the whole node, no logind inhibitor = power cut),
# then `machinectl start`. Cases (`CASE <id> PASS|FAIL <why>` in <out>/cases.txt), clocks start when /readyz is back:
#   f340_a_every_container_starts      every f340 pod and coredns has a container running on the NEW boot (new-boot
#                                      heartbeats from f340-a/b/d) within 120 s, no "launcher setup failed" line
#   f340_a_bare_pods_restart_in_place  f340-a/f340-b keep their uid and run again (ungraceful: no Failed/Terminated)
#   f340_a_no_stale_running            the API stops reporting a pre-boot running container (state.running.startedAt
#                                      before the reboot, ready=true) within 40 s of /readyz
#   f340_a_restart_evidence            restartCount == the pre-reboot value + 1, a new containerID and lastState.terminated
#                                      r5 ruling: 137/ContainerStatusUnknown when the runtime record is gone after the reboot, the
#                                      record's exit code when it survived (scenario from `ctl ps --all` sampled from ssh-up);
#                                      (was: exitCode 255, reason Unknown) on f340-a/f340-b: upstream's documented behaviour after
#                                      a reboot with /var/log/pods intact (kubelet calcRestartCountByLogDir counts the old
#                                      log files; coordinator ruling), counted against that rule (no kind reboot leg)
# r2 (coordinator 2026-12-14, head adaae4fdf):
#   f340_a_binary_swap_no_reboot_keeps_sandboxes  BEFORE reboot 1: a fresh copy of the same bytes installed over
#                                      /usr/local/bin/rustkube (new inode) + `systemctl restart rkf340` (KillMode=process),
#                                      no reboot: every pod (f340-a, f340-b, f340-d's pod, coredns) keeps its uid,
#                                      containerID and restartCount, stays Running+ready, and f340-a/b/d keep beating on
#                                      the same boot (critical for the rollout: an in-place upgrade never recreates
#                                      live sandboxes)
# r3 (audit2 on adaae4fdf; blocker ids in [..] on every counted CASE line, [parity] = general evidence):
#   f340_a_onfailure_only_running_restarts [F340-1]  pod f340-of (restartPolicy OnFailure): container a appends one line to
#                                      a-runs and exits 0 before the reboot, b beats; after reboot 1: b runs on the new boot
#                                      with restartCount +1, a stays terminated 0/Completed with its restartCount unchanged,
#                                      and a-runs still has exactly one line (a never re-run)
#   f340_a_completed_init_keeps_completed [F340-3]  pod f340-init: its init container completed before the reboot; after
#                                      reboot 1 the init status (state or lastState) is terminated 0/Completed, never 255/Unknown
#   f340_a_server_restart_keeps_laststate [F340-4]  after the reboot-1 recovery, restart ONLY the server unit (no reboot):
#                                      f340-a/f340-b keep containerID, restartCount and lastState.terminated (exit, reason,
#                                      finishedAt) byte-identical
#   f340_a_default_run_layout_starts   reboot 3 (ungraceful, after reboot 2): the unit without --runtime-socket (default
#                                      /run layout): every f340 pod Running+ready with >= 2 new-boot beats within 120 s of
#                                      /readyz, no launcher failure line on that boot
# r3 code round (audit2 on r2 dc33ecb64; after the [F340-4] step, before reboot 2):
#   f340_r26_onfailure_stale_sandbox_replaced [F340-R2-6]  OnFailure app (exits 0 on SIGTERM), server + rt stopped, its
#                                      sandbox dir removed, server started: the app is replaced (INFO NOT_COVERED when the
#                                      staging does not hold)
#   f340_w_never_work_not_rerun [F340-R2-1] / f340_w_onfailure_completed_not_rerun [F340-R2-3] /
#   f340_w_debug_container_not_rerun [F340-R2-7]  runtime wipe (power cut + the persistent run dir removed) + kubelet
#                                      restart: completed Never / OnFailure work and a completed debug container never run
#                                      again (hostPath run counters); availability INFO for the uncertain OnFailure pods;
#                                      the same pods + wipe on kind (kind-wipe.sh, oracle job, reported only)
#   f340_r211_cri_kubelet_history_info  NOT_COVERED [F340-R2-11] (no CRI runtime in the venue)
# r4 (coordinator ruling 2026-12-14): COUNTED keep-state reboot [k] before the wipe: power cut + start with the runtime
#   run dir kept: f340_k_never_work_not_rerun [F340-R2-1] (completed Never app + completed init not re-run),
#   f340_k_debug_container_not_rerun [F340-R2-7], f340_k_onfailure_like_kind [parity] (OnFailure run deltas, phases and
#   b up/down equal the kind keep-state restart's SIG line). The f340_w_* wipe lines become *_info INFO [parity].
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
B=$1; SIDE=$2; O=$3; KSIG=${4:-}   # <kind sig.txt>: the kind keep-state restart signature (OnFailure reference)
mkdir -p "$O"; : >"$O/cases.txt"
HERE=$(cd "$(dirname "$0")" && pwd); REPO=$(cd "$HERE/../.." && pwd)
N=rkn1; IP=10.77.0.11; NR=/var/lib/machines/$N
W=/var/tmp/rk-f340; rm -rf "${W:?}"; mkdir -p "$W"; chmod 0700 "$W"
KC=$W/admin.kubeconfig
BUSY="docker.io/library/busybox:1.37.0@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec"
RUN=/var/lib/rkf340/rt; HB=/var/lib/rkf340-hb; CG=/sys/fs/cgroup/rkf340
CASES_A="f340_a_every_container_starts f340_a_bare_pods_restart_in_place f340_a_no_stale_running f340_a_restart_evidence f340_a_binary_swap_no_reboot_keeps_sandboxes f340_a_default_run_layout_starts f340_a_onfailure_only_running_restarts f340_a_completed_init_keeps_completed f340_a_server_restart_keeps_laststate f340_k_never_work_not_rerun f340_k_debug_container_not_rerun"
log() { echo "$(date -u +%FT%TZ) $*" | tee -a "$O/reboot.log"; }
declare -A TAG=([f340_a_every_container_starts]="[F-340]" [f340_a_onfailure_only_running_restarts]="[F340-1]"
  [f340_a_completed_init_keeps_completed]="[F340-3]" [f340_a_server_restart_keeps_laststate]="[F340-4]"
  [f340_r26_onfailure_stale_sandbox_replaced]="[F340-R2-6]" [f340_k_never_work_not_rerun]="[F340-R2-1]"
  [f340_k_debug_container_not_rerun]="[F340-R2-7]" [f340_tw_total_wipe_reruns_like_kind]="[F340-USER-WIPE]"
  [f340_rw_never_work_not_rerun]="[F340-USER-WIPE]" [f340_rw_onfailure_completed_not_rerun]="[F340-USER-WIPE]"
  [f340_rw_debug_container_not_rerun]="[F340-USER-WIPE]")
case_line() { local t=""; [ "$2" = INFO ] || [ "${1%_info}" != "$1" ] || t="${TAG[$1]:-[parity]} "; echo "CASE $1 $2 $t${*:3}" | tee -a "$O/cases.txt"; }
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
# r4b (run 49433917143: `machinectl start` refused on all 3 sides, "systemd-nspawn@<node>.service has 'stop' job queued":
# the terminated node was still tearing down after the 60 s wait): wait for the machine AND its unit to be gone (<= 240 s,
# the unit SIGKILLed at 120 s, still ungraceful), and retry the start; the down time is logged as evidence.
wait_down() { # machine
  local i st u=systemd-nspawn@$1.service t=$(date +%s)
  for i in $(seq 1 240); do
    if ! machinectl show "$1" >/dev/null 2>&1; then
      st=$(systemctl is-active "$u" 2>/dev/null || true)
      case $st in inactive|failed|unknown|"") log "machine $1 down after $(( $(date +%s) - t )) s (unit $st)"; return 0 ;; esac
    fi
    if [ "$i" = 120 ]; then log "machine $1 still up after 120 s (unit $(systemctl is-active "$u" 2>/dev/null || true)): SIGKILL $u"
      systemctl kill -s KILL "$u" >>"$O/reboot.log" 2>&1 || true; fi
    sleep 1; done
  return 1; }
start_m() { # machine: machinectl start, 3 tries 5 s apart
  local i; for i in 1 2 3; do machinectl start "$1" 2>>"$O/reboot.log" && return 0; log "machinectl start $1 try $i failed"; sleep 5; done; return 1; }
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
ExecStartPre=/bin/sh -c 'install -d -m 0755 /run/rkf340-mark && cat /proc/sys/kernel/random/boot_id >/run/rkf340-mark/boot'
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

beat() { printf '["sh", "-c", "while true; do echo \\"$(date +%%s) $(cat /mark/boot) %s\\" >> /hb/beats; sleep 2; done"]' "$1"; }
for p in f340-a f340-b; do kc apply -f - >/dev/null <<EOF || die "pod $p"
apiVersion: v1
kind: Pod
metadata: {name: $p, namespace: default, labels: {f340: bare}}
spec:
  terminationGracePeriodSeconds: 2
  containers: [{name: beat, image: "$BUSY", command: $(beat "$p"), volumeMounts: [{name: hb, mountPath: /hb}, {name: mark, mountPath: /mark, readOnly: true}]}]
  volumes: [{name: hb, hostPath: {path: $HB/$p, type: DirectoryOrCreate}}, {name: mark, hostPath: {path: /run/rkf340-mark, type: Directory}}]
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
      containers: [{name: beat, image: "$BUSY", command: $(beat f340-d), volumeMounts: [{name: hb, mountPath: /hb}, {name: mark, mountPath: /mark, readOnly: true}]}]
      volumes: [{name: hb, hostPath: {path: $HB/f340-d, type: DirectoryOrCreate}}, {name: mark, hostPath: {path: /run/rkf340-mark, type: Directory}}]
EOF
run_once() { printf '["sh", "-c", "echo \\"$(date +%%s) $(cat /mark/boot)\\" >> /hb/%s; exit 0"]' "$1"; }
kc apply -f - >/dev/null <<EOF || die "r3 extra pods"
apiVersion: v1
kind: Pod
metadata: {name: f340-of, namespace: default, labels: {f340x: onfailure}}
spec:
  restartPolicy: OnFailure
  terminationGracePeriodSeconds: 2
  containers:
  - {name: a, image: "$BUSY", command: $(run_once a-runs), volumeMounts: [{name: hb, mountPath: /hb}, {name: mark, mountPath: /mark, readOnly: true}]}
  - {name: b, image: "$BUSY", command: $(beat f340-of), volumeMounts: [{name: hb, mountPath: /hb}, {name: mark, mountPath: /mark, readOnly: true}]}
  volumes: [{name: hb, hostPath: {path: $HB/f340-of, type: DirectoryOrCreate}}, {name: mark, hostPath: {path: /run/rkf340-mark, type: Directory}}]
---
apiVersion: v1
kind: Pod
metadata: {name: f340-init, namespace: default, labels: {f340x: init}}
spec:
  terminationGracePeriodSeconds: 2
  initContainers:
  - {name: i, image: "$BUSY", command: $(run_once init-runs), volumeMounts: [{name: hb, mountPath: /hb}, {name: mark, mountPath: /mark, readOnly: true}]}
  containers:
  - {name: c, image: "$BUSY", command: $(beat f340-init), volumeMounts: [{name: hb, mountPath: /hb}, {name: mark, mountPath: /mark, readOnly: true}]}
  volumes: [{name: hb, hostPath: {path: $HB/f340-init, type: DirectoryOrCreate}}, {name: mark, hostPath: {path: /run/rkf340-mark, type: Directory}}]
EOF
# cst <pod>: one line per container status: "<init:|>name|state|exit|reason|restarts|containerID|startedAt|lastExit|lastReason|lastFinished"
cst() { kc get pod "$1" -o json 2>/dev/null | python3 -I -c 'import json, sys
p = json.load(sys.stdin); st = p.get("status") or {}
for pre, key in (("init:", "initContainerStatuses"), ("", "containerStatuses"), ("eph:", "ephemeralContainerStatuses")):
    for c in st.get(key) or []:
        s = c.get("state") or {}; k = next(iter(s), ""); v = s.get(k) or {}; lt = (c.get("lastState") or {}).get("terminated") or {}
        print("|".join(str(x) for x in [pre + c.get("name", ""), k, v.get("exitCode", ""), v.get("reason", ""), c.get("restartCount"), c.get("containerID", ""),
              v.get("startedAt", ""), lt.get("exitCode", ""), lt.get("reason", ""), lt.get("finishedAt", "")]))' 2>/dev/null; }
extras_ok() { cst f340-of | grep -q '^a|terminated|0|' && cst f340-of | grep -q '^b|running|' && cst f340-init | grep -q '^c|running|'; }
allrun() { [ "$(kc get pods -A -l '!f340x' -o jsonpath='{range .items[*]}{.status.containerStatuses[0].ready}{"\n"}{end}' | grep -vc '^true$' || true)" = 0 ] \
  && [ "$(kc get pods -l f340 --no-headers 2>/dev/null | wc -l)" = 3 ]; }
until_true 240 allrun || { kc get pods -A -o wide >&2; die "workload not Ready"; }
until_true 120 extras_ok || { cst f340-of >&2; cst f340-init >&2; die "r3 extra pods (f340-of a done + b running, f340-init running) not reached"; }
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
# in-pod DNS probe through the cluster DNS service. The exec reports the pod's boot marker IN-BAND with the lookup; a success
# from the outgoing boot (graceful shutdown window) is logged "ok-oldboot" and sampling goes on until a success from another
# boot. Times are "<start> <end>", end = response completion. "<start> <end> ok|ok-oldboot|fail <pod> boot=<id> <detail>"
# Runs under the script's set -e (a background subshell inherits it): every status is handled explicitly, a nonzero exec is
# never credited (logged "fail rc=N" with its output kept for diagnosis).
dns_sampler() { local f="$O/dns-samples-$1.txt" old=$2 end=$(( $(date +%s) + 480 )) t0 p r bt rc; : >"$f"
  while [ "$(date +%s)" -lt "$end" ] && [ ! -e "$W/stop-$1" ]; do t0=$(now); r=""; rc=none
    p=$(timeout 6 kubectl --kubeconfig "$KC" --request-timeout=5s get pods -l f340 --field-selector=status.phase=Running -o name 2>/dev/null | head -1) || p=""
    if [ -n "$p" ]; then
      if r=$(timeout 12 kubectl --kubeconfig "$KC" --request-timeout=10s exec "${p#pod/}" -- sh -c 'echo "boot=$(cat /mark/boot)"; nslookup kubernetes.default.svc.cluster.local' 2>&1); then rc=0; else rc=$?; fi
    fi
    bt=$(sed -n 's/^boot=//p' <<<"$r" | head -1) || bt=""
    if [ "$rc" = 0 ] && grep -q '^Name:' <<<"$r" && [ -n "$bt" ] && [ "$bt" != "$old" ]; then echo "$t0 $(now) ok ${p#pod/} boot=$bt" >>"$f"; break
    elif [ "$rc" = 0 ] && grep -q '^Name:' <<<"$r" && [ -n "$bt" ]; then echo "$t0 $(now) ok-oldboot ${p#pod/} boot=$bt" >>"$f"
    elif [ "$rc" = 0 ] && grep -q '^Name:' <<<"$r"; then echo "$t0 $(now) ok-noboot ${p#pod/} boot=none" >>"$f"
    else echo "$t0 $(now) fail ${p:-no-running-pod} boot=${bt:-none} rc=$rc $(sed '/^boot=/d' <<<"$r" | tr '\n' ' ' | cut -c1-160 || true)" >>"$f"; fi
    sleep 1; done; }
start_samplers() { rm -f "$W/stop-$1"; rz_sampler "$1" & SAMPLER_PIDS+=" $!"; dns_sampler "$1" "$2" & SAMPLER_PIDS+=" $!"; }   # <n> <outgoing boot>
stop_samplers() { touch "$W/stop-$1"; local sp; for sp in $SAMPLER_PIDS; do kill "$sp" 2>/dev/null || true; done; SAMPLER_PIDS=""; }
# node state: "True|<taint keys>" ; ok when Ready=True and no unreachable/not-ready taint
node_state() { kc get node "$N" -o json 2>/dev/null | python3 -I -c 'import json, sys
n = json.load(sys.stdin); r = [c["status"] for c in n["status"].get("conditions", []) if c["type"] == "Ready"]
print((r[0] if r else "none") + "|" + ",".join(t["key"] + ":" + t["effect"] for t in n["spec"].get("taints") or []))'; }
node_ok_state() { case "$1" in True\|*node.kubernetes.io/unreachable*|True\|*node.kubernetes.io/not-ready*) return 1;; True\|*) return 0;; *) return 1;; esac; }
# coredns_new <podview> <cut epoch>: EVERY coredns row is evaluated (an old Completed/Failed pod may sort first); eligible =
# phase Running, ready True, state.running.startedAt at/after the cut second. Prints "<earliest eligible startedAt> <eligible>/<rows>"
# or nothing. The same qualified row gives the CoreDNS timing and gates the 120 s every-container check.
coredns_new() { python3 -I -c 'import sys
from datetime import datetime, timezone
cut = int(float(sys.argv[1])); rows = ok = 0; best = None
for l in sys.stdin:
    f = l.rstrip("\n").split("|")
    if len(f) < 7 or not f[0].startswith("coredns"): continue
    rows += 1
    if f[2] != "Running" or f[3] != "True" or not f[6]: continue
    t = int(datetime.strptime(f[6], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp())
    if t < cut: continue
    ok += 1; best = t if best is None else min(best, t)
if best is not None: print(f"{best} {ok}/{rows}")' "$2" <<<"$1" 2>/dev/null; }
timeline() { # <n> <boot> <cut-epoch> <ssh-epoch> <node-ok-epoch> <coredns-seen-epoch> <coredns-startedAt-epoch> <harness-readyz-epoch>
  local n=$1 b=$2 cut=$3 gb ss sr starts rz hb dns f out p mk
  gb=$(on 'date -d "$(ps -o lstart= -p 1)" +%s' 2>/dev/null | tail -1)
  f=$(on "journalctl -b 0 -u rkf340.service -o short-unix --no-pager 2>/dev/null" 2>/dev/null || true)
  ss=$(grep -m1 -E 'Start(ing|ed) ' <<<"$f" | awk '{print $1}'); sr=$(grep -m1 'ready in' <<<"$f" | awk '{print $1}')
  starts=$(grep -c 'Started ' <<<"$f" || true)
  rz=$(awk '$3=="fail"{seen=1} seen && $3=="ok"{print $2; exit}' "$O/readyz-samples-$n.txt" 2>/dev/null)
  dns=$(awk -v b="boot=$b" '$3=="ok" && $5==b {print $2; exit}' "$O/dns-samples-$n.txt" 2>/dev/null)
  out="cut $cut boot $b; guest_boot $(off "$gb" "$cut"); ssh_up $(off "$4" "$cut"); service_start $(off "$ss" "$cut") (starts this boot: ${starts:-0}); service_ready_log $(off "$sr" "$cut"); first_readyz_outside $(off "$rz" "$cut") ($(grep -c ' ok$' "$O/readyz-samples-$n.txt" 2>/dev/null || true) ok / $(grep -c ' fail$' "$O/readyz-samples-$n.txt" 2>/dev/null || true) fail samples; outside clock); harness_readyz_after_ssh $(off "$8" "$cut") (threshold clock T_RZ); node_ready_untainted $(off "$5" "$cut")"
  for p in f340-a f340-b f340-d; do hb=$(on "awk -v b='$b' '\$2==b{print \$1; exit}' $HB/$p/beats 2>/dev/null" 2>/dev/null | tail -1); out+="; first_beat_$p $(off "$hb" "$cut")"; done
  mk=$(on 'cat /run/rkf340-mark/boot' 2>/dev/null | tr -d '\n' || true)
  out+="; boot_marker $([ -n "$mk" ] && [ "$mk" = "$b" ] && echo match || echo "MISMATCH(${mk:-none} vs $b)")"
  out+="; coredns_new_start $(off "$7" "$cut"); coredns_new_ready_seen $(off "$6" "$cut"); first_dns_ok_new_boot $(off "$dns" "$cut") ($(grep -c ' fail ' "$O/dns-samples-$n.txt" 2>/dev/null || true) failed, $(grep -c ' ok-oldboot ' "$O/dns-samples-$n.txt" 2>/dev/null || true) outgoing-boot and $(grep -c ' ok-noboot ' "$O/dns-samples-$n.txt" 2>/dev/null || true) unmarked successes)"
  echo "$out" | tr ';' '\n' | sed 's/^ //' >"$O/timeline-$n.txt"; echo "$out"; }
log "[1b] in-place binary swap, no reboot: fresh copy of the same bytes + systemctl restart rkf340"
BS=$(bootid); podview >"$O/podview-swap0.txt"
nbs0=""; for p in f340-a f340-b f340-d; do nbs0+="$p=$(nb_count "$p" "$BS") "; done
mp0=$(on 'systemctl show -p MainPID --value rkf340.service' 2>/dev/null | tr -d '\n')
srv=ok; on "cp /usr/local/bin/rustkube /usr/local/bin/.rustkube.swap && mv -f /usr/local/bin/.rustkube.swap /usr/local/bin/rustkube && systemctl restart rkf340.service" >"$O/swap.log" 2>&1 || srv="restart failed: $(tail -c 200 "$O/swap.log" | tr '\n' ' ')"
sleep 3; until_true 300 srv_ready || srv="readyz not back after the swap"
mp1=$(on 'systemctl show -p MainPID --value rkf340.service' 2>/dev/null | tr -d '\n')
sleep 60; podview >"$O/podview-swap1.txt"; evidence swap
nbs1=""; for p in f340-a f340-b f340-d; do nbs1+="$p=$(nb_count "$p" "$BS") "; done
sw=$(python3 -I -c 'import sys
def rows(p):
    d = {}
    for l in open(p):
        f = l.rstrip("\n").split("|")
        if len(f) >= 7: d[f[1]] = f   # by uid
    return d
a, b = rows(sys.argv[1]), rows(sys.argv[2]); bad = []; seen = 0
for uid, f in a.items():
    if not (f[0].startswith(("f340-", "coredns"))): continue
    seen += 1; g = b.get(uid)
    if not g: bad.append(f"{f[0]} gone (uid {uid[:8]})"); continue
    if g[5] != f[5]: bad.append(f"{f[0]} containerID {f[5][-12:]} -> {g[5][-12:]}")
    if g[4] != f[4]: bad.append(f"{f[0]} restartCount {f[4]} -> {g[4]}")
    if g[2] != "Running" or (g[3] != "True" and f[0] != "f340-of"): bad.append(f"{f[0]} {g[2]}/{g[3]}")
print(f"{seen} {len(bad)} " + ("; ".join(bad) or "-"))' "$O/podview-swap0.txt" "$O/podview-swap1.txt" 2>&1 || echo "0 1 parse error")
read -r sw_n sw_bad sw_why <<<"$sw"
beat_ok=yes; for p in f340-a f340-b f340-d; do c0=$(grep -o "$p=[0-9]*" <<<"$nbs0" | cut -d= -f2); c1=$(grep -o "$p=[0-9]*" <<<"$nbs1" | cut -d= -f2)
  [ "${c1:-0}" -ge $(( ${c0:-0} + 20 )) ] || beat_ok=no; done
BS1=$(bootid)
why="server $srv, MainPID $mp0 -> $mp1, boot $BS -> $BS1; $sw_n pods compared (uid/containerID/restartCount/Running+ready), $sw_bad changed: $sw_why; same-boot beats $nbs0-> $nbs1 (want +20 each over ~60 s: $beat_ok)"
if [ "$srv" = ok ] && [ -n "$mp1" ] && [ "$mp1" != "$mp0" ] && [ "$BS1" = "$BS" ] && [ "${sw_n:-0}" -ge 4 ] && [ "$sw_bad" = 0 ] && [ "$beat_ok" = yes ]; then
  case_line f340_a_binary_swap_no_reboot_keeps_sandboxes PASS "$why"
else case_line f340_a_binary_swap_no_reboot_keeps_sandboxes FAIL "$why (want the server restarted on the same boot and no pod recreated)"; fi

B0=$(bootid); podview >"$O/podview-0.txt"; evidence 0
cst f340-of >"$O/cst-of-0.txt"; cst f340-init >"$O/cst-init-0.txt"
log "[2] reboot 1: ungraceful machinectl terminate + start (boot $B0)"
T_CUT=$(date -u +%FT%TZ); T_CUT_E=$(now); machinectl terminate "$N" >/dev/null 2>&1 || true
start_samplers 1 "$B0"
wait_down "$N" || log "machine $N still not down after 240 s"
start_m "$N" || die "machinectl start after terminate"
for _ in $(seq 1 90); do ssh -o BatchMode=yes -o ConnectTimeout=3 "$N" true 2>/dev/null && break; sleep 2; done
T_SSH1=$(now)
# r5 restart_evidence scenario (coordinator 2026-12-15): which runtime records survived the reboot. `ctl ps --all -o json`
# every 0.5 s from ssh-up until 60 s after /readyz (or 200 tries), each capture stamped; read before the kubelet restarts
rtps_sampler() { local f="$O/rtps-all-1.jsonl" i; : >"$f"
  for i in $(seq 1 400); do [ -e "$W/stop-rtps" ] && break
    printf '%s ' "$(now)" >>"$f"; on "/usr/local/bin/rustkube ctl ps --all -o json --runtime-socket $RUN/rt.sock 2>/dev/null | tr -d '\n'; echo" >>"$f" 2>/dev/null || echo >>"$f"
    sleep 0.5; done; }
rm -f "$W/stop-rtps"; rtps_sampler & RTPS_PID=$!
on 'grep -qw cpu /sys/fs/cgroup/cgroup.subtree_control || echo +cpu > /sys/fs/cgroup/cgroup.subtree_control; true' >/dev/null 2>&1 || true
B1=$(bootid); [ -n "$B1" ] && [ "$B1" != "$B0" ] || die "no new boot id after terminate ($B0 -> ${B1:-none})"
until_true 300 srv_ready || die "server readyz after reboot 1"
T_RZ=$(date +%s); T_RZ_E=$(now); log "[3] /readyz back on boot $B1"
( sleep 60; touch "$W/stop-rtps" ) &
# sample every 2 s for up to 180 s. A sample is VALID only when the pod list came back and holds f340-a; anything else is
# logged as MISSING and never counts as fresh (8a9023545 counted a failed sample as "no stale").
# Every observation is timestamped at response completion (el / *_e after the call returned).
stale_last=-1; fresh_at=""; gap_miss=0; miss=0; valid=0; all_at=""; node_ok_e=""; node_first=""; cd_ready_e=""; cd_start=""; cd_n=""; : >"$O/samples-1.txt"
while [ $(( $(date +%s) - T_RZ )) -le 180 ]; do
  pv=$(podview 2>/dev/null) || pv=""; tpv=$(now); el=$(( ${tpv%.*} - T_RZ ))
  if [ -z "$cd_ready_e" ] && [ -n "$pv" ]; then read -r cde cdn <<<"$(coredns_new "$pv" "$T_CUT_E")"; [ -n "${cde:-}" ] && { cd_ready_e=$tpv; cd_start=$cde; cd_n=$cdn; }; fi
  ns=$(node_state || true); tns=$(now); [ -z "$node_first" ] && [ -n "$ns" ] && node_first="+$(( ${tns%.*} - T_RZ ))s $ns"
  [ -z "$node_ok_e" ] && node_ok_state "$ns" && node_ok_e=$tns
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
  fi
  # every container on the new boot: >= 2 new-boot beats per f340 pod AND a qualified post-cut CoreDNS (coredns_new)
  if [ -z "$all_at" ] && [ -n "$cd_ready_e" ]; then ok=1; for p in f340-a f340-b f340-d; do [ "$(nb_count "$p" "$B1")" -ge 2 ] || ok=0; done
    [ $ok = 1 ] && all_at=$(( $(date +%s) - T_RZ )); fi
  [ -n "$all_at" ] && [ -n "$fresh_at" ] && [ "$stale_last" -lt "$el" ] && [ -n "$node_ok_e" ] && [ $(( el - all_at )) -ge 10 ] && break
  sleep 2
done
podview >"$O/podview-1.txt"; evidence 1
for _ in $(seq 1 30); do grep -q " ok .* boot=$B1\$" "$O/dns-samples-1.txt" 2>/dev/null && break; sleep 2; done   # bounded: first new-boot DNS success
stop_samplers 1
case_line f340_a_timeline_info INFO "$(timeline 1 "$B1" "$T_CUT_E" "$T_SSH1" "$node_ok_e" "$cd_ready_e" "$cd_start" "$T_RZ_E"); node first seen ${node_first:-never}; samples valid $valid missing $miss"
lf=$(grep -cE 'launcher setup failed|launch failed' "$O/evidence-1.txt" || true)
why=""; [ -n "$all_at" ] && [ "$all_at" -le 120 ] || why+=" not every container running on boot $B1 within 120 s (all_at=${all_at:-never});"
[ "$lf" = 0 ] || why+=" $lf launcher failure line(s): $(grep -m1 -E 'launcher setup failed|launch failed' "$O/evidence-1.txt" | cut -c1-200);"
nbs=""; for p in f340-a f340-b f340-d; do nbs+="$p=$(nb_count "$p" "$B1") "; done
mk1=$(on 'cat /run/rkf340-mark/boot' 2>/dev/null | tr -d '\n' || true)
[ -n "$mk1" ] && [ "$mk1" = "$B1" ] || why+=" boot marker '${mk1:-none}' != node boot $B1 (harness: beats cannot be attributed);"
ev="boot $B0 -> $B1 (marker ${mk1:-none}); /readyz back; all running at +${all_at:-never}s (post-cut CoreDNS ${cd_n:-none} eligible, started $(off "$cd_start" "$T_CUT_E")); new-boot beats: $nbs; launcher failures: $lf (evidence-1.txt)"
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
# restart evidence (r5 ruling): the runtime record of the pre-reboot container decides the expectation.
#   record GONE after the reboot  -> upstream kubelet writes 137/ContainerStatusUnknown (v1.37.3 kubelet_pods.go:2429-2433)
#   record PRESENT                -> lastState.terminated.exitCode == the runtime record's exit code (a mismatch is a finding)
touch "$W/stop-rtps"; wait "$RTPS_PID" 2>/dev/null || true
why=""; scen=""
for p in f340-a f340-b; do c0=$(grep "^$p|" "$O/podview-0.txt" | cut -d'|' -f6); r0=$(grep "^$p|" "$O/podview-0.txt" | cut -d'|' -f5); l1=$(grep "^$p|" "$O/podview-1.txt" || true)
  IFS='|' read -r _ _ _ _ rc1 cid1 _ tx1 tr1 _ <<<"$l1"
  [ "${rc1:-x}" = "$(( ${r0:-0} + 1 ))" ] || why+=" $p restartCount ${r0:-?} -> ${rc1:-?} (want +1);"
  [ -n "$cid1" ] && [ "$cid1" != "$c0" ] || why+=" $p containerID unchanged ($c0);"
  # first capture that answered at all, and whether the old id is in any capture taken before the new id first appears
  rec=$(python3 -I - "$O/rtps-all-1.jsonl" "${c0#rustkube://}" "${cid1#rustkube://}" <<'PY'
import json, sys
f, old, new = sys.argv[1:4]
caps = []
for l in open(f, encoding="utf-8", errors="replace"):
    t, _, j = l.strip().partition(" ")
    try: d = json.loads(j)
    except ValueError: continue
    if d.get("ok"): caps.append((t, d.get("containers") or []))
if not caps: print("unknown no ctl ps --all capture answered"); sys.exit()
first_new = next((t for t, cs in caps if any(c.get("id") == new for c in cs)), None)
pre = [(t, cs) for t, cs in caps if first_new is None or t < first_new] or caps[:1]
hit = next(((t, c) for t, cs in pre for c in cs if c.get("id") == old), None)
if hit:
    e = hit[1].get("exit") or {}
    print("present", e.get("code", "none"), f"(record {old} {hit[1].get('state')} exit {json.dumps(e)[:120]} at {hit[0]}; {len(pre)} capture(s) before the new id, first at {pre[0][0]})")
else:
    print("gone - ", f"({old} in none of {len(pre)} capture(s) taken before the new id {new} appeared (first {pre[0][0]}, new first seen {first_new}))")
PY
)
  read -r sc rx rdesc <<<"$rec"; scen+=" $p: $sc $rdesc;"
  case $sc in
    gone) [ "$tx1" = 137 ] && [ "$tr1" = ContainerStatusUnknown ] || why+=" $p record gone: lastState.terminated ${tx1:-none}/${tr1:-none}, want 137/ContainerStatusUnknown;" ;;
    present) [ "$tx1" = "$rx" ] || why+=" $p record present (exit $rx): lastState.terminated ${tx1:-none}/${tr1:-none}, want exitCode $rx (FINDING);" ;;
    *) why+=" $p scenario unknown ($rx $rdesc): lastState.terminated ${tx1:-none}/${tr1:-none};" ;;
  esac
done
bev="scenario:$scen $bev"
bev="pre-reboot restartCount f340-a=$(grep '^f340-a|' "$O/podview-0.txt" | cut -d'|' -f5) f340-b=$(grep '^f340-b|' "$O/podview-0.txt" | cut -d'|' -f5); $bev"
[ -z "$why" ] && case_line f340_a_restart_evidence PASS "$bev" || case_line f340_a_restart_evidence FAIL "$why :: $bev"

# ---- r3 [F340-1] OnFailure: only the running container restarts
for _ in $(seq 1 60); do cst f340-of | grep -q '^b|running|' && [ "$(nb_count f340-of "$B1")" -ge 2 ] && break; sleep 2; done
cst f340-of >"$O/cst-of-1.txt"; ar=$(on "grep -c . $HB/f340-of/a-runs 2>/dev/null || echo 0" 2>/dev/null | tail -1)
IFS='|' read -r _ _ _ _ a_rc0 _ <<<"$(grep '^a|' "$O/cst-of-0.txt")"; IFS='|' read -r _ _ _ _ b_rc0 _ <<<"$(grep '^b|' "$O/cst-of-0.txt")"
IFS='|' read -r _ a_st a_ex a_re a_rc1 _ <<<"$(grep '^a|' "$O/cst-of-1.txt")"; IFS='|' read -r _ b_st _ _ b_rc1 _ <<<"$(grep '^b|' "$O/cst-of-1.txt")"
why="a: ${a_st:-?} ${a_ex:-}/${a_re:-} restarts ${a_rc0:-?} -> ${a_rc1:-?}; b: ${b_st:-?} restarts ${b_rc0:-?} -> ${b_rc1:-?}, new-boot beats $(nb_count f340-of "$B1"); a-runs lines ${ar:-?} (want 1)"
if [ "$a_st" = terminated ] && [ "$a_ex" = 0 ] && [ "$a_re" = Completed ] && [ "$a_rc1" = "$a_rc0" ] && [ "$b_st" = running ] && [ "$b_rc1" = "$(( ${b_rc0:-0} + 1 ))" ] && [ "$ar" = 1 ] && [ "$(nb_count f340-of "$B1")" -ge 2 ]; then
  case_line f340_a_onfailure_only_running_restarts PASS "$why"
else case_line f340_a_onfailure_only_running_restarts FAIL "$why (want b back on the new boot with +1, a untouched 0/Completed, a-runs 1)"; fi
# ---- r3 [F340-3] completed init keeps Completed/0
for _ in $(seq 1 30); do cst f340-init | grep -q '^c|running|' && break; sleep 2; done
cst f340-init >"$O/cst-init-1.txt"; ir=$(on "grep -c . $HB/f340-init/init-runs 2>/dev/null || echo 0" 2>/dev/null | tail -1)
IFS='|' read -r _ i_st i_ex i_re i_rc _ _ i_lex i_lre _ <<<"$(grep '^init:i|' "$O/cst-init-1.txt")"
why="init i after the reboot: state ${i_st:-?} ${i_ex:-}/${i_re:-}, lastState ${i_lex:-none}/${i_lre:-none}, restarts ${i_rc:-?}; init-runs lines ${ir:-?} (INFO); before: $(grep '^init:i|' "$O/cst-init-0.txt" | cut -d'|' -f2-5)"
ok3=no; { [ "$i_st" = terminated ] && [ "$i_ex" = 0 ] && [ "$i_re" = Completed ]; } && ok3=yes
{ [ "$i_lex" = 255 ] || [ "$i_lre" = Unknown ] || [ "$i_ex" = 255 ] || [ "$i_re" = Unknown ]; } && ok3=no
[ $ok3 = yes ] && case_line f340_a_completed_init_keeps_completed PASS "$why" || case_line f340_a_completed_init_keeps_completed FAIL "$why (want terminated 0/Completed, never 255/Unknown)"
# ---- r3 [F340-4] server-only restart keeps lastState
for p in f340-a f340-b; do cst "$p" >"$O/cst-$p-4a.txt"; done
srv4=ok; on "systemctl restart rkf340.service" >"$O/restart4.log" 2>&1 || srv4="restart failed"
sleep 3; until_true 300 srv_ready || srv4="readyz not back"; sleep 45
diff4=""; for p in f340-a f340-b; do cst "$p" >"$O/cst-$p-4b.txt"
  a4=$(cut -d'|' -f1,5,6,8,9,10 "$O/cst-$p-4a.txt"); b4=$(cut -d'|' -f1,5,6,8,9,10 "$O/cst-$p-4b.txt")
  [ -n "$a4" ] && [ "$a4" = "$b4" ] || diff4+=" $p [$a4] -> [$b4];"; done
why="server-only restart ($srv4) on boot $B1: name|restarts|containerID|lastExit|lastReason|lastFinished f340-a [$(cut -d'|' -f1,5,6,8,9,10 "$O/cst-f340-a-4b.txt" | tr '\n' ' ')] f340-b [$(cut -d'|' -f1,5,6,8,9,10 "$O/cst-f340-b-4b.txt" | tr '\n' ' ')]${diff4:+; CHANGED:$diff4}"
[ "$srv4" = ok ] && [ -z "$diff4" ] && case_line f340_a_server_restart_keeps_laststate PASS "$why" || case_line f340_a_server_restart_keeps_laststate FAIL "$why"

# ---- F-340 r3 code (audit2 on r2): [F340-R2-6] an OnFailure app (exits 0 on SIGTERM) whose sandbox goes stale while it
# runs: server unit stopped (KillMode=process), the rt process killed, the pod's sandbox directory unmounted + removed
# (the rt's pin check then reads it dead), server started: the kubelet stops the app and must REPLACE it (new container
# with a new start token beating, restartCount +1, pod still Running). Staging that does not hold -> INFO NOT_COVERED.
beat_tok() { printf '["sh", "-c", "t=$(cat /proc/sys/kernel/random/uuid); trap \\"exit 0\\" TERM; while true; do echo \\"$(date +%%s) $(cat /mark/boot) %s $t\\" >> /hb/beats; sleep 2 & wait $!; done"]' "$1"; }
log "[r26] OnFailure app under a sandbox made stale while it runs"
kc apply -f - >/dev/null 2>"$O/r26-apply.err" <<EOF || log "f340-o6 refused: $(tr '\n' ' ' <"$O/r26-apply.err")"
apiVersion: v1
kind: Pod
metadata: {name: f340-o6, namespace: default, labels: {f340x: r26}}
spec:
  restartPolicy: OnFailure
  terminationGracePeriodSeconds: 5
  containers: [{name: app, image: "$BUSY", command: $(beat_tok f340-o6), volumeMounts: [{name: hb, mountPath: /hb}, {name: mark, mountPath: /mark, readOnly: true}]}]
  volumes: [{name: hb, hostPath: {path: $HB/f340-o6, type: DirectoryOrCreate}}, {name: mark, hostPath: {path: /run/rkf340-mark, type: Directory}}]
EOF
tokc() { on "awk -v t='$1' '\$4==t' $HB/f340-o6/beats 2>/dev/null | wc -l" 2>/dev/null | tail -1; }
o6_started() { kc get pod f340-o6 -o 'jsonpath={.status.containerStatuses[0].state.running.startedAt}' 2>/dev/null | grep -q .; }
r26=""
if until_true 120 o6_started && sleep 6; then
  uid6=$(kc get pod f340-o6 -o 'jsonpath={.metadata.uid}'); cst f340-o6 >"$O/cst-o6-0.txt"
  tok0=$(on "tail -n 1 $HB/f340-o6/beats | awk '{print \$4}'" 2>/dev/null | tail -1)
  on "systemctl stop rkf340.service; sleep 1; p=\$(pidof rustkube-rt || true); echo \"rt pids: \${p:-none}\"; [ -n \"\$p\" ] && kill -9 \$p; sleep 1
    echo \"rt left: \$(pidof rustkube-rt || echo none)\"; d=$RUN/sandboxes/$uid6; echo \"== \$d\"; ls -la \"\$d\" 2>&1 | head -30
    for m in \$(findmnt -rn -o TARGET | grep \"^\$d\" | sort -r); do umount -l \"\$m\" && echo \"umounted \$m\"; done
    rm -rf \"\$d\"; [ -e \"\$d\" ] && echo 'removed=no' || echo 'removed=yes'" >"$O/r26-stage.txt" 2>&1 || true
  c1=$(tokc "$tok0"); sleep 8; c2=$(tokc "$tok0")
  stage_ok=no; grep -q '^removed=yes' "$O/r26-stage.txt" && [ "${c2:-0}" -gt "${c1:-0}" ] && [ -n "$tok0" ] && stage_ok=yes
  on "systemctl start rkf340.service" >>"$O/r26-stage.txt" 2>&1 || true
  until_true 300 srv_ready || r26="readyz not back after the stale-sandbox restart"
  IFS='|' read -r _ _ _ _ rc60 cid60 _ <<<"$(grep '^app|' "$O/cst-o6-0.txt")"
  newtok=0; for _ in $(seq 1 60); do
    newtok=$(on "awk -v t='$tok0' '\$4!=t' $HB/f340-o6/beats 2>/dev/null | wc -l" 2>/dev/null | tail -1)
    [ "${newtok:-0}" -ge 2 ] && cst f340-o6 | grep -q '^app|running|' && break; sleep 2; done
  sleep 4; cst f340-o6 >"$O/cst-o6-1.txt"; o1=$(tokc "$tok0"); sleep 6; o2=$(tokc "$tok0")
  IFS='|' read -r _ st61 _ _ rc61 cid61 _ lx61 lr61 _ <<<"$(grep '^app|' "$O/cst-o6-1.txt")"
  ph6=$(kc get pod f340-o6 -o 'jsonpath={.status.phase}' 2>/dev/null || true)
  why="staging: $(grep -E '^(rt pids|rt left|removed=|umounted)' "$O/r26-stage.txt" | tr '\n' ' ' | cut -c1-240); old app kept beating with the server+rt down: ${c1:-?} -> ${c2:-?} ($stage_ok); after: phase ${ph6:-?}, app ${st61:-?} restarts ${rc60:-?} -> ${rc61:-?}, containerID ${cid60: -12} -> ${cid61: -12}, lastState ${lx61:-none}/${lr61:-none}, new-token beats ${newtok:-0}, old token still beating: ${o1:-?} -> ${o2:-?}${r26:+; $r26}"
  if [ "$stage_ok" != yes ]; then case_line f340_r26_onfailure_stale_sandbox_replaced_info INFO "NOT_COVERED (staging did not hold): $why"
  elif [ -z "$r26" ] && [ "$st61" = running ] && [ "$rc61" = "$(( ${rc60:-0} + 1 ))" ] && [ "${newtok:-0}" -ge 2 ] && [ "$o1" = "$o2" ] && [ "$ph6" = Running ]; then
    case_line f340_r26_onfailure_stale_sandbox_replaced PASS "$why"
  else case_line f340_r26_onfailure_stale_sandbox_replaced FAIL "$why (want the stopped app replaced: new token beating, restartCount +1, old token silent, Running)"; fi
else case_line f340_r26_onfailure_stale_sandbox_replaced_info INFO "NOT_COVERED: f340-o6 never ran ($(cst f340-o6 | tr '\n' ' '))"; fi

# ---- [F340-R2-1] / [F340-R2-3] / [F340-R2-7]: a RUNTIME WIPE + kubelet restart (power cut, the persistent runtime run dir
# removed before the node starts: the next runtime knows nothing; the kubelet's durable history is kept). Completed work
# must never run again; each run appends one line to a hostPath file, counted before and after.
#   f340-nv  Never, one container, completed                     -> nv-runs stays 1, still Succeeded       [F340-R2-1]
#   f340-ni  Never, init completed, app image unpullable          -> ni-init-runs stays 1                   [F340-R2-1]
#   f340-oc  OnFailure, one container, completed                  -> oc-runs stays 1, still Succeeded       [F340-R2-3]
#   f340-o3  OnFailure, a failed once then completed (2nd attempt) + b beating -> o3-a-runs stays 2         [F340-R2-3]
#   f340-bd  Always beating + an ephemeral (debug) container that completed -> dbg-runs stays 1             [F340-R2-7]
#   guard: these count only when the kubelet is demonstrably running pods again (f340-bd beats on the new boot)
#   f340_w_onfailure_uncertain_availability_info (INFO): the running OnFailure containers (f340-o3 b, f340-of b) the wipe
#   made uncertain: what RustKube does (held until an operator acts, per the worker) vs the kind oracle
run_ok_after_fail() { printf '["sh", "-c", "n=$(cat /hb/%s 2>/dev/null | wc -l); echo \\"$(date +%%s) $(cat /mark/boot)\\" >> /hb/%s; [ \\"$n\\" -ge 1 ] && exit 0; exit 1"]' "$1" "$1"; }
VM='volumeMounts: [{name: hb, mountPath: /hb}, {name: mark, mountPath: /mark, readOnly: true}]'
vols() { echo "volumes: [{name: hb, hostPath: {path: $HB/$1, type: DirectoryOrCreate}}, {name: mark, hostPath: {path: /run/rkf340-mark, type: Directory}}]"; }
log "[w] runtime-wipe pods"
kc apply -f - >/dev/null 2>"$O/w-apply.err" <<EOF || log "w pods refused: $(tr '\n' ' ' <"$O/w-apply.err")"
apiVersion: v1
kind: Pod
metadata: {name: f340-nv, namespace: default, labels: {f340x: w}}
spec:
  restartPolicy: Never
  containers: [{name: c, image: "$BUSY", command: $(run_once nv-runs), $VM}]
  $(vols f340-nv)
---
apiVersion: v1
kind: Pod
metadata: {name: f340-ni, namespace: default, labels: {f340x: w}}
spec:
  restartPolicy: Never
  initContainers: [{name: i, image: "$BUSY", command: $(run_once ni-init-runs), $VM}]
  containers: [{name: c, image: "docker.io/library/busybox:f340-no-such-tag", command: ["sh", "-c", "sleep 3600"]}]
  $(vols f340-ni)
---
apiVersion: v1
kind: Pod
metadata: {name: f340-oc, namespace: default, labels: {f340x: w}}
spec:
  restartPolicy: OnFailure
  containers: [{name: c, image: "$BUSY", command: $(run_once oc-runs), $VM}]
  $(vols f340-oc)
---
apiVersion: v1
kind: Pod
metadata: {name: f340-o3, namespace: default, labels: {f340x: w}}
spec:
  restartPolicy: OnFailure
  terminationGracePeriodSeconds: 2
  containers:
  - {name: a, image: "$BUSY", command: $(run_ok_after_fail o3-a-runs), $VM}
  - {name: b, image: "$BUSY", command: $(beat f340-o3), $VM}
  $(vols f340-o3)
---
apiVersion: v1
kind: Pod
metadata: {name: f340-bd, namespace: default, labels: {f340x: w}}
spec:
  terminationGracePeriodSeconds: 2
  containers: [{name: c, image: "$BUSY", command: $(beat f340-bd), $VM}]
  $(vols f340-bd)
EOF
bd_started() { kc get pod f340-bd -o 'jsonpath={.status.containerStatuses[0].state.running.startedAt}' 2>/dev/null | grep -q .; }
until_true 90 bd_started || log "f340-bd not running"
kc patch pod f340-bd --subresource=ephemeralcontainers --type=strategic -p "{\"spec\":{\"ephemeralContainers\":[{\"name\":\"dbg\",\"image\":\"$BUSY\",\"command\":$(run_once dbg-runs),\"volumeMounts\":[{\"name\":\"hb\",\"mountPath\":\"/hb\"},{\"name\":\"mark\",\"mountPath\":\"/mark\",\"readOnly\":true}]}]}}" >"$O/w-debug.out" 2>&1 || log "debug container refused: $(tr '\n' ' ' <"$O/w-debug.out")"
wcount() { on "cat $HB/$1 2>/dev/null | wc -l" 2>/dev/null | tail -1; }
w_ready() { [ "$(kc get pod f340-nv -o 'jsonpath={.status.phase}')" = Succeeded ] && [ "$(kc get pod f340-oc -o 'jsonpath={.status.phase}')" = Succeeded ] \
  && cst f340-ni | grep -q '^init:i|terminated|0|' && cst f340-o3 | grep -q '^a|terminated|0|' && cst f340-o3 | grep -q '^b|running|' \
  && cst f340-bd | grep -q '^eph:dbg|terminated|0|'; }
until_true 150 w_ready || log "w pods not all in their completed states: $(for p in f340-nv f340-ni f340-oc f340-o3 f340-bd; do echo "${p}[$(cst "$p" | tr '\n' ' ')]"; done)"
sleep 4
WF="f340-nv/nv-runs f340-ni/ni-init-runs f340-oc/oc-runs f340-o3/o3-a-runs f340-bd/dbg-runs f340-init/init-runs f340-of/a-runs"
w0=""; for f in $WF; do w0+="${f#*/}=$(wcount "$f") "; done
for p in f340-nv f340-ni f340-oc f340-o3 f340-bd f340-of f340-init; do cst "$p" | sed "s/^/$p /"; done >"$O/cst-w-0.txt"; podview >"$O/podview-w0.txt"
# [k] r4 (coordinator ruling 2026-12-14): COUNTED keep-state reboot. F-340 is a host reboot: the runtime keeps its records
# (persistent run dir, like containerd's metadata on an upstream node), so completed init, completed ephemeral and completed
# Never app containers are not re-run; OnFailure pods behave as kind does after a node restart that keeps containerd state
# (kind-wipe.sh: docker kill + start of the kind node, SIG line). The wipe leg below (history lost) is [parity] INFO only.
cnt() { grep -o "$1=[0-9]*" <<<"$2" | cut -d= -f2; }
phase() { kc get pod "$1" -o 'jsonpath={.status.phase}' 2>/dev/null || true; }
k0=$w0; BK0=$(bootid); log "[k] keep-state reboot: power cut + start, runtime run dir kept (boot $BK0; counts $k0)"
machinectl terminate "$N" >/dev/null 2>&1 || true
wait_down "$N" || log "machine $N still not down after 240 s"
ksetup=""; [ -d "$NR$RUN" ] || ksetup="runtime run dir missing before the keep-state start"
start_m "$N" || ksetup+=" machinectl start (keep-state reboot)"
for _ in $(seq 1 90); do ssh -o BatchMode=yes -o ConnectTimeout=3 "$N" true 2>/dev/null && break; sleep 2; done
on 'grep -qw cpu /sys/fs/cgroup/cgroup.subtree_control || echo +cpu > /sys/fs/cgroup/cgroup.subtree_control; true' >/dev/null 2>&1 || true
BK=$(bootid); [ -n "$BK" ] && [ "$BK" != "$BK0" ] || ksetup+=" no new boot id ($BK0 -> ${BK:-none})"
until_true 300 srv_ready || ksetup+=" readyz not back after the keep-state reboot"
kguard=no; for _ in $(seq 1 75); do [ "$(nb_count f340-bd "$BK")" -ge 2 ] && { kguard=yes; break; }; sleep 2; done
sleep 45   # any wrong re-run (backoff included) has time to happen
k1=""; for f in $WF; do k1+="${f#*/}=$(wcount "$f") "; done
for p in f340-nv f340-ni f340-oc f340-o3 f340-bd f340-of f340-init; do cst "$p" | sed "s/^/$p /"; done >"$O/cst-k-1.txt"; podview >"$O/podview-k1.txt"; evidence k
gk="keep-state reboot ${ksetup:-ok}, boot $BK0 -> ${BK:-?}, kubelet running pods again (f340-bd beats on the new boot): $kguard; run counts before [$k0] after [$k1]"
kcase() { # id ok detail
  if [ -n "$ksetup" ] || [ "$kguard" != yes ]; then case_line "$1" FAIL "guard/setup not met: $gk; $3"
  elif [ "$2" = yes ]; then case_line "$1" PASS "$gk; $3"; else case_line "$1" FAIL "$gk; $3"; fi; }
ok=no; [ "$(cnt nv-runs "$k1")" = 1 ] && [ "$(cnt ni-init-runs "$k1")" = 1 ] && [ "$(phase f340-nv)" = Succeeded ] && ok=yes
kcase f340_k_never_work_not_rerun "$ok" "f340-nv phase $(phase f340-nv) [$(cst f340-nv | tr '\n' ' ')]; f340-ni phase $(phase f340-ni) [$(cst f340-ni | tr '\n' ' ')]"
ok=no; [ "$(cnt dbg-runs "$k1")" = 1 ] && ok=yes
kcase f340_k_debug_container_not_rerun "$ok" "f340-bd [$(cst f340-bd | tr '\n' ' ')]"
kup() { [ "$(nb_count "$1" "${BK:-x}")" -ge 2 ] && echo up || echo down; }
kdl() { local a b; a=$(cnt "$1" "$k1"); b=$(cnt "$1" "$k0"); echo $(( ${a:-0} - ${b:-0} )); }
ksig="oc:+$(kdl oc-runs):$(phase f340-oc) o3a:+$(kdl o3-a-runs):$(phase f340-o3):b-$(kup f340-o3) ofa:+$(kdl a-runs):$(phase f340-of):b-$(kup f340-of)"
kref=""; [ -n "$KSIG" ] && [ -s "$KSIG" ] && kref=$(sed -n 's/^SIG f340_k_onfailure //p' "$KSIG" | head -1)
kd="RustKube [$ksig] vs kind keep-state restart [${kref:-none}]; f340-o3 [$(cst f340-o3 | tr '\n' ' ')]; f340-of [$(cst f340-of | tr '\n' ' ')]"
if [ -z "$kref" ]; then case_line f340_k_onfailure_like_kind_info INFO "ORACLE MISSING (no kind keep-state signature): $gk; $kd"
else ok=no; [ "$ksig" = "$kref" ] && ok=yes; kcase f340_k_onfailure_like_kind "$ok" "$kd"; fi
w0=$k1; for p in f340-nv f340-ni f340-oc f340-o3 f340-bd f340-of f340-init; do cst "$p" | sed "s/^/$p /"; done >"$O/cst-w-0.txt"
BW0=$(bootid); log "[w] runtime-only loss (COUNTED control, kubelet history kept): power cut, rm -rf $RUN, start (boot $BW0; counts $w0)"
machinectl terminate "$N" >/dev/null 2>&1 || true
wait_down "$N" || log "machine $N still not down after 240 s"
wsetup=""; rm -rf "${NR:?}${RUN:?}" && [ ! -e "$NR$RUN" ] || wsetup="runtime run dir not removed"
start_m "$N" || wsetup="machinectl start after the wipe"
for _ in $(seq 1 90); do ssh -o BatchMode=yes -o ConnectTimeout=3 "$N" true 2>/dev/null && break; sleep 2; done
on 'grep -qw cpu /sys/fs/cgroup/cgroup.subtree_control || echo +cpu > /sys/fs/cgroup/cgroup.subtree_control; true' >/dev/null 2>&1 || true
BW=$(bootid); [ -n "$BW" ] && [ "$BW" != "$BW0" ] || wsetup+=" no new boot id ($BW0 -> ${BW:-none})"
until_true 300 srv_ready || wsetup+=" readyz not back after the wipe"
guard=no; for _ in $(seq 1 75); do [ "$(nb_count f340-bd "$BW")" -ge 2 ] && { guard=yes; break; }; sleep 2; done
sleep 45   # any wrong re-run (backoff included) has time to happen
w1=""; for f in $WF; do w1+="${f#*/}=$(wcount "$f") "; done
for p in f340-nv f340-ni f340-oc f340-o3 f340-bd f340-of f340-init; do cst "$p" | sed "s/^/$p /"; done >"$O/cst-w-1.txt"; podview >"$O/podview-w1.txt"; evidence w
cnt() { grep -o "$1=[0-9]*" <<<"$2" | cut -d= -f2; }
phase() { kc get pod "$1" -o 'jsonpath={.status.phase}' 2>/dev/null || true; }
gw="wipe ${wsetup:-ok}, boot $BW0 -> ${BW:-?}, kubelet running pods again (f340-bd beats on the new boot): $guard; run counts before [$w0] after [$w1]"
wcase() { # id ok detail  (r5, USER DECISION 2026-12-14: runtime-only loss keeps the kubelet's container_history_state,
  # so it is a retained-history case: no replay; COUNTED control for [F340-USER-WIPE])
  if [ -n "$wsetup" ] || [ "$guard" != yes ]; then case_line "$1" FAIL "guard/setup not met: runtime-only loss: $gw; $3"
  elif [ "$2" = yes ]; then case_line "$1" PASS "runtime-only loss (kubelet history kept): $gw; $3"; else case_line "$1" FAIL "runtime-only loss (kubelet history kept): $gw; $3"; fi; }
ok=no; [ "$(cnt nv-runs "$w1")" = 1 ] && [ "$(cnt ni-init-runs "$w1")" = 1 ] && [ "$(phase f340-nv)" = Succeeded ] && ok=yes
wcase f340_rw_never_work_not_rerun "$ok" "f340-nv phase $(phase f340-nv) [$(cst f340-nv | tr '\n' ' ')]; f340-ni phase $(phase f340-ni) [$(cst f340-ni | tr '\n' ' ')]"
ok=no; [ "$(cnt oc-runs "$w1")" = 1 ] && [ "$(cnt o3-a-runs "$w1")" = 2 ] && [ "$(phase f340-oc)" = Succeeded ] && cst f340-o3 | grep -q '^a|terminated|0|' && ok=yes
wcase f340_rw_onfailure_completed_not_rerun "$ok" "f340-oc phase $(phase f340-oc) [$(cst f340-oc | tr '\n' ' ')]; f340-o3 [$(cst f340-o3 | tr '\n' ' ')]"
ok=no; [ "$(cnt dbg-runs "$w1")" = 1 ] && ok=yes
wcase f340_rw_debug_container_not_rerun "$ok" "f340-bd [$(cst f340-bd | tr '\n' ' ')]"
case_line f340_rw_onfailure_availability_info INFO "$gw; f340-o3 phase $(phase f340-o3) [$(cst f340-o3 | tr '\n' ' ')] new-boot b beats $(nb_count f340-o3 "${BW:-x}"); f340-of phase $(phase f340-of) [$(cst f340-of | tr '\n' ' ')] new-boot b beats $(nb_count f340-of "${BW:-x}"); f340-init init-runs $(cnt init-runs "$w0") -> $(cnt init-runs "$w1"); f340-o3 events: $(kc get events --field-selector involvedObject.name=f340-o3 -o 'jsonpath={range .items[*]}{.reason}{" "}{end}' 2>/dev/null | tr ' ' '\n' | sort | uniq -c | tr '\n' ' ')"
# [tw] r5 (USER DECISION 2026-12-14 23:21Z, [F340-USER-WIPE]): a TOTAL loss = the runtime run dir AND the kubelet's own
# container history (container_history_state, found under the node's data dir) are gone. Never and ephemeral containers
# re-run as upstream; OnFailure restarts. Judged per workload against the kind total wipe (`SIG f340_tw` in sig.txt).
# r4 READY (coordinator 2026-12-15): OnFailure restarts WITH a Warning event (user decision) -> the PASS also needs a Warning
# event on an f340-o* pod that is new after the total wipe (name/reason/count not present before it)
owarn() { kc get events -A -o 'jsonpath={range .items[*]}{.involvedObject.name}{" "}{.type}{" "}{.reason}{" "}{.count}{"\n"}{end}' 2>/dev/null | awk '$1 ~ /^f340-o/ && $2 == "Warning" {print $1, $3, $4}' | sort -u; }
owarn >"$O/tw-warn-before.txt"
t0=$w1; BT0=$(bootid); log "[tw] total loss: power cut, rm -rf $RUN + every container_history_state, start (boot $BT0; counts $t0)"
machinectl terminate "$N" >/dev/null 2>&1 || true
wait_down "$N" || log "machine $N still not down after 240 s"
tsetup=""; rm -rf "${NR:?}${RUN:?}" && [ ! -e "$NR$RUN" ] || tsetup="runtime run dir not removed"
HIST=$(find "$NR/var/lib/rkf340" -name 'container_history_state*' 2>/dev/null | sed "s#^$NR##" | tr '\n' ' ')
[ -n "$HIST" ] || tsetup+=" no container_history_state under /var/lib/rkf340 (nothing kubelet-side to remove)"
find "$NR/var/lib/rkf340" -name 'container_history_state*' -exec rm -f {} + 2>/dev/null || true
left=$(find "$NR/var/lib/rkf340" -name 'container_history_state*' 2>/dev/null | wc -l)
[ "$left" = 0 ] || tsetup+=" $left history file(s) left"
start_m "$N" || tsetup+=" machinectl start after the total wipe"
for _ in $(seq 1 90); do ssh -o BatchMode=yes -o ConnectTimeout=3 "$N" true 2>/dev/null && break; sleep 2; done
on 'grep -qw cpu /sys/fs/cgroup/cgroup.subtree_control || echo +cpu > /sys/fs/cgroup/cgroup.subtree_control; true' >/dev/null 2>&1 || true
BT=$(bootid); [ -n "$BT" ] && [ "$BT" != "$BT0" ] || tsetup+=" no new boot id ($BT0 -> ${BT:-none})"
until_true 300 srv_ready || tsetup+=" readyz not back after the total wipe"
tguard=no; for _ in $(seq 1 75); do [ "$(nb_count f340-bd "$BT")" -ge 2 ] && { tguard=yes; break; }; sleep 2; done
sleep 45   # re-runs and OnFailure restarts (backoff included) have time to happen
t1=""; for f in $WF; do t1+="${f#*/}=$(wcount "$f") "; done
for p in f340-nv f340-ni f340-oc f340-o3 f340-bd f340-of f340-init; do cst "$p" | sed "s/^/$p /"; done >"$O/cst-tw-1.txt"; podview >"$O/podview-tw1.txt"; evidence tw
twd() { local a b; a=$(cnt "$1" "$t1"); b=$(cnt "$1" "$t0"); echo $(( ${a:-0} - ${b:-0} )); }
twup() { [ "$(nb_count "$1" "${BT:-x}")" -ge 2 ] && echo up || echo down; }
tsig="nv:+$(twd nv-runs):$(phase f340-nv) ni:+$(twd ni-init-runs) oc:+$(twd oc-runs):$(phase f340-oc) o3a:+$(twd o3-a-runs):$(phase f340-o3):b-$(twup f340-o3) ofa:+$(twd a-runs):$(phase f340-of):b-$(twup f340-of) dbg:+$(twd dbg-runs)"
tref=""; [ -n "$KSIG" ] && [ -s "$KSIG" ] && tref=$(sed -n 's/^SIG f340_tw //p' "$KSIG" | head -1)
twarn=$(kc get events -A -o 'jsonpath={range .items[*]}{.involvedObject.name}{" "}{.type}{" "}{.reason}{"\n"}{end}' 2>/dev/null | awk '$1 ~ /^f340-o/ && $2 == "Warning"' | sort | uniq -c | tr '\n' ';' | cut -c1-300)
owarn >"$O/tw-warn-after.txt"; twnew=$(comm -13 "$O/tw-warn-before.txt" "$O/tw-warn-after.txt" | tr '\n' ';' | cut -c1-200)
gt="total wipe ${tsetup:-ok} (removed: ${HIST:-none}), boot $BT0 -> ${BT:-?}, kubelet running pods again (f340-bd beats on the new boot): $tguard; run counts before [$t0] after [$t1]"
td="per workload RustKube [$tsig] vs kind total wipe [${tref:-none}]; OnFailure warnings: ${twarn:-none}; f340-nv [$(cst f340-nv | tr '\n' ' ')]; f340-bd [$(cst f340-bd | tr '\n' ' ')]; f340-o3 [$(cst f340-o3 | tr '\n' ' ')]"
if [ -n "$tsetup" ] || [ "$tguard" != yes ]; then case_line f340_tw_total_wipe_reruns_like_kind FAIL "guard/setup not met: $gt; $td"
elif [ -z "$tref" ]; then case_line f340_tw_total_wipe_reruns_like_kind_info INFO "ORACLE MISSING (no kind total-wipe signature): $gt; $td"
elif [ "$tsig" = "$tref" ] && [ -n "$twnew" ]; then case_line f340_tw_total_wipe_reruns_like_kind PASS "$gt; $td; new OnFailure Warning events: $twnew"
elif [ "$tsig" = "$tref" ]; then case_line f340_tw_total_wipe_reruns_like_kind FAIL "$gt; $td; re-runs match kind but NO new Warning event on an OnFailure pod (want a warning with the restart)"
else case_line f340_tw_total_wipe_reruns_like_kind FAIL "$gt; $td; new OnFailure Warning events: ${twnew:-none}"; fi
case_line f340_r211_cri_kubelet_history_info INFO "NOT_COVERED [F340-R2-11]: the CRI kubelet (--cri-endpoint) needs a containerd/CRI runtime staged in the nspawn node; this venue runs the rt kubelet only"
log "[4] reboot 2 (INFO): graceful machinectl poweroff + start"
T_CUT2_E=$(now); machinectl poweroff "$N" >/dev/null 2>&1 || true
start_samplers 2 "$B1"
wait_down "$N" || log "machine $N still not down after 240 s (graceful)"
if machinectl show "$N" >/dev/null 2>&1 || ! start_m "$N"; then
  case_line f340_b_graceful_info INFO "NOT_COVERED: poweroff/start failed"
else
  for _ in $(seq 1 90); do ssh -o BatchMode=yes -o ConnectTimeout=3 "$N" true 2>/dev/null && break; sleep 2; done
  T_SSH2=$(now)
  on 'grep -qw cpu /sys/fs/cgroup/cgroup.subtree_control || echo +cpu > /sys/fs/cgroup/cgroup.subtree_control; true' >/dev/null 2>&1 || true
  B2=$(bootid); until_true 300 srv_ready || true; T_RZ2_E=$(now)
  n2_ok=""; cd2=""; cd2s=""; for _ in $(seq 1 30); do
    ns=$(node_state || true); tns=$(now); [ -z "$n2_ok" ] && node_ok_state "$ns" && n2_ok=$tns
    if [ -z "$cd2" ]; then pv=$(podview 2>/dev/null) || pv=""; tpv=$(now); read -r cde cdn <<<"$(coredns_new "$pv" "$T_CUT2_E")"; [ -n "${cde:-}" ] && { cd2=$tpv; cd2s=$cde; }; fi
    sleep 2; done
  for _ in $(seq 1 30); do grep -q " ok .* boot=${B2:-x}\$" "$O/dns-samples-2.txt" 2>/dev/null && break; sleep 2; done
  podview >"$O/podview-2.txt"; evidence 2; stop_samplers 2
  case_line f340_b_timeline_info INFO "$(timeline 2 "${B2:-x}" "$T_CUT2_E" "$T_SSH2" "$n2_ok" "$cd2" "$cd2s" "$T_RZ2_E")"
  nbs=""; for p in f340-a f340-b f340-d; do nbs+="$p=$(nb_count "$p" "${B2:-x}") "; done
  case_line f340_b_graceful_info INFO "boot ${B2:-?}; 60 s after /readyz: $(cut -d'|' -f1,3,4,5,10 "$O/podview-2.txt" | tr '\n' ' '); new-boot beats: $nbs; launcher failures: $(grep -cE 'launcher setup failed|launch failed' "$O/evidence-2.txt" || true)"
fi
log "[5] reboot 3 (COUNTED): default /run layout (unit without --runtime-socket), ungraceful terminate + start"
d3=""
if ! sed -i "s# --runtime-socket $RUN/rt.sock##" "$NR/etc/systemd/system/rkf340.service" || grep -q -- '--runtime-socket' "$NR/etc/systemd/system/rkf340.service"; then d3="unit edit failed"; fi
on "systemctl daemon-reload" >/dev/null 2>&1 || d3="daemon-reload failed"
B2b=$(bootid)
if [ -z "$d3" ]; then
  machinectl terminate "$N" >/dev/null 2>&1 || true
  wait_down "$N" || log "machine $N still not down after 240 s"
  start_m "$N" || d3="machinectl start after terminate (reboot 3)"
fi
if [ -z "$d3" ]; then
  for _ in $(seq 1 90); do ssh -o BatchMode=yes -o ConnectTimeout=3 "$N" true 2>/dev/null && break; sleep 2; done
  on 'grep -qw cpu /sys/fs/cgroup/cgroup.subtree_control || echo +cpu > /sys/fs/cgroup/cgroup.subtree_control; true' >/dev/null 2>&1 || true
  B3=$(bootid); [ -n "$B3" ] && [ "$B3" != "$B2b" ] || d3="no new boot id after terminate (${B2b:-?} -> ${B3:-none})"
fi
if [ -z "$d3" ]; then
  if until_true 300 srv_ready; then
    T3=$(date +%s); all3=""
    while [ $(( $(date +%s) - T3 )) -le 150 ]; do
      ok=1; for p in f340-a f340-b f340-d; do [ "$(nb_count "$p" "$B3")" -ge 2 ] || ok=0; done
      [ $ok = 1 ] && allrun 2>/dev/null && { all3=$(( $(date +%s) - T3 )); break; }
      sleep 2; done
    podview >"$O/podview-3.txt"; evidence 3
    lf3=$(grep -cE 'launcher setup failed|launch failed' "$O/evidence-3.txt" || true)
    sock3=$(on "journalctl -u rkf340.service --no-pager -b 0 | grep -m1 -oE 'runtime[^ ]* (socket|endpoint)[^,]*' ; ls -d /run/*rust* /run/rk* 2>/dev/null | tr '\n' ' '" 2>/dev/null | tr '\n' ' ' | cut -c1-200)
    nbs3=""; for p in f340-a f340-b f340-d; do nbs3+="$p=$(nb_count "$p" "$B3") "; done
    why="boot $B2b -> $B3 with the default /run layout ($sock3); every f340 pod Running+ready with >= 2 new-boot beats at +${all3:-never} s after /readyz (limit 120 s); beats $nbs3; launcher failures $lf3"
    if [ -n "$all3" ] && [ "$all3" -le 120 ] && [ "$lf3" = 0 ]; then case_line f340_a_default_run_layout_starts PASS "$why"
    else case_line f340_a_default_run_layout_starts FAIL "$why"; fi
  else case_line f340_a_default_run_layout_starts FAIL "server readyz not back after reboot 3 (default /run layout)"; fi
else case_line f340_a_default_run_layout_starts FAIL "setup: $d3"; fi
log "done"
