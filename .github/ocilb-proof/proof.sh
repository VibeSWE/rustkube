#!/usr/bin/env bash
# ocilb-proof.sh <bin-dir> <out-dir> <oci-image-dir>: REHEARSAL-OCI-LOOPBACK on release bytes, two booted nspawn nodes (rkA server,
# rkB joined agent; tools/nightly-conformance/setup-nspawn.sh + tools/two-node-cluster), driven over ssh by the runner user.
# A plain-HTTP OCI registry (oci_registry.py, python3 http.server) runs on the AGENT node's loopback and serves a busybox
# copy (skopeo, on the runner) under rk/busybox. Cases (`CASE <id> PASS|FAIL <tag> <why>` in <out>/cases.txt):
#   ocilb_default_http_registry_fails       [REHEARSAL-OCI-LOOPBACK] control: agent without the flag; a pod using
#        localhost:5005/rk/busybox:v1 never runs (HTTPS default: the registry sees no successful plain-HTTP manifest GET)
#   ocilb_non_loopback_flag_refused         [REHEARSAL-OCI-LOOPBACK] control: agent with --insecure-registry 10.0.0.1:5005
#        does not start (unit not active) and its log names the flag
#   ocilb_loopback_http_pull_runs           [REHEARSAL-OCI-LOOPBACK] agent with --insecure-registry localhost:5005 (+ the
#        redirect registries below): a pod using localhost:5005/rk/busybox:v1 runs and logs its marker; the registry served
#        the manifest + blobs over HTTP
#   ocilb_redirect_listed_plain_hop_runs    [REHEARSAL-OCI-LOOPBACK] localhost:5008 redirects every blob to 127.0.0.1:5006
#        (listed): the pod (tag vr, a fresh config blob) runs and 5006 served the blob
#   ocilb_redirect_unlisted_plain_hop_refused [REHEARSAL-OCI-LOOPBACK] localhost:5009 redirects every blob to 127.0.0.1:5007
#        (NOT listed): the pod (tag vu) never runs and 5007 serves nothing
#   ocilb_r1_01_https_downgrade_info        INFO NOT_COVERED [REHEARSAL-OCI-LOOPBACK-R1-01]: the agent trusts only the
#        webpki roots (no option for a local CA), so an HTTPS registry redirecting to HTTP cannot be staged on release
#        bytes; unit-level evidence only
set -euo pipefail
B=$1; O=$2; IMG=$3
mkdir -p "$O"; : >"$O/cases.txt"
HERE=$(cd "$(dirname "$0")" && pwd); REPO=$(cd "$HERE/../.." && pwd); H=$REPO/tools/two-node-cluster
log() { echo "$(date -u +%FT%TZ) $*" | tee -a "$O/proof.log"; }
TAGC="[REHEARSAL-OCI-LOOPBACK]"
case_line() { local t="$TAGC"; [ "$2" = INFO ] && t=""; echo "CASE $1 $2 ${t:+$t }${*:3}" | tee -a "$O/cases.txt"; }
die() { log "SETUP FAILED: $*"; exit 4; }
SSHO=(-o BatchMode=yes -o ConnectTimeout=10 -o ServerAliveInterval=15)
on() { local n=$1; shift; ssh "${SSHO[@]}" "$n" "$@"; }
P=/opt/rk-ol/bin; C=/opt/rk-ol/cni; K=/opt/rk-ol/kubectl; T=/var/tmp/rkol; R=/var/tmp/rkol/reg

log "[0] stage $(sha256sum "$B/rustkube" | cut -c1-16) on rkA, rkB; image $(cat "$IMG/index.json" | head -c 200)"
tar -C "$B" -czf "$O/.b1.tgz" .; tar -C "$IMG" -czf "$O/.img.tgz" .
for n in rkA rkB; do
  scp -q "${SSHO[@]}" "$O/.b1.tgz" "$O/.img.tgz" "$H/two_node_cluster.py" "$HERE/node_helper.py" "$HERE/oci_registry.py" "$n:/var/tmp/" || die "scp $n"
  on "$n" "set -e; sudo -n rm -rf /opt/rk-ol $T; sudo -n mkdir -p $P $C $T/img
    sudo -n tar -xzf /var/tmp/.b1.tgz -C $P; sudo -n chown -R root:root /opt/rk-ol; (cd $P && sha256sum -c --quiet SHA256SUMS)
    sudo -n tar -xzf /var/tmp/.img.tgz -C $T/img
    sudo -n cp /var/tmp/two_node_cluster.py /var/tmp/node_helper.py /var/tmp/oci_registry.py $T/
    f() { curl -fsSL --retry 3 -o \"\$3\" \"\$1\" && echo \"\$2  \$3\" | sha256sum -c --quiet -; }
    f https://dl.k8s.io/release/v1.37.3/bin/linux/amd64/kubectl 9a1b55af2795b25dd288dbef62387db9b5530087ab918d28c6ad067f2e3cb07c /var/tmp/kubectl
    f https://github.com/containernetworking/plugins/releases/download/v1.9.0/cni-plugins-linux-amd64-v1.9.0.tgz 58c03705426e929658f45a851df15a86d06ef680cacbf3f2dc127731ca265c28 /var/tmp/cni.tgz
    sudo -n install -m 0755 /var/tmp/kubectl $K; sudo -n tar -xzf /var/tmp/cni.tgz -C $C
    command -v nft >/dev/null || { sudo -n apt-get install -y -q nftables >/dev/null; }
    echo STAGED" | grep -q STAGED || die "stage $n"
done
RID=$(python3 -I -c 'import secrets, string; a = string.ascii_lowercase + string.digits; print("".join(secrets.choice(a) for _ in range(8)))')
log "[1] cluster up run $RID"
"$H/run.sh" up --server-host rkA --agent-host rkB --server-bin-dir $P --agent-bin-dir $P --server-cni-bin-dir $C \
  --agent-cni-bin-dir $C --kubectl $K --run-id "$RID" --cni-profile conformance --iface host0 --report "$O/cluster-up.json" \
  >"$O/cluster-up.log" 2>&1 || { tail -30 "$O/cluster-up.log"; die "cluster up"; }
KC=/var/lib/rk-two-node/rk2n-$RID-server/server-data/admin.kubeconfig
on rkA "printf '#!/bin/sh\nexec $K --kubeconfig $KC --request-timeout=15s \"\$@\"\n' | sudo -n tee $T/k >/dev/null; sudo -n chmod 0755 $T/k"
k() { on rkA "sudo -n $T/k $(printf '%q ' "$@")"; }
ka() { on rkA "sudo -n $T/k apply -f -" >/dev/null; }
helper() { local n=rkA x=""; [ "$2" = agent ] && n=rkB; [ $# -gt 2 ] && x=$(printf '%q ' "${@:3}")
  on "$n" "sudo -n python3 $T/node_helper.py $T $RID $2 $1 $x"; }
CP=rk2n-$RID-cp; WK=rk2n-$RID-wk; ALOG=/var/lib/rk-two-node/rk2n-$RID-agent/agent.log
node_ready() { [ "$(k get node "$1" -o 'jsonpath={.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null)" = True ]; }
agent_ready() { for _ in $(seq 1 120); do node_ready "$WK" && return 0; sleep 1; done; return 1; }
agent_active() { on rkB "systemctl is-active \$(sudo -n python3 $T/node_helper.py $T $RID agent unit)" 2>/dev/null || true; }
agent_ready || die "agent node $WK not Ready"
k create namespace rkol >/dev/null

log "[2] registries on the agent loopback: 5005 plain, 5006 / 5007 blob targets, 5008 -> 5006, 5009 -> 5007"
on rkB "sudo -n python3 -I $T/oci_registry.py make $T/img $R v1= vr=r vu=u" | tee -a "$O/proof.log"
for spec in "5005 -" "5006 -" "5007 -" "5008 http://127.0.0.1:5006" "5009 http://127.0.0.1:5007"; do set -- $spec
  # r1b: the redirect and the pid file are opened by the root shell that starts the registry ($T is root-owned; run
  # 49445307630 died on "reg-5005.out: Permission denied" because the ssh user's shell opened them)
  on rkB "sudo -n sh -c 'setsid python3 -I $T/oci_registry.py $1 $R $T/reg-$1.log $([ "$2" = - ] || echo "$2") >$T/reg-$1.out 2>&1 </dev/null & echo \$! >>$T/reg.pids'"; done
sleep 2
on rkB "sudo -n tail -n 3 $T/reg-*.out" >>"$O/proof.log" 2>&1 || true
sleep 2
for p in 5005 5006 5007 5008 5009; do ok=no; for _ in 1 2 3 4 5; do on rkB "curl -sS -A rk-harness-probe -o /dev/null -w '%{http_code}' http://127.0.0.1:$p/v2/" 2>/dev/null | grep -q 200 && { ok=yes; break; }; sleep 1; done
  [ "$ok" = yes ] || die "registry $p not serving: $(on rkB "sudo -n cat $T/reg-$p.out" 2>&1 | tail -n 3 | tr '\n' ' ')"; done
# r1c: the readiness probes are HEAD requests with their own User-Agent, and every counted case reads only the lines its
# registries logged after its own mark, without the probe's lines (run 49453375319: the preflight manifest GET was counted)
for p in 5005 5008; do on rkB "curl -fsS -I -A rk-harness-probe -o /dev/null -w '%{http_code}' http://127.0.0.1:$p/v2/rk/busybox/manifests/v1" | grep -q 200 || die "registry $p not serving the manifest"; done
reglog() { on rkB "cat $T/reg-$1.log 2>/dev/null" || true; }
declare -A REGOFF=()
regmark() { local p; for p in "$@"; do REGOFF[$p]=$(on rkB "wc -l <$T/reg-$p.log 2>/dev/null" 2>/dev/null | tr -dc 0-9); REGOFF[$p]=${REGOFF[$p]:-0}; done; }
reglog_new() { on rkB "tail -n +$((${REGOFF[$1]:-0} + 1)) $T/reg-$1.log 2>/dev/null" 2>/dev/null | grep -v 'ua=rk-harness-probe' || true; }
served() { reglog_new "$1" | grep -c "\"$2 /v2/rk/busybox/$3" | tr -d ' ' || true; }   # port method kind -> request count since the mark
pod() { # name image: a pod pinned to the agent node, imagePullPolicy Always
  ka <<EOF
apiVersion: v1
kind: Pod
metadata: {name: $1, namespace: rkol}
spec:
  nodeName: $WK
  restartPolicy: Never
  containers: [{name: c, image: "$2", imagePullPolicy: Always, command: ["sh", "-c", "echo RKOCI-OK-$1; sleep 3600"]}]
EOF
}
phase() { k get pod "$1" -n rkol -o 'jsonpath={.status.phase}/{.status.containerStatuses[0].state.waiting.reason}' 2>/dev/null || true; }
runs() { # name secs -> 0 when Running and its marker is logged
  for _ in $(seq 1 "$2"); do [ "$(phase "$1")" = Running/ ] && k logs -n rkol "$1" 2>/dev/null | grep -q "RKOCI-OK-$1" && return 0; sleep 1; done; return 1; }
podwhy() { k get events -n rkol --field-selector "involvedObject.name=$1" -o 'jsonpath={range .items[*]}{.reason}: {.message} | {end}' 2>/dev/null | cut -c1-400 || true; }

log "[3] control: no flag (HTTPS default)"
regmark 5005; pod p-default localhost:5005/rk/busybox:v1
ok=no; runs p-default 60 || ok=yes; m=$(served 5005 GET manifests)
why="agent without --insecure-registry: pod p-default (localhost:5005/rk/busybox:v1) after 60 s: $(phase p-default); plain-HTTP manifest GETs served by 5005: $m; registry lines since the mark: $(reglog_new 5005 | tail -n 2 | tr '\n' ' ' | cut -c1-200); events: $(podwhy p-default)"
if [ "$ok" = yes ] && [ "${m:-0}" -eq 0 ]; then case_line ocilb_default_http_registry_fails PASS "$why"; else case_line ocilb_default_http_registry_fails FAIL "$why (want no pull over plain HTTP)"; fi
k delete pod -n rkol p-default --grace-period=0 --force >/dev/null 2>&1 || true
gone=no; for _ in $(seq 1 60); do k get pod -n rkol p-default >/dev/null 2>&1 || { gone=yes; break; }; sleep 1; done
log "p-default deleted before the agent restart: $gone"

log "[4] control: non-loopback --insecure-registry refused at startup"
off=$(on rkB "sudo -n stat -c %s $ALOG" 2>/dev/null || echo 0)
helper stop agent >>"$O/proof.log"; helper start agent "--add=--insecure-registry 10.0.0.1:5005" >>"$O/proof.log" 2>&1 || true
sleep 15; st=$(agent_active); msg=$(on rkB "sudo -n tail -c +$((off + 1)) $ALOG | grep -i 'insecure-registry' | tail -n 2" 2>/dev/null | tr '\n' ' ' | cut -c1-300 || true)
why="agent restarted with --insecure-registry 10.0.0.1:5005 (p-default gone before the restart: $gone): unit after 15 s '$st'; log: ${msg:-none}"
if [ "$st" != active ] && [ "$st" != activating ] && [ -n "$msg" ]; then case_line ocilb_non_loopback_flag_refused PASS "$why"
else case_line ocilb_non_loopback_flag_refused FAIL "$why (want refused at startup with a hint naming the flag)"; fi

log "[5] agent with the loopback flags"
FLAGS="--insecure-registry localhost:5005 --insecure-registry 127.0.0.1:5006 --insecure-registry localhost:5008 --insecure-registry localhost:5009"
off=$(on rkB "sudo -n stat -c %s $ALOG" 2>/dev/null || echo 0)
helper stop agent >>"$O/proof.log"; helper start agent "--add=$FLAGS" >>"$O/proof.log" 2>&1 || true
up=no; agent_ready && [ "$(agent_active)" = active ] && up=yes
startmsg=$(on rkB "sudo -n tail -c +$((off + 1)) $ALOG | grep -iE 'insecure-registry|error' | tail -n 2" 2>/dev/null | tr '\n' ' ' | cut -c1-300 || true)
if [ "$up" != yes ]; then
  for c in ocilb_loopback_http_pull_runs ocilb_redirect_listed_plain_hop_runs ocilb_redirect_unlisted_plain_hop_refused; do
    case_line "$c" FAIL "agent with $FLAGS did not come up (unit '$(agent_active)'; log: ${startmsg:-none})"; done
else
  regmark 5005; pod p-loop localhost:5005/rk/busybox:v1
  ok=no; runs p-loop 120 && ok=yes; mg=$(served 5005 GET manifests); bg=$(served 5005 GET blobs)
  why="agent with $FLAGS: pod p-loop (localhost:5005/rk/busybox:v1): $(phase p-loop), marker logged: $ok; served by 5005 over HTTP: manifest GETs $mg, blob GETs $bg; events: $(podwhy p-loop)"
  if [ "$ok" = yes ] && [ "${mg:-0}" -ge 1 ]; then case_line ocilb_loopback_http_pull_runs PASS "$why"; else case_line ocilb_loopback_http_pull_runs FAIL "$why"; fi
  regmark 5008 5006; pod p-redir localhost:5008/rk/busybox:vr
  ok=no; runs p-redir 120 && ok=yes; r307=$(reglog_new 5008 | grep -c '/blobs/.* 307' | tr -d ' ' || true); t200=$(reglog_new 5006 | grep -c '/blobs/.* 200' | tr -d ' ' || true)
  why="localhost:5008 redirects blobs to listed 127.0.0.1:5006: pod p-redir (tag vr, new config blob): $(phase p-redir), marker: $ok; 5008 blob 307s $r307, 5006 blob 200s $t200; events: $(podwhy p-redir)"
  if [ "$ok" = yes ] && [ "${t200:-0}" -ge 1 ]; then case_line ocilb_redirect_listed_plain_hop_runs PASS "$why"; else case_line ocilb_redirect_listed_plain_hop_runs FAIL "$why"; fi
  regmark 5009 5007; pod p-unl localhost:5009/rk/busybox:vu
  ok=no; runs p-unl 60 || ok=yes; u307=$(reglog_new 5009 | grep -c '/blobs/.* 307' | tr -d ' ' || true); u7=$(reglog_new 5007 | grep -c '/blobs/' | tr -d ' ' || true)
  why="localhost:5009 redirects blobs to UNLISTED 127.0.0.1:5007: pod p-unl (tag vu) after 60 s: $(phase p-unl); 5009 blob 307s $u307, requests at 5007: $u7; events: $(podwhy p-unl)"
  if [ "$ok" = yes ] && [ "${u307:-0}" -ge 1 ] && [ "${u7:-0}" -eq 0 ]; then case_line ocilb_redirect_unlisted_plain_hop_refused PASS "$why"
  elif [ "${u307:-0}" -eq 0 ]; then case_line ocilb_redirect_unlisted_plain_hop_refused FAIL "harness: no redirected blob request reached 5009 ($why)"
  else case_line ocilb_redirect_unlisted_plain_hop_refused FAIL "$why (want no request to the unlisted hop, pod never running)"; fi
fi
case_line ocilb_r1_01_https_downgrade_info INFO "NOT_COVERED [REHEARSAL-OCI-LOOPBACK-R1-01]: the agent trusts only the webpki roots (no local CA option), so an HTTPS registry redirecting to a listed HTTP loopback cannot be staged on release bytes; unit-level evidence only"
for p in 5005 5006 5007 5008 5009; do reglog $p >"$O/registry-$p.log"; done
on rkB "sudo -n tail -c 200000 $ALOG" >"$O/agent.log" 2>&1 || true
k get pods,events -n rkol -o wide >"$O/objects.txt" 2>&1 || true
on rkB "sudo -n kill \$(cat $T/reg.pids) 2>/dev/null; true"
log "cases: $(grep -c ' PASS ' "$O/cases.txt" || true) PASS, $(grep -c ' FAIL ' "$O/cases.txt" || true) FAIL"
