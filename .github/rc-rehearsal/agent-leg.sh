#!/usr/bin/env bash
# agent-leg.sh <bin-dir> <out-dir>: F-322 agent leg of the rollback rehearsal (information only while FIX_PROOF=1).
# Two booted nspawn nodes (rkA server, rkB worker; tools/nightly-conformance/setup-nspawn.sh + tools/two-node-cluster).
# The harness's transient worker is replaced by the systemd units an operator gets from `rustkube install-service
# --agent`, with every `rustkube agent` flag in RUSTKUBE_AGENT_ARGS of /etc/rustkube/rustkube.env: a CUSTOM --data-dir
# ($AGENT_DATA) and a CUSTOM --cni-bin-dir ($AGENT_CNI_BIN, plugins nowhere on the default search path). hostPort pods run
# on the worker, then `rustkube uninstall --keep-data -o json` runs ON THE WORKER.
#
# Real path (a binary whose `install-service --help` lists --token-file): `install-service --agent --server --ca-cert
# --token-file --node-name --data-dir $AGENT_DATA --no-start`, no drop-ins, the other flags in /etc/rustkube/agent/agent.env.
# Otherwise (rc16-era binaries) the F-323 workaround below.
# F-323 workaround (until the install-service --agent fix head exists): the shipped agent unit's ExecStart passes
# `--join/--token-file`, which `rustkube agent` cannot parse, so a drop-in replaces ONLY ExecStart with
# `rustkube agent $RUSTKUBE_AGENT_ARGS`. The shipped rt unit hard-codes /var/lib/rustkube-agent for --log-root and
# --volume-root, so a second drop-in points those at the custom data dir (stated in cases.txt; see NOTE lines).
# A path with a space cannot go through RUSTKUBE_AGENT_ARGS: systemd splits an unquoted $VAR on ExecStart= at
# whitespace without honouring quotes (and uninstall's parser splits the same way), so the space case stays on the
# server leg (config.yaml) and AGENT_CNI_BIN must not contain one.
#
# Cases (CASE lines in cases.txt):
#   agent_cni_del         uninstall's cni-del steps: done >= the attachments journaled under <custom data>/cni, failed 0
#   agent_uninstall_ok    uninstall rc 0 and ok=true; both agent units inactive afterwards
#   agent_no_veths        no pod veth (ptp host side) left on the worker
#   agent_no_leases       no host-local lease left in the worker network's dataDir
#   agent_no_hostport     no CNI-DN-* / CNI-HP-* rule left on the worker
#   agent_data_kept       the custom data dir still holds its kubeconfig + journals dir, and a 2nd uninstall (rc 0, ok)
#                         leaves it byte-identical
# Exit 0 after the cases are written, 4 on a setup failure.
set -euo pipefail
B=$1; O=$2
mkdir -p "$O"; : >"$O/cases.txt"
HERE=$(cd "$(dirname "$0")" && pwd); REPO=$(cd "$HERE/../.." && pwd); TN=$REPO/tools/two-node-cluster
log() { echo "$(date -u +%FT%TZ) $*" | tee -a "$O/agent-leg.log"; }
case_line() { echo "CASE $1 $2 ${*:3}" | tee -a "$O/cases.txt"; }
die() { log "SETUP FAILED: $*"; exit 4; }
SSHO=(-o BatchMode=yes -o ConnectTimeout=10 -o ServerAliveInterval=15)
on() { local n=$1; shift; ssh "${SSHO[@]}" "$n" "$@"; }
P=/opt/rk-al/bin; C=/opt/rk-al/cni; K=/opt/rk-al/kubectl
AGENT_DATA=${REH_AGENT_DATA:-/srv/rk-agent-custom}; AGENT_CNI_BIN=${REH_AGENT_CNI_BIN:-/opt/rk-agent-cni/bin}
case "$AGENT_DATA$AGENT_CNI_BIN" in *[[:space:]]*) die "agent paths must not contain whitespace (systemd \$VAR split)";; esac
BUSY="docker.io/library/busybox:1.37.0@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec"
KCL=$O/.admin.kubeconfig
cleanup() { rc=$?
  kc get nodes,pods -A -o wide >"$O/objects.txt" 2>&1 || true
  kc get events -A --sort-by=.lastTimestamp >"$O/events.txt" 2>&1 || true
  on rkB "sudo -n journalctl -u rustkube-agent.service -u rustkube-agent-rt.service --no-pager | tail -c 400000" >"$O/agent-units.log" 2>&1 || true
  on rkB "sudo -n systemctl cat rustkube-agent.service rustkube-agent-rt.service" >"$O/agent-units.txt" 2>&1 || true
  [ -n "${RID:-}" ] && on rkA "sudo -n tail -c 300000 /var/lib/rk-two-node/rk2n-$RID-server/server.log" >"$O/server.log" 2>&1 || true
  rm -f "$KCL"; exit $rc; }
trap cleanup EXIT
kc() { kubectl --kubeconfig "$KCL" --request-timeout=20s "$@"; }
until_true() { local n=$1; shift; for _ in $(seq 1 "$n"); do "$@" >/dev/null 2>&1 && return 0; sleep 1; done; return 1; }

log "[0] stage $(sha256sum "$B/rustkube" | cut -c1-16) on rkA, rkB; worker CNI plugins ONLY in $AGENT_CNI_BIN"
KV=v1.37.3; curl -fsSLo /usr/local/bin/kubectl "https://dl.k8s.io/release/$KV/bin/linux/amd64/kubectl" 2>/dev/null \
  || sudo curl -fsSLo /usr/local/bin/kubectl "https://dl.k8s.io/release/$KV/bin/linux/amd64/kubectl"
echo "$(curl -fsSL "https://dl.k8s.io/release/$KV/bin/linux/amd64/kubectl.sha256")  /usr/local/bin/kubectl" | sha256sum -c --quiet - || die "kubectl sha"
sudo chmod 0755 /usr/local/bin/kubectl
tar -C "$B" -czf "$O/.b1.tgz" .
for n in rkA rkB; do
  scp -q "${SSHO[@]}" "$O/.b1.tgz" "$n:/var/tmp/" || die "scp $n"
  cdir=$C; [ "$n" = rkB ] && cdir=$AGENT_CNI_BIN
  on "$n" "set -e; sudo -n rm -rf /opt/rk-al; sudo -n mkdir -p $P $cdir
    sudo -n tar -xzf /var/tmp/.b1.tgz -C $P; sudo -n chown -R root:root /opt/rk-al; (cd $P && sha256sum -c --quiet SHA256SUMS)
    f() { curl -fsSL --retry 3 -o \"\$3\" \"\$1\" && echo \"\$2  \$3\" | sha256sum -c --quiet -; }
    f https://dl.k8s.io/release/v1.37.3/bin/linux/amd64/kubectl 9a1b55af2795b25dd288dbef62387db9b5530087ab918d28c6ad067f2e3cb07c /var/tmp/kubectl
    f https://github.com/containernetworking/plugins/releases/download/v1.9.0/cni-plugins-linux-amd64-v1.9.0.tgz 58c03705426e929658f45a851df15a86d06ef680cacbf3f2dc127731ca265c28 /var/tmp/cni.tgz
    sudo -n install -m 0755 /var/tmp/kubectl $K; sudo -n tar -xzf /var/tmp/cni.tgz -C $cdir
    command -v nft >/dev/null || { sudo -n apt-get install -y -q nftables >/dev/null; }
    command -v iptables-save >/dev/null || { sudo -n apt-get install -y -q iptables >/dev/null; }
    echo STAGED" | grep -q STAGED || die "stage $n"
done
# the worker's plugins must be found ONLY through the configured dir (rc16 bytes searched the defaults)
on rkB "for d in /opt/cni/bin /usr/lib/cni /usr/libexec/cni; do [ -e \$d/ptp ] && echo \$d; done; true" >"$O/default-cni-dirs.txt"
[ -s "$O/default-cni-dirs.txt" ] && die "ptp present on a default CNI dir of rkB: $(tr '\n' ' ' <"$O/default-cni-dirs.txt")"
RID=$(python3 -I -c 'import secrets, string; a = string.ascii_lowercase + string.digits; print("".join(secrets.choice(a) for _ in range(8)))')
log "[1] cluster up run $RID"
"$TN/run.sh" up --server-host rkA --agent-host rkB --server-bin-dir $P --agent-bin-dir $P --server-cni-bin-dir $C \
  --agent-cni-bin-dir "$AGENT_CNI_BIN" --kubectl $K --run-id "$RID" --cni-profile conformance --iface host0 \
  --report "$O/cluster-up.json" >"$O/cluster-up.log" 2>&1 || { tail -30 "$O/cluster-up.log"; die "cluster up"; }
on rkA "sudo -n cat /var/lib/rk-two-node/rk2n-$RID-server/server-data/admin.kubeconfig" >"$KCL" || die "admin kubeconfig"
chmod 0600 "$KCL"
until_true 60 kc get --raw=/readyz || die "API not reachable from the runner"
WK=rk2n-$RID-wk; WD=/var/lib/rk-two-node/rk2n-$RID-agent; NET=rk2n-$RID
kc get node "$WK" >/dev/null || die "no agent node $WK"

log "[2] replace the harness's transient worker with the install-service units (custom --data-dir $AGENT_DATA)"
# no pod of the harness worker may outlive it: its attachments would sit in a data dir nothing configures
kc get pods -A --field-selector "spec.nodeName=$WK" -o jsonpath='{range .items[*]}{.metadata.namespace}/{.metadata.name}{"\n"}{end}' \
  | while IFS=/ read -r ns name; do [ -n "$name" ] && kc delete pod -n "$ns" "$name" --wait=true --timeout=90s >/dev/null || true; done
AGPID=$(on rkB "systemctl show -p MainPID --value rk2n-$RID-agent-agent.service") || die "agent pid"
on rkB "sudo -n cat /proc/$AGPID/cmdline" | tr '\0' '\n' >"$O/harness-agent-argv.txt" || die "agent argv"
on rkB "sudo -n systemctl stop rk2n-$RID-agent-agent.service rk2n-$RID-agent-rt.service" || die "stop harness worker"
ENVLINE=$(python3 -I - "$O/harness-agent-argv.txt" "$AGENT_DATA" "$AGENT_CNI_BIN" <<'PY'
import sys
argv = [a for a in open(sys.argv[1]).read().split("\n") if a]
data, cni = sys.argv[2], sys.argv[3]
assert argv[1] == "agent", argv[:2]
repl = {"--data-dir": data, "--cni-bin-dir": cni, "--runtime-socket": "/run/rustkube/rt.sock",
        "--cgroup-parent": "/sys/fs/cgroup/rustkube",
        "--bootstrap-kubeconfig": "/etc/rustkube/bootstrap.kubeconfig", "--client-ca-file": "/etc/rustkube/ca.crt"}
out, i, seen = [], 2, set()
while i < len(argv):
    f = argv[i]
    if f in repl:
        out += [f, repl[f]]; seen.add(f); i += 2
    else:
        out.append(f); i += 1
assert seen == set(repl), sorted(set(repl) - seen)
assert all(not any(c.isspace() for c in w) for w in out), out
print("RUSTKUBE_AGENT_ARGS=\"" + " ".join(out) + "\"")
PY
) || die "agent args"
echo "$ENVLINE" >"$O/rustkube.env"
BK=$(grep -n '^--bootstrap-kubeconfig$' "$O/harness-agent-argv.txt" | cut -d: -f1); BK=$(sed -n "$((BK + 1))p" "$O/harness-agent-argv.txt")
CA=$(grep -n '^--client-ca-file$' "$O/harness-agent-argv.txt" | cut -d: -f1); CA=$(sed -n "$((CA + 1))p" "$O/harness-agent-argv.txt")
# The real install path (F-323/F-324 r2+, a binary whose `install-service --agent` takes --token-file): units written by
# install-service --agent --server/--ca-cert/--token-file/--node-name/--data-dir, no drop-ins; the remaining agent flags
# (node ip, kubelet port, pod CIDR, CNI dirs, proxy, DNS) in the agent's own env file /etc/rustkube/agent/agent.env.
REAL=0; on rkB "sudo -n $P/rustkube install-service --help 2>&1 | grep -q -- --token-file" && REAL=1
if [ "$REAL" = 1 ]; then
  ENV2=$(python3 -I - "$O/rustkube.env" <<'PY2'
import shlex, sys
line = open(sys.argv[1]).read().strip()
args = shlex.split(line.split("=", 1)[1])
drop = {"--bootstrap-kubeconfig", "--client-ca-file", "--data-dir", "--runtime-socket", "--cgroup-parent", "--node-name"}
out, i = [], 0
while i < len(args):
    if args[i] in drop:
        i += 2
    else:
        out.append(args[i]); i += 1
print('RUSTKUBE_AGENT_ARGS="' + " ".join(out) + '"')
PY2
) || die "agent env (real path)"
  echo "$ENV2" >"$O/agent.env"
  scp -q "${SSHO[@]}" "$O/agent.env" rkB:/var/tmp/agent.env || die "scp agent env"
  on rkB "set -e; sudo -n install -m 0755 $P/rustkube /usr/local/bin/rustkube
    for a in rustkube-server-single rustkube-anchor rustkube-rt rustkube-launch; do sudo -n ln -sfn rustkube /usr/local/bin/\$a; done
    t=\$(sudo -n grep -oE '[a-z0-9]{6}\.[a-z0-9]{16}' $BK | head -n 1 || true)
    if [ -z \"\$t\" ]; then tf=\$(sudo -n awk '/tokenFile:/ {print \$2}' $BK | head -n 1); t=\$(sudo -n cat \"\$tf\"); fi
    printf '%s\n' \"\$t\" | sudo -n install -m 0600 /dev/stdin /root/rk-join-token
    srv=\$(sudo -n grep -oE 'server: *https://[^ ]+' $BK | head -n 1 | sed 's/server: *//')
    sudo -n install -m 0644 $CA /root/rk-cluster-ca.crt
    # the node identity moves with the data dir (F-326 shake-out, agent leg only): a copy of the harness worker's data
    sudo -n rm -rf $AGENT_DATA; sudo -n mkdir -p \$(dirname $AGENT_DATA); sudo -n cp -a $WD/agent-data $AGENT_DATA; sudo -n rm -rf $AGENT_DATA/cni
    sudo -n /usr/local/bin/rustkube install-service --agent --server \"\$srv\" --ca-cert /root/rk-cluster-ca.crt --token-file /root/rk-join-token --node-name $WK --data-dir $AGENT_DATA --no-start
    sudo -n install -d -m 0755 /etc/rustkube/agent; sudo -n install -m 0600 /var/tmp/agent.env /etc/rustkube/agent/agent.env
    sudo -n systemctl daemon-reload; sudo -n systemctl start rustkube-agent-rt.service rustkube-agent.service; echo UNITS_UP" >"$O/install-agent-real.log" 2>&1
  grep -q UNITS_UP "$O/install-agent-real.log" || { cat "$O/install-agent-real.log"; die "install agent units (real path)"; }
  echo "NOTE agent leg on the REAL install-service --agent path (no drop-ins); custom --data-dir $AGENT_DATA starts as a copy of the harness worker's data (its node identity, F-326 shake-out, agent leg only); agent env: $(sed 's/[a-z0-9]\{6\}\.[a-z0-9]\{16\}/<token>/g' "$O/agent.env")" | tee -a "$O/cases.txt"
else
  scp -q "${SSHO[@]}" "$O/rustkube.env" rkB:/var/tmp/rustkube.env || die "scp env"
  on rkB "set -e; sudo -n install -d -m 0700 /etc/rustkube; sudo -n install -m 0600 /var/tmp/rustkube.env /etc/rustkube/rustkube.env
    sudo -n install -m 0600 $BK /etc/rustkube/bootstrap.kubeconfig; sudo -n install -m 0644 $CA /etc/rustkube/ca.crt
    echo unused-f323-workaround | sudo -n install -m 0600 /dev/stdin /etc/rustkube/join-token
    sudo -n install -m 0755 $P/rustkube /usr/local/bin/rustkube
    for a in rustkube-server-single rustkube-anchor rustkube-rt rustkube-launch; do sudo -n ln -sfn rustkube /usr/local/bin/\$a; done
    sudo -n /usr/local/bin/rustkube install-service --agent --join https://unused.invalid:6443 --no-start
    sudo -n install -d /etc/systemd/system/rustkube-agent.service.d /etc/systemd/system/rustkube-agent-rt.service.d
    printf '%s\n' '[Service]' '# F-323 workaround: the shipped ExecStart passes --join/--token-file, which rustkube agent cannot parse' \
      'ExecStart=' 'ExecStart=/usr/local/bin/rustkube agent \$RUSTKUBE_AGENT_ARGS' \
      | sudo -n tee /etc/systemd/system/rustkube-agent.service.d/rk-rehearsal.conf >/dev/null
    printf '%s\n' '[Service]' '# the shipped rt unit hard-codes /var/lib/rustkube-agent; point it at the custom --data-dir' \
      'ExecStartPre=' 'ExecStartPre=/bin/mkdir -p -m 0700 /run/rustkube' \
      'ExecStartPre=/bin/mkdir -p /sys/fs/cgroup/rustkube $AGENT_DATA/logs $AGENT_DATA/kubelet/pods' \
      'ExecStart=' 'ExecStart=/usr/local/bin/rustkube __anchor --socket rustkube-agent-rt -- /usr/local/bin/rustkube __rt --anchor rustkube-agent-rt --run-dir /run/rustkube --launch /usr/local/bin/rustkube --log-root $AGENT_DATA/logs --volume-root $AGENT_DATA/kubelet/pods --cgroup-parent /sys/fs/cgroup/rustkube' \
      | sudo -n tee /etc/systemd/system/rustkube-agent-rt.service.d/rk-rehearsal.conf >/dev/null
    # the node identity moves with the data dir: a bootstrap token may not claim an existing Node (NodeIdentityAlreadyClaimed),
    # so the custom --data-dir starts as a copy of the harness worker's (its client cert), without its CNI journals
    sudo -n rm -rf $AGENT_DATA; sudo -n mkdir -p \$(dirname $AGENT_DATA); sudo -n cp -a $WD/agent-data $AGENT_DATA; sudo -n rm -rf $AGENT_DATA/cni
    sudo -n systemctl daemon-reload; sudo -n systemctl start rustkube-agent-rt.service rustkube-agent.service; echo UNITS_UP" \
    | grep -q UNITS_UP || die "install agent units"
  echo "NOTE F-323 workaround: drop-ins replace the agent unit's ExecStart (rustkube agent \$RUSTKUBE_AGENT_ARGS) and the rt unit's data-dir paths ($AGENT_DATA); env file = $(sed 's/--bootstrap-kubeconfig [^ ]*/--bootstrap-kubeconfig <file>/' "$O/rustkube.env")" | tee -a "$O/cases.txt"
fi
T0=$(date -u +%s)
ready() { kc get node "$WK" -o jsonpath='{range .status.conditions[?(@.type=="Ready")]}{.status} {.lastHeartbeatTime}{end}' 2>/dev/null \
  | python3 -I -c 'import sys, datetime; s, t = (sys.stdin.read().split() + ["", ""])[:2]
ok = s == "True" and t and datetime.datetime.fromisoformat(t.replace("Z", "+00:00")).timestamp() >= int(sys.argv[1])
sys.exit(0 if ok else 1)' "$T0"; }
until_true 240 ready || die "worker $WK not Ready on the install-service units"
on rkB "sudo -n test -s $AGENT_DATA/kubelet.kubeconfig -o -d $AGENT_DATA/pki" || log "warning: no kubeconfig/pki under $AGENT_DATA"
log "[2] worker $WK Ready on rustkube-agent.service (data $AGENT_DATA, CNI $AGENT_CNI_BIN)"

log "[3] hostPort pods on the worker"
NPOD=3
for i in $(seq 1 $NPOD); do
  kc apply -f - >/dev/null <<EOF || die "pod $i"
apiVersion: v1
kind: Pod
metadata: {name: rkal-hp-$i, namespace: default}
spec:
  nodeName: $WK
  terminationGracePeriodSeconds: 2
  containers:
  - {name: c, image: "$BUSY", command: ["sh", "-c", "exec nc -lk -p 8080 -e echo ok"], ports: [{containerPort: 8080, hostPort: $((31090 + i))}]}
EOF
done
for i in $(seq 1 $NPOD); do
  until_true 240 sh -c "[ \"\$(kubectl --kubeconfig $KCL get pod rkal-hp-$i -o jsonpath='{.status.phase}')\" = Running ]" || die "pod rkal-hp-$i not Running"
done
ev() { on rkB "sudo -n sh -c '
  v=\$(ip -o link show type veth | grep -vc \": host0@\" || true)
  l=\$(find $WD/cni/ipam/$NET -maxdepth 1 -type f -regex \".*/[0-9.]+\" 2>/dev/null | wc -l)
  h=\$( { iptables-save 2>/dev/null; nft list ruleset 2>/dev/null; } | grep -cE \"CNI-DN-|CNI-HP-\" || true)
  j=\$(find $AGENT_DATA/cni -type f 2>/dev/null | wc -l)
  echo \$v \$l \$h \$j'"; }
tree() { on rkB "sudo -n sh -c 'cd $AGENT_DATA && find . -xdev -type f -print0 | LC_ALL=C sort -z | xargs -0 -r sha256sum | sha256sum | cut -c1-16'" 2>/dev/null || echo none; }
on rkB "sudo -n find $AGENT_DATA/cni -type f" >"$O/journals-before.txt" 2>&1 || true
read -r v0 l0 h0 j0 <<<"$(ev)"
log "[3] before uninstall: veths $v0, leases $l0, CNI-DN/HP rules $h0, journal files under $AGENT_DATA/cni $j0"
[ "$v0" -ge "$NPOD" ] && [ "$l0" -ge "$NPOD" ] && [ "$h0" -ge 1 ] || die "pods are not attached as expected (veths $v0 leases $l0 hostport rules $h0)"

log "[4] rustkube uninstall --keep-data -o json on the worker"
URC=0; on rkB "sudo -n /usr/local/bin/rustkube uninstall --keep-data -o json" >"$O/uninstall.json" 2>"$O/uninstall.stderr" || URC=$?
read -r v1 l1 h1 _j1 <<<"$(ev)"; D1=$(tree)
ACT=$(on rkB "systemctl is-active rustkube-agent.service rustkube-agent-rt.service; true" | tr '\n' ' ')
KEPT=$(on rkB "sudo -n sh -c 'ls $AGENT_DATA; test -d $AGENT_DATA/cni && echo HAS_CNI'" 2>&1 | tr '\n' ' ')
URC2=0; on rkB "sudo -n /usr/local/bin/rustkube uninstall --keep-data -o json" >"$O/uninstall-2.json" 2>&1 || URC2=$?
D2=$(tree)
read -r cdone cfail cok <<<"$(python3 -I - "$O/uninstall.json" <<'PY'
import json, sys
try:
    d = json.loads(open(sys.argv[1]).read().strip().splitlines()[-1])
except (OSError, ValueError, IndexError):
    print("? ? ?"); sys.exit()
st = [s for s in d.get("steps", []) if s.get("action") == "cni-del"]
print(sum(s.get("status") == "done" for s in st), sum(s.get("status") == "failed" for s in st), str(d.get("ok")).lower())
PY
)"
ok2=$(python3 -I -c 'import json, sys
try: print(str(json.loads(open(sys.argv[1]).read().strip().splitlines()[-1]).get("ok")).lower())
except (OSError, ValueError, IndexError): print("?")' "$O/uninstall-2.json")
W="before -> after: veths $v0 -> $v1; leases $l0 -> $l1; CNI-DN/HP rules $h0 -> $h1; cni-del done=$cdone failed=$cfail ok=$cok rc=$URC; units: $ACT; data dir: $KEPT; tree $D1 -> 2nd uninstall (rc=$URC2 ok=$ok2) $D2"
echo "$W" | tee "$O/agent-evidence.txt"
python3 -I - "$O/uninstall.json" >"$O/uninstall-failed-steps.txt" <<'PY' || true
import json, sys
d = json.loads(open(sys.argv[1]).read().strip().splitlines()[-1])
for s in d.get("steps", []):
    if s.get("status") != "done": print(s)
PY
[ "$cfail" = 0 ] && [ "${cdone:-0}" -ge "$NPOD" ] 2>/dev/null && case_line agent_cni_del PASS "cni-del done=$cdone failed=0 (>= $NPOD pods; journals $j0)" \
  || case_line agent_cni_del FAIL "cni-del done=$cdone failed=$cfail (want >= $NPOD done, 0 failed); see uninstall-failed-steps.txt"
[ "$URC" = 0 ] && [ "$cok" = true ] && ! grep -qw active <<<"${ACT//inactive/}" && case_line agent_uninstall_ok PASS "rc 0 ok=true; units $ACT" \
  || case_line agent_uninstall_ok FAIL "rc=$URC ok=$cok units $ACT"
[ "$v1" = 0 ] && case_line agent_no_veths PASS "pod veths $v0 -> 0" || case_line agent_no_veths FAIL "pod veths $v0 -> $v1"
[ "$l1" = 0 ] && case_line agent_no_leases PASS "host-local leases $l0 -> 0" || case_line agent_no_leases FAIL "host-local leases $l0 -> $l1"
[ "$h1" = 0 ] && case_line agent_no_hostport PASS "CNI-DN/HP rules $h0 -> 0" || case_line agent_no_hostport FAIL "CNI-DN/HP rules $h0 -> $h1"
[[ "$KEPT" == *HAS_CNI* ]] && [ "$D1" != none ] && [ "$D1" = "$D2" ] && [ "$URC2" = 0 ] && [ "$ok2" = true ] \
  && case_line agent_data_kept PASS "data dir kept ($KEPT), byte-identical across a 2nd uninstall ($D1)" \
  || case_line agent_data_kept FAIL "data dir: $KEPT; tree $D1 -> $D2; 2nd uninstall rc=$URC2 ok=$ok2"
exit 0
