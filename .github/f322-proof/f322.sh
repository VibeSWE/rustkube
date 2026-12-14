#!/usr/bin/env bash
# F-322 release proof: `rustkube uninstall` (the rollback stop) must CNI-DEL every journaled pod attachment with the
# node's OWN plugin dirs. Booted nspawn nodes (tools/bench-vs-k3s-baseline/venue/nspawn-setup.sh); kubectl runs inside
# each node against its own admin kubeconfig. Usage: f322.sh <bin dir> <out dir>
# Cases (coordinator 2026-12-14):
#   f322_nondefault_dirs_keep_data   rkn1: server with its kubelet, NON-default data-dir (/srv/rk-f322/data) and
#                                    cni-bin-dir (/opt/rk-f322-cni/bin; no plugin in /opt/cni/bin), 2 plain + 2 hostPort
#                                    pods -> `uninstall --keep-data -o json`: ok=true, every cni-del done (0 failed),
#                                    then 0 host-local leases, 0 pod veths, 0 per-pod portmap chains / hostPort rules,
#                                    data dir kept
#   f322_missing_plugin_then_restore rkn1 again (server reinstalled from the kept data, pods back): portmap moved out of
#                                    the cni-bin-dir -> uninstall ok=false, the DEL error names portmap, the records are
#                                    kept (cni-del in "left", leases still there); plugin restored -> a second
#                                    `uninstall --keep-data` (units already gone) gives ok=true and the attachments go
#   f322_dual_role_agent_only        rkn2, dual-role DEFAULT layout (voter disable-agent + host-gw at /var/lib/rustkube;
#                                    install-service --agent at the agent defaults, agent env --pod-network-backend
#                                    host-gw), agent pods incl. a hostPort, PLUS a foreign CNI attachment that is not the
#                                    agent's (own netns, bridge + host-local + portmap from /opt/cni/bin; a disable-agent
#                                    voter has no pod attachments of its own) -> `uninstall --role agent --keep-data`:
#                                    ok=true, every cni-del target is an agent journal, agent leases/veths/hostPort rules
#                                    gone, voter MainPID + /run/rustkube + its cgroup tree and the foreign lease / veth /
#                                    hostPort rule untouched, readyz ok
# NEG (rc16 bytes) is expected to fail cases 1 and 3 ("CNI plugin 'portmap' not found in []") and case 2 at setup (no
# install-service --agent --server in rc16). Exit 0 once cases are written (FAIL lines are the verdict), 4 on setup.
set -euo pipefail
B=$1; O=$2
mkdir -p "$O"; : >"$O/cases.txt"
HERE=$(cd "$(dirname "$0")" && pwd); REPO=$(cd "$HERE/../.." && pwd)
. "$HERE/params.env"
W=/var/tmp/rk-f322; rm -rf "${W:?}"; mkdir -p "$W"; chmod 0700 "$W"
BUSY="docker.io/library/busybox:1.37.0@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec"
N1=rkn1; IP1=10.77.0.11; D1=/srv/rk-f322/data; KC1=/srv/rk-f322/admin.kubeconfig; CB1=/opt/rk-f322-cni/bin; NN1=f322-n1
N2=rkn2; IP2=10.77.0.12; KC2=/var/lib/rustkube/admin.kubeconfig; WN2=f322-w2; URL2=https://$IP2:6443
log() { echo "$(date -u +%FT%TZ) $*" | tee -a "$O/f322.log"; }
case_line() { echo "CASE $1 $2 ${*:3}" | tee -a "$O/cases.txt"; }
note() { echo "NOTE $*" | tee -a "$O/cases.txt"; }
die() { log "SETUP FAILED: $*"; exit 4; }
onn() { echo "[$1] $2" >>"$O/commands.txt"; ssh -o BatchMode=yes -o ConnectTimeout=10 "$1" 'sudo -n bash -uo pipefail -s' <<<"$2"; }
root() { echo "/var/lib/machines/$1"; }
until_true() { local n=$1; shift; for _ in $(seq 1 "$n"); do "$@" >/dev/null 2>&1 && return 0; sleep 1; done; return 1; }
kcn() { local n=$1 k=$2; shift 2; onn "$n" "k3s kubectl --kubeconfig $k --request-timeout=20s $(printf '%q ' "$@")"; }
cleanup() { rc=$?
  onn "$N1" "journalctl -u rustkube.service --no-pager | tail -c 400000" >"$O/n1-server.log" 2>&1 || true
  onn "$N2" "journalctl -u rustkube.service --no-pager | tail -c 300000" >"$O/n2-voter.log" 2>&1 || true
  onn "$N2" "journalctl -u rustkube-agent.service -u rustkube-agent-rt.service --no-pager | tail -c 300000" >"$O/n2-agent.log" 2>&1 || true
  kcn "$N2" "$KC2" get nodes,pods -A -o wide >"$O/n2-objects.txt" 2>&1 || true
  exit $rc; }
trap cleanup EXIT

log "[0] nspawn venue, bytes $(sha256sum "$B/rustkube" | cut -c1-16)"
env RK_NSPAWN_DNS="1.1.1.1 8.8.8.8" bash "$REPO/tools/bench-vs-k3s-baseline/venue/nspawn-setup.sh" >"$O/nspawn-setup.log" 2>&1 || true
grep -q '^SETUP_NSPAWN_OK' "$O/nspawn-setup.log" || die "nspawn venue: $(grep -m1 VENUE_BROKEN "$O/nspawn-setup.log" || tail -n 1 "$O/nspawn-setup.log")"
machinectl poweroff rkn3 >/dev/null 2>&1 || true
U=https://github.com/k3s-io/k3s/releases/download/${K3S_VERSION/+/%2B}
curl -fsSLo "$W/k3s" "$U/k3s"; curl -fsSLo "$W/k3s.sums" "$U/sha256sum-amd64.txt"
[ "$(awk '$2=="k3s"{print $1}' "$W/k3s.sums")" = "$(sha256sum "$W/k3s" | cut -c1-64)" ] || die "k3s sha (kubectl)"
curl -fsSLo "$W/cni.tgz" https://github.com/containernetworking/plugins/releases/download/v1.6.2/cni-plugins-linux-amd64-v1.6.2.tgz
for n in "$N1" "$N2"; do R=$(root "$n")
  install -D -m 0755 "$W/k3s" "$R/usr/local/bin/k3s"
  install -D -m 0755 "$B/rustkube" "$R/usr/local/bin/rustkube"
  for a in rustkube-server-single rustkube-anchor rustkube-rt rustkube-launch; do ln -sfn rustkube "$R/usr/local/bin/$a"; done
  onn "$n" "mount --make-rshared / || true" >/dev/null 2>&1 || true
done
# rkn1: plugins ONLY in the non-default dir; rkn2: the agent default /opt/cni/bin.
R1=$(root "$N1"); R2=$(root "$N2")
rm -rf "${R1:?}/opt/cni"; install -d -m 0755 "$R1$CB1"; tar -xzf "$W/cni.tgz" -C "$R1$CB1"
install -d -m 0755 "$R2/opt/cni/bin"; tar -xzf "$W/cni.tgz" -C "$R2/opt/cni/bin"
set +e   # every case records its own CASE line

# attachment state of a node: <node> <ipam root> <hostPorts regex>
att() { onn "$1" "set +e
  l=\$(find $2 -type f -regextype posix-extended -regex '.*/[0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+' 2>/dev/null | wc -l)
  v=\$(ip -o link show type veth 2>/dev/null | grep -v ': host0@' | grep -vc 'master rkf0')
  dn=\$( { iptables-save 2>/dev/null; nft list ruleset 2>/dev/null; } | grep -cE '^:CNI-DN-|chain CNI-DN-')
  hp=\$( { iptables-save 2>/dev/null; nft list ruleset 2>/dev/null; } | grep -cE 'dport ($3)([^0-9]|\$)')
  echo \"leases=\$l veth=\$v dnchains=\$dn hprules=\$hp\"" 2>/dev/null; }
# uninstall JSON summary: ok, cni-del done/failed/left, failed errors, the cni-del targets' journal dirs
usum() { python3 -I - "$1" <<'PY'
import json, re, sys
try:
    d = json.load(open(sys.argv[1]))
except Exception as e:
    print(f"ok=unparsable done=0 failed=0 left=0 errs=[{type(e).__name__}] dirs=[]"); sys.exit(0)
st = [s for s in d.get("steps", []) if s.get("action") == "cni-del"]
lf = [s for s in d.get("left", []) if s.get("action") == "cni-del"]
errs = sorted({re.sub(r"\s+", "_", s.get("error", "")[:90]) for s in st if s.get("status") == "failed"})
dirs = sorted({m.group(1) for s in st + lf for m in [re.search(r"\(([^()]*)\)\s*$", s.get("target", ""))] if m})
print(f"ok={str(d.get('ok')).lower()} done={sum(s.get('status') == 'done' for s in st)} failed={sum(s.get('status') == 'failed' for s in st)} left={len(lf)} errs=[{'|'.join(errs)}] dirs=[{','.join(d.replace(' ', '_') for d in dirs)}]")
PY
}
kv() { tr ' ' '\n' <<<"$1" | awk -F= -v k="$2" '$1==k {print $2}'; }

pods_yaml() { # <file> <node> <prefix> <hostPorts...>
  local f=$1 n=$2 p=$3; shift 3; : >"$f"
  for i in 1 2; do printf -- '---\napiVersion: v1\nkind: Pod\nmetadata: {name: %s-plain-%s, namespace: default}\nspec:\n  nodeName: %s\n  terminationGracePeriodSeconds: 2\n  containers: [{name: c, image: "%s", command: ["sh", "-c", "exec sleep 1000000"]}]\n' "$p" "$i" "$n" "$BUSY" >>"$f"; done
  for hp in "$@"; do printf -- '---\napiVersion: v1\nkind: Pod\nmetadata: {name: %s-hp-%s, namespace: default}\nspec:\n  nodeName: %s\n  terminationGracePeriodSeconds: 2\n  containers: [{name: c, image: "%s", command: ["sh", "-c", "mkdir -p /www && echo hp-%s > /www/index.html && exec httpd -f -p 8080 -h /www"], ports: [{containerPort: 8080, hostPort: %s}]}]\n' "$p" "$hp" "$n" "$BUSY" "$hp" "$hp" >>"$f"; done; }
all_running() { # <node> <kubeconfig> <prefix> <count>
  [ "$(kcn "$1" "$2" get pods -n default -o jsonpath='{range .items[*]}{.metadata.name} {.status.phase}{"\n"}{end}' 2>/dev/null | awk -v p="$3-" 'index($1,p)==1 && $2=="Running"' | wc -l)" = "$4" ]; }

# ------------------------------------------------------------------------------------------------- rkn1 (cases 1, 3)
log "[1] rkn1: server + kubelet, data-dir $D1, cni-bin-dir $CB1 (none in /opt/cni/bin)"
install -d -m 0700 "$R1/etc/rustkube"
cat >"$R1/etc/rustkube/config.yaml" <<EOC
single-node: true
spawn-runtime: true
node-name: $NN1
node-ip: $IP1
data-dir: $D1
bind-addr: 127.0.0.1:6443
kubeconfig: $KC1
service-cidr: 10.43.0.0/16
cluster-dns: 10.43.0.10
pod-cidr: 10.42.0.0/16
cni-bin-dir: $CB1
EOC
cp "$R1/etc/rustkube/config.yaml" "$O/n1-config.yaml"
n1_ready() { onn "$N1" "test -s $KC1 && k3s kubectl --kubeconfig $KC1 --request-timeout=5s get --raw /readyz >/dev/null"; }
n1_node() { [ "$(kcn "$N1" "$KC1" get node "$NN1" -o 'jsonpath={.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null)" = True ]; }
N1_HP='31091|31092'
pods_yaml "$R1/root/f322-pods.yaml" "$NN1" c1 31091 31092
N1_UP=0
if onn "$N1" "rustkube install-service" >"$O/n1-install.log" 2>&1 && until_true 300 n1_ready && until_true 240 n1_node; then
  kcn "$N1" "$KC1" apply -f /root/f322-pods.yaml >"$O/n1-apply.log" 2>&1
  until_true 300 all_running "$N1" "$KC1" c1 4 && N1_UP=1
fi
if [ "$N1_UP" = 1 ]; then
  sleep 5; a0=$(att "$N1" "$D1/cni /var/lib/cni" "$N1_HP"); echo "before: $a0" >"$O/c1-state.txt"
  onn "$N1" "rustkube uninstall --keep-data -o json" >"$O/c1-uninstall.json" 2>"$O/c1-uninstall.err"; urc=$?
  a1=$(att "$N1" "$D1/cni /var/lib/cni" "$N1_HP"); echo "after: $a1" >>"$O/c1-state.txt"
  us=$(usum "$O/c1-uninstall.json"); kept=$(onn "$N1" "test -d $D1 && ls -A $D1 | wc -l" 2>/dev/null)
  echo "uninstall rc=$urc $us kept-entries=$kept" >>"$O/c1-state.txt"
  if [ "$(kv "$us" ok)" = true ] && [ "$(kv "$us" failed)" = 0 ] && [ "$(kv "$us" "done")" -gt 0 ] && [ "$(kv "$a0" leases)" -gt 0 ] && [ "$(kv "$a0" hprules)" -gt 0 ] \
     && [ "$a1" = "leases=0 veth=0 dnchains=0 hprules=0" ] && [ "${kept:-0}" -gt 0 ]; then
    case_line f322_nondefault_dirs_keep_data PASS "rc=$urc $us; before [$a0] after [$a1]; data dir kept ($kept entries)"
  else case_line f322_nondefault_dirs_keep_data FAIL "rc=$urc $us; before [$a0] after [$a1]; data dir entries=${kept:-none} (c1-uninstall.json)"; fi
else case_line f322_nondefault_dirs_keep_data FAIL "setup: server/pods not up ($(tr '\n' ' ' <"$O/n1-install.log" | cut -c1-200); pods: $(kcn "$N1" "$KC1" get pods -n default --no-headers 2>&1 | awk '{print $1":"$3}' | tr '\n' ' ' | cut -c1-200))"; fi

log "[3] rkn1: reinstall from the kept data, portmap removed -> uninstall fails + keeps records; restored -> second uninstall"
N1_UP=0
if onn "$N1" "rustkube install-service" >"$O/n1-reinstall.log" 2>&1 && until_true 300 n1_ready && until_true 240 n1_node; then
  kcn "$N1" "$KC1" apply -f /root/f322-pods.yaml >>"$O/n1-apply.log" 2>&1
  until_true 300 all_running "$N1" "$KC1" c1 4 && N1_UP=1
fi
if [ "$N1_UP" = 1 ]; then
  pre=""; for _ in $(seq 1 60); do pre=$(att "$N1" "$D1/cni /var/lib/cni" "$N1_HP"); [ "$(kv "$pre" leases)" -gt 0 ] && [ "$(kv "$pre" hprules)" -gt 0 ] && break; sleep 2; done
  echo "before: $pre" >"$O/c3-state.txt"
  onn "$N1" "mv $CB1/portmap /var/tmp/portmap.aside" || note "could not move portmap aside"
  onn "$N1" "rustkube uninstall --keep-data -o json" >"$O/c3-uninstall-1.json" 2>"$O/c3-uninstall-1.err"; r1=$?
  mid=$(att "$N1" "$D1/cni /var/lib/cni" "$N1_HP"); u1=$(usum "$O/c3-uninstall-1.json"); echo "uninstall-1 rc=$r1 $u1; state [$mid]" >>"$O/c3-state.txt"
  onn "$N1" "mv /var/tmp/portmap.aside $CB1/portmap" || note "could not restore portmap"
  onn "$N1" "rustkube uninstall --keep-data -o json" >"$O/c3-uninstall-2.json" 2>"$O/c3-uninstall-2.err"; r2=$?
  post=$(att "$N1" "$D1/cni /var/lib/cni" "$N1_HP"); u2=$(usum "$O/c3-uninstall-2.json"); echo "uninstall-2 rc=$r2 $u2; state [$post]" >>"$O/c3-state.txt"
  first_ok=0; [[ "$(kv "$u1" errs)" == *portmap* ]] && [ "$(kv "$u1" ok)" = false ] && [ "$(kv "$u1" failed)" -gt 0 ] && [ "$(kv "$u1" left)" -gt 0 ] && [ "$(kv "$mid" leases)" -gt 0 ] && first_ok=1
  if [ "$first_ok" = 1 ] && [ "$(kv "$u2" ok)" = true ] && [ "$(kv "$u2" failed)" = 0 ] && [ "$(kv "$u2" "done")" -gt 0 ] && [ "$post" = "leases=0 veth=0 dnchains=0 hprules=0" ]; then
    case_line f322_missing_plugin_then_restore PASS "plugin missing: rc=$r1 $u1, records kept [$mid]; restored: rc=$r2 $u2, after [$post]"
  else case_line f322_missing_plugin_then_restore FAIL "before [$pre]; plugin missing: rc=$r1 $u1 [$mid] (expect ok=false, a portmap error, cni-del left, leases kept); restored: rc=$r2 $u2 [$post] (expect ok=true, 0 failed, all 0)"; fi
else case_line f322_missing_plugin_then_restore FAIL "setup: reinstall/pods not up ($(tr '\n' ' ' <"$O/n1-reinstall.log" | cut -c1-200))"; fi

# ------------------------------------------------------------------------------------------------- rkn2 (case 2)
log "[2] rkn2: dual-role default layout (voter disable-agent + host-gw, install-service --agent defaults) + a foreign attachment"
install -d -m 0700 "$R2/etc/rustkube"
cat >"$R2/etc/rustkube/config.yaml" <<EOC
disable-agent: true
node-name: cp-$N2
data-dir: /var/lib/rustkube
bind-addr: 0.0.0.0:6443
advertise-host: $IP2
pod-network-backend: host-gw
EOC
n2_ready() { onn "$N2" "test -s $KC2 && k3s kubectl --kubeconfig $KC2 --request-timeout=5s get --raw /readyz >/dev/null"; }
n2_node() { [ "$(kcn "$N2" "$KC2" get node "$WN2" -o 'jsonpath={.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null)" = True ]; }
SETUP2=""
if onn "$N2" "rustkube install-service" >"$O/n2-install-voter.log" 2>&1 && until_true 300 n2_ready; then
  TOK=$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n' | tr -dc 'a-z0-9'); TOK="${TOK:0:6}.$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-16)"
  (umask 077; echo "$TOK" >"$R2/etc/rustkube/bootstrap-tokens"; echo "$TOK" >"$R2/root/rk-join-token")
  echo "bootstrap-token-file: /etc/rustkube/bootstrap-tokens" >>"$R2/etc/rustkube/config.yaml"
  onn "$N2" "systemctl restart rustkube.service" >/dev/null 2>&1; sleep 3
  if until_true 240 n2_ready; then
    onn "$N2" "rustkube install-service --agent --server $URL2 --ca-cert /var/lib/rustkube/pki/ca.crt --token-file /root/rk-join-token --node-name $WN2 --no-start" >"$O/n2-install-agent.log" 2>&1 \
      && install -d -m 0755 "$R2/etc/rustkube/agent" \
      && printf 'RUSTKUBE_AGENT_ARGS="--node-ip %s --pod-network-backend host-gw"\n' "$IP2" >"$R2/etc/rustkube/agent/agent.env" \
      && onn "$N2" "systemctl start rustkube-agent-rt.service rustkube-agent.service" >>"$O/n2-install-agent.log" 2>&1 \
      && until_true 240 n2_node || SETUP2="agent did not join: $(tr '\n' ' ' <"$O/n2-install-agent.log" | cut -c1-240)"
  else SETUP2="voter not ready after the token restart"; fi
else SETUP2="voter install-service/readyz: $(tr '\n' ' ' <"$O/n2-install-voter.log" | cut -c1-200)"; fi
if [ -z "$SETUP2" ]; then
  pods_yaml "$R2/root/f322-pods.yaml" "$WN2" c2 31093
  kcn "$N2" "$KC2" apply -f /root/f322-pods.yaml >"$O/n2-apply.log" 2>&1
  until_true 300 all_running "$N2" "$KC2" c2 3 || SETUP2="agent pods not Running: $(kcn "$N2" "$KC2" get pods -n default --no-headers 2>&1 | awk '{print $1":"$3}' | tr '\n' ' ')"
fi
if [ -z "$SETUP2" ]; then
  # The foreign attachment: not the agent's (own netns + bridge rkf0 + host-local f322-foreign + portmap 31999).
  cat >"$R2/root/f322-foreign.py" <<'PY'
import json, os, subprocess, sys
env = dict(os.environ, CNI_CONTAINERID="f322foreign", CNI_NETNS="/run/netns/f322-foreign", CNI_IFNAME="eth0", CNI_PATH="/opt/cni/bin")
def run(plugin, conf, cmd="ADD"):
    p = subprocess.run(["/opt/cni/bin/" + plugin], input=json.dumps(conf).encode(), env=dict(env, CNI_COMMAND=cmd), capture_output=True)
    if p.returncode:
        sys.exit(f"{plugin} {cmd}: {p.stdout.decode()} {p.stderr.decode()}")
    return json.loads(p.stdout or b"{}")
base = {"cniVersion": "1.0.0", "name": "f322-foreign"}
br = run("bridge", dict(base, type="bridge", bridge="rkf0", isGateway=True, ipam={"type": "host-local", "ranges": [[{"subnet": "10.99.0.0/24"}]]}))
run("portmap", dict(base, type="portmap", capabilities={"portMappings": True}, snat=True,
                    runtimeConfig={"portMappings": [{"hostPort": 31999, "containerPort": 80, "protocol": "tcp"}]}, prevResult=br))
print("FOREIGN_OK", br["ips"][0]["address"])
PY
  onn "$N2" "ip netns add f322-foreign && python3 /root/f322-foreign.py" >"$O/n2-foreign.log" 2>&1
  grep -q FOREIGN_OK "$O/n2-foreign.log" || note "foreign attachment not created: $(tr '\n' ' ' <"$O/n2-foreign.log" | cut -c1-200)"
fi
foreign() { onn "$N2" "set +e; echo lease=\$(ls /var/lib/cni/networks/f322-foreign 2>/dev/null | grep -c '^10\\.99\\.') veth=\$(ip -o link show master rkf0 2>/dev/null | grep -c veth) hp=\$( { iptables-save 2>/dev/null; nft list ruleset 2>/dev/null; } | grep -cE 'dport 31999([^0-9]|\$)') netns=\$(ip netns list | grep -c f322-foreign)" 2>/dev/null; }
voter() { onn "$N2" 'set +e; echo "pid=$(systemctl show -p MainPID --value rustkube.service) active=$(systemctl is-active rustkube.service)"
  echo "run=$(find /run/rustkube -printf "%p %y %i\n" 2>/dev/null | LC_ALL=C sort | sha256sum | cut -c1-12) cg=$(find /sys/fs/cgroup/rustkube -type d 2>/dev/null | LC_ALL=C sort | sha256sum | cut -c1-12)"' 2>/dev/null | tr '\n' ' '; }
if [ -n "$SETUP2" ]; then case_line f322_dual_role_agent_only FAIL "setup: $SETUP2"
else
  sleep 5; ag0=$(att "$N2" "/var/lib/rustkube-agent/cni" 31093); fo0=$(foreign); vo0=$(voter); tb0=$(onn "$N2" "nft list tables | tr '\n' ," 2>/dev/null)
  onn "$N2" "rustkube uninstall --role agent --keep-data -o json" >"$O/c2-uninstall.json" 2>"$O/c2-uninstall.err"; urc=$?
  sleep 2; ag1=$(att "$N2" "/var/lib/rustkube-agent/cni" 31093); fo1=$(foreign); vo1=$(voter); tb1=$(onn "$N2" "nft list tables | tr '\n' ," 2>/dev/null)
  us=$(usum "$O/c2-uninstall.json"); rz=$(n2_ready && echo ok || echo FAIL)
  printf 'agent before [%s] after [%s]\nforeign before [%s] after [%s]\nvoter before [%s] after [%s]\nnft tables before [%s] after [%s]\nuninstall rc=%s %s readyz=%s\n' \
    "$ag0" "$ag1" "$fo0" "$fo1" "$vo0" "$vo1" "$tb0" "$tb1" "$urc" "$us" "$rz" >"$O/c2-state.txt"
  dirs=$(kv "$us" dirs); others=$(tr -d '[]' <<<"$dirs" | tr ',' '\n' | grep -v '^$' | grep -vc '^/var/lib/rustkube-agent/' || true)
  if [ "$(kv "$us" ok)" = true ] && [ "$(kv "$us" failed)" = 0 ] && [ "$(kv "$us" "done")" -gt 0 ] && [ "${others:-0}" = 0 ] \
     && [ "$(kv "$ag0" leases)" -gt 0 ] && [ "$(kv "$ag1" leases)" = 0 ] && [ "$(kv "$ag1" veth)" = 0 ] && [ "$(kv "$ag1" hprules)" = 0 ] \
     && [ "$fo0" = "$fo1" ] && [[ "$fo0" == "lease=1 veth=1 hp="[1-9]* ]] && [ "$vo0" = "$vo1" ] && [[ "$vo0" == *"active=active"* ]] && [ "$rz" = ok ]; then
    case_line f322_dual_role_agent_only PASS "rc=$urc $us; agent [$ag0] -> [$ag1]; foreign unchanged [$fo1]; voter unchanged [$vo1]; readyz ok"
  else case_line f322_dual_role_agent_only FAIL "rc=$urc $us (non-agent journal dirs: ${others:-?}); agent [$ag0] -> [$ag1]; foreign [$fo0] -> [$fo1]; voter [$vo0] -> [$vo1]; readyz $rz (c2-state.txt)"; fi
fi
log "done: $(grep -c ' PASS' "$O/cases.txt") PASS, $(grep -c ' FAIL' "$O/cases.txt") FAIL"
exit 0
