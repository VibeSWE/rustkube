#!/usr/bin/env bash
# evict-proof.sh <bin-dir> <out-dir>: [AGENT-EVICTION-FLAGS] on release bytes. Root on one GitHub runner: booted nspawn
# nodes (tools/bench-vs-k3s-baseline/venue/nspawn-setup.sh, 10.77.0.11-13); rkn1 = a fresh 1-voter HA server
# (`rustkube install-service`, ha-pki, one bootstrap token, --disable-agent), rkn2 = a joined worker started from the
# `install-service --agent` units with its flags in RUSTKUBE_AGENT_ARGS (/etc/rustkube/rustkube.env, the unit's
# EnvironmentFile; ExecStart drop-in as in kta-proof, because `rustkube agent` on these bytes takes
# --server/--ca-cert/--bootstrap-token, not the unit's --join/--token-file). rkn3 is unused.
# The agent's WHOLE --data-dir (/var/lib/rustkube-agent: kubelet root = nodefs, <data-dir>/images = imagefs, pod volumes,
# logs) is a 512 MiB ext4 loop filesystem (-m 0: available == free) made on the runner and bound into rkn2 before the
# agent starts. Effective settings come from the agent kubelet's /configz, read through the API server's node proxy
# (fallback: a kube-apiserver-kubelet-client cert minted from the ha-pki CA); filesystem stats from its /stats/summary.
# Sides: NEG wave5 bfc9373d9; POS = eviction-A r2 head (params.env, HELD until audit2 r2 OK).
# Order (one agent, restarted between phases; A, 3a, C, F, D, E):
#   3a the agent unit exactly as install-service wrote it, once (RUSTKUBE_AGENT_ARGS empty, real token file), 20 s
#        evict_installed_unit_as_written_info  its state + journal (service.rs:243 --join/--token-file vs agent parse_args)
#   A  no flags: join; configz thresholds; /stats/summary nodefs/imagefs vs df of the loop fs
#        evict_defaults_configz              [AGENT-EVICTION-FLAGS] evictionHard == the upstream Linux defaults
#                                            (memory.available<100Mi nodefs.available<10% nodefs.inodesFree<5%
#                                            imagefs.available<15% imagefs.inodesFree<5%): a control on NEG
#        evict_stats_fs_on_loop_info         where nodefs/imagefs resolve (stats vs df), reported
#   C  RUSTKUBE_AGENT_ARGS="--eviction-hard=imagefs.available<5%,nodefs.available<5%
#                           --eviction-minimum-reclaim=imagefs.available=10%,nodefs.available=10%"
#        evict_flags_agent_starts            [AGENT-EVICTION-FLAGS] the unit stays active and the node Ready (NEG: the
#                                            agent exits on 'unrecognized flag', quoted)
#        evict_flags_configz_values          [AGENT-EVICTION-FLAGS] configz evictionHard {imagefs 5%, nodefs 5%} and
#                                            evictionMinimumReclaim {imagefs 10%, nodefs 10%}
#      then the loop fs is filled to ~11% free
#        evict_hard5_no_diskpressure_at_11pct [AGENT-EVICTION-FLAGS] DiskPressure stays False for 150 s (sampled every
#                                            10 s; free space recorded)
#   F  repeated/duplicate --eviction-hard (upstream map-flag semantics), the fs still at ~11% free
#        evict_hard_duplicate_key_last_wins_no_diskpressure [AGENT-EVICTION-R1-02]
#                                            --eviction-hard=imagefs.available<15%,imagefs.available<5%: configz
#                                            evictionHard {imagefs 5%} (last value wins) and no DiskPressure for 150 s
#        evict_hard_repeated_flags_merge_configz [AGENT-EVICTION-R1-02]
#                                            --eviction-hard=imagefs.available<5% --eviction-hard=nodefs.available<5%:
#                                            configz evictionHard has both
#   D  RUSTKUBE_AGENT_ARGS="" (defaults), the fs still at ~11% free
#        evict_default_diskpressure_at_11pct [AGENT-EVICTION-FLAGS] DiskPressure True within 240 s (imagefs 15% crossed);
#                                            a control on NEG (both sides use the defaults here)
#   E  RUSTKUBE_AGENT_ARGS="--eviction-hard=nodefs.available<abc"
#        evict_invalid_value_refused         [AGENT-EVICTION-FLAGS] the agent refuses to start with an "invalid
#                                            --eviction-" error (NEG: unrecognized flag = not the clear error)
# If the loop fs cannot be bound at the data dir, the disk-pressure rows are INFO NOT_COVERED with the reason.
# Exit 0 after the cases are written (FAIL lines are the verdict), 4 on a setup failure.
set -euo pipefail
B=$1; O=$2
mkdir -p "$O"; : >"$O/cases.txt"
HERE=$(cd "$(dirname "$0")" && pwd); REPO=$(cd "$HERE/../.." && pwd)
. "$HERE/params.env"
NODES=(rkn1 rkn2 rkn3); IPS=(10.77.0.11 10.77.0.12 10.77.0.13)
SIP=${IPS[0]}; AG=rkn2; AIP=${IPS[1]}; ADD=/var/lib/rustkube-agent
W=/var/tmp/rk-evict; rm -rf "${W:?}"; mkdir -p "$W"; chmod 0700 "$W"
MNT=/var/lib/rk-evict-fs; IMG=$W/agent-data.img
FLAGS1="--eviction-hard=imagefs.available<5%,nodefs.available<5% --eviction-minimum-reclaim=imagefs.available=10%,nodefs.available=10%"
BAD="--eviction-hard=nodefs.available<abc"
log() { echo "$(date -u +%FT%TZ) $*" | tee -a "$O/evict.log"; }
case_line() { local t=""; [ "$2" = INFO ] || [ "${1%_info}" != "$1" ] || t="[${CASE_TAG:-AGENT-EVICTION-FLAGS}] "; echo "CASE $1 $2 $t${*:3}" | tee -a "$O/cases.txt"; }
note() { echo "NOTE $*" | tee -a "$O/cases.txt"; }
die() { log "SETUP FAILED: $*"; exit 4; }
in_node() { echo "[$1] $2" >>"$O/commands.txt"; ssh -o BatchMode=yes -o ConnectTimeout=10 "$1" 'sudo -n bash -euo pipefail -s' <<<"$2"; }
root() { echo "/var/lib/machines/$1"; }
until_true() { local n=$1; shift; for _ in $(seq 1 "$n"); do "$@" >/dev/null 2>&1 && return 0; sleep 1; done; return 1; }
RK_KC=$W/rk.yaml
rk() { "$W/kubectl" --kubeconfig "$RK_KC" --request-timeout=20s "$@"; }
cleanup() { rc=$?
  in_node rkn1 "journalctl -u rustkube.service --no-pager | tail -c 200000" >"$O/rkn1-server.log" 2>&1 || true
  in_node "$AG" "journalctl -u rustkube-agent.service -u rustkube-agent-rt.service --no-pager | tail -c 400000" >"$O/$AG-agent.log" 2>&1 || true
  [ -s "$RK_KC" ] && rk get nodes,pods -A -o wide >"$O/rk-objects.txt" 2>&1
  rm -f "$RK_KC" "$W"/*.key "$W"/pki/*.key 2>/dev/null; exit $rc; }
trap cleanup EXIT

# ------------------------------------------------------------------------------------------------- venue
log "[0] nspawn venue, bytes $(sha256sum "$B/rustkube" | cut -c1-16)"
env RK_NSPAWN_DNS="1.1.1.1 8.8.8.8" bash "$REPO/tools/bench-vs-k3s-baseline/venue/nspawn-setup.sh" >"$O/nspawn-setup.log" 2>&1 || true
grep -q '^SETUP_NSPAWN_OK' "$O/nspawn-setup.log" || die "nspawn venue: $(grep -m1 VENUE_BROKEN "$O/nspawn-setup.log" || tail -n 1 "$O/nspawn-setup.log")"
curl -fsSLo "$W/kubectl" "$KUBECTL_URL"; echo "$KUBECTL_SHA256  $W/kubectl" | sha256sum -c --quiet - || die "kubectl sha"; chmod 0755 "$W/kubectl"
curl -fsSLo "$W/cni.tgz" https://github.com/containernetworking/plugins/releases/download/v1.6.2/cni-plugins-linux-amd64-v1.6.2.tgz
"$B/rustkube" ha-pki --out "$W/pki" --voters 1 --san "$SIP" --san rkn1 >"$O/ha-pki.log" 2>&1 || die "ha-pki: $(tail -3 "$O/ha-pki.log")"
BT=$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n'); BT="${BT:0:6}.${BT:6:16}"
(umask 077; printf '# rk-evict\n%s\n' "$BT" >"$W/bootstrap-tokens")
for m in rkn1 "$AG"; do R=$(root "$m")
  install -D -m 0755 "$B/rustkube" "$R/usr/local/bin/rustkube"
  for a in rustkube-server-single rustkube-anchor rustkube-rt rustkube-launch; do ln -sfn rustkube "$R/usr/local/bin/$a"; done
  install -D -m 0755 "$W/kubectl" "$R/usr/local/bin/kubectl"
  install -d -m 0755 "$R/opt/rk-cni/bin"; tar -xzf "$W/cni.tgz" -C "$R/opt/rk-cni/bin"
  install -d -m 0700 "$R/etc/rustkube"; rm -rf "${R:?}/etc/rustkube/pki"; cp -a "$W/pki" "$R/etc/rustkube/pki"; chmod 0700 "$R/etc/rustkube/pki"
  in_node "$m" "command -v conntrack >/dev/null || apt-get install -y -q conntrack >/dev/null 2>&1 || true
    command -v nft >/dev/null || apt-get install -y -q nftables >/dev/null; command -v iptables-save >/dev/null || apt-get install -y -q iptables >/dev/null
    mount --make-rshared / || true" || die "node packages $m"
done
R1=$(root rkn1)
install -m 0600 "$W/bootstrap-tokens" "$R1/etc/rustkube/bootstrap-tokens"
cat >"$R1/etc/rustkube/config.yaml" <<EOC
ha-cluster: true
disable-agent: true
node-id: 1
node-name: cp-rkn1
initial-cluster: "1=$SIP:2380"
data-dir: /var/lib/rustkube
pki-dir: /etc/rustkube/pki
bind-addr: 0.0.0.0:6443
advertise-host: $SIP
bootstrap-token-file: /etc/rustkube/bootstrap-tokens
service-cidr: 10.43.0.0/16
cluster-dns: 10.43.0.10
pod-cidr: 10.42.0.0/16
EOC

# ------------------------------------------------------------------------------------------------- server
log "[1] 1-voter HA server on rkn1"
in_node rkn1 "rustkube install-service" >"$O/rkn1-install-service.log" 2>&1 || { cat "$O/rkn1-install-service.log"; die "install-service rkn1"; }
until_true 400 in_node rkn1 "test -s /var/lib/rustkube/admin.kubeconfig && kubectl --kubeconfig /var/lib/rustkube/admin.kubeconfig --server https://$SIP:6443 --request-timeout=5s get --raw /readyz" \
  || die "server /readyz"
cp "$R1/var/lib/rustkube/admin.kubeconfig" "$RK_KC"; chmod 0600 "$RK_KC"
rk config set-cluster "$(rk config view -o 'jsonpath={.contexts[0].context.cluster}')" --server="https://$SIP:6443" >/dev/null
until_true 120 rk get --raw /readyz || die "admin kubeconfig from the runner"

# ------------------------------------------------------------------------------------------------- loop fs at the data dir
log "[2] 512 MiB ext4 loop fs for the agent data dir"
set +e   # from here every failure is a case line or an explicit die
RA=$(root "$AG"); LOOP=no; LOOPWHY=""
truncate -s 512M "$IMG" && mkfs.ext4 -F -q -m 0 "$IMG" >>"$O/loop.log" 2>&1 && mkdir -p "$MNT" && mount -o loop "$IMG" "$MNT" >>"$O/loop.log" 2>&1 \
  || LOOPWHY="mkfs/mount on the runner failed: $(tail -c 200 "$O/loop.log" | tr '\n' ' ')"
if [ -z "$LOOPWHY" ]; then
  if machinectl bind --mkdir "$AG" "$MNT" "$ADD" >>"$O/loop.log" 2>&1; then :; else
    # fallback: restart the node with a Bind= line (before any agent state exists)
    log "machinectl bind failed ($(tail -c 160 "$O/loop.log" | tr '\n' ' ')); restarting $AG with Bind=$MNT:$ADD"
    printf '[Files]\nBind=%s:%s\n' "$MNT" "$ADD" >>"/etc/systemd/nspawn/$AG.nspawn"
    machinectl poweroff "$AG" >/dev/null 2>&1 || machinectl terminate "$AG" >/dev/null 2>&1 || true
    for _ in $(seq 1 60); do machinectl show "$AG" >/dev/null 2>&1 || break; sleep 1; done
    machinectl start "$AG"; until_true 180 in_node "$AG" "true" || die "$AG did not come back after the Bind= restart"
  fi
  inside=$(in_node "$AG" "findmnt -n -o SOURCE,FSTYPE,SIZE --target $ADD; df -B1 --output=size,avail $ADD | tail -1" 2>&1 | tr '\n' ' ')
  host=$(df -B1 --output=size "$MNT" | tail -1 | tr -d ' ')
  in_size=$(awk '{print $(NF-1)}' <<<"$inside")
  if [ "$in_size" = "$host" ]; then LOOP=yes; else LOOPWHY="$ADD inside $AG is not the loop fs (inside: $inside; loop size $host)"; fi
fi
note "loop fs: $LOOP ${LOOPWHY:+($LOOPWHY)} $(df -h --output=source,size,avail "$MNT" 2>/dev/null | tail -1)"

# ------------------------------------------------------------------------------------------------- agent units
log "[3] agent units on $AG (install-service --agent; once as written, then the drop-in; flags via RUSTKUBE_AGENT_ARGS)"
BASE="--server https://$SIP:6443 --ca-cert /etc/rustkube/pki/ca.crt --bootstrap-token $BT --node-name $AG --node-ip $AIP --cni-bin-dir /opt/rk-cni/bin"
set_args() { printf 'RUSTKUBE_AGENT_ARGS="%s"\n' "$BASE${1:+ $1}" >"$RA/etc/rustkube/rustkube.env"; chmod 0600 "$RA/etc/rustkube/rustkube.env"; }
# 3a: the agent unit exactly as install-service wrote it (service.rs:243 ExecStart: rustkube agent --join URL --token-file
# /etc/rustkube/join-token --data-dir /var/lib/rustkube-agent $RUSTKUBE_AGENT_ARGS), RUSTKUBE_AGENT_ARGS empty, the join
# token file holding the same real bootstrap token the drop-in passes, so a failure can only come from the command line.
# (Token written from the runner, never on an in_node command line: commands.txt is uploaded.)
printf 'RUSTKUBE_AGENT_ARGS=""\n' >"$RA/etc/rustkube/rustkube.env"; chmod 0600 "$RA/etc/rustkube/rustkube.env"
(umask 077; printf '%s\n' "$BT" >"$RA/etc/rustkube/join-token")
in_node "$AG" "T=\$(mktemp -d)
  rustkube install-service --agent --join https://$SIP:6443 --unit-dir \$T --no-start >/dev/null 2>&1 || true
  test -s \$T/rustkube-agent.service && test -s \$T/rustkube-agent-rt.service
  install -m 0644 \$T/rustkube-agent.service \$T/rustkube-agent-rt.service /etc/systemd/system/
  grep -h '^ExecStart=' /etc/systemd/system/rustkube-agent.service
  systemctl daemon-reload; systemctl enable --quiet rustkube-agent-rt.service rustkube-agent.service
  systemctl start rustkube-agent-rt.service rustkube-agent.service" >"$O/$AG-install-agent.log" 2>&1 || { cat "$O/$AG-install-agent.log"; die "agent units"; }
[ "$(tr -d ' \n' <"$RA/etc/rustkube/join-token")" = "$BT" ] && note "unit as written: /etc/rustkube/join-token holds the bootstrap token after install-service"
sleep 20
aw_st=$(in_node "$AG" "systemctl is-active rustkube-agent.service" 2>/dev/null); aw_nr=$(in_node "$AG" "systemctl show -p NRestarts --value rustkube-agent.service" 2>/dev/null)
aw_es=$(grep -m1 '^ExecStart=' "$O/$AG-install-agent.log" | sed "s/$BT/<token>/g" | cut -c1-220)
in_node "$AG" "journalctl -u rustkube-agent.service --no-pager -o cat | grep -v '^\\(Started\\|Stopped\\|Starting\\|Stopping\\) ' | tail -n 5" >"$O/$AG-unit-as-written.journal" 2>&1
aw_j=$(grep -iE 'unrecognized|invalid|error|usage' "$O/$AG-unit-as-written.journal" | tail -n 1 | sed "s/$BT/<token>/g" | cut -c1-240)
[ -z "$aw_j" ] && [ "$aw_st" = active ] && [ "$aw_nr" = 0 ] && aw_j=started
[ -z "$aw_j" ] && aw_j="no error line; last: $(tail -n 1 "$O/$AG-unit-as-written.journal" | sed "s/$BT/<token>/g" | cut -c1-200)"
case_line evict_installed_unit_as_written_info INFO "install-service --agent unit as written (${aw_es:-ExecStart not captured}; RUSTKUBE_AGENT_ARGS empty; real token file): $aw_st, NRestarts $aw_nr after 20 s; journal: '$aw_j' (source: service.rs:243 ExecStart vs agent.rs parse_args, no --join/--token-file arms at edec658ec; F-323 / AGENT-EVICTION-R1-04, counted [F-323] once install-service r10 lands)"
in_node "$AG" "systemctl stop rustkube-agent.service; systemctl reset-failed rustkube-agent.service 2>/dev/null || true" >/dev/null 2>&1
# 3b: the drop-in (as kta-proof) for every leg below
set_args ""
in_node "$AG" "install -d /etc/systemd/system/rustkube-agent.service.d
  printf '%s\n' '[Service]' 'EnvironmentFile=/etc/rustkube/rustkube.env' 'ExecStart=' 'ExecStart=/usr/local/bin/rustkube agent --data-dir $ADD \$RUSTKUBE_AGENT_ARGS' \
    >/etc/systemd/system/rustkube-agent.service.d/rk-evict.conf
  systemctl daemon-reload; systemctl start rustkube-agent-rt.service rustkube-agent.service" >>"$O/$AG-install-agent.log" 2>&1 || { cat "$O/$AG-install-agent.log"; die "agent drop-in"; }
cond() { rk get node "$AG" -o "jsonpath={.status.conditions[?(@.type==\"$1\")].status}" 2>/dev/null || true; }
node_ready() { [ "$(cond Ready)" = True ]; }
until_true 400 node_ready || die "worker $AG not Ready"
active() { in_node "$AG" "systemctl is-active rustkube-agent.service" 2>/dev/null || true; }
JN=$(in_node "$AG" "journalctl -u rustkube-agent.service --no-pager | wc -l" 2>/dev/null || echo 0)
journal_new() { in_node "$AG" "journalctl -u rustkube-agent.service --no-pager | tail -n +$((JN + 1))" 2>/dev/null || true; }
nrestarts() { in_node "$AG" "systemctl show -p NRestarts --value rustkube-agent.service" 2>/dev/null || echo "?"; }
agent_stays_up() { # 30 s window: unit active, no automatic restart, no flag error in this run's journal
  local a b; a=$(nrestarts); sleep 30; b=$(nrestarts)
  [ "$(active)" = active ] && [ "$a" = "$b" ] && [ "$a" != "?" ] && ! journal_new | grep -qiE 'unrecognized flag|invalid --eviction'; }
restart_agent() { # args: RUSTKUBE_AGENT_ARGS extra; leaves JN at the restart
  set_args "$1"; JN=$(in_node "$AG" "journalctl -u rustkube-agent.service --no-pager | wc -l" 2>/dev/null || echo 0)
  in_node "$AG" "systemctl reset-failed rustkube-agent.service 2>/dev/null || true; systemctl restart rustkube-agent.service" >/dev/null 2>&1 || true; }

# ------------------------------------------------------------------------------------------------- configz / stats access
CC=""
openssl req -new -newkey rsa:2048 -nodes -subj "/CN=kube-apiserver-kubelet-client" -keyout "$W/kc.key" -out "$W/kc.csr" >>"$O/cert.log" 2>&1 \
  && printf 'extendedKeyUsage=clientAuth\nkeyUsage=critical,digitalSignature,keyEncipherment\n' >"$W/kc.ext" \
  && openssl x509 -req -in "$W/kc.csr" -CA "$W/pki/ca.crt" -CAkey "$W/pki/ca.key" -CAcreateserial -days 1 -extfile "$W/kc.ext" -out "$W/kc.crt" >>"$O/cert.log" 2>&1 \
  && CC=yes
kget() { # path -> body (node proxy first, then the client cert on the published kubelet port); VIA = how
  local p port; VIA=proxy
  if rk get --raw "/api/v1/nodes/$AG/proxy$1" >"$W/kget" 2>"$W/kget.err" && [ -s "$W/kget" ]; then cat "$W/kget"; return 0; fi
  VIA="cert"; port=$(rk get node "$AG" -o 'jsonpath={.status.daemonEndpoints.kubeletEndpoint.Port}' 2>/dev/null || true)
  if [ -n "$CC" ] && [ -n "$port" ] && [ "$port" != 0 ] && curl -sfk --max-time 15 --cert "$W/kc.crt" --key "$W/kc.key" "https://$AIP:$port$1" >"$W/kget"; then cat "$W/kget"; return 0; fi
  VIA="none ($(head -c 160 "$W/kget.err" | tr '\n' ' '))"; return 1; }
evict_cfg() { # -> "hard=<json> reclaim=<json>" from /configz
  kget /configz | python3 -I -c 'import json,sys
d=json.load(sys.stdin); k=d.get("kubeletconfig", d)
print("hard=%s reclaim=%s" % (json.dumps(k.get("evictionHard"), sort_keys=True, separators=(",",":")), json.dumps(k.get("evictionMinimumReclaim"), sort_keys=True, separators=(",",":"))))' 2>/dev/null || true; }
fsstats() { # -> "nodefs cap/avail imagefs cap/avail" from /stats/summary
  kget /stats/summary | python3 -I -c 'import json,sys
d=json.load(sys.stdin)["node"]; f=d.get("fs") or {}; i=(d.get("runtime") or {}).get("imageFs") or {}
print("nodefs %s/%s imagefs %s/%s" % (f.get("capacityBytes"), f.get("availableBytes"), i.get("capacityBytes"), i.get("availableBytes")))' 2>/dev/null || echo "stats unavailable"; }
dfa() { df -B1 --output=size,avail "$MNT" 2>/dev/null | tail -1 | awk '{printf "loop fs %d/%d (%.1f%% free)", $1, $2, 100*$2/$1}'; }

# ------------------------------------------------------------------------------------------------- A: defaults
log "[A] no flags"
rk apply -f - >"$O/pods.txt" 2>&1 <<EOP
apiVersion: v1
kind: Pod
metadata: {name: ev-a, namespace: default}
spec:
  nodeName: $AG
  terminationGracePeriodSeconds: 1
  containers: [{name: c, image: "$POD_IMAGE", command: ["sh", "-c", "exec sleep 1000000"]}]
EOP
for _ in $(seq 1 120); do [ "$(rk get pod ev-a -o 'jsonpath={.status.phase}' 2>/dev/null)" = Running ] && break; sleep 2; done
note "pod ev-a on $AG: $(rk get pod ev-a -o 'jsonpath={.status.phase}' 2>/dev/null); images dir: $(in_node "$AG" "du -sh $ADD/images 2>/dev/null | cut -f1" 2>/dev/null || echo -)"
c=$(evict_cfg)
want='hard={"imagefs.available":"15%","imagefs.inodesFree":"5%","memory.available":"100Mi","nodefs.available":"10%","nodefs.inodesFree":"5%"}'
if [ "${c%% reclaim=*}" = "$want" ]; then case_line evict_defaults_configz PASS "no --eviction-* flags: configz (via $VIA) $c"
else case_line evict_defaults_configz FAIL "no --eviction-* flags: configz (via $VIA) '${c:-unreadable}' (want $want)"; fi
case_line evict_stats_fs_on_loop_info INFO "before filling: /stats/summary $(fsstats); $(dfa); loop fs bound at $ADD: $LOOP"

# ------------------------------------------------------------------------------------------------- C: flags, then fill
log "[C] flags: $FLAGS1"
restart_agent "$FLAGS1"; sleep 15
up=no; agent_stays_up && until_true 120 node_ready && up=yes
st=$(active); nr=$(nrestarts)
jl=$(journal_new | grep -iE 'unrecognized flag|invalid --eviction|error' | head -n 2 | cut -c1-260 | tr '\n' ' ')
if [ "$up" = yes ]; then case_line evict_flags_agent_starts PASS "RUSTKUBE_AGENT_ARGS += $FLAGS1: unit active and not restarting (NRestarts $nr) for 30 s, node Ready"
else case_line evict_flags_agent_starts FAIL "RUSTKUBE_AGENT_ARGS += $FLAGS1: unit '$st', NRestarts $nr, node Ready '$(cond Ready)'; journal: ${jl:-none}"; fi
if [ "$up" = yes ]; then
  c=$(evict_cfg)
  wantc='hard={"imagefs.available":"5%","nodefs.available":"5%"} reclaim={"imagefs.available":"10%","nodefs.available":"10%"}'
  if [ "$c" = "$wantc" ]; then case_line evict_flags_configz_values PASS "configz (via $VIA) $c"
  else case_line evict_flags_configz_values FAIL "configz (via $VIA) '${c:-unreadable}' (want $wantc)"; fi
else case_line evict_flags_configz_values FAIL "the agent did not start with the flags (journal: ${jl:-none})"; fi
FILLED=no
if [ "$LOOP" = yes ]; then
  read -r size avail < <(df -B1 --output=size,avail "$MNT" | tail -1)
  fill=$(( avail - size * 11 / 100 ))
  if [ "$fill" -gt 0 ] && fallocate -l "$fill" "$MNT/rk-evict-fill" 2>>"$O/loop.log"; then FILLED=yes; fi
  note "filled $fill bytes: $(dfa); /stats/summary $(fsstats)"
fi
if [ "$LOOP" != yes ] || [ "$FILLED" != yes ]; then
  case_line evict_hard5_no_diskpressure_at_11pct_info INFO "NOT_COVERED: ${LOOPWHY:-the loop fs could not be filled ($(tail -c 160 "$O/loop.log" | tr '\n' ' '))}"
elif [ "$up" != yes ]; then
  case_line evict_hard5_no_diskpressure_at_11pct FAIL "the agent did not start with the flags, so hard=5% could not be observed ($(dfa))"
else
  seen=""; t0=$(date +%s)
  while [ $(( $(date +%s) - t0 )) -lt 150 ]; do seen+="$(cond DiskPressure | cut -c1) "; sleep 10; done
  ds=$(cond DiskPressure); fsn=$(fsstats)
  w="hard=5% with the agent data dir at ~11% free: DiskPressure samples (10 s, 150 s) [$seen] now '$ds'; $(dfa); /stats/summary $fsn"
  if [ "$ds" = False ] && [[ "$seen" != *T* ]]; then case_line evict_hard5_no_diskpressure_at_11pct PASS "$w"
  else case_line evict_hard5_no_diskpressure_at_11pct FAIL "$w (want no DiskPressure)"; fi
fi

# ------------------------------------------------------------------------------------------------- F: repeated / duplicate keys
DUP="--eviction-hard=imagefs.available<15%,imagefs.available<5%"
log "[F] duplicate key in one value: $DUP"
restart_agent "$DUP"; sleep 15
up=no; agent_stays_up && until_true 120 node_ready && up=yes
c=$(evict_cfg); jl=$(journal_new | grep -iE 'unrecognized flag|invalid --eviction' | head -n 1 | cut -c1-260)
wantd='hard={"imagefs.available":"5%"}'
if [ "$up" != yes ]; then
  CASE_TAG=AGENT-EVICTION-R1-02 case_line evict_hard_duplicate_key_last_wins_no_diskpressure FAIL "RUSTKUBE_AGENT_ARGS += $DUP: agent did not start (unit '$(active)', NRestarts $(nrestarts)); journal: ${jl:-none}"
elif [ "$LOOP" != yes ] || [ "$FILLED" != yes ]; then
  case_line evict_hard_duplicate_key_last_wins_no_diskpressure_info INFO "NOT_COVERED (no filled loop fs: ${LOOPWHY:-fill failed}); configz (via $VIA) ${c:-unreadable}"
else
  seen=""; t0=$(date +%s)
  while [ $(( $(date +%s) - t0 )) -lt 150 ]; do seen+="$(cond DiskPressure | cut -c1) "; sleep 10; done
  ds=$(cond DiskPressure)
  w="RUSTKUBE_AGENT_ARGS += $DUP at ~11% free: configz (via $VIA) ${c%% reclaim=*}; DiskPressure samples (10 s, 150 s) [$seen] now '$ds'; $(dfa); /stats/summary $(fsstats)"
  if [ "${c%% reclaim=*}" = "$wantd" ] && [ "$ds" = False ] && [[ "$seen" != *T* ]]; then CASE_TAG=AGENT-EVICTION-R1-02 case_line evict_hard_duplicate_key_last_wins_no_diskpressure PASS "$w"
  else CASE_TAG=AGENT-EVICTION-R1-02 case_line evict_hard_duplicate_key_last_wins_no_diskpressure FAIL "$w (want $wantd, last value wins as upstream, and no DiskPressure)"; fi
fi
REP="--eviction-hard=imagefs.available<5% --eviction-hard=nodefs.available<5%"
log "[F] two signals across repeated flags: $REP"
restart_agent "$REP"; sleep 15
up=no; agent_stays_up && until_true 120 node_ready && up=yes
c=$(evict_cfg); jl=$(journal_new | grep -iE 'unrecognized flag|invalid --eviction' | head -n 1 | cut -c1-260)
wantr='hard={"imagefs.available":"5%","nodefs.available":"5%"}'
if [ "$up" = yes ] && [ "${c%% reclaim=*}" = "$wantr" ]; then CASE_TAG=AGENT-EVICTION-R1-02 case_line evict_hard_repeated_flags_merge_configz PASS "RUSTKUBE_AGENT_ARGS += $REP: configz (via $VIA) ${c%% reclaim=*}"
else CASE_TAG=AGENT-EVICTION-R1-02 case_line evict_hard_repeated_flags_merge_configz FAIL "RUSTKUBE_AGENT_ARGS += $REP: up '$up', configz (via $VIA) '${c:-unreadable}' (want $wantr); journal: ${jl:-none}"; fi

# ------------------------------------------------------------------------------------------------- D: defaults at 11% free
log "[D] defaults again, fs at ~11% free"
restart_agent ""; until_true 180 node_ready || log "agent not Ready after the defaults restart"
if [ "$LOOP" != yes ] || [ "$FILLED" != yes ]; then
  case_line evict_default_diskpressure_at_11pct_info INFO "NOT_COVERED: ${LOOPWHY:-the loop fs could not be filled}"
else
  t0=$(date +%s); tp=""
  while [ $(( $(date +%s) - t0 )) -lt 240 ]; do [ "$(cond DiskPressure)" = True ] && { tp=$(( $(date +%s) - t0 )); break; }; sleep 5; done
  w="default thresholds (imagefs.available<15%, nodefs.available<10%) with the data dir at ~11% free: DiskPressure True after ${tp:-never (240 s)} s (poll 5 s); $(dfa); /stats/summary $(fsstats); taints: $(rk get node "$AG" -o 'jsonpath={.spec.taints[*].key}' 2>/dev/null)"
  if [ -n "$tp" ]; then case_line evict_default_diskpressure_at_11pct PASS "$w"; else case_line evict_default_diskpressure_at_11pct FAIL "$w (want DiskPressure)"; fi
fi
rm -f "$MNT/rk-evict-fill"; note "fill removed: $(dfa)"

# ------------------------------------------------------------------------------------------------- E: invalid value
log "[E] invalid value: $BAD"
restart_agent "$BAD"; sleep 15
stays=no; agent_stays_up && stays=yes
st=$(active); nr=$(nrestarts); jl=$(journal_new | grep -iE 'invalid --eviction|unrecognized flag|eviction' | head -n 2 | cut -c1-300 | tr '\n' ' ')
if [ "$stays" = no ] && [[ "$jl" == *"invalid --eviction-"* ]]; then case_line evict_invalid_value_refused PASS "RUSTKUBE_AGENT_ARGS += $BAD: refused (unit '$st', NRestarts $nr); error: $jl"
else case_line evict_invalid_value_refused FAIL "RUSTKUBE_AGENT_ARGS += $BAD: stays up '$stays', unit '$st', NRestarts $nr; journal: ${jl:-none} (want a refusal naming invalid --eviction-*)"; fi
restart_agent ""
log "done: $(grep -c ' PASS ' "$O/cases.txt" || true) PASS, $(grep -c ' FAIL ' "$O/cases.txt" || true) FAIL"
exit 0
