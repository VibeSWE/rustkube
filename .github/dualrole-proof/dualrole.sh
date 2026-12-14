#!/usr/bin/env bash
# F-323 / F-324 release proof: ONE host (booted nspawn node rkn1) runs a server with `disable-agent: true` (the
# homelab voter shape) installed by `rustkube install-service` PLUS a worker installed by `rustkube install-service
# --agent` (the real path, no copied units, no drop-ins, no data-dir copies). Usage: dualrole.sh <bin dir> <out dir>
# Cases (coordinator 2026-12-14):
#   dual_agent_joins_logs_exec   install-service --agent next to the voter: worker starts, Node joins Ready, kubectl
#                                logs + exec work after its serving CSR is approved
#   dual_token_not_exposed       the bootstrap token is in no unit file, no `systemctl show`, no /proc/*/cmdline,
#                                not in the bootstrap kubeconfig body
#   dual_agent_file_modes        managed copy /etc/rustkube/agent/join-token 0600 root (= the operator's file) is the
#                                kubeconfig tokenFile; bootstrap kubeconfig 0600, cluster CA 0644
#   dual_role_agent_removes_token_copy  `uninstall --role agent` (no --keep-data) removes the managed copy and keeps the
#                                operator's original; then a fresh agent (dual-w2) re-forms the dual-role host for case 6
#   dual_voter_run_cgroup_untouched  the voter's /run/rustkube and /sys/fs/cgroup/rustkube are byte-for-byte the same
#                                listing before/after the agent (whose rt.sock / pod cgroups live elsewhere)
#   dual_uninstall_role_agent    `uninstall --role agent --keep-data`: voter MainPID, config.yaml and binary unchanged
#   dual_reinstall_agent         install-service --agent again (server present): Node Ready, same pod uid Running
#   dual_uninstall_role_server   `uninstall --role server --keep-data`: agent + rt pids, pod processes, hostPort,
#                                rustkube nft tables and /etc/rustkube/agent unchanged while the server is gone
#   dual_reinstall_server        install-service again (agent present): readyz, Node Ready, same pod uid Running
#   dual_plain_uninstall_removes_both  plain `uninstall --keep-data` on the dual-role host = --role all (rc17: an omitted
#                                --role means all, coordinator 2026-12-14): both roles gone, data dirs + /etc kept
#   dual_role_all_keep_data      both roles reinstalled from the kept data, then `uninstall --role all --keep-data`
#   r4 SCOPE (coordinator 2026-12-14): a dual-role host only in the FIXED DEFAULT LAYOUT (default voter/agent roots,
#   socket and TLS, no drop-ins, no symlinked / bind-mounted roots, explicit host-gw in the voter config AND the agent
#   env); everything else refused BEFORE ANY WRITE:
#   dual_datadir_overlap_refused     equal / nested (both ways) / aliased (symlink, ./.., bind) agent roots refused
#   dual_custom_root_refused         a custom, non-overlapping agent --data-dir is refused (r3 allowed it)
#   dual_custom_runtime_socket_refused / dual_custom_raft_tls_dir_refused / dual_unit_dropin_refused /
#   dual_symlinked_root_refused / dual_symlinked_parent_refused / dual_bind_mounted_root_refused
#   dual_token_file_under_etc_rustkube_refused / dual_token_file_missing_refused
#   dual_scratch_unit_dir_refused    a scratch --unit-dir on a dual-role host (fragments only in /etc/systemd/system)
#   dual_old_layout_rt_refused       an active rc16-layout agent rt unit: refused with the stop instruction
#   dual_install_sh_voter_first_identical / dual_install_sh_agent_first_identical  install.sh refused in both orders:
#                                    binary, wrapper, config and units byte-identical
#   dual_datadir_default_taken_refused  voter on /var/lib/rustkube-agent: the agent default is refused
#   dual_datadir_agent_first_refused agent installed first: an overlapping voter data-dir is refused at install
#   dual_vxlan_colocation_refused    vxlan/auto voter config: co-location refused in both orders, hint names host-gw
#   dual_agent_restart_keeps_pods    restarting rustkube-agent keeps the pod processes, restartCount, hostPort
#   dual_reinstall_same_rt_text_no_rt_restart  reinstall with unchanged rt unit text does not restart rt
#   dual_agent_upgrade_keeps_pods    reinstall on another --bin (upgrade): agent restarts, pods kept
#   dual_rt_changed_text_restart_pending  changed rt text: "runtime restart pending" printed, rt not restarted
#   dual_rt_restart_info (INFO)      an rt restart kills pods by design in rc17 (F-328): recorded, not counted
#   dual_reboot_clean            after a reboot (nspawn poweroff + start): no rustkube nft table, no UDP conntrack to
#                                pod IPs, no pod veth, no rustkube process, no unit
# r4 (install-service r4 5acd7d3c, coordinator 2026-12-14), each refusal judged on a FULL on-disk manifest (units +
# drop-ins, /etc/rustkube/**, /usr/local/bin/rustkube*, the agent data dir and scratch roots, mounts) before/after:
#   dual_r4_default_layout_hostgw_full_cycle  both roles (host-gw explicit) installed, restarted, then the rollback
#                                    `uninstall --role all --keep-data` UNATTENDED (stdin /dev/null, no TTY): no prompt, no
#                                    refusal, rc 0, data kept; then a reboot: units gone, data still kept
#   dual_r4_nondefault_root_refused_before_write / dual_r4_symlinked_root_refused / dual_r4_bind_mounted_root_refused /
#   dual_r4_dropin_refused / dual_r4_agent_dropin_refused   refused, manifest unchanged
#   dual_r4_install_sh_both_orders_refusal_untouched  both install.sh orders refused, binary/wrapper/config identical
#   dual_r4_check_and_check_config_mutate_nothing  --check / --check --check-config / --agent --check on the live
#                                    dual-role host: rc 0, nothing changed (no data dirs), unit enablement/activity/MainPIDs
#                                    unchanged; a refused --check-config changes nothing either
#   dual_r4_missing_token_file_error / dual_r4_token_in_removable_tree_refused  (explicit missing; /etc/rustkube,
#                                    /etc/rustkube/agent, the agent data dir)
#   dual_r4_env_quoted_escaped_dollar_refused  quoted / backslash / $ words in agent.env RUSTKUBE_AGENT_ARGS and in
#                                    rustkube.env RUSTKUBE_CONFIG: a fresh agent install, `install-service --check` and
#                                    `uninstall --dry-run` refuse, naming the variable, nothing changed
# r5 (coordinator 2026-12-14: on a dual-role host FIXED per-role paths, every path override refused):
#   dual_r5_voter_config_in_agent_tree_refused       rustkube.env RUSTKUBE_CONFIG -> a voter config under /etc/rustkube/agent
#   dual_r5_pki_symlink_into_agent_tree_refused / dual_r5_pki_bind_into_agent_tree_refused  the voter pki reached
#                                    through a symlink into, and separately a bind mount inside, the agent tree
#   dual_r5_nondefault_bpf_pin_root_refused          --proxy-bpf-pin-root (voter config key, agent env flag)
#   dual_r5_token_bind_alias_of_agent_subdir_refused --token-file through a bind mount aliasing /etc/rustkube/agent
#   dual_r5_vxlan_worker_hostgw_env_refused          the running worker runs vxlan, its agent.env now says host-gw with
#                                    the old mtime (touch -r): a server (re)install is refused
#   dual_r5_install_sh_reused_0750_binary_missing_bindir_nothing_changed  install.sh --binary = the installed 0750 binary,
#                                    --bin-dir missing, refused: manifest + modes + owners unchanged, no bin dir created
#   dual_r5_explicit_path_overrides_refused_before_write  (install-service r5) agent env --data-dir shadowed by a later
#                                    fixed --data-dir, agent env --cni-conf-dir / --kubeconfig, agent --data-dir on the
#                                    command line, voter config cni-bin-dir / kubeconfig: each refused before any write,
#                                    naming the flag (manifest unchanged)
#   dual_old_layout_rt_refused (r5 tightening) the refusal must carry the literal `systemctl stop rustkube-agent-rt` hint
#   dual_token_file_omitted_info     (r4: --token-file optional, the managed file used in place) reported only
# r6 (install-service r6, coordinator 2026-12-14: S1 dual-role uninstall only --role all, S2 fixed removal list, S3 a
# dual-role install verifies both roles' disk configs then (re)starts BOTH roles, no voter argv record, S4 one path table
# incl. logs, S5 install.sh in-place 0644 binary). r6 RETIRES the scoped-uninstall cycle (dual_uninstall_role_agent,
# dual_reinstall_agent, dual_uninstall_role_server, dual_reinstall_server, dual_role_agent_removes_token_copy) for:
#   dual_r6_scoped_uninstall_refused  `uninstall --role agent --keep-data` and `--role server --keep-data` on the live
#                                    dual-role host: refused before any step (manifest, enablement, activity, MainPIDs
#                                    unchanged) with guidance naming --role all; both roles still serve afterwards
#   dual_r6_agent_install_restarts_voter_backend_equals_disk  the voter runs WITHOUT an explicit backend, then its config
#                                    gets `pod-network-backend: host-gw` back with the OLD mtime (live != disk, no mtime
#                                    drift); install-service --agent (no --no-start) must restart the voter (new MainPID,
#                                    started after the install began, i.e. it runs the disk config) and the agent's live
#                                    --pod-network-backend equals agent.env
#   dual_r6_agent_logs_dir_symlink_into_voter_tree_refused  the agent logs dir ($AGLOGS) a symlink into /var/lib/rustkube:
#                                    refused before any write, naming the log path
#   dual_r6_install_sh_binary_is_0644_destination_executable_running  install.sh --binary /usr/local/bin/rustkube where
#                                    that destination already exists at 0644 (same file): rc 0, ends executable, agent active
#   dual_voter_run_cgroup_untouched (r6) compares names/types only: the voter restarts by design (S3)
# r7 (coordinator 2026-12-14, audit2 on r6 ed62f7b6e), on a clean slate after the reboot:
#   dual_r7_r64_cgroup_parent_bind_mount_refused [F-324-R6-4]  agent --check with /sys/fs/cgroup/rustkube-agent bind-mounted
#                                    from a plain dir: refused before any write naming the cgroup; control: accepted unmounted
#   dual_r7_r65_unusable_voter_exe_refused [F-324-R6-5]  the voter runs /opt/old/rustkube, chmod 0644 while running; agent
#                                    --check and the agent install (restarts both) refused naming rustkube.service, voter PID kept
#   dual_r7_r65_unusable_worker_exe_refused [F-324-R6-5]  reversed: the worker runs /opt/old/rustkube; server --check and
#                                    install refused naming the worker unit, its PIDs kept
#   dual_r7_r62_drifted_worker_runtime_voter_check_refused [F-324-R6-2]  a standalone worker on --data-dir /srv/worker, its
#                                    fragments reset to the default ones, runtime left running: voter --check refused; INFO
#                                    control: the same --check after the runtime is stopped
#   dual_r7_r65_rendered_units_type_exec [F-324-R6-5]  every installed unit (server, agent, agent-rt) runs Type=exec, so an
#                                    unstartable binary fails the start job instead of reading as started (NEG r6: Type=simple)
#   dual_old_layout_rt_refused carries [F-324-R6-6] (rc16 worker guidance: refused with the stop instruction)
#   R6-1 (partial discovery: bad-setting / missing fragments) and R6-3 (aliased CNI journal) stay unit-level (not reproduced)
# r8 (install-service r8 ca6fcdc79; r8 got audit2 CHANGES REQUIRED before its pair ran, kept for r9), clean slate, both roles:
#   dual_r8_r71_unloaded_peer_refused [F-324-R7-1]  runtime unit runtime-masked / agent unit without ExecStart (bad-setting):
#                                    server install refused, manifest unchanged
#   dual_r8_r72_empty_argv_element_pending_pid_kept [F-324-R7-2]  running runtime argv with an empty element (` --launch ""`):
#                                    agent install rc 0, "runtime restart pending", runtime pid + start untouched
#   dual_r8_r72_mainpid_churn_refused_unchanged [F-324-R7-2]  runtime restarted every 0.4 s during the install: refused with
#                                    nothing changed (accepted in a stable window = INFO)
#   dual_r8_r73_inactive_runtime_started_once_preflight_unchanged [F-324-R7-3]  runtime stopped: --check leaves it inactive,
#                                    the install starts it once with the unit's ExecStart words, never restarted
#   dual_r8_r74_legacy_peer_rewritten_both_orders [F-324-R7-4]  generated Type=simple voter unit (agent install) and worker
#                                    units (server install) rewritten to the generated Type=exec files, rt pid kept; a hand-edited
#                                    peer refused before any write
#   dual_r8_r77_env_file_symlink_fifo_never_read [F-324-R7-7]  agent.env -> symlink to a FIFO / a FIFO: --check, server
#                                    install and uninstall --dry-run return within 60 s; installs refused, manifest unchanged
#   dual_r8_r75_nested_mount_and_root_swap_untouched [F-324-R7-5] / dual_r8_r76_journal_swap_outside_journal_untouched
#                                    [F-324-R7-6]  uninstall --role all while a tmpfs sits at a child of the worker cgroup parent
#                                    and loops swap the agent root / its CNI journal dir with symlinks to outside trees: the
#                                    outside trees, the nested mount and its marker survive
# NEG (rc16 bytes) is expected to fail from the first case (no --server/--ca-cert/--node-name; F-324 refusal).
# Exit 0 once cases are written (FAIL lines are the verdict), 4 on a setup failure.
set -euo pipefail
B=$1; O=$2; B16=${3:-}   # B16: the rc16 bytes (old-layout rt case); install.sh comes from <bin dir>/install.sh
mkdir -p "$O"; : >"$O/cases.txt"
HERE=$(cd "$(dirname "$0")" && pwd); REPO=$(cd "$HERE/../.." && pwd)
. "$HERE/params.env"
N=rkn1; IP=10.77.0.11; WN=dual-w1; URL=https://$IP:6443
W=/var/tmp/rk-dual; rm -rf "${W:?}"; mkdir -p "$W"; chmod 0700 "$W"
BUSY="docker.io/library/busybox:1.37.0@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec"
log() { echo "$(date -u +%FT%TZ) $*" | tee -a "$O/dualrole.log"; }
# audit2 ledger ids (user rule 2026-12-14; coordinator for install-service r6): counted cases without one are [parity].
# S3 cases are reported INFO (coordinator), keeping their own result: "CASE <id> INFO [S3] result=<PASS|FAIL> ...".
declare -A TAG=([dual_r6_scoped_uninstall_refused]="[F-324-R5-2]" [dual_r6_agent_logs_dir_symlink_into_voter_tree_refused]="[F-324-R5-4]"
  [dual_r6_install_sh_binary_is_0644_destination_executable_running]="[F-324-R5-7]"
  [dual_r7_r62_drifted_worker_runtime_voter_check_refused]="[F-324-R6-2]" [dual_r7_r64_cgroup_parent_bind_mount_refused]="[F-324-R6-4]"
  [dual_r7_r65_unusable_voter_exe_refused]="[F-324-R6-5]" [dual_r7_r65_unusable_worker_exe_refused]="[F-324-R6-5]"
  [dual_r7_r65_rendered_units_type_exec]="[F-324-R6-5]" [dual_old_layout_rt_refused]="[F-324-R6-6]"
  [dual_r8_r71_unloaded_peer_refused]="[F-324-R7-1]" [dual_r8_r72_empty_argv_element_pending_pid_kept]="[F-324-R7-2]"
  [dual_r8_r72_mainpid_churn_refused_unchanged]="[F-324-R7-2]" [dual_r8_r73_inactive_runtime_started_once_preflight_unchanged]="[F-324-R7-3]"
  [dual_r8_r74_legacy_peer_rewritten_both_orders]="[F-324-R7-4]" [dual_r8_r75_nested_mount_and_root_swap_untouched]="[F-324-R7-5]"
  [dual_r8_r76_journal_swap_outside_journal_untouched]="[F-324-R7-6]" [dual_r8_r77_env_file_symlink_fifo_never_read]="[F-324-R7-7]")
declare -A INFOTAG=([dual_r6_agent_install_restarts_voter_backend_equals_disk]="[S3]")
case_line() { local t=""
  if [ -n "${INFOTAG[$1]:-}" ] && [ "$2" != INFO ]; then echo "CASE $1 INFO ${INFOTAG[$1]} result=$2 ${*:3}" | tee -a "$O/cases.txt"; return; fi
  [ "$2" = INFO ] || [ "${1%_info}" != "$1" ] || t="${TAG[$1]:-[parity]} "; echo "CASE $1 $2 $t${*:3}" | tee -a "$O/cases.txt"; }
note() { echo "NOTE $*" | tee -a "$O/cases.txt"; }
die() { log "SETUP FAILED: $*"; exit 4; }
on() { echo "[$N] $1" >>"$O/commands.txt"; ssh -o BatchMode=yes -o ConnectTimeout=10 "$N" 'sudo -n bash -uo pipefail -s' <<<"$1"; }
R=/var/lib/machines/$N
until_true() { local n=$1; shift; for _ in $(seq 1 "$n"); do "$@" >/dev/null 2>&1 && return 0; sleep 1; done; return 1; }
KC=$W/admin.kubeconfig
kc() { "$W/k3s" kubectl --kubeconfig "$KC" --request-timeout=20s "$@"; }
cleanup() { rc=$?
  on "journalctl -u rustkube.service --no-pager | tail -c 400000" >"$O/server.log" 2>&1 || true
  on "journalctl -u rustkube-agent.service -u rustkube-agent-rt.service --no-pager | tail -c 400000" >"$O/agent.log" 2>&1 || true
  [ -s "$KC" ] && kc get nodes,pods,csr -A -o wide >"$O/objects.txt" 2>&1
  rm -f "$KC"; exit $rc; }
trap cleanup EXIT

log "[0] nspawn venue, bytes $(sha256sum "$B/rustkube" | cut -c1-16)"
env RK_NSPAWN_DNS="1.1.1.1 8.8.8.8" bash "$REPO/tools/bench-vs-k3s-baseline/venue/nspawn-setup.sh" >"$O/nspawn-setup.log" 2>&1 || true
grep -q '^SETUP_NSPAWN_OK' "$O/nspawn-setup.log" || die "nspawn venue: $(grep -m1 VENUE_BROKEN "$O/nspawn-setup.log" || tail -n 1 "$O/nspawn-setup.log")"
for m in rkn2 rkn3; do machinectl poweroff "$m" >/dev/null 2>&1 || true; done   # one host is the subject
U=https://github.com/k3s-io/k3s/releases/download/${K3S_VERSION/+/%2B}
curl -fsSLo "$W/k3s" "$U/k3s"; curl -fsSLo "$W/k3s.sums" "$U/sha256sum-amd64.txt"
[ "$(awk '$2=="k3s"{print $1}' "$W/k3s.sums")" = "$(sha256sum "$W/k3s" | cut -c1-64)" ] || die "k3s sha (kubectl)"
chmod 0755 "$W/k3s"
curl -fsSLo "$W/cni.tgz" https://github.com/containernetworking/plugins/releases/download/v1.6.2/cni-plugins-linux-amd64-v1.6.2.tgz
install -d -m 0755 "$R/opt/cni/bin"; tar -xzf "$W/cni.tgz" -C "$R/opt/cni/bin"
install -D -m 0755 "$B/rustkube" "$R/usr/local/bin/rustkube"
for a in rustkube-server-single rustkube-anchor rustkube-rt rustkube-launch; do ln -sfn rustkube "$R/usr/local/bin/$a"; done
on "command -v conntrack >/dev/null || apt-get install -y -q conntrack >/dev/null 2>&1 || true
  command -v nft >/dev/null || apt-get install -y -q nftables >/dev/null; command -v iptables-save >/dev/null || apt-get install -y -q iptables >/dev/null
  mount --make-rshared / || true" || die "node packages"

log "[1] server (disable-agent: true) via install-service, then the bootstrap token per the documented flow"
install -d -m 0700 "$R/etc/rustkube"
cat >"$R/etc/rustkube/config.yaml" <<EOC
disable-agent: true
node-name: cp-$N
data-dir: /var/lib/rustkube
bind-addr: 0.0.0.0:6443
advertise-host: $IP
pod-network-backend: host-gw
EOC
on "rustkube install-service" >"$O/install-server.log" 2>&1 || { cat "$O/install-server.log"; die "install-service (server)"; }
srv_ready() { on "test -s /var/lib/rustkube/admin.kubeconfig && curl -sk -m 5 -o /dev/null -w '%{http_code}' $URL/readyz | grep -qx '[24]0[0-3]'"; }
until_true 240 srv_ready || die "server readyz"
TOK=$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n' | tr -dc 'a-z0-9'); TOK="${TOK:0:6}.$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-16)"
[[ "$TOK" =~ ^[a-z0-9]{6}\.[a-z0-9]{16}$ ]] || die "token shape"
(umask 077; echo "$TOK" >"$R/etc/rustkube/bootstrap-tokens"; echo "$TOK" >"$R/root/rk-join-token")
echo "bootstrap-token-file: /etc/rustkube/bootstrap-tokens" >>"$R/etc/rustkube/config.yaml"
on "systemctl restart rustkube.service" || die "restart server with the token"
sleep 3; until_true 240 srv_ready || die "server readyz after the token restart"
sed "s#server: https://[^ ]*#server: $URL#" "$R/var/lib/rustkube/admin.kubeconfig" >"$KC"; chmod 0600 "$KC"
until_true 60 kc get --raw /readyz || die "admin kubeconfig from the runner"

# Snapshots of everything the agent must not touch.
voter_state() { on 'set +e; echo "pid $(systemctl show -p MainPID --value rustkube.service)"
  echo "cfg $(sha256sum /etc/rustkube/config.yaml | cut -c1-16)"; echo "bin $(sha256sum /usr/local/bin/rustkube | cut -c1-16)"
  echo "unit $(test -f /etc/systemd/system/rustkube.service && sha256sum /etc/systemd/system/rustkube.service | cut -c1-16)"' 2>/dev/null; }
voter_paths() { on 'set +e; find /run/rustkube -printf "%p %y\n" 2>/dev/null | LC_ALL=C sort; find /sys/fs/cgroup/rustkube -type d 2>/dev/null | LC_ALL=C sort; true' 2>/dev/null; }   # r8: "; true" (no voter cgroup without an agent: pipefail made the snapshot fail under set -e, run 49360482991)   # r6: names/types only (S3 restarts the voter)
voter_paths >"$W/voter-paths.before"; voter_state >"$W/voter-state.before"
cp "$W/voter-paths.before" "$O/voter-paths.before.txt"

set +e   # every check below records its own CASE line
AGENV="RUSTKUBE_AGENT_ARGS=\"--node-ip $IP --pod-network-backend host-gw\""   # r4: explicit host-gw in the agent env
agent_env() { install -d -m 0755 "$R/etc/rustkube/agent" && printf '%s\n' "$AGENV" >"$R/etc/rustkube/agent/agent.env"; }
install_agent_start() { # <log>: r6 S3 path, install-service --agent WITHOUT --no-start (it (re)starts both roles)
  agent_env && on "rustkube install-service --agent --server $URL --ca-cert /var/lib/rustkube/pki/ca.crt --token-file /root/rk-join-token --node-name $WN" >"$1" 2>&1; }
install_agent() { # <log> : the real install path. r4 reads agent.env (explicit host-gw) at install time, so it is
  # written first; --no-start then an explicit start keeps the r3 sequence otherwise
  agent_env && on "rustkube install-service --agent --server $URL --ca-cert /var/lib/rustkube/pki/ca.crt --token-file /root/rk-join-token --node-name $WN --no-start" >"$1" 2>&1 \
    && on "systemctl start rustkube-agent-rt.service rustkube-agent.service" >>"$1" 2>&1; }
node_ready() { [ "$(kc get node "$WN" -o 'jsonpath={.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null)" = True ]; }
approve_serving() { kc get csr -o jsonpath='{range .items[*]}{.metadata.name} {.spec.signerName} {.spec.username} {.status.conditions[*].type}{"\n"}{end}' 2>/dev/null \
  | awk -v u="system:node:$WN" '$2=="kubernetes.io/kubelet-serving" && $3==u && NF==3 {print $1}' | while read -r c; do kc certificate approve "$c" >/dev/null 2>&1; echo "$c"; done; }
pod_running() { [ "$(kc get pod -n default "$1" -o 'jsonpath={.status.phase}' 2>/dev/null)" = Running ]; }
logs_ok() { kc logs -n default dr-a 2>/dev/null | grep -qx 'hello-dr'; }
exec_ok() { [ "$(kc exec -n default dr-a -- cat /proc/1/comm 2>/dev/null)" = sleep ]; }
hostport_ok() { [ "$(curl -s -m 5 "http://$IP:31090/" 2>/dev/null)" = dr-hp ]; }

log "[2a] r3 data-dir rules (coordinator 2026-12-14): equal / nested / aliased roots refused in both orders, custom allowed"
cp "$R/etc/rustkube/config.yaml" "$W/config.yaml.orig"
restore_cfg() { cp "$W/config.yaml.orig" "$R/etc/rustkube/config.yaml"; }
set_cfg() { restore_cfg; sed -i "s#^$1: .*#$1: $2#" "$R/etc/rustkube/config.yaml"; }   # never restarts the server
# Every probe prints "rc=N units=N etc=yes|no why=TAG": a refusal only counts when it happens BEFORE anything is written
# (no unit file, no /etc/rustkube/agent) AND names the reason (why=overlap / why=hostgw), never a usage error (why=usage:
# rc16 has no --server/--data-dir at all, which is not the overlap check the case is about).
why_of() { # a parse error is "usage"; a named refusal followed by the usage text is classified by its reason (r3 run
  # 49236342383: "--data-dir /var/lib/rustkube is the server's data dir: give the agent its own" + usage was mis-tagged usage)
  echo 'if grep -Eqi "unexpected argument|unrecognized" /tmp/rk-try.out; then w=usage
    elif grep -qi "host-gw" /tmp/rk-try.out; then w=hostgw
    elif grep -Eqi "default layout|fixed layout|layout|drop-in|symlink|bind|mount|runtime.socket|raft-tls|token.file|systemctl stop|stop " /tmp/rk-try.out; then w=layout
    elif grep -Eqi "data.dir|overlap|nested|inside|alias|same (dir|root|path)|already (used|in use)" /tmp/rk-try.out; then w=overlap
    elif grep -qi "usage:" /tmp/rk-try.out; then w=usage
    elif [ "$rc" = 0 ]; then w=none; else w=other; fi'; }
# r4 (coordinator 2026-12-14): a dual-role host is supported only with unit fragments in /etc/systemd/system, so every
# try uses the DEFAULT unit dir. "units=N" = rustkube* unit files under /etc/systemd/system created or changed by the try;
# whatever a try wrote there is put back afterwards (backup + restore + daemon-reload).
u_pre() { echo 'UB=$(mktemp -d); cp -a /etc/systemd/system/rustkube* "$UB"/ 2>/dev/null; U0=$(cd /etc/systemd/system && sha256sum rustkube*.service 2>/dev/null)'; }
u_post() { echo 'nu=$(diff <(echo "$U0") <(cd /etc/systemd/system && sha256sum rustkube*.service 2>/dev/null) | grep -c "^>")
    if [ "$nu" != 0 ]; then systemctl disable --quiet rustkube-agent.service rustkube-agent-rt.service 2>/dev/null; rm -rf /etc/systemd/system/rustkube-agent*; cp -a "$UB"/rustkube* /etc/systemd/system/ 2>/dev/null; systemctl daemon-reload; fi; rm -rf "${UB:?}"'; }
ag_try() { # <data-dir|-> [extra flags] [prep shell] [token flag]: agent install (default unit dir), never started.
  # The agent env (explicit host-gw) is pre-created; "etc=no" = nothing but that unchanged agent.env under /etc/rustkube/agent.
  local dd=""; [ "$1" = - ] || dd="--data-dir $1"
  local tf=${4---token-file /root/rk-join-token}
  on "rm -rf /etc/rustkube/agent; ${3:-true}; install -d -m 0755 /etc/rustkube/agent; printf '%s\n' '$AGENV' >/etc/rustkube/agent/agent.env; E0=\$(sha256sum /etc/rustkube/agent/agent.env)
    $(u_pre); rustkube install-service --agent --server $URL --ca-cert /var/lib/rustkube/pki/ca.crt $tf --node-name $WN $dd --no-start ${2:-} >/tmp/rk-try.out 2>&1; rc=\$?
    $(why_of); other=\$(find -L /etc/rustkube/agent -mindepth 1 ! -name agent.env 2>/dev/null | wc -l); [ \"\$(sha256sum /etc/rustkube/agent/agent.env 2>/dev/null)\" = \"\$E0\" ] || other=\$((other + 1))
    $(u_post); echo \"rc=\$rc units=\$nu etc=\$([ \"\$other\" = 0 ] && echo no || echo yes) why=\$w\"; cat /tmp/rk-try.out >&2" 2>>"$O/datadir-tries.txt"; }
srv_try() { # server install (default unit dir) next to the installed agent, never started; unit=yes = rustkube.service
  # created or changed (it is restored afterwards)
  on "S0=\$(sha256sum /etc/systemd/system/rustkube.service 2>/dev/null); cp -a /etc/systemd/system/rustkube.service /var/tmp/rk-srv-unit.bak 2>/dev/null
    rustkube install-service --no-start >/tmp/rk-try.out 2>&1; rc=\$?
    $(why_of); su=no; [ \"\$(sha256sum /etc/systemd/system/rustkube.service 2>/dev/null)\" = \"\$S0\" ] || su=yes
    if [ \$su = yes ]; then if [ -e /var/tmp/rk-srv-unit.bak ]; then cp -a /var/tmp/rk-srv-unit.bak /etc/systemd/system/rustkube.service; else rm -f /etc/systemd/system/rustkube.service; fi; systemctl daemon-reload; fi
    echo \"rc=\$rc unit=\$su why=\$w\"; cat /tmp/rk-try.out >&2" 2>>"$O/agent-first.log"; }
refused_ok() { [[ "$1" == "rc="[1-9]*" units=0 etc=no why=$2" ]]; }
refused_any() { [[ "$1" == "rc="[1-9]*" units=0 etc=no why="* ]] && [[ "$1" != *"why=usage"* ]]; }   # r4: any named reason
# r4 full-manifest tries. mf <full|nodata>: remote snippet printing the on-disk manifest ("nodata" for a live dual-role host,
# whose agent data dir changes on its own); ust: unit enablement, activity and MainPIDs.
mf() { local x=""; [ "${1:-full}" = full ] && x=' /var/lib/rustkube-agent /srv/rk-agent-custom /srv/rk-agent-real /srv/rk-agent-bind /srv/rk-tokalias /opt/rk-nobindir'
  printf '%s' 'for p in /etc/systemd/system/rustkube* /etc/rustkube /usr/local/bin/rustkube*'"$x"'; do [ -e "$p" ] || [ -L "$p" ] || continue; find "$p" 2>/dev/null; done | LC_ALL=C sort -u | while read -r f; do if [ -L "$f" ]; then echo "$f L $(readlink "$f")"; elif [ -d "$f" ]; then echo "$f d $(stat -c "%a %U:%G" "$f")"; elif [ ! -f "$f" ]; then echo "$f special $(stat -c "%F %a %U:%G" "$f")"; else echo "$f f $(stat -c "%a %U:%G" "$f") $(sha256sum <"$f" | cut -c1-16)"; fi; done; echo "mounts $(grep -cE " /var/lib/rustkube-agent[ /]| /srv/rk-" /proc/self/mountinfo)"'; }
ust() { printf '%s' 'for u in rustkube.service rustkube-agent.service rustkube-agent-rt.service; do echo "$u $(systemctl is-enabled $u 2>/dev/null) $(systemctl is-active $u 2>/dev/null) $(systemctl show -p MainPID --value $u 2>/dev/null)"; done'; }
mtry() { # <tag> <full|nodata> <restore units 1|0> <prep> <command> -> "rc=N same=yes|no why=TAG" (output: /tmp/rk-try.out on the node)
  local pre=true post=true; if [ "$3" = 1 ]; then pre=$(u_pre); post=$(u_post); fi
  on "$4
    $pre; M0=\$( $(mf "$2") ); S0=\$( $(ust) )
    $5 </dev/null >/tmp/rk-try.out 2>&1; rc=\$?
    $(why_of); M1=\$( $(mf "$2") ); S1=\$( $(ust) )
    diff <(printf '%s\n' \"\$M0\" \"\$S0\") <(printf '%s\n' \"\$M1\" \"\$S1\") >/tmp/rk-try.diff; same=yes; [ -s /tmp/rk-try.diff ] && same=no
    $post; echo \"rc=\$rc same=\$same why=\$w\"; { echo '== $1'; cat /tmp/rk-try.out; echo '-- manifest/unit diff'; cat /tmp/rk-try.diff; } >&2" 2>>"$O/r4-tries.txt"; }
tout() { on 'cat /tmp/rk-try.out' 2>/dev/null | tr '\n' ' ' | cut -c1-"${1:-200}"; }
mrefused() { [[ "$1" == "rc="[1-9]*" same=yes why="* ]] && [[ "$1" != *"why=usage"* ]]; }
msub() { # <tag> <what> <full|nodata> <restore units> <prep> <cmd> [<required output ERE>] [<cleanup>] -> "PASS|FAIL <what>: <probe>: <output>"
  local r o v=FAIL; r=$(mtry "$1" "$3" "$4" "$5" "$6"); o=$(tout)
  mrefused "$r" && { [ -z "${7:-}" ] || grep -Eqi -- "$7" <<<"$o"; } && v=PASS
  [ -n "${8:-}" ] && on "$8" >/dev/null 2>&1
  echo "$v $2: $r: $o"; }
okchk() { # <tag> <what> <cmd>: an accepted --check on the live host: rc 0 and nothing changed
  local r o v=FAIL; r=$(mtry "$1" nodata 0 true "$3"); o=$(tout 160); [[ "$r" == "rc=0 same=yes "* ]] && v=PASS; echo "$v $2: $r: $o"; }
verdict() { local c=$1 v=PASS p w=""; shift; for p in "$@"; do [ "${p%% *}" = PASS ] || v=FAIL; w+="${p#* } | "; done; case_line "$c" "$v" "$w"; }
put_env() { install -d -m 0755 "$R/etc/rustkube/agent"; printf '%s\n' "$1" >"$R/etc/rustkube/agent/agent.env"; }   # written from the runner (nspawn root)
ENVSUB=()   # dual_r4_env_quoted_escaped_dollar_refused sub-checks, from [2d] (fresh installs) and [6] (live host)
L_SQ="RUSTKUBE_AGENT_ARGS=\"--node-ip $IP --pod-network-backend host-gw --cni-bin-dir '/opt/cni/bin'\""
L_DQ="RUSTKUBE_AGENT_ARGS='--node-ip $IP --pod-network-backend host-gw --cni-bin-dir \"/opt/cni/bin\"'"
L_BS="RUSTKUBE_AGENT_ARGS='--node-ip $IP --pod-network-backend host-gw --cni-bin-dir /opt/cni\\bin'"
L_DL="RUSTKUBE_AGENT_ARGS=\"--node-ip $IP --pod-network-backend host-gw --cni-bin-dir \$CNI_DIR/bin\""
on 'mkdir -p /srv; ln -sfn /var/lib/rustkube /srv/rk-alias; mkdir -p /srv/rk-bind && mount --bind /var/lib/rustkube /srv/rk-bind' >/dev/null 2>&1
ov=""; bad=0; for d in /var/lib/rustkube /var/lib/rustkube/agent /var/lib /srv/rk-alias /srv/rk-alias/agent /var/lib/rustkube-agent/../rustkube /var/lib/./rustkube /srv/rk-bind; do
  echo "== $d" >>"$O/datadir-tries.txt"; r=$(ag_try "$d"); ov+="$d:$r; "; refused_any "$r" || bad=$((bad + 1)); done
on 'umount /srv/rk-bind; rm -rf /etc/rustkube/agent' >/dev/null 2>&1
[ "$bad" = 0 ] && case_line dual_datadir_overlap_refused PASS "voter first: every overlapping agent root refused before any write, naming the overlap: $ov" \
  || case_line dual_datadir_overlap_refused FAIL "$bad/8 not refused-before-write-for-overlap: $ov"
echo "== custom" >>"$O/datadir-tries.txt"; cu=$(ag_try /srv/rk-agent-custom); on 'rm -rf /etc/rustkube/agent /srv/rk-agent-custom' >/dev/null 2>&1
refused_any "$cu" && case_line dual_custom_root_refused PASS "/srv/rk-agent-custom refused before any write (r4 default layout only): $cu" || case_line dual_custom_root_refused FAIL "/srv/rk-agent-custom: $cu"
set_cfg data-dir /var/lib/rustkube-agent; echo "== default taken" >>"$O/datadir-tries.txt"; dt=$(ag_try -); restore_cfg; on 'rm -rf /etc/rustkube/agent' >/dev/null 2>&1
refused_any "$dt" && case_line dual_datadir_default_taken_refused PASS "voter data-dir /var/lib/rustkube-agent: agent default refused before any write ($dt)" \
  || case_line dual_datadir_default_taken_refused FAIL "voter data-dir /var/lib/rustkube-agent, agent default: $dt"
# r4 refuses next to a voter whose files changed after it started (mtime): set_cfg / srv_try touched them
vrestart() { on "systemctl restart rustkube.service" >/dev/null 2>&1; sleep 3; until_true 240 srv_ready || log "voter not ready after a drift restart ($1)"; }
vrestart "after the voter-first data-dir probes"
# Agent-first order: the agent units installed for real (default unit dir, --no-start: a scratch --unit-dir fails at
# `systemctl enable` and is invisible to the server check; r3 run 49236342383), then `install-service` (server, scratch
# unit dir, --no-start) with an overlapping data-dir.
agent_env; on "rustkube install-service --agent --server $URL --ca-cert /var/lib/rustkube/pki/ca.crt --token-file /root/rk-join-token --node-name $WN --no-start" >"$O/agent-first.log" 2>&1; afrc=$?
af=""; abad=0; for d in /var/lib/rustkube-agent /var/lib/rustkube-agent/voter /var/lib; do set_cfg data-dir "$d"; r=$(srv_try); af+="$d:$r; "
  [[ "$r" == "rc="[1-9]*" unit=no why="* && "$r" != *why=usage* ]] || abad=$((abad + 1)); done; restore_cfg
[ "$afrc" = 0 ] && [ "$abad" = 0 ] && case_line dual_datadir_agent_first_refused PASS "agent first (default layout): overlapping voter data-dir refused before any write: $af" \
  || case_line dual_datadir_agent_first_refused FAIL "agent install (default layout) rc=$afrc; voter: $af"
log "[2b] r3: co-location needs host-gw: a vxlan/auto voter config refuses the agent, and the server next to an agent"
vx=""; vbad=0; for be in vxlan auto; do set_cfg pod-network-backend "$be"; echo "== $be" >>"$O/datadir-tries.txt"
  r=$(ag_try /srv/rk-vx); vx+="agent-after-$be:$r; "; refused_ok "$r" hostgw || vbad=$((vbad + 1))
  r=$(srv_try); vx+="server-after-agent-$be:$r; "; [[ "$r" == "rc="[1-9]*" unit=no why=hostgw" ]] || vbad=$((vbad + 1)); done; restore_cfg
on "systemctl disable --quiet rustkube-agent.service rustkube-agent-rt.service 2>/dev/null; rm -f /etc/systemd/system/rustkube-agent.service /etc/systemd/system/rustkube-agent-rt.service; systemctl daemon-reload; rm -rf /etc/rustkube/agent /srv/rk-af /srv/rk-vx" >/dev/null 2>&1
log "[2c] r4 scope: everything outside the fixed default layout is refused before any write"
lay() { # <case> <why text> <ag_try args...>
  local id=$1 what=$2 r; shift 2; echo "== $id" >>"$O/datadir-tries.txt"; r=$(ag_try "$@")
  refused_any "$r" && case_line "$id" PASS "$what: refused before any write ($r; $(grep -v '^==' "$O/datadir-tries.txt" | tail -n 3 | tr '\n' ' ' | cut -c1-160))" \
    || case_line "$id" FAIL "$what: $r"; }
# the custom socket goes in the pre-created agent env (ag_try would write the default env)
r=$(on "rm -rf /etc/rustkube/agent; install -d -m 0755 /etc/rustkube/agent; printf '%s\n' 'RUSTKUBE_AGENT_ARGS=\"--node-ip $IP --pod-network-backend host-gw --runtime-socket /run/rk-custom/rt.sock\"' >/etc/rustkube/agent/agent.env; E0=\$(sha256sum /etc/rustkube/agent/agent.env)
  $(u_pre); rustkube install-service --agent --server $URL --ca-cert /var/lib/rustkube/pki/ca.crt --token-file /root/rk-join-token --node-name $WN --no-start >/tmp/rk-try.out 2>&1; rc=\$?
  $(why_of); other=\$(find /etc/rustkube/agent -mindepth 1 ! -name agent.env | wc -l); [ \"\$(sha256sum /etc/rustkube/agent/agent.env)\" = \"\$E0\" ] || other=\$((other + 1))
  $(u_post); echo \"rc=\$rc units=\$nu etc=\$([ \"\$other\" = 0 ] && echo no || echo yes) why=\$w\"; cat /tmp/rk-try.out >&2" 2>>"$O/datadir-tries.txt")
refused_any "$r" && case_line dual_custom_runtime_socket_refused PASS "agent env --runtime-socket /run/rk-custom/rt.sock: refused before any write ($r)" \
  || case_line dual_custom_runtime_socket_refused FAIL "agent env --runtime-socket /run/rk-custom/rt.sock: $r"
echo "raft-tls-dir: /etc/rk-custom-tls" >>"$R/etc/rustkube/config.yaml"
lay dual_custom_raft_tls_dir_refused "voter config raft-tls-dir: /etc/rk-custom-tls" -; restore_cfg
on 'install -d /etc/systemd/system/rustkube.service.d; printf "[Service]\nEnvironment=RK_REH_DROPIN=1\n" >/etc/systemd/system/rustkube.service.d/10-reh.conf; systemctl daemon-reload' >/dev/null 2>&1
lay dual_unit_dropin_refused "a drop-in on rustkube.service (not restarted)" -
on 'rm -rf /etc/systemd/system/rustkube.service.d; systemctl daemon-reload' >/dev/null 2>&1
lay dual_symlinked_root_refused "/var/lib/rustkube-agent a symlink to /srv/rk-agent-real" - "" "rm -rf /var/lib/rustkube-agent; mkdir -p /srv/rk-agent-real; ln -sfn /srv/rk-agent-real /var/lib/rustkube-agent"
on 'rm -f /var/lib/rustkube-agent; rm -rf /srv/rk-agent-real' >/dev/null 2>&1
lay dual_symlinked_parent_refused "/etc/rustkube/agent a symlink to /srv/rk-etc-agent" - "" "mkdir -p /srv/rk-etc-agent; ln -sfn /srv/rk-etc-agent /etc/rustkube/agent"
on 'rm -f /etc/rustkube/agent; rm -rf /srv/rk-etc-agent /etc/rustkube/agent' >/dev/null 2>&1
lay dual_bind_mounted_root_refused "/var/lib/rustkube-agent bind-mounted from /srv/rk-agent-bind" - "" "mkdir -p /srv/rk-agent-bind /var/lib/rustkube-agent; mount --bind /srv/rk-agent-bind /var/lib/rustkube-agent"
on 'umount /var/lib/rustkube-agent; rm -rf /srv/rk-agent-bind /var/lib/rustkube-agent' >/dev/null 2>&1
on 'install -m 0600 /root/rk-join-token /etc/rustkube/reh-join-token' >/dev/null 2>&1
lay dual_token_file_under_etc_rustkube_refused "--token-file /etc/rustkube/reh-join-token" - "" "true" "--token-file /etc/rustkube/reh-join-token"
on 'rm -f /etc/rustkube/reh-join-token' >/dev/null 2>&1
r=$(ag_try - "" "true" " "); case_line dual_token_file_omitted_info INFO "no --token-file (r4: optional, the managed /etc/rustkube/agent/join-token used in place): $r"
# r4: a scratch --unit-dir on a dual-role host is outside the supported layout: refused, nothing written (scratch dir empty)
r=$(on "rm -rf /etc/rustkube/agent; install -d -m 0755 /etc/rustkube/agent; printf '%s\n' '$AGENV' >/etc/rustkube/agent/agent.env; E0=\$(sha256sum /etc/rustkube/agent/agent.env)
  T=\$(mktemp -d); $(u_pre); rustkube install-service --agent --server $URL --ca-cert /var/lib/rustkube/pki/ca.crt --token-file /root/rk-join-token --node-name $WN --unit-dir \$T --no-start >/tmp/rk-try.out 2>&1; rc=\$?
  $(why_of); other=\$(find /etc/rustkube/agent -mindepth 1 ! -name agent.env | wc -l); [ \"\$(sha256sum /etc/rustkube/agent/agent.env)\" = \"\$E0\" ] || other=\$((other + 1))
  $(u_post); echo \"rc=\$rc units=\$((nu + \$(ls \$T | wc -l))) etc=\$([ \"\$other\" = 0 ] && echo no || echo yes) why=\$w\"; rm -rf \"\${T:?}\"; cat /tmp/rk-try.out >&2" 2>>"$O/datadir-tries.txt")
refused_any "$r" && case_line dual_scratch_unit_dir_refused PASS "--unit-dir <scratch> on a dual-role host: refused before any write ($r)" \
  || case_line dual_scratch_unit_dir_refused FAIL "--unit-dir <scratch> on a dual-role host: $r"
log "[2d] r4: refusals before ANY write, judged on the full on-disk manifest"
vrestart "before [2d]"   # the [2a]-[2c] srv_try probes rewrote rustkube.service (same text, new mtime)
AGPREP="rm -rf /etc/rustkube/agent; install -d -m 0755 /etc/rustkube/agent; printf '%s\n' '$AGENV' >/etc/rustkube/agent/agent.env"
AGB="rustkube install-service --agent --server $URL --ca-cert /var/lib/rustkube/pki/ca.crt --node-name $WN --no-start"
AGCMD="$AGB --token-file /root/rk-join-token"
DROPIN="printf '[Service]\nEnvironment=RK_REH_DROPIN=1\n'"
verdict dual_r4_nondefault_root_refused_before_write "$(msub nondefault "agent --data-dir /srv/rk-agent-custom" full 1 "$AGPREP; rm -rf /srv/rk-agent-custom" "$AGCMD --data-dir /srv/rk-agent-custom" "" "rm -rf /srv/rk-agent-custom /etc/rustkube/agent")"
verdict dual_r4_symlinked_root_refused "$(msub symroot "/var/lib/rustkube-agent -> /srv/rk-agent-real" full 1 "$AGPREP; rm -rf /var/lib/rustkube-agent; mkdir -p /srv/rk-agent-real; ln -sfn /srv/rk-agent-real /var/lib/rustkube-agent" "$AGCMD" "" "rm -f /var/lib/rustkube-agent; rm -rf /srv/rk-agent-real /etc/rustkube/agent")"
verdict dual_r4_bind_mounted_root_refused "$(msub bindroot "/var/lib/rustkube-agent bind-mounted from /srv/rk-agent-bind (same fs)" full 1 "$AGPREP; mkdir -p /srv/rk-agent-bind /var/lib/rustkube-agent; mount --bind /srv/rk-agent-bind /var/lib/rustkube-agent" "$AGCMD" "" "umount /var/lib/rustkube-agent; rm -rf /srv/rk-agent-bind /var/lib/rustkube-agent /etc/rustkube/agent")"
verdict dual_r4_dropin_refused "$(msub dropin-server "drop-in on rustkube.service" full 1 "$AGPREP; install -d /etc/systemd/system/rustkube.service.d; $DROPIN >/etc/systemd/system/rustkube.service.d/10-reh.conf; systemctl daemon-reload" "$AGCMD" "" "rm -rf /etc/systemd/system/rustkube.service.d /etc/rustkube/agent; systemctl daemon-reload")"
verdict dual_r4_agent_dropin_refused "$(msub dropin-agent "drop-in for rustkube-agent.service present before the agent install" full 1 "$AGPREP; install -d /etc/systemd/system/rustkube-agent.service.d; $DROPIN >/etc/systemd/system/rustkube-agent.service.d/10-reh.conf; systemctl daemon-reload" "$AGCMD" "" "rm -rf /etc/systemd/system/rustkube-agent.service.d /etc/rustkube/agent; systemctl daemon-reload")"
verdict dual_r4_missing_token_file_error "$(msub tokmissing "explicit --token-file /root/rk-no-such-token" full 1 "$AGPREP; rm -f /root/rk-no-such-token" "$AGB --token-file /root/rk-no-such-token" "rk-no-such-token" "rm -rf /etc/rustkube/agent")"
verdict dual_r4_token_in_removable_tree_refused \
  "$(msub tok-etc "--token-file /etc/rustkube/op-join-token" full 1 "$AGPREP; install -m 0600 /root/rk-join-token /etc/rustkube/op-join-token" "$AGB --token-file /etc/rustkube/op-join-token" "uninstall|remov" "rm -f /etc/rustkube/op-join-token; rm -rf /etc/rustkube/agent")" \
  "$(msub tok-agentetc "--token-file /etc/rustkube/agent/op-token" full 1 "$AGPREP; install -m 0600 /root/rk-join-token /etc/rustkube/agent/op-token" "$AGB --token-file /etc/rustkube/agent/op-token" "uninstall|remov" "rm -rf /etc/rustkube/agent")" \
  "$(msub tok-data "--token-file /var/lib/rustkube-agent/op-token (agent data dir)" full 1 "$AGPREP; install -d -m 0700 /var/lib/rustkube-agent; install -m 0600 /root/rk-join-token /var/lib/rustkube-agent/op-token" "$AGB --token-file /var/lib/rustkube-agent/op-token" "uninstall|remov" "rm -rf /var/lib/rustkube-agent /etc/rustkube/agent")"
# (f) a fresh agent install next to the voter reads agent.env RUSTKUBE_AGENT_ARGS (the agent unit's $VAR) and the
# voter's rustkube.env RUSTKUBE_CONFIG: quoted / escaped / $ words refused, naming the variable
for lv in SQ:"$L_SQ" DQ:"$L_DQ" BS:"$L_BS" DL:"$L_DL"; do put_env "${lv#*:}"
  ENVSUB+=("$(msub "env-install-${lv%%:*}" "install-service --agent, agent.env ${lv#*:}" full 1 true "$AGCMD" "RUSTKUBE_AGENT_ARGS|plain word" "rm -rf /etc/rustkube/agent")"); done
for cv in SQ:"RUSTKUBE_CONFIG=\"'/etc/rustkube/config.yaml'\"" DL:"RUSTKUBE_CONFIG=\$RK_ETC/config.yaml" BS:"RUSTKUBE_CONFIG=/etc/rustkube/config\\.yaml"; do
  printf '%s\n' "${cv#*:}" >"$R/etc/rustkube/rustkube.env"
  ENVSUB+=("$(msub "senv-install-${cv%%:*}" "install-service --agent, rustkube.env ${cv#*:}" full 1 "$AGPREP" "$AGCMD" "RUSTKUBE_CONFIG|plain word|rustkube.env" "rm -rf /etc/rustkube/agent")"); done
rm -f "$R/etc/rustkube/rustkube.env"
log "[2e] r5: fixed per-role paths on a dual-role host, every override refused before any write"
# voter config inside the agent tree (named by rustkube.env RUSTKUBE_CONFIG)
cp -a "$R/etc/rustkube/config.yaml" "$W/r5-cfg.bak"
verdict dual_r5_voter_config_in_agent_tree_refused "$(msub r5-cfg-in-agent "RUSTKUBE_CONFIG=/etc/rustkube/agent/voter-config.yaml" full 1 "$AGPREP; cp -a /etc/rustkube/config.yaml /etc/rustkube/agent/voter-config.yaml; echo RUSTKUBE_CONFIG=/etc/rustkube/agent/voter-config.yaml >/etc/rustkube/rustkube.env" "$AGCMD" "" "rm -f /etc/rustkube/rustkube.env; rm -rf /etc/rustkube/agent")"
# the voter pki through a symlink into the agent tree (moved back afterwards), and a bind mount of it inside the agent tree
verdict dual_r5_pki_symlink_into_agent_tree_refused "$(msub r5-pki-symlink "/var/lib/rustkube/pki -> /var/lib/rustkube-agent/voter-pki" full 1 "$AGPREP; install -d -m 0700 /var/lib/rustkube-agent; cp -a /var/lib/rustkube/pki /var/lib/rustkube-agent/voter-pki && mv /var/lib/rustkube/pki /var/lib/rustkube/pki.r5bak && ln -s /var/lib/rustkube-agent/voter-pki /var/lib/rustkube/pki" "$AGCMD" "" "if [ -L /var/lib/rustkube/pki ] && [ -d /var/lib/rustkube/pki.r5bak ]; then rm -f /var/lib/rustkube/pki && mv /var/lib/rustkube/pki.r5bak /var/lib/rustkube/pki; fi; rm -rf /var/lib/rustkube-agent /etc/rustkube/agent")"
on 'test -d /var/lib/rustkube/pki && ! test -L /var/lib/rustkube/pki' >/dev/null 2>&1 || die "voter pki not restored after the r5 symlink probe"
verdict dual_r5_pki_bind_into_agent_tree_refused "$(msub r5-pki-bind "/var/lib/rustkube/pki bind-mounted at /var/lib/rustkube-agent/voter-pki" full 1 "$AGPREP; install -d -m 0700 /var/lib/rustkube-agent/voter-pki; mount --bind /var/lib/rustkube/pki /var/lib/rustkube-agent/voter-pki" "$AGCMD" "" "umount /var/lib/rustkube-agent/voter-pki; rm -rf /var/lib/rustkube-agent /etc/rustkube/agent")"
# a non-default proxy-bpf-pin-root: the voter config key, then the agent env flag
echo "proxy-bpf-pin-root: /sys/fs/bpf/rk-r5-pins" >>"$R/etc/rustkube/config.yaml"
B1=$(msub r5-bpf-voter "voter config proxy-bpf-pin-root: /sys/fs/bpf/rk-r5-pins" full 1 "$AGPREP" "$AGCMD" "" "rm -rf /etc/rustkube/agent")
cp -a "$W/r5-cfg.bak" "$R/etc/rustkube/config.yaml"
put_env "RUSTKUBE_AGENT_ARGS=\"--node-ip $IP --pod-network-backend host-gw --proxy-bpf-pin-root /sys/fs/bpf/rk-r5-pins\""
B2=$(msub r5-bpf-agent "agent env --proxy-bpf-pin-root /sys/fs/bpf/rk-r5-pins" full 1 true "$AGCMD" "" "rm -rf /etc/rustkube/agent")
verdict dual_r5_nondefault_bpf_pin_root_refused "$B1" "$B2"
# install-service r5 (coordinator 2026-12-14): ANY explicit path override on a dual-role host is refused before any write,
# naming the flag; an explicit FIXED value is no override (not probed here: it would install)
P1="RUSTKUBE_AGENT_ARGS=\"--node-ip $IP --pod-network-backend host-gw --data-dir /srv/rk-w --data-dir /var/lib/rustkube-agent\""
put_env "$P1"; X1=$(msub r5-ov-shadowed "agent env --data-dir /srv/rk-w shadowed by a later --data-dir /var/lib/rustkube-agent" full 1 true "$AGCMD" "data-dir" "rm -rf /etc/rustkube/agent /srv/rk-w")
put_env "RUSTKUBE_AGENT_ARGS=\"--node-ip $IP --pod-network-backend host-gw --cni-conf-dir /etc/cni/net.d\""
X2=$(msub r5-ov-cniconf "agent env --cni-conf-dir /etc/cni/net.d" full 1 true "$AGCMD" "cni-conf-dir" "rm -rf /etc/rustkube/agent")
put_env "RUSTKUBE_AGENT_ARGS=\"--node-ip $IP --pod-network-backend host-gw --kubeconfig /etc/rustkube/agent/other.kubeconfig\""
X3=$(msub r5-ov-kubeconfig "agent env --kubeconfig /etc/rustkube/agent/other.kubeconfig" full 1 true "$AGCMD" "kubeconfig" "rm -rf /etc/rustkube/agent")
X4=$(msub r5-ov-agent-flag "agent install-service --data-dir /srv/rk-w2 (command line)" full 1 "$AGPREP" "$AGCMD --data-dir /srv/rk-w2" "data-dir" "rm -rf /etc/rustkube/agent /srv/rk-w2")
echo "cni-bin-dir: /opt/cni/bin" >>"$R/etc/rustkube/config.yaml"
X5=$(msub r5-ov-voter-cnibin "voter config cni-bin-dir: /opt/cni/bin" full 1 "$AGPREP" "$AGCMD" "cni-bin-dir" "rm -rf /etc/rustkube/agent")
cp -a "$W/r5-cfg.bak" "$R/etc/rustkube/config.yaml"
echo "kubeconfig: /var/lib/rustkube/other.kubeconfig" >>"$R/etc/rustkube/config.yaml"
X6=$(msub r5-ov-voter-kubeconfig "voter config kubeconfig: /var/lib/rustkube/other.kubeconfig" full 1 "$AGPREP" "$AGCMD" "kubeconfig" "rm -rf /etc/rustkube/agent")
cp -a "$W/r5-cfg.bak" "$R/etc/rustkube/config.yaml"
verdict dual_r5_explicit_path_overrides_refused_before_write "$X1" "$X2" "$X3" "$X4" "$X5" "$X6"
# the token file through a bind mount aliasing an agent subdirectory
verdict dual_r5_token_bind_alias_of_agent_subdir_refused "$(msub r5-tok-alias "--token-file /srv/rk-tokalias/op-token (bind alias of /etc/rustkube/agent)" full 1 "$AGPREP; install -m 0600 /root/rk-join-token /etc/rustkube/agent/op-token; install -d -m 0700 /srv/rk-tokalias; mount --bind /etc/rustkube/agent /srv/rk-tokalias" "$AGB --token-file /srv/rk-tokalias/op-token" "" "umount /srv/rk-tokalias; rm -rf /srv/rk-tokalias /etc/rustkube/agent")"
# r6 S4: one path table incl. logs. The agent logs dir as a symlink into the voter tree is refused before any write.
# AGLOGS = the agent's log root. Re-checked on pin (ed62f7b6e crates/rustkube/src/colocation.rs AGENT_LOGS_DIR):
# /var/lib/rustkube-agent/logs. The probe creates /var/lib/rustkube-agent for it; the cleanup removes it again (no agent yet).
AGLOGS=${RK_R6_AGENT_LOGS_DIR:-/var/lib/rustkube-agent/logs}
verdict dual_r6_agent_logs_dir_symlink_into_voter_tree_refused "$(msub r6-logs-symlink "$AGLOGS -> /var/lib/rustkube/rk-r6-logs (voter tree)" full 1 "$AGPREP; install -d -m 0755 /var/lib/rustkube/rk-r6-logs; if [ -e $AGLOGS ] && ! [ -L $AGLOGS ]; then mv $AGLOGS $AGLOGS.r6bak; fi; install -d \$(dirname $AGLOGS); ln -sfn /var/lib/rustkube/rk-r6-logs $AGLOGS" "$AGCMD" "log" "rm -f $AGLOGS; if [ -e $AGLOGS.r6bak ]; then mv $AGLOGS.r6bak $AGLOGS; fi; rm -rf /var/lib/rustkube/rk-r6-logs /etc/rustkube/agent; case $AGLOGS in /var/lib/rustkube-agent/*) rm -rf /var/lib/rustkube-agent ;; esac")"
on "test -L $AGLOGS" >/dev/null 2>&1 && die "agent logs dir symlink not removed after the r6 probe"
# the voter's env and config were touched by the probes above (restored): restart it so no later install sees drift
on "systemctl restart rustkube.service" >/dev/null 2>&1; sleep 3; until_true 240 srv_ready || log "voter not ready after the [2d] restart"
if [ -n "$B16" ] && [ -x "$B16/rustkube" ]; then
  install -D -m 0755 "$B16/rustkube" "$R/root/rk16/rustkube"
  on "echo unused | install -m 0600 /dev/stdin /etc/rustkube/join-token; T=\$(mktemp -d); /root/rk16/rustkube install-service --agent --join $URL --unit-dir \$T --no-start >/dev/null 2>&1 || true
    test -s \$T/rustkube-agent-rt.service && sed 's#/usr/local/bin/rustkube#/root/rk16/rustkube#g' \$T/rustkube-agent-rt.service >/etc/systemd/system/rustkube-agent-rt.service
    systemctl daemon-reload; systemctl start rustkube-agent-rt.service; sleep 3; systemctl is-active rustkube-agent-rt.service; rm -rf \"\${T:?}\"" >"$O/old-rt.log" 2>&1
  oa=$(tail -n 1 "$O/old-rt.log")
  r=$(ag_try -)
  st=$(on 'grep -c -F "systemctl stop rustkube-agent-rt" /tmp/rk-try.out' 2>/dev/null)
  if [ "$oa" != active ]; then case_line dual_old_layout_rt_refused INFO "the rc16-layout rt unit did not stay active ($oa): not exercised"
  elif refused_any "$r" && [ "${st:-0}" -ge 1 ]; then case_line dual_old_layout_rt_refused PASS "active rc16-layout rt: refused before any write with a stop instruction ($r)"
  else case_line dual_old_layout_rt_refused FAIL "active rc16-layout rt: $r; stop instruction lines: ${st:-0}; $(on 'head -c 300 /tmp/rk-try.out' | tr '\n' ' ')"; fi
  on 'systemctl stop rustkube-agent-rt.service; rm -f /etc/systemd/system/rustkube-agent-rt.service /etc/rustkube/join-token; systemctl daemon-reload; rm -rf /root/rk16 /etc/rustkube/agent
    rm -f /run/rustkube/rt.sock' >/dev/null 2>&1   # the rc16-layout rt shared /run/rustkube: its socket would read as a voter node
else case_line dual_old_layout_rt_refused INFO "no rc16 bytes given: not exercised"; fi
# install.sh refused in both orders: binary, wrapper, config and units byte-identical
snap_files() { on 'set +e; for f in $(ls -d /usr/local/bin/rustkube* /etc/rustkube /etc/systemd/system/rustkube* 2>/dev/null); do find "$f" \( -type f -o -type l \) 2>/dev/null; done | LC_ALL=C sort -u | while read -r f; do
    if [ -L "$f" ]; then echo "$f -> $(readlink "$f")"; else echo "$f $(sha256sum <"$f" | cut -c1-16) $(stat -c %a "$f")"; fi; done'; }
ISH="$B/install.sh"; ISH_VF="not run"; ISH_AF="not run"
if [ -s "$ISH" ]; then
  install -D -m 0644 "$ISH" "$R/root/rk-install.sh"; cp "$B/rustkube" "$R/root/rk-new-rustkube"; printf 'x' >>"$R/root/rk-new-rustkube"; chmod 0755 "$R/root/rk-new-rustkube"
  sed -i '/^pod-network-backend:/d' "$R/etc/rustkube/config.yaml"   # refusal trigger: the voter config lacks explicit host-gw
  s0=$(snap_files)
  on "sh /root/rk-install.sh --binary /root/rk-new-rustkube --join $URL --ca-cert /var/lib/rustkube/pki/ca.crt --token-file /root/rk-join-token --node-name $WN --no-start" >"$O/install-sh-voter-first.log" 2>&1; irc=$?
  s1=$(snap_files); restore_cfg
  ISH_VF="rc=$irc identical=$([ "$s0" = "$s1" ] && echo yes || echo no)"
  [ "$irc" != 0 ] && [ "$s0" = "$s1" ] && case_line dual_install_sh_voter_first_identical PASS "install.sh agent next to a voter without explicit host-gw: rc=$irc, binary/wrapper/config/units identical ($(wc -l <<<"$s0") files)" \
    || case_line dual_install_sh_voter_first_identical FAIL "rc=$irc; changed: $(diff <(echo "$s0") <(echo "$s1") | grep '^[<>]' | head -6 | tr '\n' ' '); $(tail -c 200 "$O/install-sh-voter-first.log" | tr '\n' ' ')"
  on 'rm -rf /etc/rustkube/agent' >/dev/null 2>&1
  # r5: install.sh reusing the installed binary (--binary = /usr/local/bin/rustkube, mode 0750) with a missing --bin-dir,
  # refused (voter config without explicit host-gw): manifest, modes and owners unchanged, the bin dir not created
  sed -i '/^pod-network-backend:/d' "$R/etc/rustkube/config.yaml"
  on 'chmod 0750 /usr/local/bin/rustkube; rm -rf /opt/rk-nobindir' >/dev/null 2>&1
  r=$(msub r5-ish-0750 "install.sh --binary /usr/local/bin/rustkube (0750) --bin-dir /opt/rk-nobindir (missing)" full 1 true "sh /root/rk-install.sh --binary /usr/local/bin/rustkube --bin-dir /opt/rk-nobindir --join $URL --ca-cert /var/lib/rustkube/pki/ca.crt --token-file /root/rk-join-token --node-name $WN --no-start" "" "rm -rf /etc/rustkube/agent /opt/rk-nobindir")
  m750=$(on 'stat -c "%a %U:%G" /usr/local/bin/rustkube' 2>/dev/null)
  restore_cfg; on 'chmod 0755 /usr/local/bin/rustkube' >/dev/null 2>&1
  [ "$m750" = "750 root:root" ] || r="FAIL ${r#* } (binary mode/owner after: $m750)"
  verdict dual_r5_install_sh_reused_0750_binary_missing_bindir_nothing_changed "$r"
else case_line dual_install_sh_voter_first_identical INFO "no install.sh in the kit: not exercised"
  case_line dual_r5_install_sh_reused_0750_binary_missing_bindir_nothing_changed FAIL "no install.sh in the kit"; fi
[ "$vbad" = 0 ] && case_line dual_vxlan_colocation_refused PASS "refused before any write with a host-gw hint, both orders: $vx" \
  || case_line dual_vxlan_colocation_refused FAIL "$vbad/4 not refused-with-host-gw-hint: $vx"
# r4 install-service refuses next to a running unit whose files changed after it started (colocation::not_drifted,
# mtime): the probes above rewrote config.yaml (restored), so restart the voter before the real installs
on "systemctl restart rustkube.service" >/dev/null 2>&1; sleep 3; until_true 240 srv_ready || log "voter not ready after the post-probe restart"
on 'systemctl is-active rustkube.service' >/dev/null 2>&1 && kc get --raw /readyz >/dev/null 2>&1 || die "the live server was disturbed by the refusal probes"
log "[2] case 1: install-service --agent next to the voter (r6 S3: live voter backend != disk, the install restarts both)"
AGENT_OK=0
# the voter runs WITHOUT an explicit backend (live), then the disk config regains host-gw with the OLD mtime (no mtime drift)
cp -a "$R/etc/rustkube/config.yaml" "$W/r6-cfg.ref"
sed -i '/^pod-network-backend:/d' "$R/etc/rustkube/config.yaml"
on "systemctl restart rustkube.service" >/dev/null 2>&1; sleep 3; until_true 240 srv_ready || log "voter not ready after the r6 no-backend restart"
V0=$(on 'systemctl show -p MainPID --value rustkube.service' 2>/dev/null)
cp "$W/r6-cfg.ref" "$R/etc/rustkube/config.yaml"; touch -r "$W/r6-cfg.ref" "$R/etc/rustkube/config.yaml"
T_I=$(date +%s)
install_agent_start "$O/install-agent.log"; IRC=$?
until_true 240 srv_ready; V1=$(on 'systemctl show -p MainPID --value rustkube.service' 2>/dev/null)
VS=$(on "date -d \"\$(systemctl show -p ExecMainStartTimestamp --value rustkube.service)\" +%s" 2>/dev/null | tail -1)
CM=$(stat -c %Y "$R/etc/rustkube/config.yaml"); DISK=$(sed -n 's/^pod-network-backend: *//p' "$R/etc/rustkube/config.yaml")
on "systemctl start rustkube-agent-rt.service rustkube-agent.service" >>"$O/install-agent.log" 2>&1   # no-op when r6 started them
until_true 240 node_ready
ALIVE=$(on 'tr "\0" " " </proc/$(systemctl show -p MainPID --value rustkube-agent.service)/cmdline 2>/dev/null' | grep -o 'pod-network-backend [a-z-]*' | tail -1)
AENV=$(grep -o 'pod-network-backend [a-z-]*' "$R/etc/rustkube/agent/agent.env" | tail -1)
VJ=$(on "journalctl -u rustkube.service --since @$T_I --no-pager 2>/dev/null | grep -ioE 'backend[^,;]{0,40}' | sort -u | head -3" 2>/dev/null | tr '\n' ' ')
s3="install rc=$IRC; voter MainPID $V0 -> $V1, started @${VS:-?} (install began @$T_I, config mtime @$CM, disk backend '${DISK:-none}'); agent live '${ALIVE:-?}' vs agent.env '${AENV:-?}'; voter journal: ${VJ:-none}"
if [ "$IRC" = 0 ] && [ -n "$V1" ] && [ "$V1" != 0 ] && [ "$V1" != "$V0" ] && [ "${VS:-0}" -ge "$T_I" ] && [ "${VS:-0}" -ge "$CM" ] && [ "$DISK" = host-gw ] \
   && [ -n "$ALIVE" ] && [ "$ALIVE" = "$AENV" ] && node_ready; then case_line dual_r6_agent_install_restarts_voter_backend_equals_disk PASS "$s3"
else case_line dual_r6_agent_install_restarts_voter_backend_equals_disk FAIL "$s3; $(tail -c 250 "$O/install-agent.log" | tr '\n' ' ')"; fi
if [ "$IRC" = 0 ] && node_ready; then
  kc apply -f - >/dev/null 2>&1 <<EOF
apiVersion: v1
kind: Pod
metadata: {name: dr-a, namespace: default}
spec:
  nodeSelector: {kubernetes.io/hostname: $WN}
  terminationGracePeriodSeconds: 2
  containers: [{name: c, image: "$BUSY", command: ["sh", "-c", "echo hello-dr; exec sleep 1000000"]}]
---
apiVersion: v1
kind: Pod
metadata: {name: dr-hp, namespace: default}
spec:
  nodeSelector: {kubernetes.io/hostname: $WN}
  terminationGracePeriodSeconds: 2
  containers: [{name: c, image: "$BUSY", command: ["sh", "-c", "mkdir -p /www && echo dr-hp > /www/index.html && exec httpd -f -p 8080 -h /www"], ports: [{containerPort: 8080, hostPort: 31090}]}]
EOF
  until_true 240 pod_running dr-a; until_true 120 pod_running dr-hp
  for _ in $(seq 1 60); do approve_serving >>"$O/approved-csrs.txt"; logs_ok && exec_ok && break; sleep 2; done
  UID_A=$(kc get pod -n default dr-a -o 'jsonpath={.metadata.uid}' 2>/dev/null)
  if logs_ok && exec_ok; then AGENT_OK=1; case_line dual_agent_joins_logs_exec PASS "Node $WN Ready via install-service --agent; logs + exec on dr-a after serving CSR approval ($(wc -l <"$O/approved-csrs.txt") approved)"
  else case_line dual_agent_joins_logs_exec FAIL "Node Ready, pods $(kc get pods -n default --no-headers 2>&1 | awk '{print $1":"$3}' | tr '\n' ' '); logs_ok=$(logs_ok && echo y || echo n) exec_ok=$(exec_ok && echo y || echo n)"; fi
else case_line dual_agent_joins_logs_exec FAIL "agent did not join: $(tr '\n' ' ' <"$O/install-agent.log" | cut -c1-400); node: $(kc get node "$WN" --no-headers 2>&1 | head -1)"; fi
cp "$O/install-agent.log" "$O/install-agent-1.log" 2>/dev/null

log "[3] cases 2 + 3: token exposure, file modes, voter paths"
if [ "$AGENT_OK" = 1 ] || on "test -e /etc/systemd/system/rustkube-agent.service" >/dev/null 2>&1; then
  hits=$(on "set +e; T=\$(cat /root/rk-join-token)
    for f in /etc/systemd/system/rustkube*.service /etc/systemd/system/rustkube*.service.d/*; do [ -f \"\$f\" ] && grep -qF \"\$T\" \"\$f\" && echo \"unit:\$f\"; done
    systemctl show rustkube-agent.service rustkube-agent-rt.service rustkube.service 2>/dev/null | grep -qF \"\$T\" && echo systemctl-show
    for p in /proc/[0-9]*; do tr '\\0' ' ' <\$p/cmdline 2>/dev/null | grep -qF \"\$T\" && echo \"cmdline:\${p#/proc/}:\$(cat \$p/comm)\"; done
    grep -qF \"\$T\" /etc/rustkube/agent/bootstrap-kubeconfig 2>/dev/null && echo kubeconfig-body
    grep -qF \"\${T#*.}\" /etc/rustkube/agent/bootstrap-kubeconfig 2>/dev/null && echo kubeconfig-secret-half
    true")
  [ -z "$hits" ] && case_line dual_token_not_exposed PASS "token absent from units, systemctl show, every /proc/*/cmdline and the bootstrap kubeconfig body" \
    || case_line dual_token_not_exposed FAIL "token found: $(echo "$hits" | tr '\n' ' ')"
  # r3 contract (coordinator 2026-12-14): the token is COPIED to the managed /etc/rustkube/agent/join-token (0600 root) and
  # the bootstrap kubeconfig's tokenFile points there; the operator's original stays where it was.
  modes=$(on "set +e; TF=\$(sed -n 's/^ *tokenFile: *\"\\{0,1\\}\\([^\"]*\\)\"\\{0,1\\} *\$/\\1/p' /etc/rustkube/agent/bootstrap-kubeconfig | head -1)
    echo \"tokenFile=\$TF\"; stat -c '%n %a %U' /etc/rustkube/agent/join-token /etc/rustkube/agent/bootstrap-kubeconfig /etc/rustkube/agent/cluster-ca.crt 2>&1
    cmp -s /etc/rustkube/agent/join-token /root/rk-join-token && echo copy-equals-original || echo copy-differs" | tr '\n' ' ')
  [[ "$modes" == "tokenFile=/etc/rustkube/agent/join-token "*"/etc/rustkube/agent/join-token 600 root "*"bootstrap-kubeconfig 600 root "*"cluster-ca.crt 644 root "*"copy-equals-original "* ]] \
    && case_line dual_agent_file_modes PASS "$modes" \
    || case_line dual_agent_file_modes FAIL "$modes"
  # r7 (R6-5): rendered units are Type=exec
  types=$(on 'for u in rustkube.service rustkube-agent.service rustkube-agent-rt.service; do echo "$u=$(systemctl show -p Type --value $u 2>/dev/null) $(grep -h "^Type=" /etc/systemd/system/$u 2>/dev/null | tr "\n" " ")"; done' | tr '\n' ';')
  [[ "$types" == "rustkube.service=exec Type=exec ;rustkube-agent.service=exec Type=exec ;rustkube-agent-rt.service=exec Type=exec ;" ]] \
    && case_line dual_r7_r65_rendered_units_type_exec PASS "loaded/rendered Type per unit: $types" \
    || case_line dual_r7_r65_rendered_units_type_exec FAIL "loaded/rendered Type per unit (want exec everywhere): $types"
else case_line dual_token_not_exposed FAIL "no agent install to inspect"; case_line dual_agent_file_modes FAIL "no agent install to inspect"
  case_line dual_r7_r65_rendered_units_type_exec FAIL "no agent install to inspect"; fi
voter_paths >"$W/voter-paths.after"; cp "$W/voter-paths.after" "$O/voter-paths.after.txt"
agent_where=$(on 'set +e; echo "sock=$(test -S /run/rustkube-agent/rt.sock && echo /run/rustkube-agent/rt.sock || ls /run/rustkube*/rt.sock 2>/dev/null | tr "\n" ,)"
  echo "podcg=$(find /sys/fs/cgroup/rustkube-agent -mindepth 1 -type d 2>/dev/null | wc -l)"' | tr '\n' ' ')
if [ "$AGENT_OK" = 1 ] && cmp -s "$W/voter-paths.before" "$W/voter-paths.after" && [[ "$agent_where" == "sock=/run/rustkube-agent/rt.sock podcg="[1-9]* ]]; then
  case_line dual_voter_run_cgroup_untouched PASS "voter /run/rustkube + /sys/fs/cgroup/rustkube listing ($(wc -l <"$W/voter-paths.before") lines) unchanged; agent: $agent_where"
else case_line dual_voter_run_cgroup_untouched FAIL "agent_ok=$AGENT_OK; agent: $agent_where; diff: $(diff "$W/voter-paths.before" "$W/voter-paths.after" | grep '^[<>]' | head -6 | tr '\n' ' ')"; fi

log "[3a] r4: --check / --check-config on the live dual-role host change nothing"
if [ "$AGENT_OK" = 1 ]; then
  sed 's/^pod-network-backend: .*/pod-network-backend: vxlan/' "$R/etc/rustkube/config.yaml" >"$R/root/rk-vx.yaml"
  verdict dual_r4_check_and_check_config_mutate_nothing \
    "$(okchk chk-server "install-service --check" "rustkube install-service --check")" \
    "$(okchk chk-config "install-service --check --check-config /etc/rustkube/config.yaml" "rustkube install-service --check --check-config /etc/rustkube/config.yaml")" \
    "$(okchk chk-agent "install-service --agent --check" "rustkube install-service --agent --server $URL --ca-cert /var/lib/rustkube/pki/ca.crt --token-file /root/rk-join-token --node-name $WN --check")" \
    "$(msub chk-refused "install-service --check --check-config <vxlan config> refused" nodata 0 true "rustkube install-service --check --check-config /root/rk-vx.yaml" "host-gw")"
  rm -f "$R/root/rk-vx.yaml"
else case_line dual_r4_check_and_check_config_mutate_nothing FAIL "no working agent (case 1)"; fi

agent_state() { on 'set +e; echo "agent $(systemctl show -p MainPID --value rustkube-agent.service) rt $(systemctl show -p MainPID --value rustkube-agent-rt.service)"
  echo "pods $(for f in $(find /sys/fs/cgroup/rustkube-agent -name cgroup.procs 2>/dev/null | LC_ALL=C sort); do cat "$f"; done | LC_ALL=C sort -n | tr "\n" ,)"
  echo "nft $(nft list tables 2>/dev/null | grep rustkube | LC_ALL=C sort | tr "\n" ,)"
  echo "etc $(cd /etc/rustkube/agent 2>/dev/null && find . -type f | LC_ALL=C sort | xargs -r sha256sum | sha256sum | cut -c1-16)"' 2>/dev/null; }

log "[3b] r3: agent restart / reinstall / upgrade keep pods; rt text change = restart pending (rt stays KillMode=control-group)"
podpids() { on 'for f in $(find /sys/fs/cgroup/rustkube-agent -mindepth 2 -name cgroup.procs 2>/dev/null | LC_ALL=C sort); do cat "$f"; done | LC_ALL=C sort -n | tr "\n" ,'; }
rcount() { kc get pod -n default dr-a -o 'jsonpath={.status.containerStatuses[0].restartCount}' 2>/dev/null; }
mpid() { on "systemctl show -p MainPID --value $1"; }
kept() { python3 -I -c 'import sys; a=set(filter(None, sys.argv[1].split(","))); b=set(filter(None, sys.argv[2].split(","))); print(f"{len(a & b)}/{len(a)}")' "$1" "$2"; }
if [ "$AGENT_OK" = 1 ]; then
  until_true 120 hostport_ok
  pp0=$(podpids); c0=$(rcount); a0=$(mpid rustkube-agent.service); r0=$(mpid rustkube-agent-rt.service)
  on "systemctl restart rustkube-agent.service" >/dev/null 2>&1; sleep 10; until_true 120 node_ready
  pp1=$(podpids); c1=$(rcount); a1=$(mpid rustkube-agent.service); hp=$(hostport_ok && echo hostport-ok || echo hostport-DOWN)
  [ "$a1" != "$a0" ] && [ "$(kept "$pp0" "$pp1")" = "$(kept "$pp0" "$pp0")" ] && [ "$c0" = "$c1" ] && [ "$hp" = hostport-ok ] \
    && case_line dual_agent_restart_keeps_pods PASS "agent pid $a0 -> $a1; pod pids kept $(kept "$pp0" "$pp1"); restartCount $c0 -> $c1; $hp" \
    || case_line dual_agent_restart_keeps_pods FAIL "agent pid $a0 -> $a1; pod pids kept $(kept "$pp0" "$pp1"); restartCount $c0 -> $c1; $hp"
  pp0=$(podpids); r0=$(mpid rustkube-agent-rt.service)
  on "rustkube install-service --agent --server $URL --ca-cert /var/lib/rustkube/pki/ca.crt --token-file /root/rk-join-token --node-name $WN" >"$O/reinstall-same.log" 2>&1; sr=$?
  sleep 10; until_true 240 srv_ready; until_true 120 node_ready; pp1=$(podpids); r1=$(mpid rustkube-agent-rt.service)
  [ "$sr" = 0 ] && [ "$r1" = "$r0" ] && [ "$(kept "$pp0" "$pp1")" = "$(kept "$pp0" "$pp0")" ] \
    && case_line dual_reinstall_same_rt_text_no_rt_restart PASS "rc=0; rt pid $r0 kept; pod pids kept $(kept "$pp0" "$pp1")" \
    || case_line dual_reinstall_same_rt_text_no_rt_restart FAIL "rc=$sr; rt pid $r0 -> $r1; pod pids kept $(kept "$pp0" "$pp1"); $(tail -c 200 "$O/reinstall-same.log" | tr '\n' ' ')"
  on 'install -d -m 0755 /opt/rk-up && install -m 0755 /usr/local/bin/rustkube /opt/rk-up/rustkube' >/dev/null 2>&1
  pp0=$(podpids); c0=$(rcount); a0=$(mpid rustkube-agent.service); r0=$(mpid rustkube-agent-rt.service)
  on "rustkube install-service --agent --server $URL --ca-cert /var/lib/rustkube/pki/ca.crt --token-file /root/rk-join-token --node-name $WN --bin /opt/rk-up/rustkube" >"$O/reinstall-upgrade.log" 2>&1; ur=$?
  sleep 10; until_true 240 srv_ready; until_true 120 node_ready; pp1=$(podpids); c1=$(rcount); a1=$(mpid rustkube-agent.service); r1=$(mpid rustkube-agent-rt.service)
  pend=$(grep -ci 'runtime restart pending' "$O/reinstall-upgrade.log")
  [ "$ur" = 0 ] && [ "$a1" != "$a0" ] && [ "$(kept "$pp0" "$pp1")" = "$(kept "$pp0" "$pp0")" ] && [ "$c0" = "$c1" ] \
    && case_line dual_agent_upgrade_keeps_pods PASS "--bin /opt/rk-up/rustkube: agent $a0 -> $a1, pod pids kept $(kept "$pp0" "$pp1"), restartCount $c0 -> $c1" \
    || case_line dual_agent_upgrade_keeps_pods FAIL "rc=$ur agent $a0 -> $a1, pod pids kept $(kept "$pp0" "$pp1"), restartCount $c0 -> $c1"
  [ "$pend" -gt 0 ] && [ "$r1" = "$r0" ] && case_line dual_rt_changed_text_restart_pending PASS "changed rt text: 'runtime restart pending' printed, rt pid $r0 kept" \
    || case_line dual_rt_changed_text_restart_pending FAIL "pending lines $pend, rt pid $r0 -> $r1: $(tail -c 250 "$O/reinstall-upgrade.log" | tr '\n' ' ')"
  pp0=$(podpids); c0=$(rcount)
  on "systemctl restart rustkube-agent-rt.service" >/dev/null 2>&1; sleep 15; until_true 120 node_ready; until_true 120 pod_running dr-a
  pp1=$(podpids); c1=$(rcount)
  case_line dual_rt_restart_info INFO "rt restart (pods are killed by design in rc17, F-328): pod pids kept $(kept "$pp0" "$pp1"), dr-a restartCount $c0 -> $c1"
  until_true 120 pod_running dr-a; until_true 120 hostport_ok
else for c in dual_agent_restart_keeps_pods dual_reinstall_same_rt_text_no_rt_restart dual_agent_upgrade_keeps_pods dual_rt_changed_text_restart_pending; do case_line $c FAIL "no working agent (case 1)"; done; fi

log "[4] r6 S1: scoped uninstall on the live dual-role host refused before any step (guidance names --role all)"
if [ "$AGENT_OK" = 1 ]; then
  until_true 120 hostport_ok
  SA=$(msub r6-un-agent "uninstall --role agent --keep-data" nodata 0 true "rustkube uninstall --role agent --keep-data -o json" "role.{0,3}all")
  # a scoped uninstall that went through is undone so the rest of the run still has a dual-role host
  on 'systemctl is-active -q rustkube-agent.service' >/dev/null 2>&1 || { install_agent "$O/install-agent-r6undo.log"; until_true 240 node_ready; }
  SS=$(msub r6-un-server "uninstall --role server --keep-data" nodata 0 true "rustkube uninstall --role server --keep-data -o json" "role.{0,3}all")
  on 'systemctl is-active -q rustkube.service' >/dev/null 2>&1 || { on "rustkube install-service" >"$O/install-server-r6undo.log" 2>&1; until_true 240 srv_ready; }
  sleep 5
  after="readyz $(kc get --raw /readyz >/dev/null 2>&1 && echo ok || echo DOWN), node $(node_ready && echo Ready || echo NotReady), dr-a $([ "$(kc get pod -n default dr-a -o 'jsonpath={.metadata.uid}' 2>/dev/null)" = "$UID_A" ] && pod_running dr-a && echo same-uid-Running || echo CHANGED), $(hostport_ok && echo hostport-ok || echo hostport-DOWN)"
  [ "$after" = "readyz ok, node Ready, dr-a same-uid-Running, hostport-ok" ] || SS="FAIL ${SS#* } (after: $after)"
  verdict dual_r6_scoped_uninstall_refused "$SA" "$SS" "PASS after both: $after"
else case_line dual_r6_scoped_uninstall_refused FAIL "no working agent (case 1)"; fi
note "r6 retired (S1: scoped uninstall refused on a dual-role host): dual_uninstall_role_agent dual_reinstall_agent dual_uninstall_role_server dual_reinstall_server dual_role_agent_removes_token_copy"

log "[6] case 6: plain uninstall --keep-data on a dual-role host = --role all (rc17 contract, coordinator correction 2026-12-14)"
POD_IPS=$(kc get pods -A -o jsonpath='{range .items[*]}{.status.podIP}{"\n"}{end}' 2>/dev/null | grep -v '^$' | tr '\n' ' ')
left_state() { on 'set +e; echo "units=$(ls /etc/systemd/system/ | grep -c "^rustkube")" "procs=$(pgrep -c -x rustkube || true)" "nft=$(nft list tables 2>/dev/null | grep -c rustkube)"
  echo "kept: $(test -d /var/lib/rustkube && echo server-data) $(test -d /var/lib/rustkube-agent && echo agent-data) $(test -f /etc/rustkube/config.yaml && echo cfg) $(test -d /etc/rustkube/agent && echo agent-etc)"' | tr '\n' ' '; }
CLEAN="units=0 procs=0 nft=0 kept: server-data agent-data cfg agent-etc"
on "rustkube uninstall --keep-data -o json" >"$O/uninstall-plain.json" 2>&1; prc=$?
left=$(left_state)
if [ "$prc" = 0 ] && [[ "$left" == "$CLEAN"* ]]; then case_line dual_plain_uninstall_removes_both PASS "rc=0; $left"
else case_line dual_plain_uninstall_removes_both FAIL "rc=$prc; $left; $(tail -c 300 "$O/uninstall-plain.json" | tr '\n' ' ')"; fi
# The explicit rollback command on a dual-role host: reinstall both roles from the kept data, then --role all.
# the plain uninstall removed /usr/local/bin/rustkube (+ aliases): the operator re-stages the binary first (always, so the
# later probes run the binary even when the uninstall left something behind)
install -D -m 0755 "$B/rustkube" "$R/usr/local/bin/rustkube"
for a in rustkube-server-single rustkube-anchor rustkube-rt rustkube-launch; do ln -sfn rustkube "$R/usr/local/bin/$a"; done
if [[ "$left" == "$CLEAN"* ]]; then
  on "rustkube install-service" >"$O/install-server-3.log" 2>&1 && until_true 240 srv_ready && install_agent "$O/install-agent-3.log" && until_true 240 node_ready && until_true 240 pod_running dr-a \
    || note "reinstall of both roles from kept data before --role all: incomplete ($(tail -c 200 "$O/install-agent-3.log" 2>/dev/null | tr '\n' ' '))"
fi
RE6=no; [[ "$left" == "$CLEAN"* ]] && on 'systemctl is-active -q rustkube.service && systemctl is-active -q rustkube-agent.service' >/dev/null 2>&1 && node_ready && RE6=yes
log "[6v] r5: a running vxlan worker whose agent.env now says host-gw (old mtime kept): a server (re)install is refused"
if [ "$RE6" = yes ]; then
  put_env "RUSTKUBE_AGENT_ARGS=\"--node-ip $IP --pod-network-backend vxlan\""; touch -d '-1 min' "$R/etc/rustkube/agent/agent.env"
  on "systemctl restart rustkube-agent.service" >/dev/null 2>&1; sleep 8
  vxr=$(on 'tr "\0" " " </proc/$(systemctl show -p MainPID --value rustkube-agent.service)/cmdline 2>/dev/null' | grep -o 'pod-network-backend [a-z-]*')
  cp -a "$R/etc/rustkube/agent/agent.env" "$W/r5-vx-env.ref"
  put_env "$AGENV"; touch -r "$W/r5-vx-env.ref" "$R/etc/rustkube/agent/agent.env"
  r=$(msub r5-vx-hostgw-env "server install-service --no-start beside a worker running vxlan (agent.env host-gw, mtime of the vxlan file)" nodata 0 "cp -a /etc/systemd/system/rustkube.service /var/tmp/rk-r5-srv.bak" "rustkube install-service --no-start" "" "cmp -s /var/tmp/rk-r5-srv.bak /etc/systemd/system/rustkube.service || { cp -a /var/tmp/rk-r5-srv.bak /etc/systemd/system/rustkube.service; systemctl daemon-reload; }; rm -f /var/tmp/rk-r5-srv.bak")
  [ "$vxr" = "pod-network-backend vxlan" ] || r="FAIL ${r#* } (setup: the restarted worker runs '${vxr:-?}', not vxlan)"
  verdict dual_r5_vxlan_worker_hostgw_env_refused "$r"
  put_env "$AGENV"; on "systemctl restart rustkube-agent.service" >/dev/null 2>&1; sleep 5; until_true 240 node_ready || note "worker not Ready again after the r5 vxlan probe"
else case_line dual_r5_vxlan_worker_hostgw_env_refused FAIL "no reinstalled dual-role host for the probe"; fi
log "[6a] r4 (f) on the live dual-role host: --check and uninstall --dry-run refuse quoted / escaped / \$ env words"
CHKA="rustkube install-service --agent --server $URL --ca-cert /var/lib/rustkube/pki/ca.crt --token-file /root/rk-join-token --node-name $WN --check"
for lv in SQ:"$L_SQ" BS:"$L_BS" DL:"$L_DL"; do put_env "${lv#*:}"
  ENVSUB+=("$(msub "env-check-${lv%%:*}" "agent --check, agent.env ${lv#*:}" nodata 0 true "$CHKA" "RUSTKUBE_AGENT_ARGS|plain word")")
  ENVSUB+=("$(msub "env-uninst-${lv%%:*}" "uninstall --role all --keep-data --dry-run, agent.env ${lv#*:}" nodata 0 true "rustkube uninstall --role all --keep-data --dry-run -o json" "RUSTKUBE_AGENT_ARGS|plain word")"); done
put_env "$AGENV"
for cv in SQ:"RUSTKUBE_CONFIG=\"'/etc/rustkube/config.yaml'\"" DL:"RUSTKUBE_CONFIG=\$RK_ETC/config.yaml"; do printf '%s\n' "${cv#*:}" >"$R/etc/rustkube/rustkube.env"
  ENVSUB+=("$(msub "senv-check-${cv%%:*}" "server --check, rustkube.env ${cv#*:}" nodata 0 true "rustkube install-service --check" "RUSTKUBE_CONFIG|plain word|rustkube.env")")
  ENVSUB+=("$(msub "senv-uninst-${cv%%:*}" "uninstall --role all --keep-data --dry-run, rustkube.env ${cv#*:}" nodata 0 true "rustkube uninstall --role all --keep-data --dry-run -o json" "RUSTKUBE_CONFIG|plain word|rustkube.env")"); done
rm -f "$R/etc/rustkube/rustkube.env"
verdict dual_r4_env_quoted_escaped_dollar_refused "${ENVSUB[@]}"
log "[6b0] r4 (a): restart both roles (host-gw explicit, default layout), then the rollback runs unattended"
RST=no
if [ "$RE6" = yes ]; then on "systemctl restart rustkube.service" >/dev/null 2>&1; sleep 3
  until_true 240 srv_ready && on "systemctl restart rustkube-agent.service" >/dev/null 2>&1 && sleep 5 && until_true 240 node_ready && RST=yes; fi
# unattended: no TTY (ssh without -t) and stdin from /dev/null
on "rustkube uninstall --role all --keep-data -o json </dev/null" >"$O/uninstall-role-all.json" 2>&1; arc=$?
left=$(left_state); UA_LEFT=$left; UA_RC=$arc
UA_PROMPT=$(grep -Eic 'prompt|confirm|\[y/n\]|are you sure|refus' "$O/uninstall-role-all.json" || true)
if [ "$arc" = 0 ] && [[ "$left" == "$CLEAN"* ]]; then case_line dual_role_all_keep_data PASS "rc=0; $left"
else case_line dual_role_all_keep_data FAIL "rc=$arc; $left; $(tail -c 300 "$O/uninstall-role-all.json" | tr '\n' ' ')"; fi
if [ -s "$ISH" ]; then
  log "[6b] install.sh agent first, then install.sh server refused (agent env lacks explicit host-gw): nothing changes"
  install -d -m 0755 "$R/etc/rustkube/agent"; printf 'RUSTKUBE_AGENT_ARGS="--node-ip %s"\n' "$IP" >"$R/etc/rustkube/agent/agent.env"
  # r6 S5: --binary IS the existing destination /usr/local/bin/rustkube, at 0644 (the role-all uninstall removed it: staged)
  install -D -m 0644 "$B/rustkube" "$R/usr/local/bin/rustkube"
  on "sh /root/rk-install.sh --binary /usr/local/bin/rustkube --join $URL --ca-cert /var/lib/rustkube/pki/ca.crt --token-file /root/rk-join-token --node-name $WN" >"$O/install-sh-0644.log" 2>&1; s5rc=$?
  sleep 8
  s5=$(on 'set +e; echo "mode=$(stat -c %a /usr/local/bin/rustkube 2>/dev/null) x=$(test -x /usr/local/bin/rustkube && echo yes || echo no) agent=$(systemctl is-active rustkube-agent.service) exe=$(readlink /proc/$(systemctl show -p MainPID --value rustkube-agent.service)/exe 2>/dev/null)"' 2>/dev/null)
  if [ "$s5rc" = 0 ] && [[ "$s5" =~ mode=7[0-7][0-7]\ x=yes\ agent=active\ exe=/usr/local/bin/rustkube$ ]]; then
    case_line dual_r6_install_sh_binary_is_0644_destination_executable_running PASS "rc=0; $s5"
  else case_line dual_r6_install_sh_binary_is_0644_destination_executable_running FAIL "rc=$s5rc; $s5; $(tail -c 250 "$O/install-sh-0644.log" | tr '\n' ' ')"; fi
  on 'systemctl stop rustkube-agent.service rustkube-agent-rt.service' >/dev/null 2>&1   # back to the --no-start state below
  install -D -m 0755 "$B/rustkube" "$R/root/rk-stage-rustkube"   # the role-all uninstall removed /usr/local/bin/rustkube
  on "sh /root/rk-install.sh --binary /root/rk-stage-rustkube --join $URL --ca-cert /var/lib/rustkube/pki/ca.crt --token-file /root/rk-join-token --node-name $WN --no-start" >"$O/install-sh-agent.log" 2>&1; airc=$?
  s0=$(snap_files)
  on "sh /root/rk-install.sh --binary /root/rk-new-rustkube --no-start" >"$O/install-sh-agent-first.log" 2>&1; irc=$?
  s1=$(snap_files)
  if [ "$airc" != 0 ]; then case_line dual_install_sh_agent_first_identical INFO "install.sh agent install itself failed (rc=$airc): $(tail -c 200 "$O/install-sh-agent.log" | tr '\n' ' ')"
  else ISH_AF="rc=$irc identical=$([ "$s0" = "$s1" ] && echo yes || echo no)"; fi
  if [ "$airc" != 0 ]; then :
  elif [ "$irc" != 0 ] && [ "$s0" = "$s1" ]; then case_line dual_install_sh_agent_first_identical PASS "install.sh server next to an install.sh agent: rc=$irc, binary/wrapper/config/units identical ($(wc -l <<<"$s0") files)"
  else case_line dual_install_sh_agent_first_identical FAIL "rc=$irc; changed: $(diff <(echo "$s0") <(echo "$s1") | grep '^[<>]' | head -6 | tr '\n' ' '); $(tail -c 200 "$O/install-sh-agent-first.log" | tr '\n' ' ')"; fi
  on "rustkube uninstall --role all --keep-data -o json" >"$O/uninstall-after-install-sh.json" 2>&1 || true
else case_line dual_install_sh_agent_first_identical INFO "no install.sh in the kit: not exercised"
  case_line dual_r6_install_sh_binary_is_0644_destination_executable_running FAIL "no install.sh in the kit"; fi
reboot_node() {
  machinectl poweroff "$N" >/dev/null 2>&1 || true
  for _ in $(seq 1 90); do machinectl show "$N" >/dev/null 2>&1 || break; sleep 1; done
  machinectl show "$N" >/dev/null 2>&1 && return 1
  machinectl start "$N" || return 1
  for _ in $(seq 1 90); do ssh -o BatchMode=yes -o ConnectTimeout=3 "$N" true 2>/dev/null && break; sleep 2; done
  on 'grep -qw cpu /sys/fs/cgroup/cgroup.subtree_control; mount --make-rshared / || true'; }
if reboot_node; then
  ev=$(on "set +e; echo nft=\$(nft list tables 2>/dev/null | grep -c rustkube) units=\$(ls /etc/systemd/system/ | grep -c '^rustkube') procs=\$(pgrep -c -x rustkube || true) veth=\$(ip -o link show type veth | grep -vc ': host0@' || true)
    n=0; for ip in $POD_IPS; do conntrack -L -p udp 2>/dev/null | grep -q \"=\$ip \" && n=\$((n + 1)); done; echo ctpod=\$n up=\$(cut -d. -f1 /proc/uptime)s" | tr '\n' ' ')
  [[ "$ev" == "nft=0 units=0 procs=0 veth=0 ctpod=0 "* ]] && case_line dual_reboot_clean PASS "after reboot: $ev" || case_line dual_reboot_clean FAIL "after reboot: $ev"
else case_line dual_reboot_clean FAIL "reboot of $N failed"; ev="reboot failed"; fi
kept_after=$(on 'set +e; echo "units=$(ls /etc/systemd/system/ | grep -c "^rustkube") kept: $(test -d /var/lib/rustkube && echo server-data) $(test -d /var/lib/rustkube-agent && echo agent-data) $(test -f /etc/rustkube/config.yaml && echo cfg) $(test -d /etc/rustkube/agent && echo agent-etc)"' 2>/dev/null | tr '\n' ' ')
why="reinstall of both roles (host-gw explicit, default layout): $RE6; restart both: $RST; uninstall --role all --keep-data </dev/null: rc=$UA_RC, prompt/refusal lines $UA_PROMPT, after: $UA_LEFT; after the reboot: $kept_after ($ev)"
if [ "$RE6" = yes ] && [ "$RST" = yes ] && [ "$UA_RC" = 0 ] && [ "$UA_PROMPT" = 0 ] && [[ "$UA_LEFT" == "$CLEAN"* ]] && [[ "$kept_after" == "units=0 kept: server-data agent-data cfg agent-etc"* ]]; then
  case_line dual_r4_default_layout_hostgw_full_cycle PASS "$why"
else case_line dual_r4_default_layout_hostgw_full_cycle FAIL "$why"; fi
if [[ "$ISH_VF" == "rc="[1-9]*" identical=yes" ]] && [[ "$ISH_AF" == "rc="[1-9]*" identical=yes" ]]; then
  case_line dual_r4_install_sh_both_orders_refusal_untouched PASS "agent after a voter: $ISH_VF; server after an agent: $ISH_AF (binary, wrapper, config, units)"
else case_line dual_r4_install_sh_both_orders_refusal_untouched FAIL "agent after a voter: $ISH_VF; server after an agent: $ISH_AF (want both refused with everything identical)"; fi
# r7 (coordinator 2026-12-14, audit2 on r6 ed62f7b6e): release-binary repros of F-324-R6-2 / -4 / -5 on a clean slate
log "[7] r7: R6-4 cgroup parent bind mount, R6-5 unusable peer executable (both orders), R6-2 drifted worker runtime"
stage_bins() { install -D -m 0755 "$B/rustkube" "$R/usr/local/bin/rustkube"
  for a in rustkube-server-single rustkube-anchor rustkube-rt rustkube-launch; do ln -sfn rustkube "$R/usr/local/bin/$a"; done
  install -D -m 0755 "$B/rustkube" "$R/opt/old/rustkube"; }
clean_slate() { # every role gone (units, processes), data + /etc kept, binaries re-staged
  on 'set +e; chmod 0755 /opt/old/rustkube 2>/dev/null; umount /sys/fs/cgroup/rustkube-agent 2>/dev/null
    test -x /usr/local/bin/rustkube && /usr/local/bin/rustkube uninstall --role all --keep-data -o json </dev/null >/tmp/rk-cs.out 2>&1
    for u in rustkube-agent.service rustkube-agent-rt.service rustkube.service; do systemctl stop $u; systemctl disable --quiet $u; done 2>/dev/null
    rm -f /etc/systemd/system/rustkube*.service; systemctl daemon-reload; systemctl reset-failed 2>/dev/null; true' >>"$O/r7-clean.log" 2>&1
  stage_bins; }
exe_of() { on "readlink /proc/\$(systemctl show -p MainPID --value $1)/exe" 2>/dev/null; }
AGI="rustkube install-service --agent --server $URL --ca-cert /var/lib/rustkube/pki/ca.crt --token-file /root/rk-join-token --node-name $WN"
RESTORE_OLD="chmod 0755 /opt/old/rustkube; for u in rustkube.service rustkube-agent.service; do systemctl is-enabled -q \$u 2>/dev/null && ! systemctl is-active -q \$u && { systemctl reset-failed \$u; systemctl restart \$u; }; done"
cp "$W/config.yaml.orig" "$R/etc/rustkube/config.yaml"   # the voter config (host-gw, disable-agent, bootstrap token file)
# --- (1) voter from /opt/old/rustkube; R6-4 probe before the agent exists; then R6-5 voter-side
clean_slate
on "rustkube install-service --bin /opt/old/rustkube" >"$O/r7-voter-old.log" 2>&1 && until_true 240 srv_ready; V_OK=$?
agent_env
if [ "$V_OK" = 0 ]; then
  cgm=$(on 'mkdir -p /srv/rk-fakecg /sys/fs/cgroup/rustkube-agent && mount --bind /srv/rk-fakecg /sys/fs/cgroup/rustkube-agent && grep -c " /sys/fs/cgroup/rustkube-agent " /proc/self/mountinfo' 2>/dev/null)
  if [ "${cgm:-0}" -ge 1 ] 2>/dev/null; then
    G1=$(msub r7-cg-bind "agent install-service --check, /sys/fs/cgroup/rustkube-agent bind-mounted from /srv/rk-fakecg" nodata 1 true "$CHKA" "cgroup" "umount /sys/fs/cgroup/rustkube-agent; rmdir /sys/fs/cgroup/rustkube-agent 2>/dev/null; true")
    G0=$(okchk r7-cg-control "control: the same --check with the bind mount removed" "$CHKA")
    verdict dual_r7_r64_cgroup_parent_bind_mount_refused "$G1" "$G0"
  else case_line dual_r7_r64_cgroup_parent_bind_mount_refused_info INFO "NOT_COVERED: could not bind-mount over /sys/fs/cgroup/rustkube-agent in the node (mountinfo count '${cgm:-}')"; fi
  install_agent "$O/r7-agent-new.log" && until_true 240 node_ready; A_OK=$?
  vexe=$(exe_of rustkube.service); aexe=$(exe_of rustkube-agent.service)
  if [ "$A_OK" = 0 ] && [ "$vexe" = /opt/old/rustkube ] && [ "$aexe" = /usr/local/bin/rustkube ]; then
    on 'chmod 0644 /opt/old/rustkube' >/dev/null 2>&1
    F1=$(msub r7-r65-voter-check "agent install-service --check; the running voter's /opt/old/rustkube is now 0644" nodata 1 true "$CHKA" "rustkube\.service")
    F2=$(msub r7-r65-voter-install "agent install-service (restarts both roles); the running voter's /opt/old/rustkube is now 0644" nodata 1 true "$AGI" "rustkube\.service" "$RESTORE_OLD")
    verdict dual_r7_r65_unusable_voter_exe_refused "$F1" "$F2"
  else case_line dual_r7_r65_unusable_voter_exe_refused_info INFO "NOT_COVERED: setup (agent installed $A_OK, voter exe '$vexe', agent exe '$aexe'): $(tail -c 200 "$O/r7-agent-new.log" | tr '\n' ' ')"; fi
else
  case_line dual_r7_r64_cgroup_parent_bind_mount_refused_info INFO "NOT_COVERED: voter from /opt/old/rustkube did not come up: $(tail -c 200 "$O/r7-voter-old.log" | tr '\n' ' ')"
  case_line dual_r7_r65_unusable_voter_exe_refused_info INFO "NOT_COVERED: voter from /opt/old/rustkube did not come up"
fi
# --- (2) R6-5 worker-side: voter from /usr/local/bin, worker (agent + runtime) from /opt/old/rustkube
clean_slate
agent_env
if on "rustkube install-service" >"$O/r7-voter-new.log" 2>&1 && until_true 240 srv_ready \
   && on "$AGI --no-start --bin /opt/old/rustkube && systemctl start rustkube-agent-rt.service rustkube-agent.service" >"$O/r7-agent-old.log" 2>&1 && until_true 240 node_ready \
   && [ "$(exe_of rustkube-agent.service)" = /opt/old/rustkube ]; then
  on 'chmod 0644 /opt/old/rustkube' >/dev/null 2>&1
  R1=$(msub r7-r65-worker-check "server install-service --check; the running worker's /opt/old/rustkube is now 0644" nodata 1 true "rustkube install-service --check" "rustkube-agent(-rt)?\.service")
  R2=$(msub r7-r65-worker-install "server install-service (restarts both roles); the running worker's /opt/old/rustkube is now 0644" nodata 1 true "rustkube install-service" "rustkube-agent(-rt)?\.service" "$RESTORE_OLD")
  verdict dual_r7_r65_unusable_worker_exe_refused "$R1" "$R2"
else case_line dual_r7_r65_unusable_worker_exe_refused_info INFO "NOT_COVERED: setup (voter new + worker from /opt/old/rustkube) failed: $(tail -c 200 "$O/r7-agent-old.log" 2>/dev/null | tr '\n' ' ')"; fi
# --- (3) R6-2: a standalone host-gw worker on --data-dir /srv/worker, its fragments then reset to the generated default
# ones without stopping the runtime (socket /run/rustkube-agent and the default worker cgroup kept); a default
# disabled-agent host-gw voter --check must refuse until that runtime is stopped
clean_slate
agent_env
on "$AGI --no-start" >"$O/r7-r62-default.log" 2>&1; d1=$?
on 'set -e; rm -rf /var/tmp/rk-r62; mkdir -p /var/tmp/rk-r62; cp -a /etc/systemd/system/rustkube-agent*.service /var/tmp/rk-r62/
  systemctl disable --quiet rustkube-agent.service rustkube-agent-rt.service; rm -f /etc/systemd/system/rustkube-agent*.service; systemctl daemon-reload' >>"$O/r7-r62-default.log" 2>&1; d2=$?
on "$AGI --data-dir /srv/worker --no-start && systemctl start rustkube-agent-rt.service rustkube-agent.service" >"$O/r7-r62-worker.log" 2>&1; w1=$?
sleep 5
rtw=$(on 'for p in $(pgrep -x rustkube); do c=$(tr "\0" " " </proc/$p/cmdline 2>/dev/null); case "$c" in *" __rt "*/srv/worker*) echo "$p"; break ;; esac; done' 2>/dev/null)
if [ "$d1" = 0 ] && [ "$d2" = 0 ] && [ "$w1" = 0 ] && [ -n "$rtw" ]; then
  on 'cp -a /var/tmp/rk-r62/*.service /etc/systemd/system/ && systemctl daemon-reload' >>"$O/r7-r62-worker.log" 2>&1
  dflt=$(on "grep -c /srv/worker /etc/systemd/system/rustkube-agent*.service | awk -F: '{s+=\$2} END {print s+0}'" 2>/dev/null)
  P1=$(msub r7-r62-check "voter install-service --check beside a running /srv/worker runtime (pid $rtw) whose fragments are the default layout again (/srv/worker mentions left in units: $dflt)" nodata 1 true "rustkube install-service --check" "runtime|rustkube-agent-rt|stop")
  rt_after=$(on "test -d /proc/$rtw && echo alive || echo gone" 2>/dev/null)
  [ "$rt_after" = alive ] || P1="FAIL ${P1#* } (runtime $rtw $rt_after after the check)"
  verdict dual_r7_r62_drifted_worker_runtime_voter_check_refused "$P1"
  on 'systemctl stop rustkube-agent.service rustkube-agent-rt.service' >/dev/null 2>&1; sleep 3
  c=$(mtry r7-r62-control nodata 1 true "rustkube install-service --check"); case_line dual_r7_r62_control_check_after_runtime_stop_info INFO "same voter --check once the /srv/worker runtime is stopped: $c: $(tout 200)"
else case_line dual_r7_r62_drifted_worker_runtime_voter_check_refused_info INFO "NOT_COVERED: setup (default fragments rc $d1/$d2, /srv/worker worker rc $w1, rt with /srv/worker '${rtw:-none}'): $(tail -c 200 "$O/r7-r62-worker.log" 2>/dev/null | tr '\n' ' ')"; fi
clean_slate
# r8 (install-service r8 ca6fcdc79, coordinator 2026-12-14; audit2 on r7b 5395a020a): F-324-R7-1..R7-7 on the release
# binary, from a clean slate with both roles in the default layout (host-gw) and one pod on the worker.
log "[8] r8: R7-1 unloaded peer, R7-2/R7-3 runtime observation, R7-4 legacy peer (both orders), R7-7 unsafe env file, R7-5/R7-6 teardown"
rtpid() { on "systemctl show -p MainPID --value rustkube-agent-rt.service" 2>/dev/null | tr -d '\n'; }
rtstarts() { on "journalctl -u rustkube-agent-rt.service --no-pager -o cat --since '@$1' 2>/dev/null | grep -c '^Started ' || true" 2>/dev/null | tail -1; }
ttype() { on "grep -m1 '^Type=' /etc/systemd/system/$1 | cut -d= -f2" 2>/dev/null | tr -d '\n'; }
r8_setup() {
  clean_slate; agent_env; cp "$W/config.yaml.orig" "$R/etc/rustkube/config.yaml"
  on "rustkube install-service" >"$O/r8-voter.log" 2>&1 && until_true 240 srv_ready && install_agent "$O/r8-agent.log" && until_true 240 node_ready \
    && for c in $(approve_serving); do :; done; }
R8=no; r8_setup && R8=yes
if [ "$R8" = yes ]; then
  kc apply -f - >/dev/null 2>&1 <<EOF
apiVersion: v1
kind: Pod
metadata: {name: dr-r8, namespace: default}
spec:
  nodeName: $WN
  terminationGracePeriodSeconds: 2
  containers: [{name: c, image: "$BUSY", command: ["sleep", "3600"]}]
EOF
  until_true 120 pod_running dr-r8 || log "dr-r8 not Running (CNI journal may be empty)"
  on 'cp -a /etc/systemd/system/rustkube.service /etc/systemd/system/rustkube-agent.service /etc/systemd/system/rustkube-agent-rt.service /var/tmp/' >/dev/null 2>&1
  # ---- R7-2: the runtime's argv carries an EMPTY element (systemd `""`: ` --launch ""` appended to its ExecStart; the
  # launch path is not a compared setting). A lossless decode sees a changed argv: rc 0, "runtime restart pending", the
  # runtime's PID and start untouched. (A decoder that drops the empty word reads an odd flag list.)
  on "sed -i '/^ExecStart=/ s/\$/ --launch \"\"/' /etc/systemd/system/rustkube-agent-rt.service && systemctl daemon-reload && systemctl restart rustkube-agent-rt.service" >"$O/r8-r72-stage.log" 2>&1
  sleep 5; until_true 120 node_ready
  r0=$(rtpid); emp=$(on "python3 -c 'import sys; a = open(\"/proc/$r0/cmdline\", \"rb\").read(); print(a.endswith(b\"\\0\") and a[:-1].split(b\"\\0\").count(b\"\"))'" 2>/dev/null | tr -d '\n')
  t0=$(date +%s); on "$AGI" >"$O/r8-r72-install.log" 2>&1; rc72=$?; sleep 8; until_true 240 srv_ready; until_true 120 node_ready
  r1=$(rtpid); st72=$(rtstarts "$t0"); pend=$(grep -c 'runtime restart pending' "$O/r8-r72-install.log")
  why="running rt argv empty elements: ${emp:-?} (pid $r0); agent install rc=$rc72, pending notice lines $pend, rt pid $r0 -> $r1, rt starts since the install $st72; $(grep -E 'rustkube-agent-rt|pending|refus' "$O/r8-r72-install.log" | head -3 | tr '\n' ' ' | cut -c1-260)"
  if [ "${emp:-0}" -ge 1 ] 2>/dev/null; then
    [ "$rc72" = 0 ] && [ "$pend" -ge 1 ] && [ -n "$r0" ] && [ "$r1" = "$r0" ] && [ "$st72" = 0 ] && case_line dual_r8_r72_empty_argv_element_pending_pid_kept PASS "$why" \
      || case_line dual_r8_r72_empty_argv_element_pending_pid_kept FAIL "$why"
  else case_line dual_r8_r72_empty_argv_element_pending_pid_kept_info INFO "NOT_COVERED: the running runtime argv has no empty element ($why)"; fi
  on "systemctl restart rustkube-agent-rt.service" >/dev/null 2>&1; sleep 5; until_true 120 node_ready   # back to the rendered argv
  # ---- R7-2 MainPID change: the runtime restarted in a loop (every 0.4 s) while a dual agent install runs: it must refuse
  # (or, rarely, find two identical observations); a refusal changes nothing on disk (manifest without unit activity)
  on "set +e; M0=\$( $(mf nodata) ); ( for i in \$(seq 1 300); do systemctl restart rustkube-agent-rt.service; sleep 0.4; done ) >/dev/null 2>&1 & CH=\$!
    sleep 1; timeout 150 $AGI </dev/null >/tmp/rk-r72c.out 2>&1; rc=\$?; kill \$CH 2>/dev/null; wait \$CH 2>/dev/null
    M1=\$( $(mf nodata) ); same=yes; [ \"\$M0\" = \"\$M1\" ] || same=no; echo \"rc=\$rc same=\$same\"" >"$W/r72c.res" 2>/dev/null
  r72c=$(tail -n 1 "$W/r72c.res"); o72c=$(on 'cat /tmp/rk-r72c.out' 2>/dev/null | grep -E 'rustkube-agent-rt|runtime|MainPID|refus|changed|transition' | head -3 | tr '\n' ' ' | cut -c1-260)
  on "systemctl restart rustkube-agent-rt.service" >/dev/null 2>&1; sleep 5; until_true 120 node_ready
  case "$r72c" in
    "rc=0 "*) case_line dual_r8_r72_mainpid_churn_info INFO "accepted in a stable window ($r72c): $o72c" ;;
    "rc=124 "*) case_line dual_r8_r72_mainpid_churn_refused_unchanged FAIL "install did not return within 150 s ($r72c): $o72c" ;;
    "rc="*" same=yes") case_line dual_r8_r72_mainpid_churn_refused_unchanged PASS "runtime MainPID changing during the install: $r72c: $o72c" ;;
    *) case_line dual_r8_r72_mainpid_churn_refused_unchanged FAIL "runtime MainPID changing during the install: ${r72c:-no result} (a refusal must change nothing): $o72c" ;;
  esac
  # ---- R7-3: inactive -> active. The runtime stopped: an agent --check (preflight) changes nothing and leaves it
  # inactive; the agent install starts it exactly once with the rendered ExecStart words; never restarted afterwards
  on "systemctl stop rustkube-agent-rt.service" >/dev/null 2>&1; sleep 2
  P73=$(okchk r8-r73-check "agent --check with the runtime stopped" "$CHKA"); a73=$(on "systemctl is-active rustkube-agent-rt.service" 2>/dev/null | tr -d '\n')
  t0=$(date +%s); on "$AGI" >"$O/r8-r73-install.log" 2>&1; rc73=$?; sleep 8; until_true 240 srv_ready; until_true 120 node_ready
  r1=$(rtpid); st73=$(rtstarts "$t0"); sleep 20; r2=$(rtpid); st73b=$(rtstarts "$t0")
  argeq=$(on "python3 -c '
import shlex
u = [l[10:] for l in open(\"/etc/systemd/system/rustkube-agent-rt.service\") if l.startswith(\"ExecStart=\")][0]
a = open(\"/proc/$r1/cmdline\", \"rb\").read()[:-1].split(b\"\\0\")
print(\"yes\" if [w.decode() for w in a] == shlex.split(u) else \"no\")'" 2>/dev/null | tr -d '\n')
  why="preflight: $P73 (runtime after it: $a73); install rc=$rc73: runtime pid ${r1:-none} (20 s later ${r2:-none}), starts since the install $st73 (20 s later $st73b), argv == unit ExecStart: ${argeq:-?}; $(grep -E 'rustkube-agent-rt' "$O/r8-r73-install.log" | head -2 | tr '\n' ' ' | cut -c1-200)"
  [ "${P73%% *}" = PASS ] && [ "$a73" = inactive ] && [ "$rc73" = 0 ] && [ -n "$r1" ] && [ "$r1" != 0 ] && [ "$r2" = "$r1" ] && [ "$st73b" = 1 ] && [ "$argeq" = yes ] \
    && case_line dual_r8_r73_inactive_runtime_started_once_preflight_unchanged PASS "$why" || case_line dual_r8_r73_inactive_runtime_started_once_preflight_unchanged FAIL "$why"
  # ---- R7-4: a legacy generated Type=simple peer, both orders; a hand-edited peer refused before any write
  vr="systemctl daemon-reload"
  on "sed -i 's/^Type=exec\$/Type=simple/' /etc/systemd/system/rustkube.service && $vr" >/dev/null 2>&1
  v0=$(mpid rustkube.service); on "$AGI" >"$O/r8-r74a.log" 2>&1; rca=$?; sleep 8; until_true 240 srv_ready; until_true 120 node_ready
  sa=$(on "cmp -s /etc/systemd/system/rustkube.service /var/tmp/rustkube.service && echo identical || echo DIFFERS" 2>/dev/null | tr -d '\n'); v1=$(mpid rustkube.service)
  A4="voter unit legacy Type=simple, agent install: rc=$rca, voter unit now Type=$(ttype rustkube.service) ($sa vs the generated file), voter pid $v0 -> $v1"
  [ "$rca" = 0 ] && [ "$sa" = identical ] && [ "$v1" != "$v0" ] && srv_ready && A4="PASS $A4" || A4="FAIL $A4: $(tail -c 200 "$O/r8-r74a.log" | tr '\n' ' ')"
  on "sed -i 's/^Type=exec\$/Type=simple/' /etc/systemd/system/rustkube-agent.service /etc/systemd/system/rustkube-agent-rt.service && $vr" >/dev/null 2>&1
  a0=$(mpid rustkube-agent.service); r0=$(rtpid); on "rustkube install-service" >"$O/r8-r74b.log" 2>&1; rcb=$?; sleep 8; until_true 240 srv_ready; until_true 120 node_ready
  sb=$(on "cmp -s /etc/systemd/system/rustkube-agent.service /var/tmp/rustkube-agent.service && cmp -s /etc/systemd/system/rustkube-agent-rt.service /var/tmp/rustkube-agent-rt.service && echo identical || echo DIFFERS" 2>/dev/null | tr -d '\n')
  a1=$(mpid rustkube-agent.service); r1=$(rtpid)
  B4="worker units legacy Type=simple, server install: rc=$rcb, agent Type=$(ttype rustkube-agent.service) rt Type=$(ttype rustkube-agent-rt.service) ($sb vs the generated files), agent pid $a0 -> $a1, rt pid $r0 -> $r1"
  [ "$rcb" = 0 ] && [ "$sb" = identical ] && [ "$r1" = "$r0" ] && node_ready && B4="PASS $B4" || B4="FAIL $B4: $(tail -c 200 "$O/r8-r74b.log" | tr '\n' ' ')"
  H4=$(msub r8-r74-handedit "agent install; voter unit Type=simple plus a hand-added Environment= line" nodata 1 \
    "sed -i 's/^Type=exec\$/Type=simple/; /^\\[Service\\]/a Environment=RK_HANDEDIT=1' /etc/systemd/system/rustkube.service && $vr" "$AGI" "rustkube\\.service" \
    "cp /var/tmp/rustkube.service /etc/systemd/system/rustkube.service && $vr")
  verdict dual_r8_r74_legacy_peer_rewritten_both_orders "$A4" "$B4" "$H4"
  until_true 240 srv_ready; until_true 120 node_ready
  # ---- R7-1: a peer with role evidence that systemd does not load: the runtime unit masked (runtime mask), then the agent
  # unit without ExecStart (bad-setting): a server install is refused before any write
  M1=$(msub r8-r71-masked "server install; rustkube-agent-rt.service masked (systemctl mask --runtime)" nodata 0 \
    "systemctl mask --runtime rustkube-agent-rt.service >/dev/null 2>&1" "rustkube install-service" "rustkube-agent-rt|mask|load" \
    "systemctl unmask --runtime rustkube-agent-rt.service; $vr")
  M2=$(msub r8-r71-badsetting "server install; rustkube-agent.service without ExecStart (bad-setting)" nodata 0 \
    "cp /etc/systemd/system/rustkube-agent.service /var/tmp/ra.keep && sed -i '/^ExecStart=/d' /etc/systemd/system/rustkube-agent.service && $vr && echo load=\$(systemctl show -p LoadState --value rustkube-agent.service) >&2" \
    "rustkube install-service" "rustkube-agent|load|setting" "cp /var/tmp/ra.keep /etc/systemd/system/rustkube-agent.service && $vr")
  verdict dual_r8_r71_unloaded_peer_refused "$M1" "$M2"
  until_true 240 srv_ready; until_true 120 node_ready
  # ---- R7-7: agent.env a symlink to a FIFO, then a FIFO itself: an agent --check, a server install and an uninstall
  # --dry-run never block (60 s cap: rc 124 = hung); the installs refuse and change nothing
  EV=/etc/rustkube/agent/agent.env
  fifo_try() { # <tag> <what> <prep> <cmd> [<cleanup>]: rc != 124; install-type commands refused + manifest unchanged
    local r o v=FAIL; r=$(mtry "$1" nodata 0 "$3" "timeout 60 $4"); o=$(tout 180)
    case "$r" in "rc=124 "*) v=FAIL ;; *) if [ "${6:-refuse}" = refuse ]; then mrefused "$r" && v=PASS; else v=PASS; fi ;; esac
    [ -n "${5:-}" ] && on "$5" >/dev/null 2>&1; echo "$v $2: $r: $o"; }
  SYMF="cp $EV /var/tmp/agent.env.keep && mkfifo /srv/rk-envfifo 2>/dev/null; rm -f $EV && ln -s /srv/rk-envfifo $EV"
  PLAINF="cp $EV /var/tmp/agent.env.keep && rm -f $EV && mkfifo $EV"
  REST="rm -f $EV; cp /var/tmp/agent.env.keep $EV"
  E1=$(fifo_try r8-r77-sym-check "agent --check, agent.env -> symlink to a FIFO" "$SYMF" "$CHKA" "$REST")
  E2=$(fifo_try r8-r77-sym-srv "server install, agent.env -> symlink to a FIFO" "$SYMF" "rustkube install-service" "$REST")
  E3=$(fifo_try r8-r77-sym-un "uninstall --dry-run, agent.env -> symlink to a FIFO" "$SYMF" "rustkube uninstall --dry-run -o json" "$REST" any)
  E4=$(fifo_try r8-r77-fifo-check "agent --check, agent.env a FIFO" "$PLAINF" "$CHKA" "$REST")
  E5=$(fifo_try r8-r77-fifo-un "uninstall --dry-run, agent.env a FIFO" "$PLAINF" "rustkube uninstall --dry-run -o json" "$REST" any)
  verdict dual_r8_r77_env_file_symlink_fifo_never_read "$E1" "$E2" "$E3" "$E4" "$E5"
  until_true 240 srv_ready; until_true 120 node_ready
  # ---- R7-5 / R7-6 teardown: `uninstall --role all` (data removed) while (a) a tmpfs is mounted at a child of the worker
  # cgroup parent with a marker, (b) a loop swaps the agent data root with a symlink to an OUTSIDE tree and (c) another loop
  # swaps the agent's CNI journal dir (<root>/cni) with a symlink to an OUTSIDE copy of it. Outside trees, the nested
  # mount and its marker must survive byte for byte.
  stg=$(on "set +e; mkdir -p /srv/rk-out/root /srv/rk-out/jr; echo outside-root >/srv/rk-out/root/marker
    cp -a /var/lib/rustkube-agent/cni /srv/rk-out/jr/cni 2>/dev/null || mkdir -p /srv/rk-out/jr/cni; echo outside-journal >/srv/rk-out/jr/cni/marker
    mkdir -p /sys/fs/cgroup/rustkube-agent/rk-nested && mount -t tmpfs -o size=1m rk-nested /sys/fs/cgroup/rustkube-agent/rk-nested && echo nested-marker >/sys/fs/cgroup/rustkube-agent/rk-nested/marker
    echo \"journal entries: \$(find /var/lib/rustkube-agent/cni -type f 2>/dev/null | wc -l) nested: \$(grep -c ' /sys/fs/cgroup/rustkube-agent/rk-nested ' /proc/self/mountinfo)\"
    (cd /srv/rk-out && find . -type f -exec sha256sum {} + | LC_ALL=C sort | sha256sum | cut -c1-16) >/var/tmp/rk-out.sum" 2>&1 | tail -1)
  on "set +e; A=/var/lib/rustkube-agent
    ( for i in \$(seq 1 4000); do mv \$A/cni \$A/cni.real 2>/dev/null && ln -s /srv/rk-out/jr/cni \$A/cni; sleep 0.02; rm -f \$A/cni && mv \$A/cni.real \$A/cni 2>/dev/null; sleep 0.02; done ) >/dev/null 2>&1 & J=\$!
    ( for i in \$(seq 1 4000); do mv \$A /var/lib/rk-agent-real 2>/dev/null && ln -s /srv/rk-out/root \$A; sleep 0.03; rm -f \$A && mv /var/lib/rk-agent-real \$A 2>/dev/null; sleep 0.03; done ) >/dev/null 2>&1 & S=\$!
    sleep 1; timeout 180 rustkube uninstall --role all -o json </dev/null >/tmp/rk-r75.out 2>&1; rc=\$?; kill \$J \$S 2>/dev/null; wait \$J \$S 2>/dev/null
    [ -L \$A ] && rm -f \$A; [ -d /var/lib/rk-agent-real ] && [ ! -e \$A ] && mv /var/lib/rk-agent-real \$A; [ -L \$A/cni ] && rm -f \$A/cni; [ -d \$A/cni.real ] && mv \$A/cni.real \$A/cni
    echo \"rc=\$rc\"" >"$W/r75.res" 2>/dev/null
  r75=$(tail -n 1 "$W/r75.res")
  aft=$(on "set +e; echo \"outside \$( [ \"\$(cd /srv/rk-out && find . -type f -exec sha256sum {} + | LC_ALL=C sort | sha256sum | cut -c1-16)\" = \"\$(cat /var/tmp/rk-out.sum)\" ] && echo same || echo CHANGED)\"
    echo \"rootmarker \$(cat /srv/rk-out/root/marker 2>/dev/null || echo gone) journalmarker \$(cat /srv/rk-out/jr/cni/marker 2>/dev/null || echo gone)\"
    echo \"nested \$(grep -c ' /sys/fs/cgroup/rustkube-agent/rk-nested ' /proc/self/mountinfo) marker \$(cat /sys/fs/cgroup/rustkube-agent/rk-nested/marker 2>/dev/null || echo gone)\"" 2>/dev/null | tr '\n' ' ')
  o75=$(on 'cat /tmp/rk-r75.out' 2>/dev/null | grep -oE '"(warnings|skipped|errors)":\[[^]]{0,240}' | head -3 | tr '\n' ' ')
  why="staging: ${stg:-?}; uninstall --role all under the swap loops: ${r75:-no result}; after: $aft; report: ${o75:-none}"
  if [[ "$stg" != *"nested: 1"* ]]; then case_line dual_r8_r75_nested_mount_and_root_swap_untouched_info INFO "NOT_COVERED (no nested tmpfs under the cgroup parent): $why"
  elif [[ "$r75" == rc=124* ]]; then case_line dual_r8_r75_nested_mount_and_root_swap_untouched FAIL "uninstall hung: $why"
  elif [[ "$aft" == *"rootmarker outside-root"* ]] && [[ "$aft" == *"nested 1 marker nested-marker"* ]]; then case_line dual_r8_r75_nested_mount_and_root_swap_untouched PASS "$why"
  else case_line dual_r8_r75_nested_mount_and_root_swap_untouched FAIL "$why"; fi
  if [[ "$r75" == rc=124* ]]; then case_line dual_r8_r76_journal_swap_outside_journal_untouched FAIL "uninstall hung: $why"
  elif [[ "$aft" == "outside same "* ]] && [[ "$aft" == *"journalmarker outside-journal"* ]]; then case_line dual_r8_r76_journal_swap_outside_journal_untouched PASS "$why"
  else case_line dual_r8_r76_journal_swap_outside_journal_untouched FAIL "$why"; fi
  on 'umount /sys/fs/cgroup/rustkube-agent/rk-nested 2>/dev/null; rmdir /sys/fs/cgroup/rustkube-agent/rk-nested 2>/dev/null; true' >/dev/null 2>&1
else
  for c in dual_r8_r71_unloaded_peer_refused dual_r8_r72_empty_argv_element_pending_pid_kept dual_r8_r73_inactive_runtime_started_once_preflight_unchanged \
    dual_r8_r74_legacy_peer_rewritten_both_orders dual_r8_r75_nested_mount_and_root_swap_untouched dual_r8_r76_journal_swap_outside_journal_untouched dual_r8_r77_env_file_symlink_fifo_never_read; do
    case_line $c FAIL "r8 setup (both roles in the default layout) failed: $(tail -c 200 "$O/r8-agent.log" 2>/dev/null | tr '\n' ' ')"; done
fi
note "case 7 (NodeIdentityAlreadyClaimed for an imported Node) is F-326 (owner 6da957c2), not exercised here: $WN is a new node name"
log "done: $(grep -c ' PASS ' "$O/cases.txt") PASS, $(grep -c ' FAIL ' "$O/cases.txt") FAIL"
exit 0
