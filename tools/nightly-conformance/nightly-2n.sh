#!/usr/bin/env bash
# nightly-2n.sh - the full upstream v1.38.0 [Conformance] suite (all 467 specs, ONE ginkgo run) on a
# two-node RustKube cluster, so the 2 multi-node specs run too. It replaces that night's nightly.sh run
# and records into the same ledger, ratchet.log and gates.
#
# Usage:
#   nightly-2n.sh --server-node <ssh-host> --agent-node <ssh-host> --bin-dir <dir> [--bin-dir <dir>...]
#                 [--sha <rev>] [--branch <name>] [--procs N] [--bin-wait-min M] [--no-rerun]
#                 [--extended-spec <exact-name>] (one non-conformance test, no ratchet or RC record)
#                 [--focus <ginkgo-regex>]   (rehearsal: MODE=partial, never updates the ledger or gates)
#                 [--on-trip-cmd <local shell command>]   (run once when the pre-emptive guard trips)
#                 [--cap-cmd <cmd>] [--uncap-cmd <cmd>] [--node-start-cmd <cmd>]
#                 [--extra-agent <ssh-host>]...   (more workers, set up like --agent-node; needs --focus, never an RC run)
#   nightly-2n.sh --server-node A --agent-node B --cleanup-run <run-id> [--cap-cmd ...] [--node-start-cmd ...]
#                 (guarded teardown of a run left behind, e.g. after a guard trip; no binaries needed)
#   nightly-2n.sh -h | --help
#
# Host safety, FAIL CLOSED. When the host runs the guarded unit (RK_NIGHTLY_GUARD_UNIT, default k3s),
# the pre-emptive guard is mandatory (RK_NIGHTLY_GUARD=0 is refused) and so is --cap-cmd. Nothing touches
# the nodes (boot, staging, cluster up, e2e, teardown) unless the guard watcher is alive. Every phase,
# teardown included, runs with the write caps applied:
#   --cap-cmd       applies the node disk write caps (idempotent; exit 0 = applied). With --node-start-cmd
#                   it is retried every second WHILE the nodes boot, so the boot itself is capped.
#   --uncap-cmd     removes them; runs last, after teardown (also on a signal).
#   --node-start-cmd boots the nodes; runs only after the guard is armed.
# After a guard trip the run does NOT tear down (that I/O would land on a stressed host): the run id is
# written to <out>/PENDING_CLEANUP; clean it later with --cleanup-run, which runs under the same guard.
#
# Cluster: tools/two-node-cluster `up --cni-profile conformance`: the release rustkube-server-single
# (control plane + kubelet) on --server-node, a joined `rustkube agent` worker on --agent-node. The CNI
# matches the nightly's (ptp ipMasq for off-cluster egress + portmap); pod-to-pod source IPs survive
# across nodes. Stock CoreDNS (coredns.json) runs at the harness cluster DNS IP.
#
# Parallelism (upstream's own model, results unchanged): ginkgo --procs=N runs the parallel-safe specs
# concurrently and every [Serial] spec alone on process 1 after the others finish. One cluster for the
# whole suite (no fresh server per slice), as a CNCF certification run does.
#
# Steps:
#   (a) take the nightly lock (nightly.sh then exits 75), resolve --sha / the branch
#   (b) wait up to --bin-wait-min for the first --bin-dir holding all 5 binaries with SHA256SUMS that
#       verify (rustkube-server-single, rustkube, rustkube-anchor, rustkube-rt, rustkube-launch)
#   (c) arm the PRE-EMPTIVE guard (preguard.py: the shadow-soak watchdog's K3s etcd triggers, checked
#       every 15 s by a background watcher from node start through teardown: the slow-fdatasync rule, a
#       burst of slow applies over max(3 x baseline, 30) per minute, an NRestarts change or an inactive unit kills
#       e2e at once, runs --on-trip-cmd, and the run ends status=stopped, exit 20); load guard + both nodes idle, stage binaries (ionice -c3, scp -l 20000) to /opt/rk-2n-<sha8>/bin
#       (bin_t under SELinux, so systemd may exec them) and the pinned upstream e2e/kubectl/CNI
#   (d) bring the cluster up, deploy CoreDNS, run ginkgo detached on the server node; guard every 5 min
#   (e) informational only: re-run the main run's failures alone (--procs 1, <= 40 min, <= 25 specs)
#   (f) pull results, tear the cluster down (always), analyze exactly like nightly.sh (MODE=full when
#       the run completed), append to ratchet.log, evaluate the gates. The re-run never changes the
#       counted result; it only tells a flake from a real failure in summary.md.
#
# Exit codes: 0 ok, 1 regressions, 2 usage, 3 no binaries, 4 node busy/unreachable/setup/cluster-up,
#             6 INCOMPLETE (interrupted suite or a spec without a result; never counts, policy 19),
#             20 guard STOP, 75 another nightly holds the lock.
#
# Environment: RK_REPO, RK_NIGHTLY_HOME, RK_NIGHTLY_BRANCH, RK_NIGHTLY_GUARD, RK_NIGHTLY_GUARD_UNIT,
# RK_GUARD_* exactly as nightly.sh. RK_2N_RESOLV_CONF: server --resolv-conf (default
# /run/systemd/resolve/resolv.conf when it exists on the server node). RK_PREGUARD_FDATASYNC_MAX_SECS /
# _BURST_COUNT / _BURST_SECS: the slow-fdatasync rule (see preguard.py; unset = the shadow-soak default).
# RK_2N_EXTRA_GUARD_CMD: a local shell command the guard also runs about once a minute; exit 20 trips
# exactly like a preguard trip (its output is the reason), any other exit is only logged.
# Every K3s "slow fdatasync" above 1 s from arm through teardown is logged with its timestamp in
# <out>/k3s-fdatasync.log (count in META K3S_FDATASYNC_OVER_1S).
# RK_2N_IFACE: node interface carrying the node IPs and pod routes on both nodes (two-node-cluster --iface;
# default there: eth0; e.g. host0 on systemd-nspawn nodes).
# RK_2N_LOCAL_CSI=1: keep the server's built-in local.csi.rustkube.io driver (two-node-cluster --local-csi;
# storage e2e venue only, never on a K3s host).
# RK_2N_ALLOW_INSECURE_APISERVICE_TLS=1: pass --allow-insecure-apiservice-tls to the server so upstream e2e
# APIServices with insecureSkipTLSVerify: true (e.g. external-metrics-server) match upstream kube-aggregator.
# RK_2N_SETUP_CMD: a local shell command run once CoreDNS is ready and before ginkgo (e.g. an add-on install),
# with KUBECTL set to a wrapper that runs kubectl on the server node as admin (stdin is passed through).
# Output goes to <out>/setup.log; a failure ends the run (exit 4). Refused with an RC manifest: a qualifying
# run uses the cluster exactly as RustKube starts it.
# RK_2N_E2E_SSH=1 (throwaway nodes only): the specs that stop a node's kubelet over SSH. The workers' agent is
# also kubelet.service (two-node-cluster --kubelet-service) and e2e.test gets --provider=local and the server
# node's key to every node, which setup-nspawn.sh made (RK_NSPAWN_NODE_SSH=1). Refused with an RC manifest.
# RK_2N_NODE_LOG_QUERY=1 (needs RK_2N_E2E_SSH=1, so never with an RC manifest): the kubelets serve node log queries.
# RK_2N_RUNTIME_CONFIG=<group/version=bool,...>: the server's --runtime-config, for specs of an API version that is
# off by default (resource.k8s.io/v1beta2=true). Refused with an RC manifest.
# RK_2N_POD_GC_THRESHOLD=<N>: the server's --terminated-pod-gc-threshold; the upstream PodGarbageCollector spec
# expects 100. Refused with an RC manifest.
# RK_2N_E2E_CLIENT=<ssh-host>: run ginkgo on this host, which is NOT a node of the cluster, instead of on the server
# node. The LoadBalancer specs need a client outside the cluster: from a node, a Service address never leaves the
# host (its own node IP passes a source range check, and a refused UDP packet is a local EPERM). Refused with an RC manifest.
# Triage (opt-in): RK_2N_E2E_EXTRA_ARGS: extra e2e.test flags (whitespace-split, e.g.
# --delete-namespace-on-failure=false); RK_2N_DEBUG_CAPTURE=1: before teardown, save each node's RustKube
# unit journals + log files, nft ruleset, iptables-save, conntrack and routes, plus the server's Services /
# EndpointSlices / Pods, to <out>/debug/. RK_2N_MVCC_STATS_SECS=N (1..3600): the server logs an
# `mvcc-stats sample` (rev, compacted = watch-history floor, ring events/bytes) every N s into server.log,
# which the debug capture keeps (F-066: a 410 at a seconds-old resourceVersion).
set -uo pipefail
export PATH="$HOME/.local/bin:/usr/local/bin:/usr/bin:/bin"
T=$(cd "$(dirname "$(readlink -f "$0")")" && pwd)
H=$(cd "$T/../two-node-cluster" 2>/dev/null && pwd)
BASE=${RK_NIGHTLY_HOME:-${XDG_CACHE_HOME:-$HOME/.cache}/rk-conformance}
NB=$BASE/nightly
REPO=${RK_REPO:-$(git -C "$T" rev-parse --show-toplevel 2>/dev/null)}
BRANCH=${RK_NIGHTLY_BRANCH:-t3/wave5-batch}
GUARD_ON=${RK_NIGHTLY_GUARD:-1}
RESUME_SLOW=${RK_GUARD_RESUME_SLOW:-150}
C=/var/tmp/rk-conf-nightly
ALL="s00 s01 s02 s03 s04 s05 s06 s07 s08 s09 s10 s11 s12 s13 s14 s15"
FULL_FOCUS='\[Conformance\]'; FOCUS=$FULL_FOCUS
ON_TRIP=""; PG_PID=""; PG_BASE=""; FS_PID=""; MAIN_DONE=0
CAP_CMD=""; UNCAP_CMD=""; START_CMD=""; CLEANUP_RID=""; CAPPED=0; TD_RC=0
EXTRA_GUARD=${RK_2N_EXTRA_GUARD_CMD:-}
IFACE=${RK_2N_IFACE:-}
[ -z "$IFACE" ] || [[ "$IFACE" =~ ^[A-Za-z0-9_.-]{1,15}$ ]] || { echo "bad RK_2N_IFACE '$IFACE'"; exit 2; }
LOCAL_CSI=${RK_2N_LOCAL_CSI:-}
[ -z "$LOCAL_CSI" ] || [ "$LOCAL_CSI" = 1 ] || { echo "bad RK_2N_LOCAL_CSI '$LOCAL_CSI' (1 or unset)"; exit 2; }
ALLOW_INSECURE_APISERVICE_TLS=${RK_2N_ALLOW_INSECURE_APISERVICE_TLS:-}
[ -z "$ALLOW_INSECURE_APISERVICE_TLS" ] || [ "$ALLOW_INSECURE_APISERVICE_TLS" = 1 ] || { echo "bad RK_2N_ALLOW_INSECURE_APISERVICE_TLS '$ALLOW_INSECURE_APISERVICE_TLS' (1 or unset)"; exit 2; }
SETUP_CMD=${RK_2N_SETUP_CMD:-}
[ -z "$SETUP_CMD" ] || [ -z "${RK_RC_MANIFEST:-}" ] || { echo "RK_2N_SETUP_CMD is refused with RK_RC_MANIFEST"; exit 2; }
E2E_SSH=${RK_2N_E2E_SSH:-}
[ -z "$E2E_SSH" ] || [ "$E2E_SSH" = 1 ] || { echo "bad RK_2N_E2E_SSH '$E2E_SSH' (1 or unset)"; exit 2; }
[ -z "$E2E_SSH" ] || [ -z "${RK_RC_MANIFEST:-}" ] || { echo "RK_2N_E2E_SSH is refused with RK_RC_MANIFEST"; exit 2; }
LOGQ=${RK_2N_NODE_LOG_QUERY:-}
[ -z "$LOGQ" ] || [ "$LOGQ$E2E_SSH" = 11 ] || { echo "bad RK_2N_NODE_LOG_QUERY '$LOGQ' (1 with RK_2N_E2E_SSH=1, or unset)"; exit 2; }
E2E_KEYS=/var/lib/rk-e2e-ssh # on the server node (copied to RK_2N_E2E_CLIENT): key, user
EN=${RK_2N_E2E_CLIENT:-} # the host that runs ginkgo; the server node when unset
[ -z "$EN" ] || [ -z "${RK_RC_MANIFEST:-}" ] || { echo "RK_2N_E2E_CLIENT is refused with RK_RC_MANIFEST"; exit 2; }
RUNTIME_CONFIG=${RK_2N_RUNTIME_CONFIG:-}
[ -z "$RUNTIME_CONFIG" ] || [[ "$RUNTIME_CONFIG" =~ ^[a-z0-9./=,]+$ ]] || { echo "bad RK_2N_RUNTIME_CONFIG '$RUNTIME_CONFIG'"; exit 2; }
[ -z "$RUNTIME_CONFIG" ] || [ -z "${RK_RC_MANIFEST:-}" ] || { echo "RK_2N_RUNTIME_CONFIG is refused with RK_RC_MANIFEST"; exit 2; }
POD_GC=${RK_2N_POD_GC_THRESHOLD:-}
[ -z "$POD_GC" ] || [[ "$POD_GC" =~ ^[1-9][0-9]{0,5}$ ]] || { echo "bad RK_2N_POD_GC_THRESHOLD '$POD_GC'"; exit 2; }
[ -z "$POD_GC" ] || [ -z "${RK_RC_MANIFEST:-}" ] || { echo "RK_2N_POD_GC_THRESHOLD is refused with RK_RC_MANIFEST"; exit 2; }
LB_MODE=${RK_2N_LB_MODE:-}
[ -z "$LB_MODE" ] || [[ "$LB_MODE" =~ ^(off|l2|node-ip)$ ]] || { echo "bad RK_2N_LB_MODE '$LB_MODE'"; exit 2; }
LB_POOL=${RK_2N_LB_POOL:-}
[ -z "$LB_POOL" ] || [[ "$LB_POOL" =~ ^[0-9a-zA-Z.:,/=-]+$ ]] || { echo "bad RK_2N_LB_POOL '$LB_POOL'"; exit 2; }
MSS=${RK_2N_MVCC_STATS_SECS:-}
[ -z "$MSS" ] || { [[ "$MSS" =~ ^[0-9]{1,4}$ ]] && [ "$MSS" -le 3600 ]; } || { echo "bad RK_2N_MVCC_STATS_SECS '$MSS' (0..3600)"; exit 2; }
EXTENDED_SPEC=""; HAS_FOCUS=0
SN=""; AN=""; XN=(); REV=""; PROCS=4; WAIT_MIN=0; RERUN=1; BIN_DIRS=()
show_help() { awk 'NR > 1 && /^#/ { sub(/^# ?/, ""); print; next } NR > 1 { exit }' "$0"; }
need() { [ "$2" -ge 2 ] || { echo "$1 needs a value"; exit 2; }; }
while [ $# -gt 0 ]; do
  case "$1" in
    --server-node) need "$1" $#; SN=$2; shift 2 ;;
    --agent-node) need "$1" $#; AN=$2; shift 2 ;;
    --extra-agent) need "$1" $#; XN+=("$2"); shift 2 ;;
    --bin-dir) need "$1" $#; BIN_DIRS+=("$2"); shift 2 ;;
    --sha) need "$1" $#; REV=$2; shift 2 ;;
    --branch) need "$1" $#; BRANCH=$2; shift 2 ;;
    --procs) need "$1" $#; PROCS=$2; shift 2 ;;
    --bin-wait-min) need "$1" $#; WAIT_MIN=$2; shift 2 ;;
    --no-rerun) RERUN=0; shift ;;
    --focus) need "$1" $#; HAS_FOCUS=1; FOCUS=$2; shift 2 ;;
    --extended-spec) need "$1" $#; [ -n "$2" ] && [ -z "$EXTENDED_SPEC" ] || exit 2; EXTENDED_SPEC=$2; shift 2 ;;
    --on-trip-cmd) need "$1" $#; ON_TRIP=$2; shift 2 ;;
    --cap-cmd) need "$1" $#; CAP_CMD=$2; shift 2 ;;
    --uncap-cmd) need "$1" $#; UNCAP_CMD=$2; shift 2 ;;
    --node-start-cmd) need "$1" $#; START_CMD=$2; shift 2 ;;
    --cleanup-run) need "$1" $#; CLEANUP_RID=$2; shift 2 ;;
    -h|--help) show_help; exit 0 ;;
    *) echo "unknown arg $1 (see --help)"; exit 2 ;;
  esac
done
[ -n "$REV" ] || REV=$BRANCH
[ -n "$SN" ] && [ -n "$AN" ] || { echo "need --server-node and --agent-node"; exit 2; }
[ "$SN" != "$AN" ] || { echo "--server-node and --agent-node must differ"; exit 2; }
NODES=("$SN" "$AN" ${XN[@]+"${XN[@]}"})
[ "$(printf '%s\n' "${NODES[@]}" | sort -u | wc -l)" = ${#NODES[@]} ] || { echo "every node must be a host of its own"; exit 2; }
[ ${#XN[@]} = 0 ] || [ -z "${RK_RC_MANIFEST:-}" ] || { echo "--extra-agent is refused with RK_RC_MANIFEST: a qualifying run has two nodes"; exit 2; }
CLIENT=(); [ -z "$EN" ] || CLIENT=("$EN")
for n in "${NODES[@]}"; do [ "$n" != "$EN" ] || { echo "RK_2N_E2E_CLIENT '$EN' must not be a node of the cluster"; exit 2; }; done
EN=${EN:-$SN}
for n in "${NODES[@]}" "$EN"; do [[ "$n" =~ ^[A-Za-z0-9_.@:-]+$ ]] || { echo "bad node name '$n'"; exit 2; }; done
for r in ${RK_NIGHTLY_REFUSE_NODES:-}; do
  for n in "${NODES[@]}" "$EN"; do [ "$n" != "$r" ] || { echo "refusing $r: listed in RK_NIGHTLY_REFUSE_NODES"; exit 2; }; done
done
[[ "$PROCS" =~ ^[1-9][0-9]?$ ]] || { echo "bad --procs '$PROCS'"; exit 2; }
[[ "$WAIT_MIN" =~ ^[0-9]+$ ]] || { echo "bad --bin-wait-min '$WAIT_MIN'"; exit 2; }
if [ -n "$CLEANUP_RID" ]; then
  [[ "$CLEANUP_RID" =~ ^[a-z0-9]{8}$ ]] || { echo "bad --cleanup-run '$CLEANUP_RID' (8 [a-z0-9] chars)"; exit 2; }
else
  [ ${#BIN_DIRS[@]} -gt 0 ] || { echo "need at least one --bin-dir"; exit 2; }
fi
UNIT=${RK_NIGHTLY_GUARD_UNIT:-k3s}
# Fail closed: a host that runs the guarded unit never runs this unguarded or uncapped.
if systemctl cat "$UNIT" >/dev/null 2>&1; then
  [ "$GUARD_ON" = 1 ] || { echo "refusing: $UNIT runs on this host, so RK_NIGHTLY_GUARD=0 is not allowed"; exit 2; }
  [ -n "$CAP_CMD" ] || { echo "refusing: $UNIT runs on this host, so --cap-cmd (node disk write caps) is required"; exit 2; }
fi
[ -z "$UNCAP_CMD" ] || [ -n "$CAP_CMD" ] || { echo "--uncap-cmd needs --cap-cmd"; exit 2; }
[ -n "$H" ] && [ -x "$H/run.sh" ] || { echo "tools/two-node-cluster not found next to $T"; exit 2; }
[ -n "$REPO" ] && [ -d "$REPO" ] || { echo "no RustKube checkout: set RK_REPO"; exit 2; }
if [ -n "$EXTENDED_SPEC" ]; then
  if [ "$HAS_FOCUS" = 1 ] || [ -n "$CLEANUP_RID" ] || [ -n "${RK_RC_MANIFEST:-}" ]; then
    echo "--extended-spec cannot be combined with --focus, cleanup or RC recording"; exit 2
  fi
  FOCUS=$(python3 -I "$T/../e2e-extended/focused.py" "$EXTENDED_SPEC") || exit 2
  RERUN=0
fi
[ "$FOCUS" = "$FULL_FOCUS" ] && MODE=full || MODE=partial
[ ${#XN[@]} = 0 ] || [ "$MODE" = partial ] || [ -n "$CLEANUP_RID" ] || { echo "--extra-agent needs --focus"; exit 2; }
XARGS=(); for n in ${XN[@]+"${XN[@]}"}; do XARGS+=(--extra-agent-host "$n"); done
mkdir -p "$NB"
exec 9>"$NB/.lock"
flock -n 9 || { echo "another nightly holds $NB/.lock"; exit 75; }

if [ -n "$CLEANUP_RID" ]; then SHA=cleanup; S8=cleanup-$CLEANUP_RID
else SHA=$(git -C "$REPO" rev-parse --verify "$REV^{commit}" 2>/dev/null) || { echo "cannot resolve $REV in $REPO"; exit 2; }; S8=${SHA:0:8}; fi
DATE=$(date +%F)
OUT=$NB/$DATE-$S8-2n; [ -e "$OUT" ] && OUT=$OUT-$(date +%H%M)
mkdir -p "$OUT/slices"
exec > >(tee -a "$OUT/nightly.log") 2>&1
START=$(date +%s)
say() { echo "[$(date +%FT%T)] $*"; }
meta() { echo "$1=$2" >> "$OUT/META"; }
meta DATE "$DATE"; meta SHA "$SHA"; meta SHA8 "$S8"; meta REV "$REV"; meta RESOLVED_AT "$(date +%FT%T)"
meta MODE "$MODE"; meta SLICES "$ALL"; [ "$MODE" = full ] || meta FOCUS "$FOCUS"
TOPO="${#NODES[@]} nodes (server + $((${#NODES[@]} - 1)) agents)"
[ ${#NODES[@]} != 2 ] || TOPO="two-node (server + agent)" # nightly-analyze.py counts the multi-node specs on this word
meta TOPOLOGY "$TOPO, one cluster for the whole suite"
meta NODE "$SN (control plane) + $AN${XN[*]:+ ${XN[*]}} (agent)"; meta PROCS "$PROCS"; meta CNI_PROFILE conformance
meta SETUP_CMD "$SETUP_CMD"; meta E2E_EXTRA_ARGS "${RK_2N_E2E_EXTRA_ARGS:-}"; meta LOCAL_CSI "${LOCAL_CSI:-0}"; meta ALLOW_INSECURE_APISERVICE_TLS "${ALLOW_INSECURE_APISERVICE_TLS:-0}"; QUAL=0
# F-178: upstream e2e sets framework NumNodes only in ginkgo proc 1 when --num-nodes is unset (-1), so with
# --procs>1 node-count-gated specs ("Requires at least 2 nodes (not -1)") skip at random on procs 2..N. The
# topology is two nodes, so run-2n-e2e.sh passes --num-nodes=2 by default (a later --num-nodes=N wins: --extra-agent
# adds the real count, then RK_2N_E2E_EXTRA_ARGS).
meta E2E_NUM_NODES "${#NODES[@]}"; [ ${#CLIENT[@]} = 0 ] || meta E2E_CLIENT "$EN"
meta VENUE_DESC "two-node cluster (tools/two-node-cluster, --cni-profile conformance): ONE cluster for all specs, [Serial] specs alone at the end"
meta BINARIES_DESC "${RK_2N_BINARIES_DESC:-release (profile as built), --locked}"
[ -n "$CLEANUP_RID" ] || git -C "$REPO" show "$SHA:conformance/ledger.toml" > "$OUT/ledger.toml" 2>/dev/null || { say "no conformance/ledger.toml at $S8"; exit 2; }
NR_BASE=$(systemctl show "$UNIT" -p NRestarts --value 2>/dev/null); export NR_BASE=${NR_BASE:-0}
SSHO=(-o BatchMode=yes -o ServerAliveInterval=30 -o ServerAliveCountMax=10)
ssn() { ssh "${SSHO[@]}" "$SN" "$@"; }
sen() { ssh "${SSHO[@]}" "$EN" "$@"; } # where ginkgo runs
san() { ssh "${SSHO[@]}" "$AN" "$@"; }
GSTATS=""; RID=""; RERUN_NOTE=""; E2E=""; KC=""

ratchet() { # status pass regressions new
  local pr="$2/467" m=full; [ "$MODE" = full ] || { pr="$2/partial"; m="partial(2n-focus)"; }
  printf '%s\t%s\t%s\tregressions=%s\tnew=%s\tmode=%s\tstatus=%s\tdir=%s\tqualifying=%s\n' "$DATE" "$S8" "$pr" "$3" "$4" \
    "$m" "$1" "$(basename "$OUT")" "${QUAL:-0}" >> "$NB/ratchet.log"
}
rc_qualify() { # <bin-dir>: policy 19/R3. No manifest: iteration run. Manifest: verify or refuse.
  if [ -z "${RK_RC_MANIFEST:-}" ]; then
    meta QUALIFYING 0; meta BINARIES_DESC "iteration build (no RC manifest; never updates the ledger or gates)"; return 0
  fi
  local names v
  names=$(awk '{ sub(/^\*/, "", $2); print $2 }' "$1/SHA256SUMS" | grep -v '\.' | paste -sd, -)
  if ! v=$(python3 -I "$T/../release-candidate/rc.py" verify --rc "$RK_RC_MANIFEST" --bin-dir "$1" --commit "$SHA" \
             --binaries "$names" 2>&1); then
    say "REFUSED: binaries in $1 do not verify against RC manifest $RK_RC_MANIFEST: $(echo "$v" | tail -1)"; return 1
  fi
  QUAL=1; meta QUALIFYING 1
  meta RC_ID "$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["rc_id"])' "$RK_RC_MANIFEST")"
  meta BINARIES_DESC "RC release profile (fat LTO, CGU 1), digests verified against the RC manifest"
}
debug_capture() { # read-only snapshot of both nodes while the cluster is still up
  local dd=$OUT/debug role node k first
  mkdir -p "$dd"; say "debug capture -> $dd"
  local i
  for i in "${!NODES[@]}"; do # roles as two_node_cluster.py names them: server, agent, agent2, ...
    node=${NODES[$i]}; role=agent$i; [ "$i" -gt 1 ] || role=agent; [ "$i" -gt 0 ] || role=server
    ssh "${SSHO[@]}" "$node" "sudo -n journalctl --no-pager -o short-iso -u 'rk2n-$RID-$role-*' | tail -n 50000" > "$dd/$role-journal.txt" 2>&1
    # The units log to files in the run workdir (StandardOutput=append:), not the journal: keep the
    # last 256 MiB of each (server.log / agent.log / rt.log), compressed on the node. A missing run dir or
    # no log files yields a `NO_LOGS: <why>` line, reported here (F-080).
    ssh "${SSHO[@]}" "$node" "sudo -n sh -s -- $RID $role | gzip -1" < "$T/collect-unit-logs.sh" \
      > "$dd/$role-logs.txt.gz" 2>"$dd/$role-logs.err"
    first=$(gzip -dc "$dd/$role-logs.txt.gz" 2>/dev/null | head -n 1)
    case "$first" in
      "=== "*) ;;
      NO_LOGS:*) say "debug capture: $role: $first" ;;
      *) say "debug capture: $role: log collection failed ($(tail -n 1 "$dd/$role-logs.err" 2>/dev/null))" ;;
    esac
    ssh "${SSHO[@]}" "$node" "sudo -n nft list ruleset" > "$dd/$role-nft.txt" 2>&1
    ssh "${SSHO[@]}" "$node" "sudo -n iptables-save; sudo -n iptables-legacy-save 2>/dev/null" > "$dd/$role-iptables.txt" 2>&1
    ssh "${SSHO[@]}" "$node" "command -v conntrack >/dev/null && sudo -n conntrack -L 2>&1 || cat /proc/net/nf_conntrack 2>&1 || echo 'no conntrack tool or proc file'" > "$dd/$role-conntrack.txt" 2>&1
    ssh "${SSHO[@]}" "$node" "ip -d addr; ip route; ip rule; sysctl net.ipv4.ip_forward net.ipv4.conf.all.route_localnet net.bridge.bridge-nf-call-iptables 2>&1" > "$dd/$role-net.txt" 2>&1
  done
  # A failed up has already torn down the API. Its pre-teardown pod
  # diagnostics are in the failed check, not in a live cluster.
  if [ -z "$KC" ]; then
    grep -F '[two-node-cluster] FAIL' "$OUT/cluster-up.log" | head -c 8192 > "$dd/cluster.txt"
    return 0
  fi
  k="sudo -n $C/upstream/bin/kubectl --kubeconfig $KC"
  ssn "$k get nodes,svc,endpointslices,endpoints,pods -A -o wide; echo; $k get svc,endpointslices -A -o yaml; echo; $k get events -A --sort-by=.lastTimestamp | tail -n 300" > "$dd/cluster.txt" 2>&1
}
guard_alive() { [ "$GUARD_ON" != 1 ] || { [ -n "$PG_PID" ] && kill -0 "$PG_PID" 2>/dev/null && ! tripped; }; }
require_guard() { # <phase>: fail closed before anything touches the nodes
  guard_alive && return 0
  tripped || say "guard watcher not running before $1: refusing to touch the nodes"
  # After the main run completed, refusing only drops the informational re-run.
  [ "$MAIN_DONE" = 1 ] && { RERUN_NOTE="skipped: the host guard tripped / stopped watching"; finish complete 0; }
  tripped && finish stopped 20
  finish guard-not-armed 4
}
caps_on() { # applies the write caps; with --node-start-cmd, retried every second while the nodes boot
  [ -n "$CAP_CMD" ] || return 0
  bash -c "$CAP_CMD" > "$OUT/caps.log" 2>&1 || { say "cap-cmd failed: $(tail -2 "$OUT/caps.log" | tr '\n' ' ')"; return 1; }
  CAPPED=1; meta CAPS "applied ($(date +%T))"
}
caps_off() {
  [ "$CAPPED" = 1 ] && [ -n "$UNCAP_CMD" ] || return 0
  bash -c "$UNCAP_CMD" >> "$OUT/caps.log" 2>&1 && say "write caps removed" || say "uncap-cmd failed (see caps.log)"
  CAPPED=0
}
nodes_start() { # boot the nodes with the guard armed and the caps chasing the boot
  [ -n "$START_CMD" ] || return 0
  require_guard node-start
  say "node start: $START_CMD"
  bash -c "$START_CMD" > "$OUT/node-start.log" 2>&1 & local sp=$!
  if [ -n "$CAP_CMD" ]; then
    until bash -c "$CAP_CMD" >> "$OUT/caps.log" 2>&1; do kill -0 $sp 2>/dev/null || break; tripped && break; sleep 1; done
  fi
  wait $sp; local src=$?
  tripped && finish stopped 20
  [ $src = 0 ] || { say "node start failed rc=$src: $(tail -2 "$OUT/node-start.log" | tr '\n' ' ')"; finish node-start-failed 4; }
  caps_on || finish caps-failed 4
  say "nodes started (caps applied)"
}
teardown() {
  [ -n "$RID" ] || return 0
  if ! guard_alive; then # fail closed: no teardown I/O on a host whose guard tripped or stopped watching
    echo "$RID" > "$OUT/PENDING_CLEANUP"; meta PENDING_CLEANUP "$RID"
    say "teardown of $RID SKIPPED (guard tripped / not watching): clean later with --cleanup-run $RID"
    RID=""; return 0
  fi
  say "teardown run $RID"
  "$H/run.sh" teardown --server-host "$SN" --agent-host "$AN" ${XARGS[@]+"${XARGS[@]}"} --run-id "$RID" > "$OUT/cluster-teardown.log" 2>&1
  TD_RC=$?
  if [ -n "$E2E_SSH" ]; then
    sen "sudo -n test -f $E2E_KEYS/nspawn && sudo -n python3 -I - $RID" < "$T/ssh_hosts.py" || { say "failed to remove SSH node names on $EN"; TD_RC=1; }
  fi
  say "teardown rc=$TD_RC $(grep -E 'teardown (server|agent):' "$OUT/cluster-teardown.log" | tr '\n' ' ')"
  RID=""
}
finish() { # status exit-code
  local st=$1 rc=$2 line pass=- reg=- new=- s
  [ "${RK_2N_DEBUG_CAPTURE:-0}" = 1 ] && [ -n "$RID" ] && guard_alive && debug_capture
  teardown          # under the still-running guard (skipped and recorded if it tripped)
  fsync_log_stop
  preguard_stop
  caps_off
  if [ -s "$OUT/PREGUARD_TRIPPED" ]; then
    meta PREGUARD_TRIP "$(head -c 600 "$OUT/PREGUARD_TRIPPED")"
    # A trip after the main run completed only cuts the informational re-run short.
    [ "$MAIN_DONE" = 1 ] || { st=stopped; rc=20; }
  fi
  meta WALL "$(( ($(date +%s) - START) / 60 )) min"; meta GUARD_SUMMARY "${GSTATS:-n/a}"
  if [ -n "$EXTENDED_SPEC" ]; then
    meta EXTENDED_SPEC "$EXTENDED_SPEC"
    if [ "$st" = complete ]; then
      if [ "$TD_RC" != 0 ] || [ -s "$OUT/PENDING_CLEANUP" ] || ! python3 -I "$T/../e2e-extended/focused.py" "$EXTENDED_SPEC" "$OUT/full" > "$OUT/extended.txt" 2>&1; then
        st=incomplete; rc=6
      fi
    fi
    meta STATUS "$st"
    say "DONE extended status=$st teardown_rc=$TD_RC -> $OUT"
    exit "$rc"
  fi
  if [ -s "$OUT/full/junit_01.xml" ]; then
    # nightly-analyze.py reads slices/sNN/junit_01.xml and keeps only each slice's own specs, so the
    # one full-run JUnit is linked once per slice: every spec is counted exactly once.
    local j=junit_01.xml
    if [ "$MODE" != full ]; then
      # A --focus run lists every unfocused spec as skipped: drop those so they read as notrun.
      python3 -I - "$OUT/full/junit_01.xml" "$OUT/full/junit_focus.xml" <<'PY'
import sys, xml.etree.ElementTree as ET
t = ET.parse(sys.argv[1])
for suite in t.getroot().iter("testsuite"):
    for tc in list(suite.findall("testcase")):
        if tc.find("skipped") is not None or tc.get("status") == "skipped":
            suite.remove(tc)
t.write(sys.argv[2])
PY
      j=junit_focus.xml
    fi
    for s in $ALL; do mkdir -p "$OUT/slices/$s"; ln -sf "../../full/$j" "$OUT/slices/$s/junit_01.xml"; done
    line=$(python3 -I "$T/nightly-analyze.py" "$OUT" "$NB" "$T" "$MODE" "$st" 2>>"$OUT/nightly.log") \
      || line="INCOMPLETE=analyze-failed"
    say "analysis: $line"
    pass=$(echo "$line" | grep -o 'PASS=[0-9]*' | cut -d= -f2); reg=$(echo "$line" | grep -o 'REGRESSIONS=[0-9]*' | cut -d= -f2)
    new=$(echo "$line" | grep -o 'NEW=[0-9]*' | cut -d= -f2)
    two_node_summary >> "$OUT/summary.md"
  elif [ "$st" = complete ] && [ -z "$CLEANUP_RID" ]; then line="INCOMPLETE=no-junit"
  fi
  # Fail closed (policy 19): only an analysis that printed REGRESSIONS= and no INCOMPLETE= stays complete.
  if [ "$st" = complete ] && [ -z "$CLEANUP_RID" ] && { [[ "$line" == *INCOMPLETE=* ]] || [ -z "$reg" ]; }; then
    say "run INCOMPLETE: ${line%% *}"; st=incomplete; [ "$rc" = 0 ] && rc=6
  fi
  [ "$st" = complete ] || { reg=-; new=-; }
  : "${pass:=-}"
  meta STATUS "$st"
  if [ -n "$CLEANUP_RID" ]; then # guarded cleanup only: nothing to analyze, no ratchet line
    [ "$rc" = 0 ] && { [ "$TD_RC" = 0 ] || rc=1; }
    say "DONE cleanup of $CLEANUP_RID status=$st teardown_rc=$TD_RC$([ -s "$OUT/PENDING_CLEANUP" ] && echo ' (STILL PENDING)')"; exit "$rc"
  fi
  ratchet "$st" "$pass" "$reg" "$new"
  say "gates: $(python3 -I "$T/gates.py" "$NB" "$OUT/summary.md" 2>&1)"
  if [ -n "${RK_RC_MANIFEST:-}" ] && [ -s "$OUT/results.json" ]; then # policy 18: bind to the RC (never fails the run)
    if python3 -I "$T/../release-candidate/rc.py" record-conformance --rc "$RK_RC_MANIFEST" --run-dir "$OUT" \
         > "$OUT/rc-record.json" 2>>"$OUT/nightly.log"; then say "rc: recorded against $RK_RC_MANIFEST"
    else say "rc: NOT recorded against $RK_RC_MANIFEST (see nightly.log)"; fi
  fi
  say "DONE status=$st pass=$pass regressions=$reg new=$new -> $OUT/summary.md"
  [ "$rc" = 0 ] && [ "${reg:-0}" != - ] && [ "${reg:-0}" -gt 0 ] && rc=1
  exit "$rc"
}
two_node_summary() {
  echo
  echo "## Two-node run"
  echo
  echo "- Topology: $SN (control plane + kubelet) + $AN (rustkube agent); one cluster for all specs; CNI profile conformance."
  echo "- ginkgo --procs=$PROCS; [Serial] specs ran alone after the parallel ones (upstream behaviour)."
  echo "- Host K3s etcd during the run: $(grep -c . "$OUT/k3s-fdatasync.log" 2>/dev/null) slow fdatasync > 1 s (k3s-fdatasync.log)."
  echo "- Main run: $(grep -o 'Ran [0-9]* of [0-9]* Specs in [0-9.]* seconds' "$OUT/full/ginkgo.log" 2>/dev/null | tail -1); $(grep -E '^(SUCCESS|FAIL)!' "$OUT/full/ginkgo.log" 2>/dev/null | tail -1)"
  if [ -s "$OUT/rerun/junit_01.xml" ]; then
    echo "- Informational re-run of the main run's failures, alone (--procs 1); the counted result above is the main run:"
    python3 -I - "$OUT/rerun/junit_01.xml" <<'PY'
import re, sys, xml.etree.ElementTree as ET
for tc in ET.parse(sys.argv[1]).getroot().iter("testcase"):
    n = re.sub(r"^\[It\] ", "", tc.get("name", ""))
    if "[Conformance]" not in n: continue
    bad = tc.find("failure") is not None or tc.find("error") is not None
    skip = tc.find("skipped") is not None or tc.get("status") == "skipped"
    print(f"  - {'skipped' if skip else 'FAILED again' if bad else 'passed alone (not reproduced on the re-run: flaky, load- or placement-dependent)'}: {n}")
PY
  elif [ -n "$RERUN_NOTE" ]; then
    echo "- Re-run of failures: $RERUN_NOTE"
  fi
}
preguard_watch() { # background: every 15 s; fail closed after 6 unreadable reads in a row
  local r rc fails=0 n=0
  while [ ! -e "$OUT/.preguard.stop" ]; do
    r=$(python3 -I "$T/preguard.py" check "$PG_BASE" --unit "$UNIT" 2>&1); rc=$?
    n=$((n + 1)); [ $((n % 20)) = 0 ] && say "preguard $r"
    # Fail closed: only 0 (ok) and 30 (unreadable, counted below) are not trips; a crash is a trip.
    case $rc in 0|20|30) ;; *) r="TRIP preguard check exited $rc (fail closed): $(echo "$r" | tail -3 | tr '\n' ' ' | head -c 400)"; rc=20 ;; esac
    if [ $rc = 30 ]; then fails=$((fails + 1)); [ $fails -ge 6 ] && { rc=20; r="TRIP journal unreadable 6x: $r"; }; else fails=0; fi
    if [ $rc != 20 ] && [ -n "$EXTRA_GUARD" ] && [ $((n % 4)) = 1 ]; then
      x=$(bash -c "$EXTRA_GUARD" 2>&1); xrc=$?
      [ $xrc = 20 ] && { rc=20; r="TRIP extra guard: $(echo "$x" | tr '\n' ' ' | head -c 400)"; }
      [ $xrc = 0 ] || [ $xrc = 20 ] || say "extra guard rc=$xrc: $(echo "$x" | tr '\n' ' ' | head -c 200)"
    fi
    if [ $rc = 20 ]; then
      echo "$r" > "$OUT/PREGUARD_TRIPPED"; say "PREGUARD $r"
      sen "sudo -n pkill -TERM -x ginkgo; sudo -n pkill -TERM -x e2e.test" 2>/dev/null
      [ -n "$ON_TRIP" ] && { say "on-trip: $ON_TRIP"; bash -c "$ON_TRIP" 2>&1 | tail -3; }
      return 0
    fi
    sleep 15
  done
}
preguard_start() {
  [ "$GUARD_ON" = 1 ] || { meta PREGUARD off; return 0; }
  PG_BASE=$(python3 -I "$T/preguard.py" arm --unit "$UNIT") || { say "preguard arm failed: $PG_BASE"; finish preguard-arm-failed 4; }
  meta PREGUARD_BASELINE "$PG_BASE"; say "preguard armed: $PG_BASE"
  fsync_log_start
  preguard_watch & PG_PID=$!
}
fsync_log_start() { # every K3s slow fdatasync > 1 s, timestamped, from now until preguard_stop (own session)
  : > "$OUT/k3s-fdatasync.log"
  setsid bash -c 'journalctl -u "$1" -f -n 0 --no-pager -o short-iso 2>/dev/null | python3 -I -u "$2/preguard.py" fdatasync-filter >> "$3"' \
    _ "$UNIT" "$T" "$OUT/k3s-fdatasync.log" & FS_PID=$!
}
fsync_log_stop() { # after teardown, so the teardown's own I/O is in the log too
  [ -n "$FS_PID" ] || return 0
  sleep 2; kill -TERM -- "-$FS_PID" 2>/dev/null; wait "$FS_PID" 2>/dev/null; FS_PID=""
  meta K3S_FDATASYNC_OVER_1S "$(grep -c . "$OUT/k3s-fdatasync.log" 2>/dev/null)"
}
preguard_stop() {
  [ -n "$PG_PID" ] || return 0
  touch "$OUT/.preguard.stop"; kill "$PG_PID" 2>/dev/null; wait "$PG_PID" 2>/dev/null; PG_PID=""
}
tripped() { [ -s "$OUT/PREGUARD_TRIPPED" ]; }
on_trip() { # main|rerun
  pull_out "$1"
  [ "$1" = rerun ] && { RERUN_NOTE="cut short by the pre-emptive guard"; finish complete 0; }
  finish stopped 20
}
guard_check() { # -> 0 ok / 10 pause / 20 stop
  [ "$GUARD_ON" = 1 ] || return 0
  local g rc; g=$(bash "$T/guard.sh"); rc=$?; GSTATS="last: $g"; say "guard $g rc=$rc"; return $rc
}
stop_run() {
  say "GUARD STOP: $GSTATS"
  sen "sudo -n pkill -TERM -x ginkgo; sudo -n pkill -TERM -x e2e.test" 2>/dev/null
  pull_out main; finish stopped 20
}
guard() {
  guard_check; local rc=$?
  [ $rc = 20 ] && stop_run
  if [ $rc = 10 ]; then
    say "guard: pausing until slow applies < $RESUME_SLOW"
    while :; do
      sleep 60; guard_check; rc=$?
      [ $rc = 20 ] && stop_run
      c=$(echo "$GSTATS" | grep -o 'slow5m=[0-9]*' | cut -d= -f2)
      [ "${c:-999}" -lt "$RESUME_SLOW" ] && { say "guard released"; break; }
    done
  fi
}
pull_out() { # main|rerun
  local d=$C/2n-$S8/$1 dst=$OUT/$([ "$1" = main ] && echo full || echo rerun) x
  sen "test -d $d && sudo -n tar czf $C/2n-$S8-$1.tgz -C $d . && sudo -n chown \$(id -un): $C/2n-$S8-$1.tgz" || return 0
  ionice -c3 scp -q -l 20000 "${SSHO[@]}" -o ServerAliveCountMax=6 "$EN:$C/2n-$S8-$1.tgz" "$OUT/$1.tgz" || { say "pull $1 failed"; return 1; }
  mkdir -p "$dst" && tar xzf "$OUT/$1.tgz" -C "$dst" && rm -f "$OUT/$1.tgz"
}
trap 'say "signal: tearing down"; teardown; fsync_log_stop; preguard_stop; caps_off; exit 130' TERM INT HUP

say "nightly-2n @ $S8: server=$SN agent=$AN procs=$PROCS NR_BASE=$NR_BASE"

if [ -n "$CLEANUP_RID" ]; then # guarded teardown of a run left behind (e.g. PENDING_CLEANUP after a trip)
  meta MODE cleanup; guard; preguard_start; nodes_start
  [ -n "$START_CMD" ] || caps_on || finish caps-failed 4
  RID=$CLEANUP_RID   # set first: a refusal below leaves it recorded as PENDING_CLEANUP
  require_guard cleanup
  finish complete 0
fi

# --- (b) binaries
BIN=""; BINS="rustkube-server-single rustkube rustkube-anchor rustkube-rt rustkube-launch"
deadline=$(( $(date +%s) + WAIT_MIN * 60 ))
while :; do
  for d in "${BIN_DIRS[@]}"; do
    ok=1; for b in $BINS; do grep -qE "  $b\$" "$d/SHA256SUMS" 2>/dev/null || ok=0; done
    [ $ok = 1 ] && (cd "$d" && sha256sum -c --quiet SHA256SUMS) >/dev/null 2>&1 && { BIN=$d; break 2; }
  done
  [ "$(date +%s)" -lt "$deadline" ] || break
  sleep 60
done
[ -n "$BIN" ] || { say "no verified binaries for $S8 in: ${BIN_DIRS[*]}"; finish no-binaries 3; }
say "binaries: $BIN"; meta BUILD "$BIN"; cp "$BIN/SHA256SUMS" "$OUT/SHA256SUMS"
meta SERVER_SHA "$(grep ' rustkube-server-single$' "$BIN/SHA256SUMS" | cut -c1-64)"
rc_qualify "$BIN" || finish rc-mismatch 3

# --- (c) guard, preflight, stage
guard
preguard_start
nodes_start
[ -n "$START_CMD" ] || caps_on || finish caps-failed 4
require_guard preflight
for n in "${NODES[@]}" ${CLIENT[@]+"${CLIENT[@]}"}; do
  pre=$(ssh "${SSHO[@]}" "$n" "uname -r; (. /etc/os-release && echo \"\$PRETTY_NAME\"); pgrep -x rustkube-server >/dev/null && echo BUSY_RK; pgrep -x e2e.test >/dev/null && echo BUSY_E2E; systemctl is-active -q k3s && echo K3S_ACTIVE; systemctl list-units --no-legend 'rk2n-*' | grep -q . && echo BUSY_RK2N; true" 2>&1) \
    || { say "node $n unreachable: $pre"; finish node-unreachable 4; }
  echo "$pre" | grep -qE 'BUSY_|K3S_ACTIVE' && { say "node $n not idle: $(echo "$pre" | tr '\n' ' ')"; finish node-busy 4; }
  [ "$n" = "$SN" ] && { meta KERNEL "$(echo "$pre" | sed -n 1p)"; meta OS "$(echo "$pre" | sed -n 2p)"; }
done
require_guard stage
TB=$OUT/.rkbin-$S8.tar.xz
(cd "$BIN" && ionice -c3 tar -cJf "$TB" $BINS SHA256SUMS)
P=/opt/rk-2n-$S8/bin
for n in "${NODES[@]}"; do
  # Iteration builds can share a commit. Check the requested manifest, since
  # an older staged binary still passes its own checksum.
  if ! ssh "${SSHO[@]}" "$n" "cd $P 2>/dev/null && cmp -s - SHA256SUMS && sha256sum -c --quiet SHA256SUMS" < "$BIN/SHA256SUMS" >/dev/null 2>&1; then
    ionice -c3 scp -q -l 20000 "${SSHO[@]}" -o ServerAliveCountMax=6 "$TB" "$n:/var/tmp/rkbin-2n-$S8.tar.xz" || finish stage-failed 4
    ssh "${SSHO[@]}" "$n" "set -e; sudo -n rm -rf $P; sudo -n mkdir -p $P; sudo -n tar -xJf /var/tmp/rkbin-2n-$S8.tar.xz -C $P; sudo -n chown -R root:root /opt/rk-2n-$S8; cd $P; sha256sum -c --quiet SHA256SUMS; rm -f /var/tmp/rkbin-2n-$S8.tar.xz; if [ -e /sys/fs/selinux/enforce ]; then sudo -n chcon -R -t bin_t $P; fi" \
      || { say "binary stage/verify failed on $n"; finish stage-failed 4; }
  fi
done
for n in "${NODES[@]}" ${CLIENT[@]+"${CLIENT[@]}"}; do
  ionice -c3 scp -q "${SSHO[@]}" "$T/setup-node.sh" "$n:/var/tmp/rk-setup-node.sh" && ssh "${SSHO[@]}" "$n" "bash /var/tmp/rk-setup-node.sh >/dev/null && echo SETUP_OK" | grep -q SETUP_OK \
    || { say "node setup failed on $n"; finish setup-failed 4; }
done
rm -f "$TB"
tripped && finish stopped 20
say "staged $S8 on ${#NODES[@]} nodes"
DNS_IP=$(python3 -I -c "import sys; sys.path.insert(0, '$H'); import two_node_cluster as t; print(t.DEFAULT_CLUSTER_DNS)")
sed "s/\"clusterIP\": \"[0-9.]*\"/\"clusterIP\": \"$DNS_IP\"/" "$T/coredns.json" > "$OUT/coredns-2n.json"
grep -q "\"clusterIP\": \"$DNS_IP\"" "$OUT/coredns-2n.json" || { say "coredns.json has no clusterIP to rewrite"; finish setup-failed 4; }
ionice -c3 scp -q "${SSHO[@]}" "$OUT/coredns-2n.json" "$SN:$C/coredns-2n.json" || finish stage-failed 4
cat > "$OUT/run-2n-e2e.sh" <<'EOS'
#!/usr/bin/env bash
# Root, detached: run-2n-e2e.sh <out-dir> <kubeconfig> <procs> <focus-file> <suite-timeout-min> [<extra-args-file>]
set -uo pipefail
C=/var/tmp/rk-conf-nightly; O=$1; KC=$2; N=$3; F=$(cat "$4"); TM=$5
X=(); [ -n "${6:-}" ] && [ -s "$6" ] && read -r -a X < "$6"
rm -rf "$O"; mkdir -p "$O"; echo $$ > "$O.pid"
T=$C/kt/kubernetes/test/bin
cd "$O"
export PATH=$C/upstream/bin:$PATH HOME=/root
K=/var/lib/rk-e2e-ssh
if [ -s $K/user ]; then # setup-nspawn.sh RK_NSPAWN_NODE_SSH=1
  KUBE_SSH_USER=$(cat $K/user); export KUBE_SSH_USER KUBE_SSH_KEY_PATH=$K/key KUBE_SSH_BASTION=127.0.0.1:22
fi
timeout -k 120 $((TM + 5))m "$T/ginkgo" --procs="$N" --timeout="${TM}m" --no-color --poll-progress-after=20m \
  --focus="$F" "$T/e2e.test" -- \
  --kubeconfig="$KC" --provider=skeleton --kubectl-path="$C/upstream/bin/kubectl" \
  --report-dir="$O" --e2e-output-dir="$O" --allowed-not-ready-nodes=0 --num-nodes=2 "${X[@]}" > "$O/ginkgo.log" 2>&1
echo "EXIT=$?" >> "$O/ginkgo.log"
touch "$O.done"
EOS
ionice -c3 scp -q "${SSHO[@]}" "$OUT/run-2n-e2e.sh" "$EN:$C/run-2n-e2e.sh" || finish stage-failed 4

if [ -n "$E2E_SSH" ]; then
  ssn "sudo -n test -s $E2E_KEYS/key && sudo -n test -s $E2E_KEYS/user" \
    || { say "RK_2N_E2E_SSH=1 but the server node has no node key (setup-nspawn.sh RK_NSPAWN_NODE_SSH=1)"; finish setup-failed 4; }
  if [ ${#CLIENT[@]} != 0 ]; then
    ssn "sudo -n tar -c -C $E2E_KEYS key user" | sen "sudo -n install -d -m 0700 $E2E_KEYS && sudo -n tar -x -C $E2E_KEYS" \
      || { say "cannot give $EN the node key"; finish setup-failed 4; }
  fi
fi

# --- (d) cluster up, CoreDNS, main run
RCONF=${RK_2N_RESOLV_CONF:-}
[ -n "$RCONF" ] || { ssn "test -s /run/systemd/resolve/resolv.conf" && RCONF=/run/systemd/resolve/resolv.conf; }
require_guard cluster-up
# The run id is chosen here, so teardown can always find a half-built cluster. `up` runs in the background:
# a guard trip mid-bring-up SIGKILLs it at once (SIGTERM would make it tear down = more I/O on a stressed
# host); the half-built cluster is left as PENDING_CLEANUP for a guarded --cleanup-run.
RID=$(python3 -I -c 'import secrets, string; a = string.ascii_lowercase + string.digits; print("".join(secrets.choice(a) for _ in range(8)))')
"$H/run.sh" up --server-host "$SN" --agent-host "$AN" ${XARGS[@]+"${XARGS[@]}"} --server-bin-dir "$P" --agent-bin-dir "$P" \
  --server-cni-bin-dir "$C/cni" --agent-cni-bin-dir "$C/cni" --kubectl "$C/upstream/bin/kubectl" --run-id "$RID" \
  --cni-profile conformance ${RK_2N_DUAL_STACK:+--dual-stack} ${RCONF:+--resolv-conf "$RCONF"} ${IFACE:+--iface "$IFACE"} ${MSS:+--mvcc-stats-secs "$MSS"} \
  ${LOCAL_CSI:+--local-csi} ${ALLOW_INSECURE_APISERVICE_TLS:+--allow-insecure-apiservice-tls} \
  ${E2E_SSH:+--kubelet-service} ${LOGQ:+--node-log-query} ${RUNTIME_CONFIG:+--runtime-config "$RUNTIME_CONFIG"} ${POD_GC:+--terminated-pod-gc-threshold "$POD_GC"} ${LB_MODE:+--lb-mode "$LB_MODE"} ${LB_POOL:+--lb-pool "$LB_POOL"} --report "$OUT/cluster-up.json" > "$OUT/cluster-up.log" 2>&1 &
UP_PID=$!
while kill -0 "$UP_PID" 2>/dev/null; do
  tripped && { say "guard trip during cluster up: killing it (no teardown I/O now)"; kill -KILL "$UP_PID" 2>/dev/null; wait "$UP_PID"; finish stopped 20; }
  sleep 3
done
wait "$UP_PID"; urc=$?
grep -E 'PASS|FAIL' "$OUT/cluster-up.log" | cut -c1-200
[ $urc = 0 ] || { say "cluster up failed rc=$urc"; finish cluster-up-failed 4; }
meta RUN_ID "$RID"
KC=/var/lib/rk-two-node/rk2n-$RID-server/server-data/admin.kubeconfig
K="sudo -n $C/upstream/bin/kubectl --kubeconfig $KC"
ssn "$K apply -f $C/coredns-2n.json >/dev/null && for i in \$(seq 1 90); do [ \"\$($K get pods -n kube-system -l k8s-app=kube-dns -o jsonpath='{.items[*].status.containerStatuses[*].ready}' 2>/dev/null)\" = true ] && exit 0; sleep 2; done; exit 1" \
  || { say "CoreDNS not Ready"; finish coredns-failed 4; }
if [ -n "$SETUP_CMD" ]; then
  require_guard setup-cmd
  # ssh joins its arguments into one remote command line, so quote each kubectl argument for that shell.
  { echo '#!/usr/bin/env bash'; echo "exec ssh ${SSHO[*]} $SN \"$K \${*@Q}\""; } > "$OUT/kubectl-server"
  chmod 0755 "$OUT/kubectl-server"
  say "setup: $SETUP_CMD"
  KUBECTL=$OUT/kubectl-server bash -c "$SETUP_CMD" > "$OUT/setup.log" 2>&1 \
    || { tail -40 "$OUT/setup.log"; say "setup command failed"; finish setup-failed 4; }
fi
ssn "$K get nodes -o wide; $K get pods -A -o wide" > "$OUT/cluster.txt" 2>&1
EKC=$KC
if [ ${#CLIENT[@]} != 0 ]; then
  EKC=$C/client.kubeconfig # names the server by its node IP
  ssn "sudo -n cat $KC" | sen "sudo -n sh -c 'umask 077; cat > $EKC'" \
    && sen "sudo -n $C/upstream/bin/kubectl --kubeconfig $EKC get --raw /readyz >/dev/null" \
    || { say "$EN cannot reach the cluster"; finish setup-failed 4; }
  say "ginkgo runs on $EN, outside the cluster"
fi
if [ -n "$LOGQ" ]; then
  # v1.38 NodeExec asks the bastion (the disposable ginkgo guest) to resolve
  # the Kubernetes node name. Its /etc/hosts initially knows only itself.
  python3 -I - "$H" "$OUT/cluster-up.json" "$RID" <<'PYHOSTS' > "$OUT/journal.hosts" || finish setup-failed 4
import json, sys
sys.path.insert(0, sys.argv[1])
from two_node_cluster import Plan
with open(sys.argv[2]) as f:
    plan = Plan(**json.load(f)["plan"], server_host="", agent_host="")
if plan.run_id != sys.argv[3]:
    raise SystemExit("mismatched journal run")
print(plan.journal_hosts(), end="")
PYHOSTS
fi
if [ -n "$E2E_SSH" ]; then
  # The feature tier runs Ginkgo on a third guest. Check its node list against
  # the validated cluster plan before installing aliases on that bastion.
  expected=""
  if [ -n "$LOGQ" ]; then
    expected=$(awk '{print $2 "=" $1}' "$OUT/journal.hosts" | paste -sd, -) || finish setup-failed 4
  fi
  sen "sudo -n test -f $E2E_KEYS/nspawn && sudo -n python3 -I - $RID $C/upstream/bin/kubectl $EKC ${#NODES[@]} '$expected'" < "$T/ssh_hosts.py" \
    || { say "cannot install SSH node names on disposable client $EN"; finish setup-failed 4; }
fi
say "cluster $RID up: $(grep -c ' Ready ' "$OUT/cluster.txt") Ready nodes; CoreDNS ready"
guard; tripped && finish stopped 20
run_e2e() { # main|rerun focus timeout-min procs max-polls
  local d=$C/2n-$S8/$1 w
  require_guard "e2e-$1"
  # The focus travels as a file: spec names contain quotes.
  printf '%s' "$2" > "$OUT/focus-$1.txt"
  local nn=; [ ${#XN[@]} = 0 ] || nn="--num-nodes=${#NODES[@]} "
  [ -z "$E2E_SSH" ] || nn="$nn--provider=local "
  printf '%s\n' "$nn${RK_2N_E2E_EXTRA_ARGS:-}" > "$OUT/e2e-extra-args.txt"
  ionice -c3 scp -q "${SSHO[@]}" "$OUT/focus-$1.txt" "$EN:$C/focus-2n-$S8-$1.txt" || { say "$1 focus stage failed"; return 1; }
  ionice -c3 scp -q "${SSHO[@]}" "$OUT/e2e-extra-args.txt" "$EN:$C/e2e-extra-2n-$S8.txt" || { say "$1 args stage failed"; return 1; }
  sen "sudo -n mkdir -p $C/2n-$S8 && sudo -n rm -f $d.pid $d.done && sudo -n setsid -f nohup bash $C/run-2n-e2e.sh $d $EKC $4 $C/focus-2n-$S8-$1.txt $3 $C/e2e-extra-2n-$S8.txt >/dev/null 2>&1 </dev/null; for i in \$(seq 1 15); do [ -s $d.pid ] && exit 0; sleep 1; done; exit 1" \
    || { say "$1 launch failed"; return 1; }
  say "$1 run launched (procs=$4, timeout ${3}m)"
  for w in $(seq 1 "$5"); do
    sen "timeout 300 tail --pid=\$(cat $d.pid) -f /dev/null; test -e $d.done" && { tripped && on_trip "$1"; return 0; }
    tripped && on_trip "$1"
    guard_check; [ $? = 20 ] && stop_run
  done
  say "$1 run did not finish in time"; sen "sudo -n pkill -TERM -x ginkgo; sudo -n pkill -TERM -x e2e.test" 2>/dev/null; sleep 30; return 1
}
run_e2e main "$FOCUS" 225 "$PROCS" 50
MAINRC=$?
pull_out main || finish pull-failed 4
say "main: $(grep -o 'Ran [0-9]* of [0-9]* Specs in [0-9.]* seconds' "$OUT/full/ginkgo.log" | tail -1) $(tail -1 "$OUT/full/ginkgo.log")"
[ $MAINRC = 0 ] && [ -s "$OUT/full/junit_01.xml" ] || finish incomplete 4
MAIN_DONE=1

# --- (e) informational re-run of the failures (never counted)
if [ "$RERUN" = 1 ]; then
  F=$(python3 -I - "$OUT/full/junit_01.xml" <<'PY'
import re, sys, xml.etree.ElementTree as ET
names = []
for tc in ET.parse(sys.argv[1]).getroot().iter("testcase"):
    n = re.sub(r"^\[It\] ", "", tc.get("name", ""))
    if "[Conformance]" in n and (tc.find("failure") is not None or tc.find("error") is not None):
        names.append(n)
print(len(names)); print("|".join(re.escape(n) for n in names))
PY
)
  nf=$(echo "$F" | head -1)
  if [ "$nf" = 0 ]; then RERUN_NOTE="none needed (no failures)"
  elif [ "$nf" -gt 25 ]; then RERUN_NOTE="skipped ($nf failures > 25)"
  else
    guard; run_e2e rerun "$(echo "$F" | sed -n 2p)" 40 1 9 && pull_out rerun || RERUN_NOTE="re-run did not complete"
  fi
fi
finish complete 0
