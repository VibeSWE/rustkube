#!/usr/bin/env bash
# nightly.sh - RustKube nightly CNCF [Conformance] run (upstream v1.37.3, 462 specs), unattended.
#
# Usage:
#   nightly.sh --node <ssh-host> [--slices "s00 s01 ..."] [--sha <rev>] [--branch <name>]
#   nightly.sh -h | --help
#
# Steps:
#   (a) resolve the branch (or --sha) in the local RustKube checkout
#   (b) release bins: reuse $RK_NIGHTLY_HOME/nightly/bin/<sha8> if sha-verified, else build on ONE
#       gboat large through a budget gate (VM always deleted)                     -> gboat-build.sh
#   (c) stage bins + harness to the venue node with ionice -c3 + scp -l 20000
#   (d) run the slices one at a time, a fresh single-node server each (root-owned data dir,
#       sudo setsid -f); an optional local load guard runs before every slice and every 5 min:
#       pause above RK_GUARD_PAUSE_SLOW slow applies / 5 min until below RK_GUARD_RESUME_SLOW;
#       STOP on a very slow apply or a restart of the watched unit              -> guard.sh
#   (e) write nightly/<date>-<sha8>/{summary.md,results.tsv,results.json,diff.txt,META,nightly.log}
#   (f) diff vs the previous complete full nightly (or nightly/seed-results.tsv) and the pass ledger
#   (g) append one line to nightly/ratchet.log, evaluate the gates (gates.py)
#   (h) exit 1 on any regression
#
# Exit codes: 0 ok, 1 regressions, 2 usage, 3 build/budget failure, 4 node busy/unreachable/setup,
#             6 INCOMPLETE (a slice failed to launch, gave up, timed out or was interrupted, or a spec
#             has no result), 20 guard STOP (operator host under strain), 75 another nightly holds the lock.
# Only full runs (all 16 slices, STATUS=complete) update the pass ledger and count for the gates.
# FAIL CLOSED (policy 19): nightly-analyze.py decides completeness; an incomplete run is recorded as
# status=incomplete with regressions=- and never counts.
#
# Environment (flags win over env):
#   RK_NIGHTLY_NODE          ssh destination of the single-node venue (required unless --node).
#                            The node must be idle: no rustkube-server, no e2e.test, no K3s, ports
#                            6443/10250 free. The ssh user needs passwordless `sudo -n`.
#   RK_NIGHTLY_REFUSE_NODES  space-separated ssh destinations this script must never use
#                            (e.g. a node whose own K3s must stay up for a soak). Default: empty.
#   RK_NIGHTLY_BRANCH        branch to test and to bundle for the build (default: t3/wave5-batch)
#   RK_REPO                  local RustKube checkout (default: the repo that contains this script)
#   RK_NIGHTLY_HOME          state root (default: ${XDG_CACHE_HOME:-$HOME/.cache}/rk-conformance);
#                            results, binaries, pass ledger and ratchet.log live in $RK_NIGHTLY_HOME/nightly
#   RK_RC_MANIFEST           policy-18 RC manifest.json. Makes the run QUALIFYING (policy 19): before
#                            staging, the binaries must verify against it for this commit (rc.py verify
#                            --commit; full release profile) or the run is REFUSED (exit 3); after
#                            analysis the run is recorded against it. Without it the run is an iteration
#                            run: analyzed, but it never updates the ledger or the gates (R3).
#   RK_NIGHTLY_GUARD         1 (default) runs guard.sh on this host; 0 disables the load guard
#   RK_NIGHTLY_GUARD_UNIT    systemd unit the guard watches (default: k3s)
#   RK_GUARD_RESUME_SLOW     a paused run resumes below this many slow applies / 5 min (default: 150)
#   Forwarded to the node's start-rk.sh when set: RK_NODE_IFACE RK_POD_CIDR RK_POD_SUBNET
#   RK_POD_GATEWAY RK_RESOLV_CONF PROCS, and RK_PREPULL=1 (run-one.sh pre-pulls the e2e images
#   after node-up, prepull.py). gboat-build.sh and guard.sh read their own RK_GBOAT_* /
#   RK_GUARD_* variables (see their headers). See README.txt in this directory for the runbook.
set -uo pipefail
export PATH="$HOME/.local/bin:/usr/local/bin:/usr/bin:/bin"
T=$(cd "$(dirname "$(readlink -f "$0")")" && pwd)
BASE=${RK_NIGHTLY_HOME:-${XDG_CACHE_HOME:-$HOME/.cache}/rk-conformance}
NB=$BASE/nightly
REPO=${RK_REPO:-$(git -C "$T" rev-parse --show-toplevel 2>/dev/null)}
NODE=${RK_NIGHTLY_NODE:-}
BRANCH=${RK_NIGHTLY_BRANCH:-t3/wave5-batch}
GUARD_ON=${RK_NIGHTLY_GUARD:-1}
RESUME_SLOW=${RK_GUARD_RESUME_SLOW:-150}
C=/var/tmp/rk-conf-nightly
ALL="s00 s01 s02 s03 s04 s05 s06 s07 s08 s09 s10 s11 s12 s13 s14 s15"
SLICES=$ALL; REV=""
show_help() { awk 'NR > 1 && /^#/ { sub(/^# ?/, ""); print; next } NR > 1 { exit }' "$0"; }
while [ $# -gt 0 ]; do
  case "$1" in
    --slices) [ $# -ge 2 ] || { echo "--slices needs a value"; exit 2; }; SLICES=$2; shift 2 ;;
    --sha) [ $# -ge 2 ] || { echo "--sha needs a value"; exit 2; }; REV=$2; shift 2 ;;
    --branch) [ $# -ge 2 ] || { echo "--branch needs a value"; exit 2; }; BRANCH=$2; shift 2 ;;
    --node) [ $# -ge 2 ] || { echo "--node needs a value"; exit 2; }; NODE=$2; shift 2 ;;
    -h|--help) show_help; exit 0 ;;
    *) echo "unknown arg $1 (see --help)"; exit 2 ;;
  esac
done
[ -n "$REV" ] || REV=$BRANCH
[ -n "$NODE" ] || { echo "no venue node: pass --node <ssh-host> or set RK_NIGHTLY_NODE"; exit 2; }
[[ "$NODE" =~ ^[A-Za-z0-9_.@:-]+$ ]] || { echo "bad node name '$NODE'"; exit 2; }
[[ "$BRANCH" =~ ^[A-Za-z0-9_./-]+$ ]] || { echo "bad branch name '$BRANCH'"; exit 2; }
for r in ${RK_NIGHTLY_REFUSE_NODES:-}; do
  [ "$NODE" = "$r" ] && { echo "refusing $NODE: listed in RK_NIGHTLY_REFUSE_NODES"; exit 2; }
done
[ -n "$REPO" ] && [ -d "$REPO" ] || { echo "no RustKube checkout: set RK_REPO"; exit 2; }
for s in $SLICES; do [ -f "$T/slices/$s.regex" ] || { echo "unknown slice $s"; exit 2; }; done
# Optional node-side overrides, forwarded through `sudo env` (values must be shell-safe).
NODE_ENV=""
for v in RK_NODE_IFACE RK_POD_CIDR RK_POD_SUBNET RK_POD_GATEWAY RK_RESOLV_CONF PROCS RK_PREPULL; do
  val=${!v:-}
  [ -n "$val" ] || continue
  [[ "$val" =~ ^[A-Za-z0-9_./:-]+$ ]] || { echo "bad value for $v"; exit 2; }
  NODE_ENV+=" $v=$val"
done
[ "$SLICES" = "$ALL" ] && MODE=full || MODE=partial
mkdir -p "$NB" "$NB/bin"
exec 9>"$NB/.lock"
flock -n 9 || { echo "another nightly holds $NB/.lock"; exit 75; }

SHA=$(git -C "$REPO" rev-parse --verify "$REV^{commit}" 2>/dev/null) || { echo "cannot resolve $REV in $REPO"; exit 2; }
S8=${SHA:0:8}; DATE=$(date +%F)
OUT=$NB/$DATE-$S8; [ -e "$OUT" ] && OUT=$OUT-$(date +%H%M)
mkdir -p "$OUT/slices"
exec > >(tee -a "$OUT/nightly.log") 2>&1
START=$(date +%s)
say() { echo "[$(date +%FT%T)] $*"; }
meta() { echo "$1=$2" >> "$OUT/META"; }
meta DATE "$DATE"; meta SHA "$SHA"; meta SHA8 "$S8"; meta REV "$REV"; meta BRANCH "$BRANCH"
meta RESOLVED_AT "$(date +%FT%T)"; meta MODE "$MODE"; meta SLICES "$SLICES"; meta NODE "$NODE"
meta PROCS "${PROCS:-3}"; meta E2E_EXTRA_ARGS ""; meta PREPULL "${RK_PREPULL:-0}"; QUAL=0
git -C "$REPO" show "$SHA:conformance/ledger.toml" > "$OUT/ledger.toml" 2>/dev/null || { say "no conformance/ledger.toml at $S8"; exit 2; }
if [ "$GUARD_ON" = 1 ]; then
  NR_BASE=$(systemctl show "${RK_NIGHTLY_GUARD_UNIT:-k3s}" -p NRestarts --value 2>/dev/null || echo 0)
  export NR_BASE
fi
SSH="ssh -o BatchMode=yes -o ServerAliveInterval=30 -o ServerAliveCountMax=10 $NODE"
TAG=nightly-$S8
GSTATS=""

ratchet() { # status pass regressions new
  local pr="$2/462"; [ "$MODE" = partial ] && pr="$2/partial"
  printf '%s\t%s\t%s\tregressions=%s\tnew=%s\tmode=%s\tstatus=%s\tdir=%s\tqualifying=%s\n' "$DATE" "$S8" "$pr" "$3" "$4" \
    "$([ "$MODE" = full ] && echo full || echo "partial($SLICES)")" "$1" "$(basename "$OUT")" "${QUAL:-0}" >> "$NB/ratchet.log"
}
finish() { # status exit-code
  local st=$1 rc=$2 line pass=- reg=- new=-
  meta WALL "$(( ($(date +%s) - START) / 60 )) min"; meta GUARD_SUMMARY "${GSTATS:-n/a}"
  meta INCOMPLETE_SLICES "$INCOMPLETE_SLICES"
  echo "$SLICE_LINES" | sed '/^$/d' > "$OUT/slices.txt"
  if ls "$OUT"/slices/s??/junit_01.xml >/dev/null 2>&1; then
    line=$(python3 -I "$T/nightly-analyze.py" "$OUT" "$NB" "$T" "$MODE" "$st" 2>>"$OUT/nightly.log") \
      || line="INCOMPLETE=analyze-failed"
    say "analysis: $line"
    pass=$(echo "$line" | grep -o 'PASS=[0-9]*' | cut -d= -f2); reg=$(echo "$line" | grep -o 'REGRESSIONS=[0-9]*' | cut -d= -f2)
    new=$(echo "$line" | grep -o 'NEW=[0-9]*' | cut -d= -f2)
  elif [ "$st" = complete ]; then line="INCOMPLETE=no-junit"
  fi
  # Fail closed: only an analysis that printed REGRESSIONS= and no INCOMPLETE= can stay complete.
  if [ "$st" = complete ] && { [[ "$line" == *INCOMPLETE=* ]] || [ -z "$reg" ]; }; then
    say "run INCOMPLETE: ${line%% *}"; st=incomplete; [ "$rc" = 0 ] && rc=6
  fi
  [ "$st" = complete ] || { reg=-; new=-; }
  : "${pass:=-}"
  meta STATUS "$st"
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
SLICE_LINES=""; INCOMPLETE_SLICES=""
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
guard_check() { # prints the guard line; rc 0 ok, 10 pause, 20 stop
  [ "$GUARD_ON" = 1 ] || { echo "guard disabled (RK_NIGHTLY_GUARD=0)"; return 0; }
  bash "$T/guard.sh"
}
stop_node_e2e() { $SSH "sudo -n pkill -TERM -x ginkgo; sudo -n pkill -TERM -x e2e.test" 2>/dev/null; }
guard() {
  local g rc c
  g=$(guard_check); rc=$?
  say "guard $g rc=$rc"; GSTATS="last: $g"
  if [ $rc = 20 ]; then
    say "GUARD STOP: $g"; stop_node_e2e
    pull_out; finish stopped 20
  fi
  if [ $rc = 10 ]; then
    say "guard: pausing until slow5m < $RESUME_SLOW"
    while :; do
      sleep 60
      g=$(guard_check); rc=$?
      [ $rc = 20 ] && { say "GUARD STOP: $g"; stop_node_e2e; pull_out; finish stopped 20; }
      c=$(echo "$g" | grep -o 'slow5m=[0-9]*' | cut -d= -f2)
      [ "${c:-999}" -lt "$RESUME_SLOW" ] && { say "guard released: $g"; break; }
    done
  fi
}
pull_out() {
  $SSH "test -d $C/out-$S8 && cd $C && sudo -n tar czf $C/out-$S8.tgz out-$S8 && sudo -n chown \$(id -un): $C/out-$S8.tgz" || return 0
  ionice -c3 scp -q -l 20000 -o BatchMode=yes -o ServerAliveCountMax=6 "$NODE:$C/out-$S8.tgz" "$OUT/out.tgz" || { say "pull failed"; return 1; }
  local x; x=$(mktemp -d "$OUT/.x.XXXX"); tar xzf "$OUT/out.tgz" -C "$x"
  for d in "$x"/out-$S8/s??; do [ -d "$d" ] && { rm -rf "$OUT/slices/$(basename "$d")"; mv "$d" "$OUT/slices/"; }; done
  rm -rf "$x" "$OUT/out.tgz"
}

say "nightly $MODE @ $S8 ($REV) on $NODE; slices: $SLICES; NR_BASE=${NR_BASE:-n/a}"
guard

# --- node preflight: must be idle and must not run K3s
pre=$($SSH "uname -r; (. /etc/os-release 2>/dev/null; echo \"OS=\${PRETTY_NAME:-unknown}\"); pgrep -x rustkube-server >/dev/null && echo BUSY_RK; pgrep -x e2e.test >/dev/null && echo BUSY_E2E; systemctl is-active -q k3s && echo K3S_ACTIVE; ss -ltn | grep -qE ':(6443|10250) ' && echo PORTS_BUSY; true" 2>&1) || { say "node $NODE unreachable: $pre"; finish node-unreachable 4; }
meta KERNEL "$(echo "$pre" | head -1)"
meta OS "$(echo "$pre" | sed -n 's/^OS=//p' | head -1)"
echo "$pre" | grep -qE 'BUSY_|K3S_ACTIVE|PORTS_BUSY' && { say "node $NODE not idle: $(echo "$pre" | tr '\n' ' ')"; finish node-busy 4; }

# --- (b) binaries
BIN=$NB/bin/$S8
if [ -s "$BIN/SHA256SUMS" ] && (cd "$BIN" && sha256sum -c --quiet SHA256SUMS) 2>/dev/null; then
  say "reusing verified binaries $BIN"; meta BUILD "cached"
else
  say "building $S8 on one gboat large (budget gate)"
  RK_REPO="$REPO" bash "$T/gboat-build.sh" "$SHA" "$BIN" "$BRANCH" > "$OUT/build.log" 2>&1; brc=$?
  tail -4 "$OUT/build.log"
  [ $brc = 0 ] || { say "BUILD/BUDGET FAILURE rc=$brc (see build.log)"; finish "build-failed-rc$brc" 3; }
  meta BUILD "gboat large: $(grep -o 'deleted bx_[a-z0-9]*: .*' "$OUT/build.log" | tail -1)"
fi
meta SERVER_SHA "$(grep rustkube-server-single "$BIN/SHA256SUMS" | cut -c1-64)"
rc_qualify "$BIN" || finish rc-mismatch 3
[ -s "$BIN/rkbin.tar.xz" ] || (cd "$BIN/.." && ionice -c3 tar -cJf "$BIN/rkbin.tar.xz" --transform "s|^$S8|rkbin|" "$S8/rustkube-server-single" "$S8/rustkube-anchor" "$S8/rustkube-rt" "$S8/rustkube-launch" "$S8/SHA256SUMS")

# --- (c) stage
cp "$BIN/SHA256SUMS" "$OUT/SHA256SUMS"
H=$(mktemp -d "$OUT/.h.XXXX")
cp "$T"/{setup-node.sh,start-rk.sh,node-up.sh,node-reset.sh,run-slice.sh,run-one.sh,prepull.py,coredns.json} "$H/"; mkdir -p "$H/slices"; cp "$T"/slices/*.regex "$H/slices/"
tar czf "$OUT/harness.tgz" -C "$H" . && rm -rf "$H"
ionice -c3 scp -q -l 20000 -o BatchMode=yes "$OUT/harness.tgz" "$NODE:/var/tmp/rk-nightly-harness.tgz" || finish stage-failed 4
$SSH "set -e; mkdir -p /tmp/rkh && tar xzf /var/tmp/rk-nightly-harness.tgz -C /tmp/rkh && bash /tmp/rkh/setup-node.sh >/dev/null && cp /tmp/rkh/*.sh /tmp/rkh/coredns.json $C/ && rm -rf $C/slices && cp -r /tmp/rkh/slices $C/slices && rm -rf /tmp/rkh" || { say "node setup failed"; finish setup-failed 4; }
rm -f "$OUT/harness.tgz"
if ! $SSH "cd $C/bin-$S8 2>/dev/null && sha256sum -c --quiet SHA256SUMS" >/dev/null 2>&1; then
  ionice -c3 scp -q -l 20000 -o BatchMode=yes -o ServerAliveCountMax=6 "$BIN/rkbin.tar.xz" "$NODE:$C/rkbin-$S8.tar.xz" || finish stage-failed 4
  $SSH "rm -rf $C/bin-$S8 && mkdir -p $C/bin-$S8 && tar -xJf $C/rkbin-$S8.tar.xz -C $C/bin-$S8 --strip-components=1 && cd $C/bin-$S8 && sha256sum -c --quiet SHA256SUMS && rm -f $C/rkbin-$S8.tar.xz" || { say "node binary verify failed"; finish stage-failed 4; }
fi
$SSH "cd $C && for d in bin-* out-*; do case \$d in bin-$S8|out-$S8) ;; *) sudo -n rm -rf \"\$d\" ;; esac; done; sudo -n rm -rf $C/out-$S8 $C/out-$S8.tgz; rm -f $C/progress-$TAG.log" 2>/dev/null
say "staged $S8 on $NODE"

# --- (d) slices
for SL in $SLICES; do
  guard
  say "$SL launch"
  $SSH "sudo -n rm -f $C/$TAG-$SL.pid; sudo -n setsid -f nohup env RK_BIN=$C/bin-$S8 RK_SLICES=$C/slices RK_OUT=$C/out-$S8 RK_TAG=$TAG$NODE_ENV bash $C/run-one.sh $SL >/dev/null 2>&1 </dev/null; for i in \$(seq 1 15); do [ -s $C/$TAG-$SL.pid ] && break; sleep 1; done; test -s $C/$TAG-$SL.pid" || { say "$SL launch failed"; SLICE_LINES+="$SL launch-failed"$'\n'; INCOMPLETE_SLICES+="$SL "; continue; }
  sdone=0
  for w in $(seq 1 24); do
    $SSH "timeout 300 tail --pid=\$(cat $C/$TAG-$SL.pid) -f /dev/null; grep -q 'DONE $TAG $SL\$' $C/progress-$TAG.log" && { sdone=1; break; }
    g=$(guard_check); [ $? = 20 ] && { say "GUARD STOP during $SL: $g"; GSTATS="STOP: $g"; stop_node_e2e; pull_out; finish stopped 20; }
  done
  l=$($SSH "grep -E '$SL (run end|GIVEUP)' $C/progress-$TAG.log | tail -1" 2>/dev/null)
  say "$SL: $l"; SLICE_LINES+="$SL: ${l#*] }"$'\n'
  # Fail closed: a slice that gave up, never finished or never logged its run end is incomplete.
  if [ $sdone = 0 ] || [[ "$l" != *"$SL run end"* ]]; then
    say "$SL INCOMPLETE (done=$sdone)"; INCOMPLETE_SLICES+="$SL "; stop_node_e2e
  fi
done

# --- (e)-(h)
pull_out || finish pull-failed 4
finish complete 0
