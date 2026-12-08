#!/usr/bin/env bash
# gboat-build.sh <sha> <outdir> [<branch>] : build the 4 release binaries the nightly needs
# (rustkube-server-single, rustkube-anchor, rustkube-rt, rustkube-launch) for <sha> on ONE gboat
# large (thin LTO, CGU 16, --locked; the same flags as every nightly conformance run).
#
# These are ITERATION binaries (R3): they never match an RC manifest, so a run on them never qualifies.
# Source: a git bundle of refs/heads/<branch> (default: $RK_NIGHTLY_BRANCH, else t3/wave5-batch); <sha> must be
# an ancestor of that branch head. The VM's warm checkout lives in $HOME/rustkube on the VM.
# Budget gate: create the VM only when the project burn + one large <= the cap; re-check right after
# create and delete + wait again if something else pushed the total over the cap.
# Pull: xz on the VM, then ionice -c3 at <= 2.5 MB/s (== scp -l 20000); sha256-verified.
# The VM is ALWAYS deleted (trap).
#
# Env:
#   RK_REPO               local RustKube checkout (default: the repo that contains this script)
#   RK_GBOAT_LARGE_RATE   $/hr of one large VM (default: 0.078)
#   RK_GBOAT_BURN_CAP     project burn cap in $/hr, including this VM (default: 0.30)
#   RK_GBOAT_SNAPSHOTS    space-separated warm snapshots to try in order
#                         (default: rustkube-dev-v10-{a,c,e,g,b,d})
#   MAX_TRIES             2-min budget checks before giving up (default: 180)
# Exit: 0 ok, 2 usage, 3 no budget headroom, 4 VM create failed, 5 bundle/upload failed,
#       6 build failed, 7 pull failed.
set -uo pipefail
case "${1:-}" in -h|--help) awk 'NR > 1 && /^#/ { sub(/^# ?/, ""); print; next } NR > 1 { exit }' "$0"; exit 0 ;; esac
[ $# -ge 2 ] || { echo "usage: gboat-build.sh <sha> <outdir> [<branch>] (see --help)"; exit 2; }
SHA=$1; OUT=$2; BRANCH=${3:-${RK_NIGHTLY_BRANCH:-t3/wave5-batch}}; S8=${SHA:0:8}
[[ "$SHA" =~ ^[0-9a-f]{40}$ ]] || { echo "<sha> must be a full 40-hex commit id"; exit 2; }
[[ "$BRANCH" =~ ^[A-Za-z0-9_./-]+$ ]] || { echo "bad branch name '$BRANCH'"; exit 2; }
T=$(cd "$(dirname "$(readlink -f "$0")")" && pwd)
REPO=${RK_REPO:-$(git -C "$T" rev-parse --show-toplevel 2>/dev/null)}
[ -n "$REPO" ] && [ -d "$REPO" ] || { echo "no RustKube checkout: set RK_REPO"; exit 2; }
LARGE=${RK_GBOAT_LARGE_RATE:-0.078}; CAP=${RK_GBOAT_BURN_CAP:-0.30}
SNAPS=${RK_GBOAT_SNAPSHOTS:-"rustkube-dev-v10-a rustkube-dev-v10-c rustkube-dev-v10-e rustkube-dev-v10-g rustkube-dev-v10-b rustkube-dev-v10-d"}
[[ "$LARGE" =~ ^[0-9]+(\.[0-9]+)?$ ]] && [[ "$CAP" =~ ^[0-9]+(\.[0-9]+)?$ ]] || { echo "bad RK_GBOAT_* rate"; exit 2; }
mkdir -p "$OUT"; STAGE=$OUT/.stage; mkdir -p "$STAGE"
ID=""; VMH=""
cleanup() {
  [ -n "$ID" ] || return 0
  gboat delete "$ID" --yes >/dev/null 2>&1
  echo "[$(date +%T)] deleted $ID: $(gboat costs "$ID" 2>/dev/null | grep -o '"seconds": [0-9]*\|"dollars": [0-9.]*' | tr '\n' ' ')"
}
trap cleanup EXIT
trap 'exit 130' TERM INT HUP
bt() { gboat burn 2>/dev/null | grep -o 'Total burn rate: *\$[0-9.]*' | grep -o '[0-9.]*$'; }
# Source bundle: the branch head must contain SHA.
TMPDIR=$STAGE ionice -c3 git -C "$REPO" bundle create "$STAGE/rk.bundle" "refs/heads/$BRANCH" >/dev/null 2>&1 || { echo "BUNDLE_FAILED"; exit 5; }
HEAD_IN=$(git bundle list-heads "$STAGE/rk.bundle" | cut -d' ' -f1)
git -C "$REPO" merge-base --is-ancestor "$SHA" "$HEAD_IN" || { echo "BUNDLE_LACKS_SHA"; exit 5; }
write_build_sh() { # needs VMH (the VM user's $HOME)
  cat > "$STAGE/build.sh" <<EOF
#!/usr/bin/env bash
set -uo pipefail
export PATH=\$HOME/.cargo/bin:\$PATH
exec > $VMH/build-$S8.log 2>&1
echo \$\$ > $VMH/build-$S8.pid
cd $VMH/rustkube
git fetch -q $VMH/rk.bundle 'refs/heads/$BRANCH:refs/remotes/b/nightly' || { echo EXIT=10; exit 10; }
rm -rf $VMH/wt; git worktree prune
git worktree add -q --detach $VMH/wt $SHA || { echo EXIT=11; exit 11; }
cd $VMH/wt && git log -1 --format='HEAD %H' && rustc -V
export CARGO_TARGET_DIR=$VMH/rustkube/target
CARGO_PROFILE_RELEASE_LTO=thin CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 CARGO_INCREMENTAL=0 CARGO_TERM_COLOR=never \\
  cargo build --release --locked -p rustkube-server-single -p rustkube-anchor -p rustkube-rt --bins
rc=\$?
if [ \$rc = 0 ]; then
  mkdir -p $VMH/rkbin && for b in rustkube-server-single rustkube-anchor rustkube-rt rustkube-launch; do cp \$CARGO_TARGET_DIR/release/\$b $VMH/rkbin/ || rc=9; done
  (cd $VMH/rkbin && sha256sum rustkube-* > SHA256SUMS)
  (cd $VMH && tar -cJf rkbin.tar.xz rkbin && sha256sum rkbin.tar.xz > rkbin.tar.xz.sha256)
fi
echo EXIT=\$rc
EOF
}
fits=0; tries=0
while [ $tries -lt "${MAX_TRIES:-180}" ]; do
  tries=$((tries+1))
  b=$(bt); fits=$(python3 -I -c "print(1 if float('${b:-9}') + $LARGE <= $CAP else 0)" 2>/dev/null || echo 0)
  echo "[$(date +%T)] burn=\$$b fits=$fits"
  [ "$fits" = 1 ] || { sleep 120; continue; }
  for s in $SNAPS; do
    out=$(timeout 560 gboat new --type large --ttl 3600 --no-snapshots --from "$s" --name "rk-nightly-build-$S8" --wait --wait-timeout 500 2>&1)
    ID=$(echo "$out" | grep -o 'bx_[a-z0-9]*' | tail -1)
    if [ -n "$ID" ]; then
      VMH=$(gboat exec "$ID" --timeout 30 -- 'test -d "$HOME/rustkube/.git" && echo "REPO_OK $HOME"' 2>/dev/null | sed -n 's/^REPO_OK //p' | head -1)
      [[ "$VMH" =~ ^/[A-Za-z0-9_./-]+$ ]] && break
      gboat delete "$ID" --yes >/dev/null 2>&1
    fi
    ID=""; VMH=""
  done
  [ -n "$ID" ] || { echo "VM_CREATE_FAILED"; exit 4; }
  b2=$(bt)
  python3 -I -c "import sys; sys.exit(0 if float('${b2:-9}') <= $CAP + 0.005 else 1)" && break
  echo "[$(date +%T)] over cap with our VM (burn=\$$b2): deleting $ID and waiting again"
  cleanup; ID=""; fits=0; sleep 120
done
[ "$fits" = 1 ] && [ -n "$ID" ] || { echo "NO_BUDGET_HEADROOM after $tries checks"; exit 3; }
echo "[$(date +%T)] VM $ID; burn now \$$(bt)"
write_build_sh
gboat scp "$STAGE/rk.bundle" "$ID:$VMH/rk.bundle" >/dev/null && gboat scp "$STAGE/build.sh" "$ID:$VMH/build.sh" >/dev/null || { echo UPLOAD_FAILED; exit 5; }
gboat exec "$ID" --timeout 60 -- "setsid nohup bash $VMH/build.sh >/dev/null 2>&1 </dev/null & sleep 5" >/dev/null
r=""
for w in 1 2 3 4 5 6; do
  gboat exec "$ID" --timeout 600 -- "timeout 580 tail --pid=\$(cat $VMH/build-$S8.pid) -f /dev/null" >/dev/null 2>&1
  r=$(gboat exec "$ID" --timeout 30 -- "grep -E 'EXIT=|Finished|^error' $VMH/build-$S8.log | tail -6" 2>&1)
  echo "$r" | grep -q 'EXIT=' && break
done
echo "$r"
echo "$r" | grep -q 'EXIT=0' || { echo BUILD_FAILED; exit 6; }
want=$(gboat exec "$ID" --timeout 30 -- "cut -c1-64 $VMH/rkbin.tar.xz.sha256" 2>/dev/null | grep -o '^[0-9a-f]\{64\}' | head -1)
ok=0
for a in 1 2 3; do
  gboat ssh "$ID" -T -- "cat $VMH/rkbin.tar.xz" 2>/dev/null | ionice -c3 python3 -I "$T/ratelimit.py" 2500000 > "$OUT/rkbin.tar.xz"
  got=$(sha256sum "$OUT/rkbin.tar.xz" | cut -c1-64)
  [ -n "$want" ] && [ "$want" = "$got" ] && { ok=1; break; }
  echo "pull attempt $a: sha mismatch (want=$want got=$got)"
done
[ "$ok" = 1 ] || { echo PULL_FAILED; exit 7; }
ionice -c3 tar -xJf "$OUT/rkbin.tar.xz" -C "$OUT" --strip-components=1 && (cd "$OUT" && sha256sum -c --quiet SHA256SUMS) || { echo VERIFY_FAILED; exit 7; }
rm -rf "$STAGE"
echo BINS_OK
