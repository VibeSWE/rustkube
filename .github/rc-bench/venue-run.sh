#!/usr/bin/env bash
# venue-run.sh <mode> <res-dir>: stage ONE F-087 venue run (tools from the RC commit, params, RC bytes + manifest)
# and run run-venue.sh as root in the foreground; the result tarball, log and any harness override land in
# <res-dir> (unpacked). Called from rc-bench.yml in the workspace root (wf/ = this branch, rc/ = RC checkout,
# dl/ = reproduced RC binary). Exit = run-venue.sh's rc.
# shellcheck disable=SC2034  # TOOLS_COMMIT, VM_TYPE, SERVER_ENV are read through ${!k}
set -uo pipefail
MODE=${1:?mode}; RES=${2:?res dir}
case $MODE in single-k3s|single-rustkube|three-k3s|three-rustkube) ;; *) echo "bad mode $MODE"; exit 64;; esac
set -e
. wf/.github/rc-bench/params.env
ST=/tmp/rkvenue; sudo rm -rf "$ST"; mkdir -p "$ST"
git -C rc archive "$RC_COMMIT" tools | tar -x -C "$ST"
# Venue-only adaptation (no product or measurement change): trees before the in-tree RK_NSPAWN_DNS knob hardcode
# the gboat metadata resolver 169.254.169.254, absent on GHA ("egress 000"); patch the staged copy and record it
# in $ST/harness_override for the bench record (rc.py harness_override). Newer trees get the knob (run below).
NS=$ST/tools/bench-vs-k3s-baseline/venue/nspawn-setup.sh
if grep -q 'RK_NSPAWN_DNS' "$NS"; then echo "venue: in-tree RK_NSPAWN_DNS"
elif grep -q 'DNS=169.254.169.254' "$NS"; then
  sed -i 's/DNS=169\.254\.169\.254/DNS=1.1.1.1\\nDNS=8.8.8.8/' "$NS"
  echo "nspawn-setup.sh: node resolver 169.254.169.254 -> 1.1.1.1 8.8.8.8 in the staged copy (gboat metadata resolver absent on GHA; venue only)" > "$ST/harness_override"
  cat "$ST/harness_override"
fi
V=$ST/tools/bench-vs-k3s-baseline/venue
[ -f "$V/run-venue.sh" ] || { echo "RC tree lacks the venue driver"; exit 1; }
TOOLS_COMMIT=$RC_COMMIT; VM_TYPE=gha-ubuntu-24-04; SERVER_ENV=
for k in MODE DURATION INTERVAL PODS RATE WARMUP SETTLE IDLE_WINDOW K3S_VERSION VM_TYPE TOOLS_COMMIT SERVER_ENV; do
  printf '%s=%q\n' "$k" "${!k}"
done > "$ST/params.env"
cat "$ST/params.env"
python3 -I "$V/venue.py" check-params "$ST/params.env"
if [[ $MODE == *-rustkube ]]; then
  mkdir -p "$ST/bin" "$ST/rc"
  install -m 0755 dl/rustkube "$ST/bin/rustkube"
  for b in rustkube-server-single rustkube-anchor rustkube-rt rustkube-launch; do ln -s rustkube "$ST/bin/$b"; done
  cp wf/.github/rc-bench/manifest.json "$ST/rc/manifest.json"
  python3 -I "$V/venue.py" rc-verify --rc "$ST/rc/manifest.json" --bin-dir "$ST/bin" --out /tmp/rc-verify.local.json
fi
set +e
sudo rm -f /var/tmp/rkvenue.rc /var/tmp/rkvenue.log /var/tmp/rkvenue-result.tgz
sudo env RK_NSPAWN_DNS="1.1.1.1 8.8.8.8" bash -c 'exec bash /tmp/rkvenue/tools/bench-vs-k3s-baseline/venue/run-venue.sh /tmp/rkvenue >/var/tmp/rkvenue.log 2>&1'
rc=$?; echo "run-venue $MODE rc=$rc"; sudo tail -n 40 /var/tmp/rkvenue.log
mkdir -p "$RES"; sudo cp /var/tmp/rkvenue-result.tgz /var/tmp/rkvenue.log "$RES/" 2>/dev/null; cp "$ST/harness_override" "$RES/" 2>/dev/null
sudo chown -R "$(id -u)" "$RES"; tar -xzf "$RES/rkvenue-result.tgz" -C "$RES" 2>/dev/null
echo "### $MODE: $(cat "$RES/rkvenue-out/RESULT" 2>/dev/null || echo 'no RESULT') (rc=$rc)" >> "${GITHUB_STEP_SUMMARY:-/dev/null}"
exit $rc
