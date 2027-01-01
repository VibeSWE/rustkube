#!/usr/bin/env bash
# Inside rkextlab after setup-nspawn.sh with RK_NSPAWN_NETPOOL=1,
# RK_NSPAWN_DATA_DISK=1, RK_NSPAWN_LOOP=64 and both rkA and rkB.
# Usage: run-network-block.sh BIN_DIR NEW_RESULTS_DIR
set -euo pipefail
umask 077
here=$(cd "$(dirname "$0")" && pwd)
bin=$(realpath "${1:?binary directory}")
mkdir "${2:?new output directory}"
export RK_NIGHTLY_HOME
RK_NIGHTLY_HOME=$(realpath "$2")
export RK_POOL_STATE="$RK_NIGHTLY_HOME/allocation"
cd "$here/../.."
[[ $(hostname) == rkextlab && -x $bin/rustkube ]]
driver=$(ssh rkA 'mktemp --suffix=.yaml /var/tmp/rk-network.XXXXXXXX')
[[ $driver =~ ^/var/tmp/rk-network\.[a-zA-Z0-9]+\.yaml$ ]]
pid=
cleanup() {
    if [[ -n $pid ]]; then kill "$pid" 2>/dev/null || true; fi
    rm -f "$RK_POOL_STATE.ready"
    ssh rkA rm -f "$driver"
    if [[ -s $RK_POOL_STATE ]]; then
        grep -q 'teardown rc=0' "$RK_NIGHTLY_HOME/run.log" || {
            echo "teardown not confirmed, preserving $RK_POOL_STATE" >&2; return 1
        }
        bash "$here/network-block.sh" clean
    fi
}
trap cleanup EXIT
scp -q "$here/network-block.testdriver.yaml" "rkA:$driver"
mkfifo "$RK_POOL_STATE.ready"
(
    read -r KUBECTL < "$RK_POOL_STATE.ready"
    export KUBECTL
    exec timeout 600 bash "$here/network-block.sh" serve
) >"$RK_NIGHTLY_HOME/provision.log" 2>&1 &
pid=$!
export RK_NIGHTLY_GUARD=0 RK_2N_IFACE=host0 RK_2N_SETUP_CMD='bash tools/storage-e2e/network-block.sh setup'
export RK_2N_E2E_EXTRA_ARGS="--node-os-distro=ubuntu --storage.testdriver=$driver"
name='External Storage [Driver: netpool.rustkube.io] [Testpattern: Dynamic PV (block volmode)] multiVolume should access to two volumes with different volume mode and retain data across pod recreation on different node [Slow]'
printf '%s\n' "$name" > "$RK_NIGHTLY_HOME/selected.txt"
focus=$(python3 -IB -c 'import re,sys;print(re.escape(sys.argv[1]).replace("\\ ", " ")+"$")' "$name")
# The conformance-only analyzer returns 6 for an empty conformance scope.
# Verify the actual extended spec by exact name and require a passing JUnit.
rc=0
bash tools/nightly-conformance/nightly-2n.sh --server-node rkA --agent-node rkB \
    --bin-dir "$bin" --sha "$(git rev-parse HEAD)" --procs 1 --no-rerun --focus "$focus" \
    > "$RK_NIGHTLY_HOME/run.log" 2>&1 || rc=$?
if (( rc != 0 )); then
    [[ $rc == 6 ]] && grep -q 'analysis: INCOMPLETE=scope-empty' "$RK_NIGHTLY_HOME/run.log" || exit "$rc"
fi
grep -q 'teardown rc=0' "$RK_NIGHTLY_HOME/run.log"
wait "$pid"
pid=
python3 -IB "$here/storage-results.py" --run mixed "$RK_NIGHTLY_HOME/selected.txt" \
    "$RK_NIGHTLY_HOME"/nightly/*/full/junit_01.xml --summary "$RK_NIGHTLY_HOME/summary.json"
python3 -I -c 'import json,sys;sys.exit(json.load(open(sys.argv[1]))["runs"]["mixed"]["final"] != {"passed": 1})' "$RK_NIGHTLY_HOME/summary.json"
