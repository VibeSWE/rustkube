#!/usr/bin/env bash
# Reproducible real stock kube-apiserver v1.37.3 + etcd control verification for
# rk-linearizability (Porcupine KvModel + WatchValidator) over authenticated mTLS
# in JSON, Protobuf, and Mixed wire formats.
#
# Reuses tools/kubectl-skew-harness/skewharness/controlplane.py + versions.json
# (pinned SHA-256 artifacts for etcd v3.7.3, kube-apiserver v1.37.3, kubectl v1.37.3).
#
# Run inside an ephemeral sandbox (e.g. gboat):
#   SKEW_HARNESS_SANDBOX=1 ./tools/apiserver-linearizability/run-stock-control.sh
set -euo pipefail

if [[ "${SKEW_HARNESS_SANDBOX:-0}" != "1" ]]; then
    echo "error: refusing to start stock kube-apiserver outside a throwaway sandbox (set SKEW_HARNESS_SANDBOX=1)" >&2
    exit 2
fi

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SKEW_RUN="$REPO_ROOT/tools/kubectl-skew-harness/run.py"
WORK_DIR="${STOCK_CONTROL_DIR:-$(mktemp -d "${TMPDIR:-/tmp}/rk-stock-lincheck.XXXXXX")}"
CP_DIR="$WORK_DIR/cp"
OUT_DIR="${STOCK_CONTROL_OUT_DIR:-$WORK_DIR/reports}"
mkdir -p "$CP_DIR" "$OUT_DIR"

WORKERS="${LINCHECK_WORKERS:-4}"
OPS_PER_WORKER="${LINCHECK_OPS_PER_WORKER:-20}"
KEYS="${LINCHECK_KEYS:-4}"
WATCHES="${LINCHECK_WATCHES:-2}"
SEED="${LINCHECK_SEED:-1373}"
# Stock kube-apiserver retries a UID-only Delete without bound and never
# answers 409 for a precondition that still holds, so the model is told the
# server has no retry budget (the RustKube default is 16).
DELETE_RETRY_BUDGET="${LINCHECK_DELETE_RETRY_BUDGET:-0}"
# Seconds of silence between the workload and the drain sentinel (exercises
# watch availability across quiet periods), and the server-side timeout of
# each watch request (the driver resumes a watch the server ends).
QUIET_SECS="${LINCHECK_QUIET_SECS:-0}"
WATCH_TIMEOUT_SECS="${LINCHECK_WATCH_TIMEOUT_SECS:-60}"

cleanup() {
    local rc=$?
    echo "[stock-control] shutting down etcd + kube-apiserver in $CP_DIR..." >&2
    python3 "$SKEW_RUN" control-plane down --dir "$CP_DIR" || true
    exit "$rc"
}
trap cleanup EXIT

BIN="${RK_LINCHECK_BIN:-}"
if [[ -z "$BIN" ]]; then
    echo "[stock-control] building rk-linearizability..." >&2
    cargo build --manifest-path "$REPO_ROOT/Cargo.toml" -p rk-dst --bin rk-linearizability
    BIN="$REPO_ROOT/target/debug/rk-linearizability"
fi

echo "[stock-control] starting pinned etcd + kube-apiserver v1.37.3 (mTLS)..." >&2
KUBECONFIG_PATH="$(python3 "$SKEW_RUN" control-plane up --dir "$CP_DIR" --no-controllers | tail -n 1)"
echo "[stock-control] kubeconfig: $KUBECONFIG_PATH" >&2

KUBECTL_BIN="$(python3 -c "
import sys
from pathlib import Path
sys.path.insert(0, '$REPO_ROOT/tools/kubectl-skew-harness')
from skewharness import install
print(install.resolve(install.default_cache_dir(), 'kubectl', '1.37'))
")"

echo "[stock-control] verifying /version over mTLS..." >&2
VERSION_JSON="$("$KUBECTL_BIN" --kubeconfig="$KUBECONFIG_PATH" get --raw /version)"
echo "$VERSION_JSON"
GIT_VERSION="$(python3 -c 'import json,sys; print(json.loads(sys.stdin.read())["gitVersion"])' <<<"$VERSION_JSON")"
if [[ "$GIT_VERSION" != "v1.37.3" ]]; then
    echo "error: expected kube-apiserver gitVersion=v1.37.3, got $GIT_VERSION" >&2
    exit 1
fi
echo "[stock-control] verified /version gitVersion=$GIT_VERSION" >&2

for fmt in json protobuf mixed; do
    REPORT_PATH="$OUT_DIR/report-${fmt}.json"
    echo "[stock-control] running rk-linearizability --format $fmt -> $REPORT_PATH" >&2
    "$BIN" \
        --kubeconfig "$KUBECONFIG_PATH" \
        --namespace default \
        --prefix "stock-${fmt}-" \
        --format "$fmt" \
        --workers "$WORKERS" \
        --ops-per-worker "$OPS_PER_WORKER" \
        --keys "$KEYS" \
        --watches "$WATCHES" \
        --seed "$SEED" \
        --delete-retry-budget "$DELETE_RETRY_BUDGET" \
        --quiet-before-drain-secs "$QUIET_SECS" \
        --watch-timeout-secs "$WATCH_TIMEOUT_SECS" \
        --json-report "$REPORT_PATH"
    python3 - "$REPORT_PATH" "$fmt" <<'PY'
import json, sys
path, fmt = sys.argv[1], sys.argv[2]
with open(path) as f:
    r = json.load(f)
assert "Linearizable" in r["porcupine"], f"{fmt}: porcupine not linearizable: {r['porcupine']}"
assert "Ok" in r["watch_validation"], f"{fmt}: watch_validation not Ok: {r['watch_validation']}"
assert r.get("cleanup_error") is None, f"{fmt}: cleanup failed: {r['cleanup_error']}"
assert r.get("cleanup_unconfirmed") is None, f"{fmt}: cleanup unconfirmed: {r['cleanup_unconfirmed']}"
for w in r["watch_runs"]:
    assert w["end"] == "ReachedFence", f"{fmt}: watch did not reach the fence: {w}"
wf = r["wire_formats"]
if fmt == "json":
    assert wf["json"] > 0 and wf["protobuf"] == 0, f"unexpected wire formats for json: {wf}"
elif fmt == "protobuf":
    assert wf["protobuf"] > 0, f"expected protobuf traffic: {wf}"
else:
    assert wf["json"] > 0 and wf["protobuf"] > 0, f"expected mixed json+protobuf traffic: {wf}"
summary = {
    "format": fmt,
    "run_nonce": r["run_nonce"],
    "initial_rv": r["initial_rv"],
    "sentinel_rv": r["sentinel_rv"],
    "final_rv": r["final_rv"],
    "op_counts": r["op_counts"],
    "wire_formats": wf,
    "porcupine": {
        "verdict": "Linearizable",
        "ops": len(r["porcupine"]["Linearizable"]["linearization"]),
        "steps": r["porcupine"]["Linearizable"]["steps"],
        "cache_hits": r["porcupine"]["Linearizable"]["cache_hits"],
    },
    "watch_validation": r["watch_validation"]["Ok"],
    "watch_runs": r["watch_runs"],
}
print(json.dumps(summary, indent=2))
PY
done

echo "[stock-control] ALL stock kube-apiserver v1.37.3 mTLS control runs (json, protobuf, mixed) PASSED!" >&2
