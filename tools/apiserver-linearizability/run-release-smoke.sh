#!/usr/bin/env bash
# Reproducible shipped-release smoke verification for rk-linearizability
# against the release `rustkube-server-single` binary (durable Raft/WAL store)
# over authenticated mTLS in JSON, Protobuf, and Mixed wire formats.
#
# Usage:
#   ./tools/apiserver-linearizability/run-release-smoke.sh [BIN_DIR]
#
# Defaults BIN_DIR to <repo-root>/target/release (set RK_BUILD_RELEASE=1 to
# build missing release binaries automatically).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BIN_DIR="${1:-${RK_RELEASE_BIN_DIR:-$REPO_ROOT/target/release}}"

SERVER_BIN="${RK_SERVER_BIN:-$BIN_DIR/rustkube-server-single}"
LINCHECK_BIN="${RK_LINCHECK_BIN:-$BIN_DIR/rk-linearizability}"

if [[ "${RK_BUILD_RELEASE:-0}" == "1" ]] && { [[ ! -x "$SERVER_BIN" ]] || [[ ! -x "$LINCHECK_BIN" ]]; }; then
    echo "[release-smoke] building release rustkube-server-single + rk-linearizability..." >&2
    cargo build --release --locked --manifest-path "$REPO_ROOT/Cargo.toml" \
        -p rustkube-server-single -p rk-dst \
        --bin rustkube-server-single --bin rk-linearizability
fi

if [[ ! -x "$SERVER_BIN" ]]; then
    echo "error: release server binary not found or not executable: $SERVER_BIN" >&2
    echo "hint: build with 'cargo build --release --locked -p rustkube-server-single -p rk-dst --bin rustkube-server-single --bin rk-linearizability'" >&2
    exit 2
fi
if [[ ! -x "$LINCHECK_BIN" ]]; then
    echo "error: release rk-linearizability binary not found or not executable: $LINCHECK_BIN" >&2
    echo "hint: build with 'cargo build --release --locked -p rustkube-server-single -p rk-dst --bin rustkube-server-single --bin rk-linearizability'" >&2
    exit 2
fi

WORK_DIR="${RELEASE_SMOKE_DIR:-$(mktemp -d "${TMPDIR:-/tmp}/rk-release-lincheck.XXXXXX")}"
DATA_DIR="$WORK_DIR/data"
OUT_DIR="${RELEASE_SMOKE_OUT_DIR:-$WORK_DIR/reports}"
KUBECONFIG_PATH="$WORK_DIR/admin.kubeconfig"
SERVER_LOG="$WORK_DIR/rustkube-server-single.log"
mkdir -p "$DATA_DIR" "$OUT_DIR"

WORKERS="${LINCHECK_WORKERS:-4}"
OPS_PER_WORKER="${LINCHECK_OPS_PER_WORKER:-20}"
KEYS="${LINCHECK_KEYS:-4}"
WATCHES="${LINCHECK_WATCHES:-2}"
SEED="${LINCHECK_SEED:-2026}"
# Default to RustKube's server delete retry budget (16).
DELETE_RETRY_BUDGET="${LINCHECK_DELETE_RETRY_BUDGET:-16}"
QUIET_SECS="${LINCHECK_QUIET_SECS:-0}"
WATCH_TIMEOUT_SECS="${LINCHECK_WATCH_TIMEOUT_SECS:-60}"
WAL_SEGMENT_MIB="${RK_WAL_SEGMENT_MIB:-16}"
WAL_SLOTS="${RK_WAL_SLOTS:-4}"

SERVER_PID=""
cleanup() {
    local rc=$?
    if [[ -n "$SERVER_PID" ]] && kill -0 "$SERVER_PID" 2>/dev/null; then
        echo "[release-smoke] shutting down rustkube-server-single (pid=$SERVER_PID)..." >&2
        kill -TERM "$SERVER_PID" 2>/dev/null || true
        for _ in $(seq 1 50); do
            if ! kill -0 "$SERVER_PID" 2>/dev/null; then
                break
            fi
            sleep 0.1
        done
        if kill -0 "$SERVER_PID" 2>/dev/null; then
            kill -KILL "$SERVER_PID" 2>/dev/null || true
        fi
        wait "$SERVER_PID" 2>/dev/null || true
    fi
    if [[ "$rc" -ne 0 ]] && [[ -f "$SERVER_LOG" ]]; then
        echo "[release-smoke] tail of $SERVER_LOG:" >&2
        tail -n 60 "$SERVER_LOG" >&2 || true
    fi
    if [[ "${RELEASE_SMOKE_KEEP_DIR:-0}" != "1" ]] && [[ -z "${RELEASE_SMOKE_DIR:-}" ]]; then
        rm -rf "$WORK_DIR" || true
    fi
    exit "$rc"
}
trap cleanup EXIT

API_PORT="$(python3 -c '
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
')"

FS_TYPE="$(stat -f -c %T "$DATA_DIR" 2>/dev/null || true)"
SERVER_ARGS=(
    server
    --single-node
    --data-dir "$DATA_DIR"
    --bind-addr "127.0.0.1:$API_PORT"
    --kubeconfig "$KUBECONFIG_PATH"
    --fake-runtime
    --no-metrics
    --no-local-csi
    --wal-segment-mib "$WAL_SEGMENT_MIB"
    --wal-slots "$WAL_SLOTS"
    --wal-fdatasync
)
if [[ "$FS_TYPE" == "tmpfs" || "$FS_TYPE" == "ramfs" ]]; then
    SERVER_ARGS+=(--allow-volatile-wal)
fi

echo "[release-smoke] starting release rustkube-server-single on 127.0.0.1:$API_PORT (fs=${FS_TYPE:-unknown})..." >&2
"$SERVER_BIN" "${SERVER_ARGS[@]}" >"$SERVER_LOG" 2>&1 &
SERVER_PID=$!

# Wait for admin.kubeconfig, /readyz == 200, and /api/v1 discovery (verifying
# ConfigMaps are served over authenticated mTLS).
python3 - "$SERVER_PID" "$KUBECONFIG_PATH" "$WORK_DIR" <<'PY'
import base64, json, os, re, ssl, sys, time, urllib.request, urllib.error

pid = int(sys.argv[1])
kc_path = sys.argv[2]
work_dir = sys.argv[3]

def pid_alive(p: int) -> bool:
    try:
        os.kill(p, 0)
        return True
    except OSError:
        return False

def parse_kubeconfig(path: str):
    raw = open(path, "r", encoding="utf-8").read()
    def extract(key: str) -> str:
        m = re.search(rf"^\s*{re.escape(key)}:\s*['\"]?([^\s'\"]+)['\"]?", raw, re.M)
        if not m:
            raise ValueError(f"missing {key} in {path}")
        return m.group(1)
    server = extract("server").rstrip("/")
    ca_b64 = extract("certificate-authority-data")
    cert_b64 = extract("client-certificate-data")
    key_b64 = extract("client-key-data")
    ca_file = os.path.join(work_dir, "ca.crt")
    cert_file = os.path.join(work_dir, "client.crt")
    key_file = os.path.join(work_dir, "client.key")
    with open(ca_file, "wb") as f:
        f.write(base64.b64decode(ca_b64))
    with open(cert_file, "wb") as f:
        f.write(base64.b64decode(cert_b64))
    with open(key_file, "wb") as f:
        f.write(base64.b64decode(key_b64))
    ctx = ssl.create_default_context(cafile=ca_file)
    ctx.load_cert_chain(certfile=cert_file, keyfile=key_file)
    return server, ctx

deadline = time.monotonic() + 60.0
last_err = "waiting for kubeconfig"
server = None
ctx = None
while time.monotonic() < deadline:
    if not pid_alive(pid):
        raise SystemExit(f"error: rustkube-server-single (pid={pid}) exited before becoming ready")
    if os.path.isfile(kc_path) and os.path.getsize(kc_path) > 0:
        try:
            if server is None:
                server, ctx = parse_kubeconfig(kc_path)
            req = urllib.request.Request(f"{server}/readyz", headers={"Accept": "text/plain"})
            with urllib.request.urlopen(req, context=ctx, timeout=3.0) as resp:
                if resp.status == 200:
                    break
                last_err = f"/readyz HTTP {resp.status}"
        except Exception as exc:
            last_err = str(exc)
    time.sleep(0.2)
else:
    raise SystemExit(f"error: timed out waiting for rustkube-server-single /readyz: {last_err}")

req = urllib.request.Request(f"{server}/api/v1", headers={"Accept": "application/json"})
with urllib.request.urlopen(req, context=ctx, timeout=5.0) as resp:
    if resp.status != 200:
        raise SystemExit(f"error: /api/v1 returned HTTP {resp.status}")
    body = json.loads(resp.read().decode("utf-8"))

assert body.get("kind") == "APIResourceList", f"unexpected /api/v1 kind: {body.get('kind')}"
resources = body.get("resources") or []
cm = next((r for r in resources if r.get("name") == "configmaps"), None)
assert cm is not None, f"configmaps missing from /api/v1 discovery: {[r.get('name') for r in resources]}"
assert cm.get("kind") == "ConfigMap" and cm.get("namespaced") is True, f"unexpected configmaps entry: {cm}"
print(f"[release-smoke] verified /readyz=200 and /api/v1 discovery ({len(resources)} resources, configmaps present) at {server}", file=sys.stderr)
PY

for fmt in json protobuf mixed; do
    REPORT_PATH="$OUT_DIR/report-${fmt}.json"
    echo "[release-smoke] running release rk-linearizability --format $fmt -> $REPORT_PATH" >&2
    "$LINCHECK_BIN" \
        --kubeconfig "$KUBECONFIG_PATH" \
        --namespace default \
        --prefix "rel-${fmt}-" \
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
with open(path, encoding="utf-8") as f:
    r = json.load(f)
assert "Linearizable" in r["porcupine"], f"{fmt}: porcupine not linearizable: {r['porcupine']}"
assert "Ok" in r["watch_validation"], f"{fmt}: watch_validation not Ok: {r['watch_validation']}"
assert r.get("cleanup_error") is None, f"{fmt}: cleanup failed: {r['cleanup_error']}"
assert r.get("cleanup_unconfirmed") is None, f"{fmt}: cleanup unconfirmed: {r['cleanup_unconfirmed']}"
assert len(r["watch_runs"]) > 0, f"{fmt}: expected at least one watch run"
for w in r["watch_runs"]:
    assert w["end"] == "ReachedFence", f"{fmt}: watch did not reach fence: {w}"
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

echo "[release-smoke] ALL release rustkube-server-single mTLS smoke runs (json, protobuf, mixed) PASSED!" >&2
