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
umask 077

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

# Always create a fresh mode-0700 invocation directory (even when
# RELEASE_SMOKE_DIR is specified) so a reused directory can never supply a
# stale kubeconfig or expose extracted key material via caller umask (R7 P1-17).
if [[ -n "${RELEASE_SMOKE_DIR:-}" ]]; then
    mkdir -p "$RELEASE_SMOKE_DIR"
    WORK_DIR="$(mktemp -d "$RELEASE_SMOKE_DIR/run.XXXXXX")"
else
    WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/rk-release-lincheck.XXXXXX")"
fi
chmod 0700 "$WORK_DIR"
DATA_DIR="$WORK_DIR/data"
OUT_DIR="${RELEASE_SMOKE_OUT_DIR:-$WORK_DIR/reports}"
KUBECONFIG_PATH="$WORK_DIR/admin.kubeconfig"
SERVER_LOG="$WORK_DIR/rustkube-server-single.log"
mkdir -p "$DATA_DIR" "$OUT_DIR"
chmod 0700 "$DATA_DIR"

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
stop_server() {
    local pid="$SERVER_PID"
    if [[ -z "$pid" ]]; then
        return 0
    fi
    SERVER_PID=""
    local forced_kill=0
    local wait_rc=0
    if kill -0 "$pid" 2>/dev/null; then
        echo "[release-smoke] shutting down rustkube-server-single (pid=$pid)..." >&2
        kill -TERM "$pid" 2>/dev/null || true
        for _ in $(seq 1 100); do
            if ! kill -0 "$pid" 2>/dev/null; then
                break
            fi
            sleep 0.1
        done
        if kill -0 "$pid" 2>/dev/null; then
            forced_kill=1
            echo "[release-smoke] error: rustkube-server-single (pid=$pid) ignored SIGTERM; sending SIGKILL" >&2
            kill -KILL "$pid" 2>/dev/null || true
        fi
    fi
    set +e
    wait "$pid"
    wait_rc=$?
    set -e
    if [[ "$forced_kill" -ne 0 ]]; then
        echo "[release-smoke] error: rustkube-server-single required forced SIGKILL" >&2
        return 1
    fi
    if [[ "$wait_rc" -ne 0 ]]; then
        echo "[release-smoke] error: rustkube-server-single exited with non-zero status $wait_rc after SIGTERM" >&2
        return 1
    fi
    echo "[release-smoke] verified clean SIGTERM shutdown (exit=$wait_rc)" >&2
    return 0
}

cleanup() {
    local rc=$?
    if [[ -n "$SERVER_PID" ]]; then
        if ! stop_server; then
            if [[ "$rc" -eq 0 ]]; then
                rc=1
            fi
        fi
    fi
    if [[ "$rc" -ne 0 ]] && [[ -f "$SERVER_LOG" ]]; then
        echo "[release-smoke] tail of $SERVER_LOG:" >&2
        tail -n 60 "$SERVER_LOG" >&2 || true
    fi
    if [[ "${RELEASE_SMOKE_KEEP_DIR:-0}" != "1" ]]; then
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

# Wait for admin.kubeconfig matching API_PORT, /readyz == 200, and /api/v1
# discovery (verifying ConfigMaps are served over authenticated mTLS).
# Uses explicit failing conditions (never bare `assert`, which PYTHONOPTIMIZE=1
# strips; R7 P1-16) and writes extracted key material mode 0600 (R7 P1-17).
python3 - "$SERVER_PID" "$KUBECONFIG_PATH" "$WORK_DIR" "$API_PORT" <<'PY'
import base64, json, os, re, ssl, sys, time, urllib.parse, urllib.request, urllib.error

pid = int(sys.argv[1])
kc_path = sys.argv[2]
work_dir = sys.argv[3]
expected_port = int(sys.argv[4])

def require(cond: bool, msg: str) -> None:
    if not cond:
        raise SystemExit(f"error: {msg}")

def pid_alive(p: int) -> bool:
    try:
        os.kill(p, 0)
        return True
    except OSError:
        return False

def write_secret_file(path: str, data: bytes, mode: int) -> None:
    if os.path.exists(path):
        os.unlink(path)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        raise

def parse_kubeconfig(path: str):
    raw = open(path, "r", encoding="utf-8").read()
    def extract(key: str) -> str:
        m = re.search(rf"^\s*{re.escape(key)}:\s*['\"]?([^\s'\"]+)['\"]?", raw, re.M)
        if not m:
            raise ValueError(f"missing {key} in {path}")
        return m.group(1)
    server = extract("server").rstrip("/")
    parsed = urllib.parse.urlparse(server)
    if parsed.scheme != "https" or parsed.hostname not in ("127.0.0.1", "localhost") or parsed.port != expected_port:
        raise ValueError(
            f"kubeconfig server {server!r} does not match expected https://127.0.0.1:{expected_port}"
        )
    ca_b64 = extract("certificate-authority-data")
    cert_b64 = extract("client-certificate-data")
    key_b64 = extract("client-key-data")
    ca_file = os.path.join(work_dir, "ca.crt")
    cert_file = os.path.join(work_dir, "client.crt")
    key_file = os.path.join(work_dir, "client.key")
    write_secret_file(ca_file, base64.b64decode(ca_b64), 0o600)
    write_secret_file(cert_file, base64.b64decode(cert_b64), 0o600)
    write_secret_file(key_file, base64.b64decode(key_b64), 0o600)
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
    require(resp.status == 200, f"/api/v1 returned HTTP {resp.status}")
    body = json.loads(resp.read().decode("utf-8"))

require(body.get("kind") == "APIResourceList", f"unexpected /api/v1 kind: {body.get('kind')}")
resources = body.get("resources") or []
cm = next((r for r in resources if isinstance(r, dict) and r.get("name") == "configmaps"), None)
require(cm is not None, f"configmaps missing from /api/v1 discovery: {[r.get('name') for r in resources if isinstance(r, dict)]}")
require(cm.get("kind") == "ConfigMap" and cm.get("namespaced") is True, f"unexpected configmaps entry: {cm}")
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

    python3 - "$REPORT_PATH" "$fmt" "$WATCHES" <<'PY'
import json, sys

path, fmt, expected_watches = sys.argv[1], sys.argv[2], int(sys.argv[3])

def require(cond: bool, msg: str) -> None:
    if not cond:
        raise SystemExit(f"error: {msg}")

with open(path, encoding="utf-8") as f:
    r = json.load(f)

require(isinstance(r.get("porcupine"), dict) and "Linearizable" in r["porcupine"], f"{fmt}: porcupine not linearizable: {r.get('porcupine')}")
require(isinstance(r.get("watch_validation"), dict) and "Ok" in r["watch_validation"], f"{fmt}: watch_validation not Ok: {r.get('watch_validation')}")
require(r.get("cleanup_error") is None, f"{fmt}: cleanup failed: {r.get('cleanup_error')}")
require(r.get("cleanup_unconfirmed") is None, f"{fmt}: cleanup unconfirmed: {r.get('cleanup_unconfirmed')}")

watch_runs = r.get("watch_runs") or []
watches = r.get("watches") or []
w_ok = r["watch_validation"]["Ok"]

require(len(watch_runs) == expected_watches, f"{fmt}: expected {expected_watches} watch_runs, got {len(watch_runs)}")
require(len(watches) == expected_watches, f"{fmt}: expected {expected_watches} watch records, got {len(watches)}")
require(w_ok.get("streams_checked") == expected_watches, f"{fmt}: expected streams_checked={expected_watches}, got {w_ok.get('streams_checked')}")

for w in watch_runs:
    require(w.get("end") == "ReachedFence", f"{fmt}: watch did not reach fence: {w}")
for ws in watches:
    require(ws.get("completed_cleanly") is True, f"{fmt}: watch did not complete cleanly: {ws.get('watch_id')}")

# Verify per-stream negotiated wire_format (R7 P1-16): protobuf mode MUST
# negotiate protobuf on EVERY watch stream, json mode MUST negotiate json on
# EVERY watch stream, and mixed mode MUST negotiate BOTH json and protobuf!
stream_formats = [ws.get("wire_format") for ws in watches]
wf = r.get("wire_formats") or {}
if fmt == "json":
    require(wf.get("json", 0) > 0 and wf.get("protobuf", 0) == 0, f"unexpected wire formats for json: {wf}")
    require(all(sf == "json" for sf in stream_formats), f"json mode expected all watch streams json, got {stream_formats}")
elif fmt == "protobuf":
    require(wf.get("protobuf", 0) > 0 and wf.get("json", 0) == 0, f"expected pure protobuf traffic: {wf}")
    require(all(sf == "protobuf" for sf in stream_formats), f"protobuf mode expected all watch streams protobuf, got {stream_formats}")
else:
    require(wf.get("json", 0) > 0 and wf.get("protobuf", 0) > 0, f"expected mixed json+protobuf traffic: {wf}")
    if expected_watches >= 2:
        require("json" in stream_formats and "protobuf" in stream_formats, f"mixed mode expected both json and protobuf watch streams, got {stream_formats}")

# Verify KEP-3157 WatchList coverage when 2+ watch streams are configured.
expected_watchlist = expected_watches // 2
watchlist_streams = sum(1 for ws in watches if ws.get("send_initial_events") is True)
require(watchlist_streams == expected_watchlist, f"{fmt}: expected {expected_watchlist} WatchList streams, got {watchlist_streams}")
require(w_ok.get("initial_events_end_observed", 0) >= expected_watchlist, f"{fmt}: expected initial_events_end_observed >= {expected_watchlist}, got {w_ok}")

summary = {
    "format": fmt,
    "run_nonce": r["run_nonce"],
    "initial_rv": r["initial_rv"],
    "sentinel_rv": r["sentinel_rv"],
    "final_rv": r["final_rv"],
    "op_counts": r["op_counts"],
    "wire_formats": wf,
    "watch_wire_formats": stream_formats,
    "porcupine": {
        "verdict": "Linearizable",
        "ops": len(r["porcupine"]["Linearizable"]["linearization"]),
        "steps": r["porcupine"]["Linearizable"]["steps"],
        "cache_hits": r["porcupine"]["Linearizable"]["cache_hits"],
    },
    "watch_validation": w_ok,
    "watch_runs": watch_runs,
}
print(json.dumps(summary, indent=2))
PY
done

# Verify graceful SIGTERM shutdown and clean exit status (R7 P2-1).
stop_server

echo "[release-smoke] ALL release rustkube-server-single mTLS smoke runs (json, protobuf, mixed) PASSED!" >&2
