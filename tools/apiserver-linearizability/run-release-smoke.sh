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

WORKERS="${LINCHECK_WORKERS:-4}"
OPS_PER_WORKER="${LINCHECK_OPS_PER_WORKER:-20}"
KEYS="${LINCHECK_KEYS:-4}"
WATCHES="${LINCHECK_WATCHES:-2}"
SEED="${LINCHECK_SEED:-2026}"
# Require at least 1 watch stream so CRUD-only traffic cannot pass the watch
# smoke test (R8 P1-13).
if ! [[ "$WATCHES" =~ ^[0-9]+$ ]] || [[ "$WATCHES" -lt 1 ]]; then
    echo "error: LINCHECK_WATCHES must be an integer >= 1 (got: $WATCHES)" >&2
    exit 2
fi
# Default to RustKube's server delete retry budget (16).
DELETE_RETRY_BUDGET="${LINCHECK_DELETE_RETRY_BUDGET:-16}"
QUIET_SECS="${LINCHECK_QUIET_SECS:-0}"
WATCH_TIMEOUT_SECS="${LINCHECK_WATCH_TIMEOUT_SECS:-60}"
WAL_SEGMENT_MIB="${RK_WAL_SEGMENT_MIB:-16}"
WAL_SLOTS="${RK_WAL_SLOTS:-4}"

# Always create a fresh mode-0700 invocation directory (even when
# RELEASE_SMOKE_DIR is specified) AND verify that the parent and every ancestor
# is neither a symlink nor group/world-writable without the sticky bit (like
# /tmp), nor owned by an untrusted user, so no other writer can control the
# pathname of the private run directory (R7 P1-17, R8 P1-15).
WORK_DIR="$(python3 - "${RELEASE_SMOKE_DIR:-}" "${TMPDIR:-/tmp}" <<'PY'
import os, stat, sys, tempfile

release_smoke_dir = sys.argv[1]
default_tmp = sys.argv[2]
using_custom = bool(release_smoke_dir)
raw_base = release_smoke_dir if using_custom else default_tmp

if not raw_base or "\x00" in raw_base:
    raise SystemExit("error: invalid empty or NUL-containing work directory path")

# Normalize without following symlinks; reject '..' segments outright.
parts_raw = raw_base.split("/")
if ".." in parts_raw:
    raise SystemExit(f"error: refusing work directory path with '..' segment: {raw_base!r}")
abs_base = raw_base if os.path.isabs(raw_base) else os.path.join(os.getcwd(), raw_base)
abs_base = os.path.normpath(abs_base)

euid = os.geteuid()
segments = [seg for seg in abs_base.split("/") if seg]
cur = "/"

def check_dir_safe(path: str) -> None:
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode):
        raise SystemExit(f"error: refusing symlink in work directory path: {path!r}")
    if not stat.S_ISDIR(st.st_mode):
        raise SystemExit(f"error: work directory ancestor is not a directory: {path!r}")
    mode = stat.S_IMODE(st.st_mode)
    is_gw_writable = bool(mode & (stat.S_IWGRP | stat.S_IWOTH))
    is_sticky = bool(mode & stat.S_ISVTX)
    if is_gw_writable and not is_sticky:
        raise SystemExit(
            f"error: refusing untrusted group/world-writable non-sticky directory {path!r} (mode {oct(mode)})"
        )
    if st.st_uid not in (0, euid):
        raise SystemExit(
            f"error: refusing directory {path!r} owned by untrusted uid={st.st_uid} (expected 0 or {euid})"
        )

check_dir_safe(cur)
for seg in segments:
    cur = os.path.join(cur, seg)
    try:
        os.lstat(cur)
        exists = True
    except FileNotFoundError:
        exists = False
    if exists:
        check_dir_safe(cur)
    else:
        if not using_custom:
            raise SystemExit(f"error: TMPDIR ancestor does not exist: {cur!r}")
        os.mkdir(cur, 0o700)
        check_dir_safe(cur)

prefix = "run." if using_custom else "rk-release-lincheck."
work_dir = tempfile.mkdtemp(prefix=prefix, dir=abs_base)
os.chmod(work_dir, 0o700)
print(work_dir)
PY
)"
chmod 0700 "$WORK_DIR"
DATA_DIR="$WORK_DIR/data"
OUT_DIR="${RELEASE_SMOKE_OUT_DIR:-$WORK_DIR/reports}"
KUBECONFIG_PATH="$WORK_DIR/admin.kubeconfig"
SERVER_LOG="$WORK_DIR/rustkube-server-single.log"
mkdir -p "$DATA_DIR" "$OUT_DIR"
chmod 0700 "$DATA_DIR"

# Returns 0 iff PID is still running (exists AND is not a zombie/dead process).
proc_is_alive() {
    local p="$1"
    kill -0 "$p" 2>/dev/null || return 1
    if [[ -r "/proc/$p/stat" ]]; then
        local stat_line state
        stat_line="$(cat "/proc/$p/stat" 2>/dev/null)" || return 1
        state="${stat_line##*) }"
        state="${state%% *}"
        [[ "$state" != "Z" && "$state" != "X" && "$state" != "x" ]] || return 1
    fi
    return 0
}

SERVER_PID=""
stop_server() {
    local pid="$SERVER_PID"
    if [[ -z "$pid" ]]; then
        return 0
    fi
    SERVER_PID=""
    local forced_kill=0
    local wait_rc=0
    # Verify the server is STILL alive BEFORE sending SIGTERM so a child that
    # already exited 0 prematurely never reports a verified SIGTERM shutdown
    # (R8 P2-1).
    if ! proc_is_alive "$pid"; then
        set +e
        wait "$pid" 2>/dev/null
        wait_rc=$?
        set -e
        echo "[release-smoke] error: rustkube-server-single (pid=$pid) exited prematurely (exit=$wait_rc) before SIGTERM shutdown was requested" >&2
        return 1
    fi
    echo "[release-smoke] shutting down rustkube-server-single (pid=$pid)..." >&2
    if ! kill -TERM "$pid" 2>/dev/null; then
        set +e
        wait "$pid" 2>/dev/null
        wait_rc=$?
        set -e
        echo "[release-smoke] error: rustkube-server-single (pid=$pid) exited prematurely (exit=$wait_rc) before SIGTERM could be delivered" >&2
        return 1
    fi
    for _ in $(seq 1 100); do
        if ! proc_is_alive "$pid"; then
            break
        fi
        sleep 0.1
    done
    if proc_is_alive "$pid"; then
        forced_kill=1
        echo "[release-smoke] error: rustkube-server-single (pid=$pid) ignored SIGTERM; sending SIGKILL" >&2
        kill -KILL "$pid" 2>/dev/null || true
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

require(expected_watches >= 1, f"{fmt}: expected_watches must be >= 1, got {expected_watches}")
require(len(watch_runs) >= 1 and len(watch_runs) == expected_watches, f"{fmt}: expected {expected_watches} (>= 1) watch_runs, got {len(watch_runs)}")
require(len(watches) >= 1 and len(watches) == expected_watches, f"{fmt}: expected {expected_watches} (>= 1) watch records, got {len(watches)}")
require(w_ok.get("streams_checked", 0) >= 1 and w_ok.get("streams_checked") == expected_watches, f"{fmt}: expected streams_checked={expected_watches} (>= 1), got {w_ok.get('streams_checked')}")

for w in watch_runs:
    require(w.get("end") == "ReachedFence", f"{fmt}: watch did not reach fence: {w}")
for ws in watches:
    require(ws.get("completed_cleanly") is True, f"{fmt}: watch did not complete cleanly: {ws.get('watch_id')}")

# Verify per-stream negotiated wire_format across EVERY connection/resume
# (R7 P1-16, R8 P1-13, R8 P1-14): protobuf mode MUST negotiate protobuf on
# EVERY watch connection/resume, json mode MUST negotiate json on EVERY watch
# connection/resume, and mixed mode MUST negotiate BOTH json and protobuf!
all_stream_segments = []
stream_formats = []
for ws, w_run in zip(watches, watch_runs):
    seg_fmts = ws.get("wire_formats")
    if not seg_fmts:
        seg_fmts = [ws.get("wire_format")]
    expected_segs = w_run.get("segments", 1)
    require(
        len(seg_fmts) >= expected_segs and len(seg_fmts) >= 1,
        f"{fmt}: watch#{ws.get('watch_id')} recorded {len(seg_fmts)} wire_formats for {expected_segs} segments: {seg_fmts}",
    )
    all_stream_segments.append(seg_fmts)
    stream_formats.append(ws.get("wire_format"))

require(len(stream_formats) >= 1, f"{fmt}: watch stream_formats must be non-empty")
wf = r.get("wire_formats") or {}
if fmt == "json":
    require(wf.get("json", 0) > 0 and wf.get("protobuf", 0) == 0, f"unexpected wire formats for json: {wf}")
    require(
        all(sf == "json" for segs in all_stream_segments for sf in segs),
        f"json mode expected all watch connections/resumes json, got {all_stream_segments}",
    )
elif fmt == "protobuf":
    require(wf.get("protobuf", 0) > 0 and wf.get("json", 0) == 0, f"expected pure protobuf traffic: {wf}")
    require(
        all(sf == "protobuf" for segs in all_stream_segments for sf in segs),
        f"protobuf mode expected all watch connections/resumes protobuf, got {all_stream_segments}",
    )
else:
    require(wf.get("json", 0) > 0 and wf.get("protobuf", 0) > 0, f"expected mixed json+protobuf traffic: {wf}")
    for idx, segs in enumerate(all_stream_segments):
        require(
            len(set(segs)) == 1 and segs[0] in ("json", "protobuf"),
            f"mixed mode watch#{idx} switched wire format across resumes: {segs}",
        )
    if expected_watches >= 2:
        flat_fmts = {sf for segs in all_stream_segments for sf in segs}
        require(
            "json" in flat_fmts and "protobuf" in flat_fmts,
            f"mixed mode expected both json and protobuf watch streams, got {all_stream_segments}",
        )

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
