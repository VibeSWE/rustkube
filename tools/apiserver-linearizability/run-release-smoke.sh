#!/usr/bin/env bash
# Reproducible shipped-release smoke verification for rk-linearizability
# against the release `rustkube-server-single` binary (durable Raft/WAL store)
# over authenticated mTLS in JSON, Protobuf, and Mixed wire formats.
#
# Usage:
#   ./tools/apiserver-linearizability/run-release-smoke.sh [BIN_DIR]
#   ./tools/apiserver-linearizability/run-release-smoke.sh --self-test
#
# Defaults BIN_DIR to <target>/gate (<target>/release with RK_BUILD_PROFILE=release;
# <target> = CARGO_TARGET_DIR or <repo-root>/target). With RK_BUILD_RELEASE=1 and no
# BIN_DIR, builds first: rustkube via tools/lib/build-rk.sh (RK_BUILD_PROFILE, default
# gate; release only for qualifying/measured runs) plus rk-linearizability with the
# same profile, and uses that bin dir.
set -euo pipefail
umask 077

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

# Validates one rk-linearizability JSON report: `validate_report <report> <fmt> <watches>`.
# Every check uses explicit `require` (never `assert`) so it holds under
# PYTHONOPTIMIZE=1 / `python3 -O` (R8 P1-13).
validate_report() {
    python3 - "$1" "$2" "$3" <<'PY'
import json, sys

path, fmt, expected_watches = sys.argv[1], sys.argv[2], int(sys.argv[3])

def require(cond: bool, msg: str) -> None:
    if not cond:
        raise SystemExit(f"error: {msg}")

def expected_format_for_watch(mode: str, watch_id: int) -> str:
    """Exact wire format the driver assigns to watch `watch_id`
    (`WireMode::preference_for`: mixed -> even json, odd protobuf)."""
    if mode == "json":
        return "json"
    if mode == "protobuf":
        return "protobuf"
    require(mode == "mixed", f"unknown wire mode {mode!r}")
    return "json" if watch_id % 2 == 0 else "protobuf"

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
require(isinstance(watch_runs, list) and len(watch_runs) >= 1 and len(watch_runs) == expected_watches, f"{fmt}: expected {expected_watches} (>= 1) watch_runs, got {len(watch_runs)}")
require(isinstance(watches, list) and len(watches) >= 1 and len(watches) == expected_watches, f"{fmt}: expected {expected_watches} (>= 1) watch records, got {len(watches)}")
require(w_ok.get("streams_checked", 0) >= 1 and w_ok.get("streams_checked") == expected_watches, f"{fmt}: expected streams_checked={expected_watches} (>= 1), got {w_ok.get('streams_checked')}")

for w in watch_runs:
    require(isinstance(w, dict) and w.get("end") == "ReachedFence", f"{fmt}: watch did not reach fence: {w}")
for ws in watches:
    require(isinstance(ws, dict) and ws.get("completed_cleanly") is True, f"{fmt}: watch did not complete cleanly: {ws}")

# Pair each watch record with its run by watch_id; ids must be exactly
# 0..expected_watches-1 (no duplicates, no zip-order assumptions).
def ids_of(items, what):
    ids = []
    for it in items:
        wid = it.get("watch_id")
        require(isinstance(wid, int) and not isinstance(wid, bool), f"{fmt}: {what} has non-integer watch_id: {it}")
        ids.append(wid)
    require(sorted(ids) == list(range(expected_watches)), f"{fmt}: {what} watch_ids {sorted(ids)} != 0..{expected_watches - 1}")
    return ids

runs_by_id = dict(zip(ids_of(watch_runs, "watch_runs"), watch_runs))
records_by_id = dict(zip(ids_of(watches, "watches"), watches))

# Every segment (initial connection + each resume) of EVERY watch MUST have
# negotiated EXACTLY the wire format the driver assigned to THAT watch: an
# explicit, non-empty `wire_formats` list with one entry per reported segment
# and no fallback to the legacy aggregate `wire_format` field (R9 P1-7), checked
# per watch rather than across the aggregate of all watches (R9 P1-8).
stream_formats = []
all_stream_segments = []
for wid in range(expected_watches):
    ws = records_by_id[wid]
    w_run = runs_by_id[wid]
    expected = expected_format_for_watch(fmt, wid)
    segments = w_run.get("segments")
    require(isinstance(segments, int) and not isinstance(segments, bool) and segments >= 1, f"{fmt}: watch#{wid} reported invalid segments={segments!r}")
    seg_fmts = ws.get("wire_formats")
    require(isinstance(seg_fmts, list) and len(seg_fmts) >= 1, f"{fmt}: watch#{wid} must record a non-empty wire_formats list, got {seg_fmts!r}")
    require(len(seg_fmts) == segments, f"{fmt}: watch#{wid} recorded {len(seg_fmts)} wire_formats for {segments} segments: {seg_fmts}")
    for seg_idx, sf in enumerate(seg_fmts):
        require(sf == expected, f"{fmt}: watch#{wid} segment {seg_idx} negotiated {sf!r}, expected {expected!r} (all segments: {seg_fmts})")
    require(ws.get("wire_format") == expected, f"{fmt}: watch#{wid} wire_format {ws.get('wire_format')!r} != expected {expected!r}")
    all_stream_segments.append(seg_fmts)
    stream_formats.append(ws.get("wire_format"))

require(len(stream_formats) == expected_watches, f"{fmt}: watch stream_formats must cover every watch")
wf = r.get("wire_formats") or {}
if fmt == "json":
    require(wf.get("json", 0) > 0 and wf.get("protobuf", 0) == 0, f"unexpected wire formats for json: {wf}")
elif fmt == "protobuf":
    require(wf.get("protobuf", 0) > 0 and wf.get("json", 0) == 0, f"expected pure protobuf traffic: {wf}")
else:
    require(wf.get("json", 0) > 0 and wf.get("protobuf", 0) > 0, f"expected mixed json+protobuf traffic: {wf}")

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
    "watch_segment_wire_formats": all_stream_segments,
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
}

# Offline self-test of `validate_report` (no binaries or server needed):
# valid reports for every mode pass, and each malformed report is rejected,
# all under PYTHONOPTIMIZE=1 (R9 P1-7, P1-8).
run_self_test() {
    local dir
    dir="$(mktemp -d)"
    trap 'rm -rf "$dir"' RETURN
    python3 - "$dir" <<'PY'
import copy, json, os, sys

out = sys.argv[1]

def report(mode, segs, fmts=None):
    n = len(segs)
    if fmts is None:
        fmts = []
        for wid, k in enumerate(segs):
            f = mode if mode != "mixed" else ("json" if wid % 2 == 0 else "protobuf")
            fmts.append([f] * k)
    watches = []
    for wid in range(n):
        rec = {
            "watch_id": wid,
            "completed_cleanly": True,
            "send_initial_events": wid % 2 == 1,
            "wire_format": fmts[wid][0] if fmts[wid] else mode,
            "wire_formats": fmts[wid],
        }
        watches.append(rec)
    wf = {"json": 5 if mode in ("json", "mixed") else 0, "protobuf": 5 if mode in ("protobuf", "mixed") else 0}
    return {
        "porcupine": {"Linearizable": {"linearization": [], "steps": 1, "cache_hits": 0}},
        "watch_validation": {"Ok": {"streams_checked": n, "initial_events_end_observed": n // 2}},
        "cleanup_error": None,
        "cleanup_unconfirmed": None,
        "watch_runs": [{"watch_id": wid, "segments": k, "end": "ReachedFence"} for wid, k in enumerate(segs)],
        "watches": watches,
        "wire_formats": wf,
        "run_nonce": "selftest",
        "initial_rv": 1,
        "sentinel_rv": 2,
        "final_rv": 3,
        "op_counts": {},
    }

cases = []
for mode in ("json", "protobuf", "mixed"):
    cases.append((f"ok-{mode}-1", mode, 1, report(mode, [1]), True))
    cases.append((f"ok-{mode}-4", mode, 4, report(mode, [1, 2, 1, 3]), True))

# R9 P1-7: explicit non-empty wire_formats, exactly one per segment.
r = report("json", [1]); r["watches"][0]["wire_formats"] = []
cases.append(("p1_7-empty-wire-formats", "json", 1, r, False))
r = report("protobuf", [1]); del r["watches"][0]["wire_formats"]
cases.append(("p1_7-missing-wire-formats", "protobuf", 1, r, False))
r = report("json", [2]); r["watches"][0]["wire_formats"] = ["json"]
cases.append(("p1_7-fewer-formats-than-segments", "json", 1, r, False))
r = report("json", [1]); r["watches"][0]["wire_formats"] = ["json", "json"]
cases.append(("p1_7-more-formats-than-segments", "json", 1, r, False))
r = report("json", [1]); r["watches"][0]["wire_formats"] = None
cases.append(("p1_7-null-wire-formats", "json", 1, r, False))

# R9 P1-8: each watch checked against ITS OWN assigned format in mixed mode.
r = report("mixed", [1, 1, 1, 1], fmts=[["json"], ["json"], ["json"], ["protobuf"]])
cases.append(("p1_8-mixed-watch1-negotiated-json", "mixed", 4, r, False))
r = report("mixed", [1, 1], fmts=[["protobuf"], ["json"]])
cases.append(("p1_8-mixed-swapped", "mixed", 2, r, False))
r = report("mixed", [1, 2], fmts=[["json"], ["protobuf", "json"]])
cases.append(("p1_8-mixed-resume-switched", "mixed", 2, r, False))
r = report("protobuf", [2]); r["watches"][0]["wire_formats"] = ["protobuf", "json"]
cases.append(("p1_8-protobuf-resume-fell-back-to-json", "protobuf", 1, r, False))

with open(os.path.join(out, "cases.tsv"), "w", encoding="utf-8") as idx:
    for name, mode, n, rep, ok in cases:
        path = os.path.join(out, f"{name}.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump(rep, f)
        idx.write(f"{name}\t{mode}\t{n}\t{'pass' if ok else 'reject'}\t{path}\n")
PY
    local failed=0 name mode n want path
    while IFS=$'\t' read -r name mode n want path; do
        if PYTHONOPTIMIZE=1 validate_report "$path" "$mode" "$n" >/dev/null 2>"$dir/err"; then
            got=pass
        else
            got=reject
        fi
        if [[ "$got" == "$want" ]]; then
            echo "[release-smoke self-test] ok   $name ($got)" >&2
        else
            echo "[release-smoke self-test] FAIL $name: expected $want, got $got: $(cat "$dir/err")" >&2
            failed=1
        fi
    done < "$dir/cases.tsv"
    if [[ "$failed" -ne 0 ]]; then
        echo "[release-smoke self-test] FAILED" >&2
        return 1
    fi
    echo "[release-smoke self-test] all report validation cases passed (PYTHONOPTIMIZE=1)" >&2
}

if [[ "${1:-}" == "--self-test" ]]; then
    run_self_test
    exit $?
fi

case "${RK_BUILD_PROFILE:-gate}" in
    release) profile_dir=release profile_flags=(--release) ;;
    gate) profile_dir=gate profile_flags=(--profile gate) ;;
    *) echo "error: unsupported RK_BUILD_PROFILE=${RK_BUILD_PROFILE} (expected gate or release)" >&2; exit 2 ;;
esac
target_dir="${CARGO_TARGET_DIR:-$REPO_ROOT/target}"
[[ "$target_dir" == /* ]] || target_dir="$REPO_ROOT/$target_dir"
BIN_DIR="${1:-${RK_RELEASE_BIN_DIR:-}}"
if [[ -z "$BIN_DIR" && "${RK_BUILD_RELEASE:-0}" == "1" ]]; then
    echo "[release-smoke] building rustkube (tools/lib/build-rk.sh) + rk-linearizability (${profile_dir})..." >&2
    BIN_DIR=$("$REPO_ROOT/tools/lib/build-rk.sh" --default-profile gate --repo-root "$REPO_ROOT")
    (cd "$REPO_ROOT" && cargo build --locked -p rk-dst --bin rk-linearizability "${profile_flags[@]}")
fi
BIN_DIR="${BIN_DIR:-$target_dir/$profile_dir}"

SERVER_BIN="${RK_SERVER_BIN:-$BIN_DIR/rustkube-server-single}"
LINCHECK_BIN="${RK_LINCHECK_BIN:-$BIN_DIR/rk-linearizability}"

if [[ ! -x "$SERVER_BIN" ]]; then
    echo "error: server binary not found or not executable: $SERVER_BIN" >&2
    echo "hint: RK_BUILD_RELEASE=1 $0 (tools/lib/build-rk.sh + 'cargo build --locked -p rk-dst --bin rk-linearizability ${profile_flags[*]}')" >&2
    exit 2
fi
if [[ ! -x "$LINCHECK_BIN" ]]; then
    echo "error: rk-linearizability binary not found or not executable: $LINCHECK_BIN" >&2
    echo "hint: RK_BUILD_RELEASE=1 $0 (tools/lib/build-rk.sh + 'cargo build --locked -p rk-dst --bin rk-linearizability ${profile_flags[*]}')" >&2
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
# RustKube returns 504 on exhaustion. Only legacy servers need a 409 allowance.
DELETE_RETRY_BUDGET="${LINCHECK_DELETE_RETRY_BUDGET:-0}"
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

    validate_report "$REPORT_PATH" "$fmt" "$WATCHES"
done

# Verify graceful SIGTERM shutdown and clean exit status (R7 P2-1).
stop_server

echo "[release-smoke] ALL release rustkube-server-single mTLS smoke runs (json, protobuf, mixed) PASSED!" >&2
