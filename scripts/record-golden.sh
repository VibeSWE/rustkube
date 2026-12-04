#!/usr/bin/env bash
# Record verbatim rk-dst golden transcripts against pinned upstream kube-apiserver + etcd.
#
# By default, launches an ephemeral `gboat` sandbox (from `rustkube-dev-v1`), runs
# `scripts/record-golden.py` inside it, downloads the recorded fixtures into
# `crates/rk-dst/tests/golden/`, and tears down the sandbox via `trap`.
#
# Pass `--local` when already running inside a gboat sandbox or CI container.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
PY_SCRIPT="$SCRIPT_DIR/record-golden.py"

LOCAL_MODE=0
GBOAT_FROM="rustkube-dev-v1"
GBOAT_TYPE="large"
GBOAT_TTL="3600"
GBOAT_WAIT_TIMEOUT="${GBOAT_WAIT_TIMEOUT:-300}"
EXISTING_SANDBOX=""
OUT_DIR="$REPO_ROOT/crates/rk-dst/tests/golden"
SCENARIOS="all"
K8S_VERSION=""
ETCD_VERSION=""
K8S_SHA256=""
ETCD_SHA256=""
ENV_LABEL=""
LIST_ONLY=0

usage() {
    cat <<'EOF'
Usage: scripts/record-golden.sh [options]

Options:
  --local                 Run locally inside the current sandbox/container (skip gboat)
  --scenarios LIST        Comma-separated scenario keys or 'all' (default: all)
  --out-dir DIR           Output directory (default: crates/rk-dst/tests/golden)
  --k8s-version VER       Pinned kube-apiserver version (default: v1.37.3)
  --etcd-version VER      Pinned etcd version without 'v' (default: 3.7.3)
  --k8s-sha256 HASH       Override kube-apiserver SHA256
  --etcd-sha256 HASH      Override etcd tarball SHA256
  --env-label LABEL       Label written into fixture 'source' (default: gboat)
  --from SNAPSHOT         gboat base snapshot (default: rustkube-dev-v1)
  --type SIZE             gboat machine type (default: large)
  --ttl SECONDS           gboat sandbox TTL (default: 3600)
  --wait-timeout SECONDS  Timeout waiting for gboat sandbox readiness (default: 300)
  --sandbox ID            Reuse an existing gboat sandbox (not deleted on exit)
  --list                  List available scenario keys and exit
  -h, --help              Show this help
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --local)        LOCAL_MODE=1; shift ;;
        --scenarios)    SCENARIOS="$2"; shift 2 ;;
        --out-dir)      OUT_DIR="$2"; shift 2 ;;
        --k8s-version)  K8S_VERSION="$2"; shift 2 ;;
        --etcd-version) ETCD_VERSION="$2"; shift 2 ;;
        --k8s-sha256)   K8S_SHA256="$2"; shift 2 ;;
        --etcd-sha256)  ETCD_SHA256="$2"; shift 2 ;;
        --env-label)    ENV_LABEL="$2"; shift 2 ;;
        --from)         GBOAT_FROM="$2"; shift 2 ;;
        --type)         GBOAT_TYPE="$2"; shift 2 ;;
        --ttl)          GBOAT_TTL="$2"; shift 2 ;;
        --wait-timeout) GBOAT_WAIT_TIMEOUT="$2"; shift 2 ;;
        --sandbox)      EXISTING_SANDBOX="$2"; shift 2 ;;
        --list)         LIST_ONLY=1; shift ;;
        -h|--help)      usage; exit 0 ;;
        *)              echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
    esac
done

if [[ "$LIST_ONLY" -eq 1 ]]; then
    exec python3 "$PY_SCRIPT" --list
fi

PY_ARGS=(--scenarios "$SCENARIOS")
[[ -n "$K8S_VERSION" ]]  && PY_ARGS+=(--k8s-version "$K8S_VERSION")
[[ -n "$ETCD_VERSION" ]] && PY_ARGS+=(--etcd-version "$ETCD_VERSION")
[[ -n "$K8S_SHA256" ]]   && PY_ARGS+=(--k8s-sha256 "$K8S_SHA256")
[[ -n "$ETCD_SHA256" ]]  && PY_ARGS+=(--etcd-sha256 "$ETCD_SHA256")
[[ -n "$ENV_LABEL" ]]    && PY_ARGS+=(--env-label "$ENV_LABEL")

if [[ "$LOCAL_MODE" -eq 1 ]]; then
    exec python3 "$PY_SCRIPT" --out-dir "$OUT_DIR" "${PY_ARGS[@]}"
fi

if ! command -v gboat >/dev/null 2>&1; then
    echo "Error: 'gboat' CLI not found in PATH. Run with --local inside a sandbox." >&2
    exit 1
fi

SANDBOX_ID=""
OWNED_SANDBOX=0
SLEEP_PID=""
cleanup() {
    if [[ -n "$SLEEP_PID" ]]; then
        kill "$SLEEP_PID" >/dev/null 2>&1 || true
        SLEEP_PID=""
    fi
    if [[ "$OWNED_SANDBOX" -eq 1 && -n "$SANDBOX_ID" ]]; then
        local id="$SANDBOX_ID"
        OWNED_SANDBOX=0
        echo "[record-golden.sh] Deleting ephemeral gboat sandbox $id..." >&2
        gboat rm "$id" >/dev/null 2>&1 || echo "[record-golden.sh] Warning: failed to remove $id" >&2
    fi
}
trap 'exit 143' TERM
trap 'exit 130' INT
trap cleanup EXIT

parse_sandbox_state() {
    if command -v jq >/dev/null 2>&1; then
        jq -r '.sandbox.state // empty' 2>/dev/null || true
    else
        python3 -c 'import json, sys; print((json.load(sys.stdin).get("sandbox") or {}).get("state", ""))' 2>/dev/null || true
    fi
}

wait_for_sandbox_ready() {
    local id="$1"
    local timeout_s="$2"
    local deadline=$(( $(date +%s) + timeout_s ))
    local info st=""
    echo "[record-golden.sh] Waiting for sandbox $id to become ready (timeout ${timeout_s}s)..." >&2
    while true; do
        if info="$(gboat info "$id" 2>/dev/null)"; then
            st="$(printf '%s' "$info" | parse_sandbox_state)"
            case "$st" in
                ready)
                    return 0
                    ;;
                error|cancelled|stopped|archived)
                    echo "Error: gboat sandbox $id entered terminal state '$st'" >&2
                    return 1
                    ;;
            esac
        else
            echo "[record-golden.sh] Warning: transient error polling $id; retrying..." >&2
        fi
        if [[ "$(date +%s)" -ge "$deadline" ]]; then
            echo "Error: timed out after ${timeout_s}s waiting for sandbox $id (last state: ${st:-unknown})" >&2
            return 1
        fi
        sleep 3 &
        SLEEP_PID=$!
        wait "$SLEEP_PID"
        SLEEP_PID=""
    done
}

if [[ -n "$EXISTING_SANDBOX" ]]; then
    SANDBOX_ID="$EXISTING_SANDBOX"
    echo "[record-golden.sh] Using existing gboat sandbox $SANDBOX_ID" >&2
else
    echo "[record-golden.sh] Provisioning ephemeral gboat sandbox from $GBOAT_FROM ($GBOAT_TYPE)..." >&2
    # Create without --wait so SANDBOX_ID is captured and owned by the trap
    # BEFORE waiting for readiness; any timeout or signal cleans it up via gboat rm.
    SANDBOX_ID="$(gboat new --from "$GBOAT_FROM" --type "$GBOAT_TYPE" --no-snapshots --ttl "$GBOAT_TTL" --name "golden-recorder-$$" | tail -n 1 | tr -d '\r')"
    if [[ -z "$SANDBOX_ID" ]]; then
        echo "Error: failed to create gboat sandbox" >&2
        exit 1
    fi
    OWNED_SANDBOX=1
    wait_for_sandbox_ready "$SANDBOX_ID" "$GBOAT_WAIT_TIMEOUT"
    echo "[record-golden.sh] Sandbox ready: $SANDBOX_ID" >&2
fi

REMOTE_PY="/tmp/record-golden.py"
REMOTE_RUN="/tmp/run-record-golden.sh"
REMOTE_OUT="/tmp/golden-out"

gboat write "$SANDBOX_ID" "$REMOTE_PY" "$PY_SCRIPT" >/dev/null

# Build a quoted single-line arg list for the remote runner script.
QUOTED_ARGS=""
for arg in "${PY_ARGS[@]}"; do
    QUOTED_ARGS+=" $(printf '%q' "$arg")"
done

cat <<EOF | gboat write "$SANDBOX_ID" "$REMOTE_RUN" >/dev/null
#!/usr/bin/env bash
set -euo pipefail
rm -rf "$REMOTE_OUT"
mkdir -p "$REMOTE_OUT"
python3 "$REMOTE_PY" --out-dir "$REMOTE_OUT"$QUOTED_ARGS
ls -1 "$REMOTE_OUT"
EOF

echo "[record-golden.sh] Recording golden transcripts in $SANDBOX_ID..." >&2
FILES_OUT="$(gboat exec "$SANDBOX_ID" --timeout 600 -- bash "$REMOTE_RUN")"

mkdir -p "$OUT_DIR"
RECORDED_COUNT=0
while IFS= read -r fname; do
    fname="${fname%$'\r'}"
    [[ "$fname" == *.json ]] || continue
    gboat read "$SANDBOX_ID" "$REMOTE_OUT/$fname" > "$OUT_DIR/$fname"
    echo "[record-golden.sh] Downloaded $OUT_DIR/$fname" >&2
    RECORDED_COUNT=$((RECORDED_COUNT + 1))
done <<< "$FILES_OUT"

if [[ "$RECORDED_COUNT" -eq 0 ]]; then
    echo "Error: no golden JSON files were recorded" >&2
    exit 1
fi

echo "[record-golden.sh] Successfully recorded $RECORDED_COUNT fixture(s) into $OUT_DIR" >&2
