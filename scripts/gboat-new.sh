#!/usr/bin/env bash
# Provision an ephemeral `large` gboat cloud sandbox by round-robining across
# the warm rustkube-dev-v10-* snapshots (with immediate failover on rate-limit/
# clone errors and optional bare fallback unless --no-fallback is set).
#
# Prints ONLY the created sandbox ID on stdout (all diagnostics go to stderr)
# so callers can run: ID=$(./scripts/gboat-new.sh)
set -euo pipefail

GBOAT_TYPE="${GBOAT_TYPE:-large}"
GBOAT_TTL="${GBOAT_TTL:-1200}"
GBOAT_NAME="${GBOAT_NAME:-}"
GBOAT_WAIT_TIMEOUT="${GBOAT_WAIT_TIMEOUT:-300}"
GBOAT_SNAPSHOTS="${GBOAT_SNAPSHOTS:-rustkube-dev-v10-a rustkube-dev-v10-b rustkube-dev-v10-c rustkube-dev-v10-d rustkube-dev-v10-e rustkube-dev-v10-f rustkube-dev-v10-g rustkube-dev-v10-h}"
GBOAT_NO_FALLBACK="${GBOAT_NO_FALLBACK:-0}"
EXPLICIT_FROM=""

usage() {
    cat >&2 <<'EOF'
Usage: scripts/gboat-new.sh [options]

Options:
  --type, -t <size>        Machine type (default: $GBOAT_TYPE or large)
  --ttl <seconds>          Auto-stop TTL in seconds (default: $GBOAT_TTL or 1200)
  --name, -n <name>        Sandbox name (default: $GBOAT_NAME or auto)
  --wait-timeout <secs>    Readiness timeout in seconds (default: 300)
  --from <snapshot>        Use an explicit snapshot first instead of the v10 trio
  --no-fallback            Do not fall back to a bare --no-snapshots VM if all snapshots fail
  -h, --help               Show this help

Environment:
  GBOAT_TYPE, GBOAT_TTL, GBOAT_NAME, GBOAT_WAIT_TIMEOUT, GBOAT_SNAPSHOTS, GBOAT_NO_FALLBACK

Stdout:
  Prints only the created sandbox ID (e.g. bx_xxxxxxxx).
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --type|-t)
            [[ $# -ge 2 ]] || { echo "Error: $1 requires a value" >&2; exit 1; }
            GBOAT_TYPE="$2"; shift 2 ;;
        --ttl)
            [[ $# -ge 2 ]] || { echo "Error: $1 requires a value" >&2; exit 1; }
            GBOAT_TTL="$2"; shift 2 ;;
        --name|-n)
            [[ $# -ge 2 ]] || { echo "Error: $1 requires a value" >&2; exit 1; }
            GBOAT_NAME="$2"; shift 2 ;;
        --wait-timeout)
            [[ $# -ge 2 ]] || { echo "Error: $1 requires a value" >&2; exit 1; }
            GBOAT_WAIT_TIMEOUT="$2"; shift 2 ;;
        --from)
            [[ $# -ge 2 ]] || { echo "Error: $1 requires a value" >&2; exit 1; }
            EXPLICIT_FROM="$2"; shift 2 ;;
        --no-fallback)
            GBOAT_NO_FALLBACK=1; shift ;;
        -h|--help)
            usage; exit 0 ;;
        *)
            echo "Error: unknown argument '$1'" >&2
            usage
            exit 1 ;;
    esac
done

if ! command -v gboat >/dev/null 2>&1; then
    echo "Error: 'gboat' CLI not found in PATH." >&2
    exit 1
fi

read -r -a SNAP_LIST <<< "$GBOAT_SNAPSHOTS"
if [[ -n "$EXPLICIT_FROM" ]]; then
    CANDIDATES=("$EXPLICIT_FROM")
else
    COUNT="${#SNAP_LIST[@]}"
    if [[ "$COUNT" -eq 0 ]]; then
        CANDIDATES=()
    else
        # Round-robin across the snapshot trio using a tiny lock-protected counter,
        # falling back to PID/RANDOM if the lock file cannot be used.
        STATE_DIR="${XDG_RUNTIME_DIR:-${TMPDIR:-/tmp}}"
        IDX_FILE="${STATE_DIR%/}/.rustkube-gboat-rr-${UID:-0}.idx"
        LOCK_FILE="${STATE_DIR%/}/.rustkube-gboat-rr-${UID:-0}.lock"
        START_IDX=""
        if command -v flock >/dev/null 2>&1; then
            START_IDX="$(
                (
                    flock -w 2 9 || exit 1
                    cur=0
                    if [[ -r "$IDX_FILE" ]]; then
                        read -r cur < "$IDX_FILE" || cur=0
                    fi
                    [[ "$cur" =~ ^[0-9]+$ ]] || cur=0
                    next=$(( (cur + 1) % COUNT ))
                    printf '%s\n' "$next" > "$IDX_FILE"
                    printf '%s\n' "$cur"
                ) 9>"$LOCK_FILE" 2>/dev/null || true
            )"
        fi
        if ! [[ "$START_IDX" =~ ^[0-9]+$ ]]; then
            START_IDX=$(( (RANDOM + $$) % COUNT ))
        fi
        CANDIDATES=()
        for ((i = 0; i < COUNT; i++)); do
            CANDIDATES+=("${SNAP_LIST[$(( (START_IDX + i) % COUNT ))]}")
        done
    fi
fi

try_create() {
    local snap="${1:-}"
    local -a args=(
        new
        --type "$GBOAT_TYPE"
        --ttl "$GBOAT_TTL"
        --no-snapshots
        --wait
        --wait-timeout "$GBOAT_WAIT_TIMEOUT"
    )
    if [[ -n "$GBOAT_NAME" ]]; then
        args+=(--name "$GBOAT_NAME")
    fi
    if [[ -n "$snap" ]]; then
        args+=(--from "$snap")
        echo "[gboat-new] Trying snapshot '${snap}' (type=${GBOAT_TYPE}, ttl=${GBOAT_TTL}s)..." >&2
    else
        echo "[gboat-new] Falling back to bare ephemeral VM (type=${GBOAT_TYPE}, ttl=${GBOAT_TTL}s)..." >&2
    fi

    local err_file out_id rc=0
    err_file="$(mktemp)"
    if out_id="$(gboat "${args[@]}" 2>"$err_file")"; then
        cat "$err_file" >&2
        rm -f "$err_file"
        out_id="$(printf '%s' "$out_id" | tail -n 1 | tr -d '\r\n')"
        if [[ "$out_id" =~ ^bx_[A-Za-z0-9_-]+$ ]]; then
            echo "[gboat-new] Ready: ${out_id} (source=${snap:-bare})" >&2
            printf '%s\n' "$out_id"
            return 0
        fi
        echo "[gboat-new] Warning: unexpected sandbox ID '${out_id}' from '${snap:-bare}'." >&2
        return 1
    else
        rc=$?
        cat "$err_file" >&2
        # If a sandbox was created before wait_for_ready failed, remove it cleanly.
        local leaked_id
        leaked_id="$(grep -oE 'Created (bx_[A-Za-z0-9_-]+)' "$err_file" | awk '{print $2}' | tail -n 1 || true)"
        rm -f "$err_file"
        if [[ -n "$leaked_id" ]]; then
            echo "[gboat-new] Cleaning up failed sandbox ${leaked_id}..." >&2
            gboat rm "$leaked_id" >/dev/null 2>&1 || true
        fi
        echo "[gboat-new] Snapshot '${snap:-bare}' failed (exit ${rc}); trying next..." >&2
        return 1
    fi
}

for snap in "${CANDIDATES[@]}"; do
    if try_create "$snap"; then
        exit 0
    fi
done

if [[ "$GBOAT_NO_FALLBACK" == "1" ]]; then
    echo "Error: all snapshot attempts failed and --no-fallback was set." >&2
    exit 1
fi

if try_create ""; then
    exit 0
fi

echo "Error: failed to provision gboat sandbox from any snapshot or bare fallback." >&2
exit 1
