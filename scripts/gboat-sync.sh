#!/usr/bin/env bash
# Fast delta-sync of the local RustKube git repo into a warm gboat sandbox
# while preserving the pre-warmed `target/` directory.
#
# Usage:
#   scripts/gboat-sync.sh <sandbox_id> [git-ref] [--include-dirty|--no-dirty] [--remote-dir <dir>]
set -euo pipefail

# Threshold below which gboat write (single HTTP PUT with base64 argv) is safe
# under Linux MAX_ARG_STRLEN (128 KiB). Larger transfers use `gboat scp`.
WRITE_MAX_BYTES=85000

SANDBOX_ID=""
GIT_REF=""
INCLUDE_DIRTY="auto"
REMOTE_DIR_OVERRIDE="${GBOAT_REMOTE_REPO:-}"

usage() {
    cat >&2 <<'EOF'
Usage: scripts/gboat-sync.sh <sandbox_id> [git-ref] [options]

Arguments:
  <sandbox_id>         Target gboat sandbox ID (e.g. bx_xxxxxxxx)
  [git-ref]            Git ref/commit to sync (default: HEAD)

Options:
  --include-dirty      Also apply local tracked uncommitted diff (default when syncing HEAD)
  --no-dirty, --clean  Sync committed git-ref only; ignore local working-tree changes
  --remote-dir <path>  Override remote repo path (default: auto-detect /home/user/rustkube or /root/rustkube)
  -h, --help           Show this help
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --include-dirty)
            INCLUDE_DIRTY="1"; shift ;;
        --no-dirty|--clean)
            INCLUDE_DIRTY="0"; shift ;;
        --remote-dir)
            [[ $# -ge 2 ]] || { echo "Error: $1 requires a value" >&2; exit 1; }
            REMOTE_DIR_OVERRIDE="$2"; shift 2 ;;
        -h|--help)
            usage; exit 0 ;;
        -*)
            echo "Error: unknown option '$1'" >&2
            usage
            exit 1 ;;
        *)
            if [[ -z "$SANDBOX_ID" ]]; then
                SANDBOX_ID="$1"
            elif [[ -z "$GIT_REF" ]]; then
                GIT_REF="$1"
            else
                echo "Error: unexpected positional argument '$1'" >&2
                usage
                exit 1
            fi
            shift ;;
    esac
done

if [[ -z "$SANDBOX_ID" ]]; then
    usage
    exit 1
fi
if [[ -z "$GIT_REF" ]]; then
    GIT_REF="HEAD"
fi
if [[ "$INCLUDE_DIRTY" == "auto" ]]; then
    if [[ "$GIT_REF" == "HEAD" ]]; then
        INCLUDE_DIRTY="1"
    else
        INCLUDE_DIRTY="0"
    fi
fi

if [[ -n "$REMOTE_DIR_OVERRIDE" ]] && [[ "$REMOTE_DIR_OVERRIDE" == *"'"* || "$REMOTE_DIR_OVERRIDE" == *$'\n'* ]]; then
    echo "Error: --remote-dir contains invalid characters." >&2
    exit 1
fi

if ! command -v gboat >/dev/null 2>&1; then
    echo "Error: 'gboat' CLI not found in PATH." >&2
    exit 1
fi

REPO_ROOT="$(git rev-parse --show-toplevel)"
TARGET_SHA="$(git -C "$REPO_ROOT" rev-parse --verify "${GIT_REF}^{commit}")"

TMP_DIR="$(mktemp -d)"
TMP_REF=""
cleanup() {
    if [[ -n "$TMP_REF" ]]; then
        git -C "$REPO_ROOT" update-ref -d "$TMP_REF" >/dev/null 2>&1 || true
    fi
    rm -rf "$TMP_DIR"
}
trap cleanup EXIT

upload_file() {
    local local_path="$1"
    local remote_path="$2"
    local size
    size="$(wc -c < "$local_path" | tr -d '[:space:]')"
    if [[ "$size" -le "$WRITE_MAX_BYTES" ]]; then
        gboat write "$SANDBOX_ID" "$remote_path" "$local_path" >/dev/null
    else
        gboat scp "$local_path" "${SANDBOX_ID}:${remote_path}" >/dev/null
    fi
}

# 1. Single probe round-trip: detect remote repo dir, staging dir, remote HEAD, and remote origin/main.
PROBE_CMD="REPO=''; for d in '${REMOTE_DIR_OVERRIDE}' /home/user/rustkube /root/rustkube; do [ -n \"\$d\" ] && [ -d \"\$d/.git\" ] && { REPO=\"\$d\"; break; }; done; [ -n \"\$REPO\" ] || exit 42; STAGE=\"\${HOME:-/tmp}/.cache/gboat-sync\"; mkdir -p \"\$STAGE\" 2>/dev/null || STAGE=/tmp; BASE=\$(git -C \"\$REPO\" rev-parse HEAD 2>/dev/null || true); OMA=\$(git -C \"\$REPO\" rev-parse origin/main 2>/dev/null || true); printf '%s\n%s\n%s\n%s\n' \"\$REPO\" \"\$BASE\" \"\$OMA\" \"\$STAGE\""
PROBE_OUT="$(gboat exec "$SANDBOX_ID" -- "$PROBE_CMD")" || {
    echo "Error: could not locate git repo in sandbox ${SANDBOX_ID} (checked ${REMOTE_DIR_OVERRIDE:-/home/user/rustkube, /root/rustkube})." >&2
    exit 1
}

REMOTE_REPO="$(printf '%s\n' "$PROBE_OUT" | sed -n '1p' | tr -d '\r')"
REMOTE_BASE="$(printf '%s\n' "$PROBE_OUT" | sed -n '2p' | tr -d '\r')"
REMOTE_ORIGIN_MAIN="$(printf '%s\n' "$PROBE_OUT" | sed -n '3p' | tr -d '\r')"
REMOTE_STAGE="$(printf '%s\n' "$PROBE_OUT" | sed -n '4p' | tr -d '\r')"
[[ -n "$REMOTE_STAGE" ]] || REMOTE_STAGE="/tmp"

# 2. Choose the smallest valid delta bundle base commit already present in the sandbox.
NEED_BUNDLE=1
BUNDLE_BASE=""
STRATEGY=""

if [[ -n "$REMOTE_BASE" && "$REMOTE_BASE" == "$TARGET_SHA" ]]; then
    NEED_BUNDLE=0
    STRATEGY="exact-match"
elif [[ -n "$REMOTE_BASE" ]] && git -C "$REPO_ROOT" cat-file -e "${REMOTE_BASE}^{commit}" 2>/dev/null; then
    if git -C "$REPO_ROOT" merge-base --is-ancestor "$REMOTE_BASE" "$TARGET_SHA" 2>/dev/null; then
        BUNDLE_BASE="$REMOTE_BASE"
        STRATEGY="delta-from-remote-head"
    elif COMMON="$(git -C "$REPO_ROOT" merge-base "$REMOTE_BASE" "$TARGET_SHA" 2>/dev/null)" && [[ -n "$COMMON" ]]; then
        BUNDLE_BASE="$COMMON"
        STRATEGY="delta-from-merge-base"
    fi
fi

if [[ "$NEED_BUNDLE" -eq 1 && -z "$BUNDLE_BASE" && -n "$REMOTE_ORIGIN_MAIN" ]] \
    && git -C "$REPO_ROOT" cat-file -e "${REMOTE_ORIGIN_MAIN}^{commit}" 2>/dev/null; then
    if git -C "$REPO_ROOT" merge-base --is-ancestor "$REMOTE_ORIGIN_MAIN" "$TARGET_SHA" 2>/dev/null; then
        BUNDLE_BASE="$REMOTE_ORIGIN_MAIN"
        STRATEGY="delta-from-remote-origin-main"
    elif COMMON="$(git -C "$REPO_ROOT" merge-base "$REMOTE_ORIGIN_MAIN" "$TARGET_SHA" 2>/dev/null)" && [[ -n "$COMMON" ]]; then
        BUNDLE_BASE="$COMMON"
        STRATEGY="delta-from-origin-merge-base"
    fi
fi

if [[ "$NEED_BUNDLE" -eq 1 && -z "$BUNDLE_BASE" ]]; then
    echo "[gboat-sync] Remote base not in local history; fetching origin inside ${SANDBOX_ID}..." >&2
    REMOTE_ORIGIN_MAIN="$(gboat exec "$SANDBOX_ID" --timeout 120 -- "git -C '${REMOTE_REPO}' fetch --quiet origin && git -C '${REMOTE_REPO}' rev-parse origin/main 2>/dev/null || true" | tail -n 1 | tr -d '\r')"
    if [[ -n "$REMOTE_ORIGIN_MAIN" ]] && git -C "$REPO_ROOT" cat-file -e "${REMOTE_ORIGIN_MAIN}^{commit}" 2>/dev/null; then
        if COMMON="$(git -C "$REPO_ROOT" merge-base "$REMOTE_ORIGIN_MAIN" "$TARGET_SHA" 2>/dev/null)" && [[ -n "$COMMON" ]]; then
            BUNDLE_BASE="$COMMON"
            STRATEGY="delta-after-remote-fetch"
        fi
    fi
fi

SYNC_NONCE="$$-$(date +%s)"
BUNDLE_LOCAL="${TMP_DIR}/gboat-sync.bundle"
BUNDLE_REMOTE="${REMOTE_STAGE}/gboat-sync-${SYNC_NONCE}.bundle"
BUNDLE_REF=""

if [[ "$NEED_BUNDLE" -eq 1 ]]; then
    # git bundle requires a ref name (not a raw SHA). Reuse HEAD or a symbolic ref
    # when possible; otherwise create a temporary ref and remove it on EXIT.
    if [[ "$GIT_REF" == "HEAD" ]]; then
        BUNDLE_REF="HEAD"
    elif SYM="$(git -C "$REPO_ROOT" rev-parse --symbolic-full-name "$GIT_REF" 2>/dev/null)" && [[ -n "$SYM" ]]; then
        BUNDLE_REF="$SYM"
    else
        TMP_REF="refs/gboat-sync/tmp-$$"
        git -C "$REPO_ROOT" update-ref "$TMP_REF" "$TARGET_SHA"
        BUNDLE_REF="$TMP_REF"
    fi

    if [[ -n "$BUNDLE_BASE" ]]; then
        git -C "$REPO_ROOT" bundle create "$BUNDLE_LOCAL" "^${BUNDLE_BASE}" "$BUNDLE_REF" >/dev/null 2>&1
    else
        STRATEGY="full-bundle"
        git -C "$REPO_ROOT" bundle create "$BUNDLE_LOCAL" "$BUNDLE_REF" >/dev/null 2>&1
    fi
    BUNDLE_SIZE="$(wc -c < "$BUNDLE_LOCAL" | tr -d '[:space:]')"
    upload_file "$BUNDLE_LOCAL" "$BUNDLE_REMOTE"
else
    BUNDLE_SIZE=0
fi

# 3. Optionally capture tracked uncommitted working-tree diff (staged + unstaged).
PATCH_LOCAL="${TMP_DIR}/gboat-sync.patch"
PATCH_REMOTE="${REMOTE_STAGE}/gboat-sync-${SYNC_NONCE}.patch"
HAS_PATCH=0
PATCH_SIZE=0
if [[ "$INCLUDE_DIRTY" == "1" ]]; then
    git -C "$REPO_ROOT" diff --binary "$TARGET_SHA" > "$PATCH_LOCAL"
    PATCH_SIZE="$(wc -c < "$PATCH_LOCAL" | tr -d '[:space:]')"
    if [[ "$PATCH_SIZE" -gt 0 ]]; then
        HAS_PATCH=1
        upload_file "$PATCH_LOCAL" "$PATCH_REMOTE"
    fi
fi

# 4. Apply inside the sandbox in a single exec call while preserving `target/`.
APPLY_SCRIPT="set -eu
REPO='${REMOTE_REPO}'
if [ '${NEED_BUNDLE}' = '1' ]; then
  git -C \"\$REPO\" fetch --quiet --no-tags '${BUNDLE_REMOTE}' '${BUNDLE_REF}'
  git -C \"\$REPO\" checkout --quiet --force FETCH_HEAD
  rm -f '${BUNDLE_REMOTE}' 2>/dev/null || true
else
  git -C \"\$REPO\" reset --quiet --hard HEAD
fi
git -C \"\$REPO\" clean -fdq -e target
if [ '${HAS_PATCH}' = '1' ]; then
  git -C \"\$REPO\" apply --binary --whitespace=nowarn '${PATCH_REMOTE}'
  rm -f '${PATCH_REMOTE}' 2>/dev/null || true
fi
git -C \"\$REPO\" rev-parse --short HEAD"

REMOTE_NEW="$(gboat exec "$SANDBOX_ID" --timeout 120 -- "$APPLY_SCRIPT" | tail -n 1 | tr -d '\r')"

echo "[gboat-sync] Synced ${SANDBOX_ID}:${REMOTE_REPO} -> ${REMOTE_NEW} (strategy=${STRATEGY}, bundle=${BUNDLE_SIZE}B, dirty_patch=${PATCH_SIZE}B)" >&2
