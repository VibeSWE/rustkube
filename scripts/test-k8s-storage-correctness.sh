#!/usr/bin/env bash
# Phase-1 gate `test-k8s-storage-correctness`: run the UNMODIFIED upstream
# Kubernetes storage correctness suite (Porcupine linearizability checker,
# `test/integration/apiserver/storage`, `TestCorrectness`) and its historical
# bug reproductions (`reproduce.sh`) against RustKube storage served through
# `rk-etcd-shim` as a drop-in `etcd` binary.
#
#   1. builds the release `rk-etcd-shim` binary;
#   2. writes an `etcd` wrapper into a temp bin dir prepended to PATH (the
#      upstream framework launches `etcd` with stock flags: `--data-dir`,
#      `--listen-client-urls unix://...`, `--listen-peer-urls`, ...); the wrapper
#      selects the backend through `RK_ETCD_SHIM_BACKEND=memory|raft`;
#   3. shallow-fetches kubernetes/kubernetes at the pinned commit (cached);
#   4. runs `go test -run '^TestCorrectness$'` against `rk-mvcc-cacher` (memory)
#      and `rk-raft-store-single` (raft), requiring every subtest to PASS;
#   5. runs `reproduce.sh <issue>` for every reproduction patch against the raft
#      backend: each reverts a historical apiserver storage fix and must make
#      the suite FAIL (bug detected), except the ones upstream itself documents
#      as not reproducible. Outcomes: `detected`, `detected-crash` (the reverted
#      fix crashed the suite's Go process with that issue's KNOWN crash signature
#      before TestCorrectness could report FAIL), `not-detected`, `patch-stale`
#      (reproduce.sh's own `git apply --check` rejects the patch at the pinned
#      commit; SKIP, or FAIL with STRICT_REPRODUCE=1), `timeout` (`panic: test
#      timed out`: FAIL, never a detection), `unknown-crash` (any other panic /
#      fatal error: FAIL) and `inconclusive` (build/env failure: FAIL).
#
# Usage:
#   scripts/test-k8s-storage-correctness.sh [options]
#
# Options:
#   --backends LIST       Comma list of backends for TestCorrectness (default: memory,raft;
#                         may be empty only if reproductions run)
#   --reproduce LIST      `all` (default; requires a non-empty reproductions dir), `none`,
#                         or a comma list of issue ids
#   --reproduce-backend B Backend for reproduce.sh (default: raft)
#   --k8s-dir DIR         Kubernetes checkout (default: $K8S_DIR or ~/.cache/rk-k8s/kubernetes)
#   --skip-build          Reuse an existing target/release/rk-etcd-shim
#   --log-dir DIR         Keep full logs here (default: a temp dir, printed at the end)
#   -h, --help            Show this help
#
# Environment:
#   K8S_COMMIT     pinned upstream commit (default 95543ece9b16e17d866212c9079d7757fee5220e)
#   K8S_REPO       upstream URL (default https://github.com/kubernetes/kubernetes.git)
#   GO_TEST_TIMEOUT  go test -timeout (default 10m)
#   EXPECTED_SUBTESTS  required PASS subtest count per backend (default 10)
#   STRICT_REPRODUCE   1 = a `patch-stale` reproduction fails the gate (default 0)
set -euo pipefail

K8S_COMMIT="${K8S_COMMIT:-95543ece9b16e17d866212c9079d7757fee5220e}"
K8S_REPO="${K8S_REPO:-https://github.com/kubernetes/kubernetes.git}"
K8S_DIR="${K8S_DIR:-${HOME}/.cache/rk-k8s/kubernetes}"
GO_TEST_TIMEOUT="${GO_TEST_TIMEOUT:-10m}"
EXPECTED_SUBTESTS="${EXPECTED_SUBTESTS:-10}"
BACKENDS="memory,raft"
REPRODUCE="all"
REPRODUCE_BACKEND="raft"
SKIP_BUILD=0
LOG_DIR=""

# Upstream README track record (pinned commit): reproductions documented as
# "No" — the suite is not expected to detect them, so "not reproduced" is the
# expected (passing) outcome for these and a detection is reported as a bonus.
NOT_REPRODUCIBLE_UPSTREAM="116172 123674 123676 125244"

# Issue-specific crash signatures (ERE, matched against the crashing goroutine's
# trace in the reproduce.sh log) that count as a detection when the reverted fix
# kills the suite's Go process before `--- FAIL: TestCorrectness` is printed. The
# `-deepcopy` reproductions drop a DeepCopy, so concurrent readers/writers share
# one cached object: the Go runtime aborts on unsynchronized map access, or the
# shared object is observed half-mutated (nil dereference / bounds / SIGSEGV) in
# DeepCopy / cacher / watchCache / storage code. Both crash classes require
# affected-path evidence inside the crashing goroutine's own stack (never in a
# separate background goroutine). A test timeout is NEVER a detection (even if
# the log also printed `--- FAIL: TestCorrectness` and reproduce.sh exited 0),
# and an unrelated crash is `unknown-crash`.
SHARED_OBJECT_MAP_CRASH='^fatal error: concurrent map (writes|read and map write|iteration and map write)'
SHARED_OBJECT_PANIC_CRASH='^(panic: runtime error: (invalid memory address or nil pointer dereference|index out of range|slice bounds out of range)|panic: assignment to entry in nil map|\[signal SIGSEGV: segmentation violation)'
DEEPCOPY_PATH_EVIDENCE='(DeepCopy|cacher|watchCache|k8s\.io/apiserver/pkg/storage)'
ANY_CRASH_MARKER='^(panic: |fatal error: |\[signal SIGSEGV:)'

extract_crash_trace() {
    awk '
        !in_trace && /^(panic: |fatal error: |\[signal SIGSEGV:)/ {
            in_trace = 1
        }
        in_trace {
            if (/^goroutine [0-9]+/) {
                if (seen_goroutine) {
                    exit
                }
                seen_goroutine = 1
                pending_fn = ""
                print
                next
            }
            if (seen_goroutine) {
                if (/^[[:space:]]*$/ || /^created by /) {
                    pending_fn = ""
                    exit
                }
                if (pending_fn != "" && /^[[:space:]]+[^[:space:]]+\.go:[0-9]+([[:space:]]|\+0x|$)/) {
                    print pending_fn
                    print
                    pending_fn = ""
                } else if (/^[]a-zA-Z0-9_./*()[+-]+\(.*\)$/) {
                    pending_fn = $0
                } else {
                    pending_fn = ""
                }
                next
            }
            print
        }
    ' "$1"
}

is_known_crash() {
    local id=$1 log_file=$2
    case "$id" in
        35415-deepcopy|89828-deepcopy) ;;
        *) return 1 ;;
    esac
    grep -qE '(^FAIL[[:space:]]+k8s\.io/kubernetes/test/integration/apiserver/storage[[:space:]]|^[[:space:]]*--- FAIL: TestCorrectness)' "$log_file" || return 1
    local trace stack
    trace=$(extract_crash_trace "$log_file")
    stack=$(awk '/^goroutine [0-9]+/ { in_stack = 1; next } in_stack { print }' <<< "$trace")
    if { grep -qE "$SHARED_OBJECT_MAP_CRASH" <<< "$trace" \
        || grep -qE "$SHARED_OBJECT_PANIC_CRASH" <<< "$trace"; } \
        && grep -qE "$DEEPCOPY_PATH_EVIDENCE" <<< "$stack"; then
        return 0
    fi
    return 1
}

classify_reproduce_outcome() {
    local id=$1 rc=$2 log_file=$3
    # Classify timeouts and crashes BEFORE exit-0 `detected`: reproduce.sh only
    # checks for `--- FAIL: TestCorrectness`, so a run that failed one subtest
    # and then timed out or crashed in unrelated code can still exit 0.
    if grep -qE '^panic: test timed out' "$log_file"; then
        # A hang is never evidence of the reverted bug (it may be the shim).
        printf 'timeout'
    elif grep -qE "$ANY_CRASH_MARKER" "$log_file"; then
        if is_known_crash "$id" "$log_file"; then
            # The reverted fix crashed the suite's own Go process with this
            # issue's known signature and affected-path evidence.
            printf 'detected-crash'
        else
            # Any other crash: not attributable to the reverted fix.
            printf 'unknown-crash'
        fi
    elif [[ "$rc" -eq 0 ]]; then
        printf 'detected'
    elif grep -q "NOT reproduced" "$log_file"; then
        printf 'not-detected'
    elif grep -q "does not apply cleanly" "$log_file"; then
        # reproduce.sh's own `git apply --check` rejected the patch at this
        # commit before any etcd was started: upstream staleness, independent
        # of the storage backend.
        printf 'patch-stale'
    else
        printf 'inconclusive'
    fi
}

usage() { sed -n '2,/^set -euo pipefail/p' "${BASH_SOURCE[0]}" | sed '$d' | sed 's/^# \{0,1\}//' >&2; }

need_value() {
    if [[ $# -lt 2 ]]; then
        echo "ERROR: $1 requires a value" >&2
        usage
        exit 2
    fi
    if [[ "$2" == -* ]]; then
        echo "ERROR: $1 requires a value, got option-like '$2'" >&2
        usage
        exit 2
    fi
}

require_clean_k8s_tree() {
    local dir=$1 reason=$2
    local dirty rc=0
    dirty="$(git -C "$dir" status --porcelain --untracked-files=all)" || rc=$?
    if [[ "$rc" -ne 0 ]]; then
        echo "ERROR: git status failed in $dir ($reason, exit $rc)" >&2
        return "$rc"
    fi
    if [[ -n "$dirty" ]]; then
        echo "ERROR: $dir has local modifications or untracked files ($reason); clean, commit, or stash them, or pass another --k8s-dir" >&2
        git -C "$dir" status --short --untracked-files=all >&2 || true
        exit 1
    fi
}

is_not_reproducible_upstream() {
    local id=$1 x
    for x in $NOT_REPRODUCIBLE_UPSTREAM; do
        [[ "$x" == "$id" ]] && return 0
    done
    return 1
}

valid_backend() { [[ "$1" == "memory" || "$1" == "raft" ]]; }

main() {
while [[ $# -gt 0 ]]; do
    case "$1" in
        --backends) need_value "$@"; BACKENDS="$2"; shift 2 ;;
        --reproduce) need_value "$@"; REPRODUCE="$2"; shift 2 ;;
        --reproduce-backend) need_value "$@"; REPRODUCE_BACKEND="$2"; shift 2 ;;
        --k8s-dir) need_value "$@"; K8S_DIR="$2"; shift 2 ;;
        --skip-build) SKIP_BUILD=1; shift ;;
        --log-dir) need_value "$@"; LOG_DIR="$2"; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) echo "ERROR: unknown argument '$1'" >&2; usage; exit 2 ;;
    esac
done

# ------------------------------------------------- validate requested coverage
declare -a backend_list=()
IFS=',' read -r -a raw_backends <<< "$BACKENDS"
for b in "${raw_backends[@]}"; do
    b="${b//[[:space:]]/}"
    [[ -z "$b" ]] && continue
    valid_backend "$b" || { echo "ERROR: unknown backend '$b' in --backends (expected memory, raft)" >&2; exit 2; }
    backend_list+=("$b")
done
valid_backend "$REPRODUCE_BACKEND" || { echo "ERROR: unknown --reproduce-backend '$REPRODUCE_BACKEND' (expected memory, raft)" >&2; exit 2; }
declare -a requested_repro_ids=()
case "$REPRODUCE" in
    none|all) ;;
    *)
        IFS=',' read -r -a raw_ids <<< "$REPRODUCE"
        for id in "${raw_ids[@]}"; do
            id="${id//[[:space:]]/}"
            [[ -z "$id" ]] && continue
            [[ "$id" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || { echo "ERROR: invalid issue id '$id' in --reproduce" >&2; exit 2; }
            requested_repro_ids+=("$id")
        done
        [[ ${#requested_repro_ids[@]} -gt 0 ]] || { echo "ERROR: --reproduce '$REPRODUCE' names no issue ids (use 'none' or 'all')" >&2; exit 2; }
        ;;
esac
if [[ ${#backend_list[@]} -eq 0 && "$REPRODUCE" == "none" ]]; then
    echo "ERROR: nothing to run: --backends selects no backend and --reproduce is 'none'" >&2
    exit 2
fi

script_dir=$(cd "$(dirname "$0")" && pwd)
repo_root=$(git -C "$script_dir/.." rev-parse --show-toplevel 2>/dev/null || (cd "$script_dir/.." && pwd))
cd "$repo_root"
export PATH="$HOME/.cargo/bin:$HOME/.local/bin:/usr/local/go/bin:$PATH"

for tool in cargo go git; do
    command -v "$tool" >/dev/null 2>&1 || { echo "ERROR: '$tool' not found in PATH" >&2; exit 1; }
done

work_dir=$(mktemp -d "${TMPDIR:-/tmp}/rk-k8s-storage.XXXXXX")
cleanup() { rm -rf "$work_dir/bin"; }
trap cleanup EXIT
if [[ -z "$LOG_DIR" ]]; then
    LOG_DIR="$work_dir/logs"
fi
mkdir -p "$LOG_DIR"

ts() { date +%s; }
log() { echo "==> [k8s-storage] $*"; }
gate_start=$(ts)

# ---------------------------------------------------------------- 1. build shim
shim_bin="$repo_root/target/release/rk-etcd-shim"
if [[ "$SKIP_BUILD" != "1" ]]; then
    log "building release rk-etcd-shim"
    t0=$(ts)
    CARGO_TARGET_DIR="$repo_root/target" "$repo_root/dev" build --release --locked -p rk-etcd-shim --bin rk-etcd-shim
    log "build done ($(( $(ts) - t0 ))s)"
fi
[[ -x "$shim_bin" ]] || { echo "ERROR: $shim_bin missing (drop --skip-build)" >&2; exit 1; }

# ------------------------------------------------------------- 2. etcd wrapper
bin_dir="$work_dir/bin"
mkdir -p "$bin_dir"
cat > "$bin_dir/etcd" <<EOF
#!/usr/bin/env bash
# rk-etcd-shim as a stock-flag etcd drop-in; backend from RK_ETCD_SHIM_BACKEND.
exec "$shim_bin" "\$@"
EOF
chmod +x "$bin_dir/etcd"
export PATH="$bin_dir:$PATH"
resolved_etcd=$(command -v etcd)
[[ "$resolved_etcd" == "$bin_dir/etcd" ]] || { echo "ERROR: etcd resolves to $resolved_etcd, not the shim wrapper" >&2; exit 1; }
log "etcd -> $resolved_etcd ($("$resolved_etcd" --version | head -1))"

# ---------------------------------------------------------- 3. kubernetes tree
if [[ ! -d "$K8S_DIR/.git" ]]; then
    mkdir -p "$(dirname "$K8S_DIR")"
    git init -q "$K8S_DIR"
fi
# The suite must run unmodified, and a user-supplied --k8s-dir may hold real work:
# refuse a dirty tree (tracked or untracked) BEFORE switching commits (never
# `checkout --force` over local changes) and before running tests. reproduce.sh
# restores its own patches on exit; anything else means the checkout was modified.
require_clean_k8s_tree "$K8S_DIR" "before checkout of ${K8S_COMMIT:0:12}"
if [[ "$(git -C "$K8S_DIR" rev-parse -q --verify HEAD 2>/dev/null || true)" != "$K8S_COMMIT" ]]; then
    log "fetching kubernetes@${K8S_COMMIT:0:12} into $K8S_DIR"
    git -C "$K8S_DIR" remote get-url origin >/dev/null 2>&1 || git -C "$K8S_DIR" remote add origin "$K8S_REPO"
    git -C "$K8S_DIR" fetch -q --depth 1 origin "$K8S_COMMIT"
    # No --force: git refuses (instead of discarding) if anything would be overwritten.
    git -C "$K8S_DIR" checkout -q --detach FETCH_HEAD
fi
require_clean_k8s_tree "$K8S_DIR" "at ${K8S_COMMIT:0:12}"
[[ "$(git -C "$K8S_DIR" rev-parse HEAD)" == "$K8S_COMMIT" ]] || { echo "ERROR: $K8S_DIR is not at $K8S_COMMIT" >&2; exit 1; }
# reproduce.sh prepends third_party/etcd to PATH; a real etcd there would shadow the shim.
if [[ -e "$K8S_DIR/third_party/etcd/etcd" ]]; then
    echo "ERROR: $K8S_DIR/third_party/etcd/etcd exists and would shadow the rk-etcd-shim wrapper" >&2
    exit 1
fi
export GOTOOLCHAIN="${GOTOOLCHAIN:-auto}"
WHAT="./test/integration/apiserver/storage"

# ------------------------------------------------------------ 4. TestCorrectness
declare -a summary=()
overall_rc=0

run_correctness() {
    local backend=$1
    local log_file="$LOG_DIR/TestCorrectness-${backend}.log"
    log "TestCorrectness against backend=${backend} (log: $log_file)"
    local t0 rc=0
    t0=$(ts)
    RK_ETCD_SHIM_BACKEND="$backend" go -C "$K8S_DIR" test -v -count=1 -timeout="$GO_TEST_TIMEOUT" \
        -run '^TestCorrectness$' "$WHAT" > "$log_file" 2>&1 || rc=$?
    local elapsed=$(( $(ts) - t0 ))
    echo "---- TestCorrectness backend=${backend} (go test exit ${rc}, ${elapsed}s)"
    grep -E '^\s*--- (PASS|FAIL|SKIP): TestCorrectness' "$log_file" || true
    local passed failed
    passed=$(grep -cE '^\s+--- PASS: TestCorrectness/' "$log_file" || true)
    failed=$(grep -cE '^\s+--- FAIL: TestCorrectness/' "$log_file" || true)
    local verdict="PASS"
    if [[ "$rc" -ne 0 || "$passed" -ne "$EXPECTED_SUBTESTS" || "$failed" -ne 0 ]] \
        || ! grep -qE '^--- PASS: TestCorrectness ' "$log_file"; then
        verdict="FAIL"
        overall_rc=1
        echo "!!! TestCorrectness backend=${backend} FAILED: ${passed}/${EXPECTED_SUBTESTS} subtests passed, ${failed} failed; tail of log:" >&2
        tail -n 60 "$log_file" >&2
    fi
    summary+=("TestCorrectness backend=${backend}: ${verdict} (${passed}/${EXPECTED_SUBTESTS} subtests, ${elapsed}s)")
}

# Resolve reproductions before running anything: a missing / empty reproductions
# dir under `--reproduce all` is an error, not a silently skipped half of the gate.
repro_dir="$K8S_DIR/test/integration/apiserver/storage/reproductions"
declare -a repro_ids=()
case "$REPRODUCE" in
    none) ;;
    all)
        [[ -d "$repro_dir" ]] || { echo "ERROR: --reproduce all: $repro_dir does not exist" >&2; exit 1; }
        for p in "$repro_dir"/*.patch; do
            [[ -e "$p" ]] && repro_ids+=("$(basename "$p" .patch)")
        done
        [[ ${#repro_ids[@]} -gt 0 ]] || { echo "ERROR: --reproduce all: no *.patch reproductions in $repro_dir" >&2; exit 1; }
        ;;
    *) repro_ids=("${requested_repro_ids[@]}") ;;
esac
if [[ $(( ${#backend_list[@]} + ${#repro_ids[@]} )) -eq 0 ]]; then
    echo "ERROR: nothing to run (no TestCorrectness backend, no reproduction)" >&2
    exit 2
fi

for b in "${backend_list[@]}"; do
    run_correctness "$b"
done

# ----------------------------------------------------------- 5. reproduce.sh

if [[ ${#repro_ids[@]} -gt 0 ]]; then
    log "reproduce.sh: ${#repro_ids[@]} historical bug reproductions against backend=${REPRODUCE_BACKEND}"
    for id in "${repro_ids[@]}"; do
        log_file="$LOG_DIR/reproduce-${id}.log"
        t0=$(ts)
        rc=0
        # reproduce.sh reads `ISSUE="${ISSUE:-$1}"`: pin it so an inherited ISSUE
        # environment variable can never override the positional issue id.
        ISSUE="$id" RK_ETCD_SHIM_BACKEND="$REPRODUCE_BACKEND" \
            "$K8S_DIR/test/integration/apiserver/storage/reproduce.sh" "$id" > "$log_file" 2>&1 || rc=$?
        elapsed=$(( $(ts) - t0 ))
        outcome=$(classify_reproduce_outcome "$id" "$rc" "$log_file")
        expected="detected"
        if is_not_reproducible_upstream "$id"; then
            expected="not-detected (upstream: No)"
        fi
        verdict="PASS"
        case "$outcome" in
            inconclusive|timeout|unknown-crash) verdict="FAIL" ;;
            not-detected) [[ "$expected" == "detected" ]] && verdict="FAIL" ;;
            patch-stale)
                verdict="SKIP"
                [[ "${STRICT_REPRODUCE:-0}" == "1" ]] && verdict="FAIL"
                ;;
        esac
        if [[ "$verdict" != "PASS" ]]; then
            [[ "$verdict" == "FAIL" ]] && overall_rc=1
            echo "!!! reproduce.sh ${id}: ${outcome} (expected ${expected}) -> ${verdict}; tail of log:" >&2
            tail -n 40 "$log_file" >&2
        fi
        line=$(printf 'reproduce.sh %-22s %-13s expected=%-27s %s (%ss)' "$id" "$outcome" "$expected" "$verdict" "$elapsed")
        echo "$line"
        summary+=("$line")
        # reproduce.sh must leave the upstream tree exactly as it found it.
        require_clean_k8s_tree "$K8S_DIR" "after reproduce.sh ${id}"
    done
fi

# ------------------------------------------------------------------- summary
echo
echo "==================== test-k8s-storage-correctness summary ===================="
echo "kubernetes@${K8S_COMMIT}  shim=$shim_bin  logs=$LOG_DIR"
for line in "${summary[@]}"; do
    echo "  $line"
done
echo "total: $(( $(ts) - gate_start ))s"
if [[ "$overall_rc" -ne 0 ]]; then
    echo "RESULT: FAIL"
else
    echo "RESULT: PASS"
fi
exit "$overall_rc"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main "$@"
fi
