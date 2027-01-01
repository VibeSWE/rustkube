#!/usr/bin/env bash
# RustKube Phase-2 M test-gate `test-etcd-robustness-k8s`:
# Drives upstream `etcd-io/etcd` `tests/robustness` (`traffic.Kubernetes` and
# `traffic.KubernetesCreateDelete`) against a real 3-voter `rk-raft-store` HA
# cluster fronted by `rk-etcd-shim --backend=raft-ha` under black-box kill,
# network partition, blackhole, snapshot-catchup, delay, drop, and slow-disk
# faults, verifying Porcupine linearizability, watch, and serializable validators
# across 100 seeded runs.
#
# Environment knobs:
#   RK_HARNESS_PROFILE=release|debug   Cargo profile for `rk-etcd-shim` (default: release)
#   RK_ETCD_SHIM_BIN=<path>            Use a pre-built `rk-etcd-shim` binary (skips cargo)
#   RK_ROBUSTNESS_CACHE=<dir>          Cache dir for pinned etcd-io/etcd source archive
#   RK_ROBUSTNESS_RUNS=<N>             Default number of seeded runs (default: 100)
#   RK_ROBUSTNESS_SEED=<S>             Base deterministic seed (default: 1)
#   RK_ROBUSTNESS_PARALLEL=<P>         Max concurrent 3-voter clusters (default: 4)
#   RK_ROBUSTNESS_REPORT=<path>        Optional JSON telemetry report output path
#   TMPDIR=<dir>                       Data/temp dir (auto-uses /dev/shm when unset & parallel>1;
#                                      --real-disk defaults it to /var/tmp and refuses tmpfs/ramfs)
#
# Every invocation re-verifies the pinned archive's SHA-256, extracts it into a
# private temp dir (removed on exit), and requires the JSON summary to report
# exactly the requested number of completed, passed runs with 0 failures.
#
# etcd calls a run unreliable when its traffic before the fault stays below 100 requests/s.
# Such a run is tried up to 3 times, every slow try is listed in the report
# (low_traffic_tries), and three slow tries fail the suite. A run that fails any
# consistency check is never repeated.
#
# Usage:
#   tools/etcd-robustness-k8s/run.sh [--runs N] [--seed S] [--parallel P] [--real-disk]
#                                    [--report-out PATH] [--run-index I]
#   (--run-index replays one run of a `--runs N --seed S` suite: same seed, scenario,
#    fault and fault target; failing runs print the exact replay command.)
set -euo pipefail

# The caller's working directory: relative paths given on the command line resolve
# against it (`go test` later runs inside the temp etcd checkout).
initial_pwd="$PWD"
script_dir=$(cd "$(dirname "$0")" && pwd)
repo_root=$(git -C "$script_dir/../.." rev-parse --show-toplevel 2>/dev/null || (cd "$script_dir/../.." && pwd))

export PATH="$PATH:/usr/local/go/bin:${HOME:-}/.local/bin:${HOME:-}/.local/go/bin:${HOME:-}/go/bin"

runs="${RK_ROBUSTNESS_RUNS:-100}"
seed="${RK_ROBUSTNESS_SEED:-1}"
parallel="${RK_ROBUSTNESS_PARALLEL:-4}"
report_out="${RK_ROBUSTNESS_REPORT:-}"
real_disk=0
run_index=""
extra_go_args=()

while [[ $# -gt 0 ]]; do
    case "$1" in
        --runs)
            runs="$2"
            shift 2
            ;;
        --runs=*)
            runs="${1#*=}"
            shift
            ;;
        --seed)
            seed="$2"
            shift 2
            ;;
        --seed=*)
            seed="${1#*=}"
            shift
            ;;
        --parallel|--jobs|-j)
            parallel="$2"
            shift 2
            ;;
        --parallel=*|--jobs=*)
            parallel="${1#*=}"
            shift
            ;;
        --report-out)
            report_out="$2"
            shift 2
            ;;
        --report-out=*)
            report_out="${1#*=}"
            shift
            ;;
        --real-disk)
            real_disk=1
            shift
            ;;
        --run-index)
            run_index="$2"
            shift 2
            ;;
        --run-index=*)
            run_index="${1#*=}"
            shift
            ;;
        -h|--help)
            sed -n '2,32p' "$0"
            exit 0
            ;;
        *)
            extra_go_args+=("$1")
            shift
            ;;
    esac
done
# `go test` runs inside "${src_dir}/tests": pin a relative --report-out to the
# caller's directory so the summary lands (and is validated) where it was asked for.
if [[ -n "$report_out" && "$report_out" != /* ]]; then
    report_out="${initial_pwd}/${report_out}"
fi

if ! [[ "$runs" =~ ^[0-9]+$ ]] || (( runs < 1 )); then
    echo "ERROR: --runs must be a positive integer (got '$runs')" >&2
    exit 1
fi
if ! [[ "$parallel" =~ ^[0-9]+$ ]] || (( parallel < 1 )); then
    echo "ERROR: --parallel must be a positive integer (got '$parallel')" >&2
    exit 1
fi
expected_runs="$runs"
if [[ -n "$run_index" ]]; then
    if ! [[ "$run_index" =~ ^[0-9]+$ ]]; then
        echo "ERROR: --run-index must be a non-negative integer (got '$run_index')" >&2
        exit 1
    fi
    expected_runs=1
fi

for tool in go python3 curl tar sha256sum; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "ERROR: required tool '$tool' not found in PATH" >&2
        exit 1
    fi
done

versions_json="${script_dir}/versions.json"
manifest_json="${script_dir}/failpoints_manifest.json"
test_src="${script_dir}/rk_robustness_test.go"

read -r etcd_commit etcd_url etcd_sha256 etcd_extracted < <(
    python3 - "$versions_json" <<'PY'
import json, sys
cfg = json.load(open(sys.argv[1]))["etcd_robustness"]
print(cfg["commit"], cfg["archive_url"], cfg["archive_sha256"], cfg["extracted_dir"])
PY
)

# 1. Build (or locate) `rk-etcd-shim`
profile="${RK_HARNESS_PROFILE:-release}"
if [[ -z "${RK_ETCD_SHIM_BIN:-}" ]]; then
    echo "==> [test-etcd-robustness-k8s] building rk-etcd-shim (profile=${profile})"
    cargo_args=(build --locked -p rk-etcd-shim --bin rk-etcd-shim --message-format=json-render-diagnostics)
    if [[ "$profile" == "release" ]]; then
        cargo_args+=(--release)
    elif [[ "$profile" != "debug" ]]; then
        echo "ERROR: unsupported RK_HARNESS_PROFILE=${profile} (expected debug or release)" >&2
        exit 1
    fi
    build_json=$(cd "$repo_root" && cargo "${cargo_args[@]}")
    shim_bin=$(
        python3 -c '
import json, sys
exe = ""
for line in sys.stdin:
    line = line.strip()
    if not line.startswith("{"):
        continue
    msg = json.loads(line)
    if (
        msg.get("reason") == "compiler-artifact"
        and msg.get("target", {}).get("name") == "rk-etcd-shim"
        and "bin" in msg.get("target", {}).get("kind", [])
        and msg.get("executable")
    ):
        exe = msg["executable"]
if not exe:
    raise SystemExit("ERROR: cargo did not report rk-etcd-shim executable path")
print(exe)
' <<< "$build_json"
    )
else
    shim_bin="${RK_ETCD_SHIM_BIN}"
fi

if [[ ! -x "$shim_bin" ]]; then
    echo "ERROR: rk-etcd-shim binary not found or not executable: ${shim_bin}" >&2
    exit 1
fi
if command -v realpath >/dev/null 2>&1; then
    shim_bin=$(realpath "$shim_bin")
else
    shim_bin="$(cd "$(dirname "$shim_bin")" && pwd)/$(basename "$shim_bin")"
fi

# 2. Fetch the pinned upstream `etcd-io/etcd` archive; its SHA-256 is verified on
#    EVERY invocation (a cached archive is never trusted), and it is extracted into a
#    private per-invocation temp dir, so concurrent invocations never share a tree.
cache_dir="${RK_ROBUSTNESS_CACHE:-${XDG_CACHE_HOME:-${HOME}/.cache}/rustkube/etcd-robustness}"
mkdir -p "$cache_dir"
tarball="${cache_dir}/etcd-${etcd_commit}.tar.gz"

verify_tarball() {
    echo "${etcd_sha256}  $1" | sha256sum -c --status 2>/dev/null
}

if [[ ! -f "$tarball" ]] || ! verify_tarball "$tarball"; then
    echo "==> [test-etcd-robustness-k8s] downloading pinned etcd-io/etcd@${etcd_commit:0:12}"
    dl_tmp=$(mktemp "${cache_dir}/etcd-${etcd_commit}.XXXXXX")
    if ! curl -fsSL --retry 3 -o "$dl_tmp" "$etcd_url" || ! verify_tarball "$dl_tmp"; then
        rm -f "$dl_tmp"
        echo "ERROR: download failed or SHA256 mismatch for ${etcd_url}" >&2
        exit 1
    fi
    mv -f "$dl_tmp" "$tarball"
fi

# 3. Private work dir: verified extraction, `etcd` -> `rk-etcd-shim`, overlay test.
work_dir=$(mktemp -d "${TMPDIR:-/tmp}/rk-etcd-robustness.XXXXXX")
go_pid=""

cleanup() {
    local rc=$?
    set +e
    if [[ -n "$go_pid" ]]; then
        kill -TERM -- "-${go_pid}" 2>/dev/null || kill -TERM "$go_pid" 2>/dev/null || true
        sleep 0.2
        kill -KILL -- "-${go_pid}" 2>/dev/null || kill -KILL "$go_pid" 2>/dev/null || true
        wait "$go_pid" 2>/dev/null || true
        go_pid=""
    fi
    chmod -R u+w "$work_dir" 2>/dev/null
    rm -rf "$work_dir"
    return "$rc"
}
trap cleanup EXIT INT TERM

# Copy the verified archive into the private dir and re-check that exact copy, so
# a concurrent writer to the cache can never swap what gets extracted.
cp "$tarball" "${work_dir}/etcd.tar.gz"
if ! verify_tarball "${work_dir}/etcd.tar.gz"; then
    echo "ERROR: SHA256 mismatch for cached ${tarball}" >&2
    exit 1
fi
mkdir -p "${work_dir}/src"
tar -xzf "${work_dir}/etcd.tar.gz" -C "${work_dir}/src"
rm -f "${work_dir}/etcd.tar.gz"
src_dir="${work_dir}/src/${etcd_extracted}"
if [[ ! -f "${src_dir}/tests/go.mod" ]]; then
    echo "ERROR: extracted archive lacks ${etcd_extracted}/tests/go.mod" >&2
    exit 1
fi

# Every failpoint the pinned upstream declares must be classified by the manifest
# (black-box active or explicitly N/A), so an upstream addition can never go unnoticed.
python3 - "$manifest_json" "${src_dir}/tests/robustness/failpoint" <<'PY'
import glob, json, re, sys
m = json.load(open(sys.argv[1]))
known = {e["name"] for e in m["black_box_active"]} | {e["name"] for e in m["not_applicable"]}
upstream = set()
for f in glob.glob(sys.argv[2] + "/*.go"):
    for name in re.findall(r"^\s+([A-Z]\w*)\s+Failpoint\s*=", open(f).read(), re.M):
        upstream.add("Kill" if name == "KillFailpoint" else name)
missing = sorted(upstream - known)
if not upstream or missing:
    sys.exit(f"ERROR: failpoints_manifest.json misses upstream failpoints: {missing or 'none parsed'}")
print(f"==> [test-etcd-robustness-k8s] manifest covers all {len(upstream)} upstream failpoints")
PY

mkdir -p "${work_dir}/bin"
ln -sf "$shim_bin" "${work_dir}/bin/etcd"
cp "$test_src" "${src_dir}/tests/robustness/rk_robustness_test.go"

# On multi-cluster parallel runs, default TMPDIR to /dev/shm when available and
# caller did not specify a custom TMPDIR or --real-disk, matching upstream etcd CI
# ramdisk execution so concurrent clusters do not contend on low-IOPS cloud VM disks.
if (( real_disk == 0 )) && [[ -z "${TMPDIR:-}" || "${TMPDIR:-}" == "/tmp" ]] && (( parallel > 1 )) && [[ -d /dev/shm && -w /dev/shm ]]; then
    shm_avail_kb=$(df -Pk /dev/shm 2>/dev/null | awk 'NR==2 {print $4}' || echo 0)
    if [[ "$shm_avail_kb" =~ ^[0-9]+$ ]] && (( shm_avail_kb >= 1048576 )); then
        export TMPDIR=/dev/shm
    fi
fi

# --real-disk: member data dirs must live on a durable filesystem (O_DIRECT +
# fdatasync are then real); default to /var/tmp and refuse tmpfs/ramfs outright.
if (( real_disk == 1 )); then
    if [[ -z "${TMPDIR:-}" || "${TMPDIR:-}" == "/tmp" ]]; then
        export TMPDIR=/var/tmp
    fi
    if [[ "${RK_ETCD_SHIM_ALLOW_VOLATILE:-0}" == "1" ]]; then
        echo "ERROR: --real-disk contradicts RK_ETCD_SHIM_ALLOW_VOLATILE=1" >&2
        exit 1
    fi
fi

# Detect if TMPDIR (where member data dirs are created) is tmpfs/ramfs.
allow_volatile_flag=""
tmp_root="${TMPDIR:-/tmp}"
tmp_fs=$(stat -fc %T "$tmp_root" 2>/dev/null || echo unknown)
case "$tmp_fs" in
    tmpfs|ramfs)
        if (( real_disk == 1 )); then
            echo "ERROR: --real-disk but data dir ${tmp_root} is ${tmp_fs}; set TMPDIR to a disk-backed dir" >&2
            exit 1
        fi
        allow_volatile_flag="-rk-allow-volatile=true"
        ;;
esac
if (( real_disk == 0 )) && [[ "${RK_ETCD_SHIM_ALLOW_VOLATILE:-0}" == "1" ]]; then
    allow_volatile_flag="-rk-allow-volatile=true"
fi

# Budget for serial disk-backed runs as well as the usual parallel suite.
# Keep the 15-minute minimum for small suites and the per-run deadlines in Go.
waves=$(( (expected_runs + parallel - 1) / parallel ))
suite_seconds=$(( waves * 30 ))
if (( suite_seconds < 900 )); then
    suite_seconds=900
fi
test_args=(
    test -v -count=1 -timeout="${suite_seconds}s"
    -parallel="${parallel}"
    -run '^TestRustKubeRobustnessK8s$'
    ./robustness
    --bin-dir="${work_dir}/bin"
    -rk-runs="${runs}"
    -rk-seed="${seed}"
    -rk-parallel="${parallel}"
    -rk-manifest="${manifest_json}"
)
if [[ -n "$allow_volatile_flag" ]]; then
    test_args+=("$allow_volatile_flag")
fi
summary_json="${report_out:-${work_dir}/summary.json}"
rm -f "$summary_json"
test_args+=(-rk-report-out="${summary_json}")
if [[ -n "$run_index" ]]; then
    test_args+=(-rk-run-index="${run_index}")
fi
if (( ${#extra_go_args[@]} > 0 )); then
    test_args+=("${extra_go_args[@]}")
fi

echo "==> [test-etcd-robustness-k8s] running ${expected_runs} seeded 3-voter HA runs (seed=${seed}, runs=${runs}, run_index=${run_index:-all}, parallel=${parallel}, real_disk=${real_disk}, tmpdir=${tmp_root} (${tmp_fs}), $(go version), etcd@${etcd_commit:0:12})"

had_monitor=0
[[ $- == *m* ]] && had_monitor=1
set -m
go_log="${work_dir}/go-test.log"
(cd "${src_dir}/tests" && exec go "${test_args[@]}" > >(tee "$go_log") 2>&1) &
go_pid=$!
(( had_monitor )) || set +m

test_rc=0
wait "$go_pid" || test_rc=$?
go_pid=""

# 4. Never trust the exit code alone: the summary must exist and account for every
#    requested run, and the top-level test must actually have run and passed.
summary_rc=0
python3 - "$summary_json" "$expected_runs" "$go_log" <<'PY' || summary_rc=$?
import json, sys
path, expected, log = sys.argv[1], int(sys.argv[2]), sys.argv[3]
text = open(log, errors="replace").read()
if "no tests to run" in text or "--- PASS: TestRustKubeRobustnessK8s" not in text:
    sys.exit("ERROR: TestRustKubeRobustnessK8s did not run and pass (0 tests or failure)")
try:
    s = json.load(open(path))
except Exception as e:  # noqa: BLE001
    sys.exit(f"ERROR: missing/invalid robustness summary {path}: {e}")
runs = [r for r in s.get("runs") or [] if r.get("scenario")]
problems = []
for key, want in (("total_runs", expected), ("completed_runs", expected),
                  ("passed_runs", expected), ("failed_runs", 0), ("skipped_runs", 0)):
    if s.get(key) != want:
        problems.append(f"{key}={s.get(key)!r} (want {want})")
if len(runs) != expected:
    problems.append(f"{len(runs)} completed run records (want {expected})")
if expected and s.get("min_serializable_reads_per_run", 0) <= 0:
    problems.append("a run recorded 0 serializable reads")
fc = s.get("fault_counts_by_type") or {}
if s.get("snapshot_installs_verified") != fc.get("BlackholeUntilSnapshot", 0):
    problems.append("BlackholeUntilSnapshot without a verified Raft snapshot install")
if s.get("slow_disk_delays_verified") != fc.get("SlowDiskFsync", 0):
    problems.append("SlowDiskFsync without target-side delayed writes")
if problems:
    sys.exit("ERROR: robustness summary rejected: " + "; ".join(problems))
print(f"==> [test-etcd-robustness-k8s] summary OK: {expected}/{expected} runs passed, "
      f"faults={s.get('total_faults_injected')} verified={s.get('faults_verified')} "
      f"snapshot_installs={s.get('snapshot_installs_verified')} slow_disk={s.get('slow_disk_delays_verified')} "
      f"low_traffic_tries={len(s.get('low_traffic_tries') or [])} "
      f"min_serializable_reads={s.get('min_serializable_reads_per_run')} by_type={fc}")
PY
if (( test_rc != 0 )); then
    exit "$test_rc"
fi
exit "$summary_rc"
