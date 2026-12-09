#!/usr/bin/env bash
# RustKube Phase-2 build-graph gate `test-kubectl-top` (`kubectl top node/pod`):
# Builds the live `rk-apiserver` HTTPS/HTTP2 harness (`client_go_harness`) with
# real mTLS authn, RBAC authz, built-in admission, the aggregation layer and
# the built-in `metrics.k8s.io/v1beta1` engine (`rk-metrics-api`) fed by a
# deterministic multi-node / multi-namespace / multi-container
# `--metrics-fixture`, and runs real unmodified pinned `kubectl` binaries
# (v1.36 / v1.37 / v1.38) `top node` / `top pod` suites against it: exact
# CPU / memory values and CPU% / MEMORY% against Node `status.allocatable`
# (and `status.capacity` with `--show-capacity`), `--sort-by=cpu|memory`,
# `--containers`, `--sum`, `-A`, `-n`, `-l`, `--field-selector`,
# `--no-headers`, protobuf vs JSON negotiation, NotFound / Forbidden paths and
# zero storage writes across the whole read sweep.
#
# Then the shipped-server stage (`test_release_server.py`, the definition of
# done): the shipped `rustkube-server-single server --single-node
# --spawn-runtime --enable-metrics-api` binary (the built-in metrics API is
# on by default; the flag is passed explicitly) with its REAL runtime (rustkube-anchor / -rt /
# -launch, real busybox containers in real cgroups, stock CNI) inside private
# net + mount namespaces, as root: its built-in `metrics.k8s.io/v1beta1`
# reads the containers' cgroup v2 counters and every `kubectl top node` /
# `top pod` (`-A`, `-n`, `--containers`, `-l`, `--sort-by`, `--sum`) number is
# cross-checked against the kernel's own cgroup counters read independently
# (a CPU-bound container, a native sidecar, a pod running only its init
# container); discovery (legacy + aggregated), the raw REST routes, `403
# Forbidden` without metrics RBAC, and a user `v1beta1.metrics.k8s.io`
# APIService taking the group-version over through the shipped HTTPS
# listener and handing it back when deleted. There is no `--fake-runtime`
# release pass: without root the stage exits 77 (not green). The pure
# helpers' unit tests (`test_release_unit.py`, including this script's stage
# validation and the harness' signal-safety subprocess tests) run first under
# `python3`, `-O` and `-OO`.
#
# Environment knobs:
#   RK_TOP_STAGES=unit,fixture,release Stages to run, comma and/or space separated
#                                      (default: all three); an empty or unknown
#                                      stage name is an error (exit 2)
#   RK_TOP_PRINT_STAGES=1              Print the validated stages and exit (self-test)
#   BUSYBOX=<path>                     Static busybox for the release workload image
#                                      (default: `command -v busybox`)
#   CNI_BIN_DIR=<dir>                  Unverified CNI plugins override (default: the
#                                      pinned containernetworking/plugins archive)
#   RK_HARNESS_PROFILE=debug|release   Cargo profile for `client_go_harness` (default: debug)
#   RK_APISERVER_HARNESS_BIN=<path>    Use a pre-built harness binary instead of running cargo
#   RK_RELEASE_BIN_DIR=<dir>           Use pre-built binaries (dir holding `rustkube-server-single`
#                                      and the runtime names) instead of building `rustkube` with
#                                      tools/lib/build-rk.sh (`gate` profile -> target/gate/ +
#                                      historical-name symlinks; Colab: RK_COLAB_PROFILE=gate)
#   RK_BUILD_PROFILE=gate|release      Self-build profile (default gate; release only for
#                                      qualifying/measured runs)
#   KUBECTL_SLOTS=1.36,1.37,1.38       Subset of pinned kubectl minors (default: all pinned)
#   SKEW_HARNESS_CACHE=<dir>           Pinned binary cache directory
#
# The suites only use always-on checks, so they are also run with
# `PYTHONOPTIMIZE=1 tools/kubectl-top/run.sh`.
#
# Usage:
#   tools/kubectl-top/run.sh [extra test_top.py args...]
set -euo pipefail

script_dir=$(cd "$(dirname "$0")" && pwd)
repo_root=$(git -C "$script_dir/../.." rev-parse --show-toplevel 2>/dev/null || (cd "$script_dir/../.." && pwd))

known_stages="unit fixture release"

# Validates every comma / space separated stage name of `$1` BEFORE anything
# runs (an empty or unknown name, e.g. `RK_TOP_STAGES=releas`, would
# otherwise select nothing and exit 0: a false green) and prints them
# comma-joined.
parse_stages() {
    local raw="$1" norm tok out=""
    local -a toks=()
    # A comma with blanks around it is one separator; so is a run of blanks.
    norm=$(printf '%s' "$raw" | tr '\t\n' '  ' \
        | sed -E 's/ *, */,/g; s/^ +//; s/ +$//; s/ +/,/g')
    if [[ -z "$norm" ]]; then
        echo "ERROR: RK_TOP_STAGES is empty (expected a comma/space separated subset of: ${known_stages})" >&2
        return 2
    fi
    if [[ "$norm" == ,* || "$norm" == *, || "$norm" == *,,* ]]; then
        echo "ERROR: RK_TOP_STAGES=${raw@Q} contains an empty stage name (known: ${known_stages})" >&2
        return 2
    fi
    IFS=',' read -r -a toks <<< "$norm"
    for tok in "${toks[@]}"; do
        if [[ " ${known_stages} " != *" ${tok} "* ]]; then
            echo "ERROR: unknown stage ${tok@Q} in RK_TOP_STAGES=${raw@Q} (known: ${known_stages})" >&2
            return 2
        fi
        out+="${out:+,}${tok}"
    done
    printf '%s\n' "$out"
}

stage_list=$(parse_stages "${RK_TOP_STAGES-unit,fixture,release}") || exit 2
if [[ "${RK_TOP_PRINT_STAGES:-0}" == 1 ]]; then
    printf '%s\n' "$stage_list"
    exit 0
fi
stages=",${stage_list},"
want_stage() { [[ "$stages" == *",$1,"* ]]; }

if want_stage unit; then
    for opt in "" -O -OO; do
        echo "==> [test-kubectl-top] unit tests (python3 ${opt:-default})"
        (cd "$script_dir" && python3 $opt -m unittest -q test_release_unit)
    done
fi

extra_args=()
if [[ -n "${KUBECTL_SLOTS:-}" ]]; then
    extra_args+=(--kubectl "$KUBECTL_SLOTS")
fi

profile="${RK_HARNESS_PROFILE:-debug}"
if ! want_stage fixture; then
    :
elif [[ -z "${RK_APISERVER_HARNESS_BIN:-}" ]]; then
    echo "==> [test-kubectl-top] building rk-apiserver example client_go_harness (profile=${profile})"
    cargo_args=(build --locked -p rk-apiserver --example client_go_harness --message-format=json-render-diagnostics)
    if [[ "$profile" == "release" ]]; then
        cargo_args+=(--release)
    elif [[ "$profile" != "debug" ]]; then
        echo "ERROR: unsupported RK_HARNESS_PROFILE=${profile} (expected debug or release)" >&2
        exit 1
    fi
    cargo_pid=""
    build_json_file=""
    pending_build_signal=0

    pgid_has_live_procs() {
        local pgid="$1"
        if ! kill -0 -- "-${pgid}" 2>/dev/null; then
            return 1
        fi
        local ps_out
        if ps_out=$(ps -e -o pgid=,stat= 2>/dev/null); then
            awk -v g="${pgid}" '$1 == g && $2 !~ /^Z/ { found = 1 } END { exit !found }' <<< "${ps_out}"
            return $?
        fi
        return 0
    }

    cleanup_build() {
        if [[ -n "${cargo_pid}" ]]; then
            local pgid="${cargo_pid}"
            if kill -0 -- "-${pgid}" 2>/dev/null || kill -0 "${pgid}" 2>/dev/null; then
                kill -TERM -- "-${pgid}" 2>/dev/null || true
                local i
                for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
                    if ! pgid_has_live_procs "${pgid}"; then
                        break
                    fi
                    sleep 0.1
                done
                if pgid_has_live_procs "${pgid}"; then
                    kill -KILL -- "-${pgid}" 2>/dev/null || true
                fi
            fi
            wait "${cargo_pid}" 2>/dev/null || true
            cargo_pid=""
        fi
        if [[ -n "${build_json_file}" ]]; then
            rm -f "${build_json_file}"
            build_json_file=""
        fi
    }

    on_build_signal() {
        local code="$1"
        trap - EXIT
        trap '' INT TERM
        cleanup_build
        exit "${code}"
    }

    trap cleanup_build EXIT
    build_json_file=$(mktemp)

    # Defer INT/TERM across background job launch so a signal arriving between
    # `cargo ... &` and `cargo_pid=$!` never runs cleanup with an empty PID.
    trap 'pending_build_signal=130' INT
    trap 'pending_build_signal=143' TERM

    had_monitor=0
    [[ $- == *m* ]] && had_monitor=1
    set -m
    (cd "$repo_root" && exec cargo "${cargo_args[@]}") >"$build_json_file" &
    cargo_pid=$!
    (( had_monitor )) || set +m

    if (( pending_build_signal != 0 )); then
        on_build_signal "${pending_build_signal}"
    fi
    trap 'on_build_signal 130' INT
    trap 'on_build_signal 143' TERM
    if (( pending_build_signal != 0 )); then
        on_build_signal "${pending_build_signal}"
    fi

    build_rc=0
    wait "$cargo_pid" || build_rc=$?
    cargo_pid=""
    if [[ "$build_rc" -ne 0 ]]; then
        exit "$build_rc"
    fi

    harness_bin=$(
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
        and msg.get("target", {}).get("name") == "client_go_harness"
        and "example" in msg.get("target", {}).get("kind", [])
        and msg.get("executable")
    ):
        exe = msg["executable"]
if not exe:
    raise SystemExit("ERROR: cargo did not report client_go_harness executable path")
print(exe)
' < "$build_json_file"
    )
    cleanup_build
    trap - EXIT INT TERM
else
    harness_bin="${RK_APISERVER_HARNESS_BIN}"
fi

if want_stage fixture; then
    if [[ ! -x "$harness_bin" ]]; then
        echo "ERROR: harness binary not found or not executable: ${harness_bin}" >&2
        exit 1
    fi
    python3 "${script_dir}/test_top.py" --harness-bin "$harness_bin" "${extra_args[@]}" "$@"
fi

if want_stage release; then
    bin_dir="${RK_RELEASE_BIN_DIR:-}"
    if [[ -z "$bin_dir" ]]; then
        echo "==> [test-kubectl-top] building rustkube (server + runtime names) with tools/lib/build-rk.sh"
        bin_dir=$("$repo_root/tools/lib/build-rk.sh" --default-profile gate --repo-root "$repo_root")
    fi
    python3 "${script_dir}/test_release_server.py" --bin-dir "$bin_dir" "${extra_args[@]}"
fi
