#!/usr/bin/env bash
# RustKube Phase-1 build-graph gate `test-kubectl-logs`:
# Builds the live `rk-apiserver` HTTPS/HTTP2 harness (`client_go_harness`) with
# real mTLS authn, RBAC authz, built-in admission, and a live mTLS
# `rk-kubelet-streaming` CRI log server behind `rk-apiserver`'s `node_proxy`,
# and runs real unmodified pinned `kubectl` binaries (v1.36 / v1.37 / v1.38)
# logs suites (`-f` + live log rotation, `--previous`, `--since`,
# `--since-time`, `--tail`, `--limit-bytes`, `--timestamps`, `-c`,
# `--all-containers`, `--prefix`, RBAC `pods/log` 403/200, error paths) plus
# the registered `logs` skew-harness group against it.
#
# Environment knobs:
#   RK_HARNESS_PROFILE=debug|release   Cargo profile for `client_go_harness` (default: debug)
#   RK_APISERVER_HARNESS_BIN=<path>    Use a pre-built harness binary instead of running cargo
#   KUBECTL_SLOTS=1.36,1.37,1.38       Subset of pinned kubectl minors (default: all pinned)
#   SKEW_HARNESS_CACHE=<dir>           Pinned binary cache directory
#
# Usage:
#   tools/kubectl-logs/run.sh [extra test_logs.py args...]
set -euo pipefail
trap 'exit 130' INT
trap 'exit 143' TERM

script_dir=$(cd "$(dirname "$0")" && pwd)
repo_root=$(git -C "$script_dir/../.." rev-parse --show-toplevel 2>/dev/null || (cd "$script_dir/../.." && pwd))

# Default driver: the SHIPPED release `rustkube-server-single` (logs_release.py; its
# docstring lists the requirements, --fake-runtime / --node-local modes and the
# verdict rules). The legacy `client_go_harness` driver below runs only when
# RK_APISERVER_HARNESS_BIN is set (tools/kubectl-core-green does) or
# RK_KUBECTL_GATE_DRIVER=client-go-harness.
#   tools/kubectl-logs/run.sh [--fake-runtime] [--bin-dir <dir>] [...]   unprivileged pre-flight (never PASS)
#   tools/kubectl-logs/run.sh --node-local --bin-dir <dir> [...]         the gate (root, real containers)
#   tools/kubectl-logs/run.sh --self-test                                unit + mock-server tests
# Without --bin-dir `rustkube` is built with tools/lib/build-rk.sh (`gate` profile ->
# target/gate/ + historical-name symlinks; RK_BUILD_PROFILE=release only for
# qualifying/measured runs); RK_RELEASE_BIN_DIR=<dir> skips the build. Colab-built
# binaries for non-qualifying runs: RK_COLAB_PROFILE=gate rk-colab-job <rev> release-server.
if [[ -z "${RK_APISERVER_HARNESS_BIN:-}" && "${RK_KUBECTL_GATE_DRIVER:-release}" != "client-go-harness" ]]; then
    have_bin_dir=0
    for arg in "$@"; do
        case "$arg" in
            --bin-dir | --bin-dir=* | --self-test) have_bin_dir=1 ;;
        esac
    done
    release_args=()
    if [[ -n "${KUBECTL_SLOTS:-}" ]]; then
        release_args+=(--kubectl "$KUBECTL_SLOTS")
    fi
    if (( ! have_bin_dir )) && [[ -n "${RK_RELEASE_BIN_DIR:-}" ]]; then
        release_args+=(--bin-dir "$RK_RELEASE_BIN_DIR")
        have_bin_dir=1
    fi
    if (( ! have_bin_dir )); then
        # The build runs under the supervised helper, which this PID becomes
        # (`exec`): SIGINT/SIGTERM during the build kill Cargo's whole process group
        # (and every adopted descendant) at once and exit 130/143; after a clean build
        # it `exec`s logs_release.py with `--bin-dir <dir of rustkube>`.
        exec python3 "${script_dir}/../kubectl-logs/rk_release_build.py" --gate test-kubectl-logs --repo-root "$repo_root" \
            -- "${script_dir}/logs_release.py" "${release_args[@]}" "$@"
    fi
    exec python3 "${script_dir}/logs_release.py" "${release_args[@]}" "$@"
fi

profile="${RK_HARNESS_PROFILE:-debug}"
if [[ -z "${RK_APISERVER_HARNESS_BIN:-}" ]]; then
    echo "==> [test-kubectl-logs] building rk-apiserver example client_go_harness (profile=${profile})"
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

if [[ ! -x "$harness_bin" ]]; then
    echo "ERROR: harness binary not found or not executable: ${harness_bin}" >&2
    exit 1
fi

extra_args=()
if [[ -n "${KUBECTL_SLOTS:-}" ]]; then
    extra_args+=(--kubectl "$KUBECTL_SLOTS")
fi

exec python3 "${script_dir}/test_logs.py" --harness-bin "$harness_bin" "${extra_args[@]}" "$@"
