#!/usr/bin/env bash
# RustKube Phase-2 build-graph gate `test-kubectl-krew-plugins`:
# Builds the live `rk-apiserver` HTTPS/HTTP2 harness (`client_go_harness`) with
# real mTLS authn, RBAC authz, built-in admission, ReplicaSet/Deployment/GC
# controllers and a live mTLS `rk-kubelet-streaming` CRI log server behind
# `node_proxy`, installs REAL unmodified krew (v0.5.0) and the krew plugins
# `ctx`, `ns`, `tree`, `neat`, `who-can`, `view-secret`, `stern` into an
# isolated cached KREW_ROOT from a pinned krew-index commit (`pins.json`:
# versions + SHA256s; manifests + krew bootstrap archive verified, krew verifies
# every plugin archive on install, KREW_ROOT re-verified on every run), and
# drives every plugin plus `kubectl plugin list` through pinned `kubectl` v1.37
# against the live server (see test_krew_plugins.py for the exit criteria).
#
# Environment knobs:
#   RK_HARNESS_PROFILE=debug|release   Cargo profile for `client_go_harness` (default: debug)
#   RK_APISERVER_HARNESS_BIN=<path>    Use a pre-built harness binary instead of running cargo
#   KREW_PLUGINS_CACHE=<dir>           krew-index checkout + plugin archive cache
#                                      (default: ~/.cache/rustkube/kubectl-krew-plugins)
#   SKEW_HARNESS_CACHE=<dir>           Pinned kubectl binary cache directory
#
# The release-binary stage (`kubectl logs -f` + stern against the shipped
# `rustkube server --single-node` binary) is `run-release.sh` next to this script.
#
# Usage:
#   tools/kubectl-krew-plugins/run.sh [extra test_krew_plugins.py args...]
set -euo pipefail

script_dir=$(cd "$(dirname "$0")" && pwd)
repo_root=$(git -C "$script_dir/../.." rev-parse --show-toplevel 2>/dev/null || (cd "$script_dir/../.." && pwd))

profile="${RK_HARNESS_PROFILE:-debug}"
if [[ -z "${RK_APISERVER_HARNESS_BIN:-}" ]]; then
    echo "==> [test-kubectl-krew-plugins] building rk-apiserver example client_go_harness (profile=${profile})"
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

exec python3 "${script_dir}/test_krew_plugins.py" --harness-bin "$harness_bin" "$@"
