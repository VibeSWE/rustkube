#!/usr/bin/env bash
# RustKube Phase-1 build-graph gate `test-kubectl-port-forward-proxy`:
# Builds the live `rk-apiserver` HTTPS/HTTP2 harness (`client_go_harness`) with
# real mTLS authn, RBAC authz, built-in admission, and a live mTLS
# `rk-kubelet-streaming` server behind `rk-apiserver`'s `node_proxy`, and runs
# real unmodified pinned `kubectl` binaries (v1.36 / v1.37 / v1.38) across:
#   - `kubectl port-forward` over WebSocket AND forced SPDY with concurrent
#     multi-stream verification, multi-port forwarding, closed-port isolation,
#     Service (`port -> targetPort`, numeric & named) and Deployment targets,
#   - `kubectl proxy` (`/version`, API resources, default exec rejection,
#     `pods/proxy` and `services/proxy` header/CORS hygiene & `Location`
#     rewriting) plus direct `kubectl get --raw .../proxy/...`,
#   - Error paths (404 missing pod, Pending pod `--pod-running-timeout`) and
#     RBAC enforcement (`pods/portforward` `get`+`create` WebSocket upgrade
#     check, `pods/proxy`, `services/proxy`),
#   - The registered `port-forward-proxy` skew-harness group (`--profile apiserver`).
#
# Environment knobs:
#   RK_HARNESS_PROFILE=debug|release   Cargo profile for `client_go_harness` (default: debug)
#   RK_APISERVER_HARNESS_BIN=<path>    Use a pre-built harness binary instead of running cargo
#   KUBECTL_SLOTS=1.36,1.37,1.38       Subset of pinned kubectl minors (default: all pinned)
#   SKEW_HARNESS_CACHE=<dir>           Pinned binary cache directory
#
# Usage:
#   tools/kubectl-port-forward-proxy/run.sh [extra test_port_forward_proxy.py args...]
set -euo pipefail
trap 'exit 130' INT
trap 'exit 143' TERM

script_dir=$(cd "$(dirname "$0")" && pwd)
repo_root=$(git -C "$script_dir/../.." rev-parse --show-toplevel 2>/dev/null || (cd "$script_dir/../.." && pwd))

# Default driver: the SHIPPED release `rustkube-server-single` (pf_release.py; its
# docstring lists the requirements, --fake-runtime / --node-local modes and the
# verdict rules). The legacy `client_go_harness` driver below runs only when
# RK_APISERVER_HARNESS_BIN is set (tools/kubectl-core-green does) or
# RK_KUBECTL_GATE_DRIVER=client-go-harness.
#   tools/kubectl-port-forward-proxy/run.sh [--fake-runtime] [--bin-dir <dir>] [...]   unprivileged pre-flight (never PASS)
#   tools/kubectl-port-forward-proxy/run.sh --node-local --bin-dir <dir> [...]         the gate (root, real containers)
#   tools/kubectl-port-forward-proxy/run.sh --self-test                                unit + mock-server tests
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
        # it `exec`s pf_release.py with `--bin-dir <dir of rustkube>`.
        exec python3 "${script_dir}/../kubectl-logs/rk_release_build.py" --gate test-kubectl-port-forward-proxy --repo-root "$repo_root" \
            -- "${script_dir}/pf_release.py" "${release_args[@]}" "$@"
    fi
    exec python3 "${script_dir}/pf_release.py" "${release_args[@]}" "$@"
fi

profile="${RK_HARNESS_PROFILE:-debug}"
if [[ -z "${RK_APISERVER_HARNESS_BIN:-}" ]]; then
    echo "==> [test-kubectl-port-forward-proxy] building rk-apiserver example client_go_harness (profile=${profile})"
    cargo_args=(build --locked -p rk-apiserver --example client_go_harness --message-format=json-render-diagnostics)
    if [[ "$profile" == "release" ]]; then
        cargo_args+=(--release)
    elif [[ "$profile" != "debug" ]]; then
        echo "ERROR: unsupported RK_HARNESS_PROFILE=${profile} (expected debug or release)" >&2
        exit 1
    fi
    reaper_pid=""
    build_json_file=""
    pending_build_signal=0

    cleanup_build() {
        if [[ -n "${reaper_pid}" ]]; then
            kill -TERM "${reaper_pid}" 2>/dev/null || true
            while true; do
                local wrc=0
                wait "${reaper_pid}" 2>/dev/null || wrc=$?
                if (( wrc > 128 )) && kill -0 "${reaper_pid}" 2>/dev/null; then
                    continue
                fi
                break
            done
            reaper_pid=""
        fi
        if [[ -n "${build_json_file}" ]]; then
            rm -f "${build_json_file}"
            build_json_file=""
        fi
    }

    on_build_signal() {
        local code="$1"
        if (( pending_build_signal == 0 )); then
            pending_build_signal="$code"
        fi
        if [[ -n "${reaper_pid}" ]]; then
            # Always signal the background reaper with SIGTERM: Bash spawns
            # background jobs with SIGINT set to SIG_IGN until Python installs
            # its handler, so SIGTERM reliably interrupts startup too while
            # Bash preserves the original 130/143 in pending_build_signal.
            kill -TERM "${reaper_pid}" 2>/dev/null || true
        fi
    }

    trap cleanup_build EXIT
    build_json_file=$(mktemp)

    # Defer INT/TERM across background launch so a signal arriving between
    # `python3 ... &` and `reaper_pid=$!` is never lost.
    trap 'pending_build_signal=130' INT
    trap 'pending_build_signal=143' TERM

    # Run Cargo under a Linux child subreaper (`PR_SET_CHILD_SUBREAPER`) in its
    # own process group so every descendant worker (surviving or orphaned on
    # success, failure, or signal) is terminated and reaped until ECHILD with
    # zero zombies left behind, and any INT/TERM received during normal build
    # cleanup is preserved as exit code 130/143.
    python3 -c '
import ctypes
import os
import select
import signal
import subprocess
import sys
import time

repo_root = sys.argv[1]
json_path = sys.argv[2]
cargo_cmd = sys.argv[3:]

if sys.platform.startswith("linux"):
    libc = ctypes.CDLL(None, use_errno=True)
    prctl = libc.prctl
    prctl.argtypes = [
        ctypes.c_int,
        ctypes.c_ulong,
        ctypes.c_ulong,
        ctypes.c_ulong,
        ctypes.c_ulong,
    ]
    prctl.restype = ctypes.c_int
    if prctl(36, 1, 0, 0, 0) != 0:  # PR_SET_CHILD_SUBREAPER
        err = ctypes.get_errno()
        raise OSError(err, f"prctl(PR_SET_CHILD_SUBREAPER) failed: {os.strerror(err)}")


wake_r, wake_w = os.pipe()
os.set_blocking(wake_r, False)
os.set_blocking(wake_w, False)
signal.set_wakeup_fd(wake_w, warn_on_full_buffer=False)

sig_exit = 0


def _on_signal(signum, _frame):
    global sig_exit
    if sig_exit == 0:
        sig_exit = 128 + signum


signal.signal(signal.SIGINT, _on_signal)
signal.signal(signal.SIGTERM, _on_signal)
signal.signal(signal.SIGCHLD, lambda _s, _f: None)

if sig_exit != 0:
    os.close(wake_r)
    os.close(wake_w)
    sys.exit(sig_exit)


def _status_to_rc(status):
    if os.WIFEXITED(status):
        return os.WEXITSTATUS(status)
    if os.WIFSIGNALED(status):
        return 128 + os.WTERMSIG(status)
    return 1


def _kill_adopted_children(sig):
    my_pid = os.getpid()
    try:
        entries = os.listdir("/proc")
    except OSError:
        return
    for name in entries:
        if not name.isdigit():
            continue
        pid = int(name)
        if pid == my_pid:
            continue
        try:
            with open(f"/proc/{pid}/stat", "rb") as sf:
                raw = sf.read()
            rparen = raw.rfind(b")")
            if rparen < 0:
                continue
            fields = raw[rparen + 2 :].split()
            if len(fields) >= 2 and int(fields[1]) == my_pid:
                os.kill(pid, sig)
        except (OSError, ValueError):
            pass


leader_rc = None
proc = None
pgid = None
try:
    with open(json_path, "wb") as out_f:
        if sig_exit == 0:
            proc = subprocess.Popen(
                cargo_cmd,
                cwd=repo_root,
                stdout=out_f,
                start_new_session=True,
            )
            pgid = proc.pid

        def _reap_nonblocking():
            global leader_rc
            while True:
                try:
                    pid, status = os.waitpid(-1, os.WNOHANG)
                except ChildProcessError:
                    return True
                if pid == 0:
                    return False
                if proc is not None and pid == proc.pid:
                    leader_rc = _status_to_rc(status)

        try:
            if proc is not None:
                while leader_rc is None and sig_exit == 0:
                    if _reap_nonblocking():
                        break
                    if leader_rc is not None or sig_exit != 0:
                        break
                    try:
                        ready, _, _ = select.select([wake_r], [], [], 0.05)
                    except InterruptedError:
                        ready = [wake_r]
                    if ready:
                        try:
                            os.read(wake_r, 256)
                        except BlockingIOError:
                            pass
        finally:
            if proc is not None:
                # Terminate surviving workers in `-pgid` (and any adopted child that left
                # the process group) with SIGTERM -> grace -> SIGKILL, then reap until ECHILD.
                if not _reap_nonblocking():
                    try:
                        os.killpg(pgid, signal.SIGTERM)
                    except ProcessLookupError:
                        pass
                    _kill_adopted_children(signal.SIGTERM)

                    deadline = time.monotonic() + 2.0
                    while not _reap_nonblocking():
                        if time.monotonic() >= deadline:
                            break
                        time.sleep(0.02)

                    while not _reap_nonblocking():
                        try:
                            os.killpg(pgid, signal.SIGKILL)
                        except ProcessLookupError:
                            pass
                        _kill_adopted_children(signal.SIGKILL)
                        try:
                            pid, status = os.waitpid(-1, 0)
                            if pid == proc.pid:
                                leader_rc = _status_to_rc(status)
                        except ChildProcessError:
                            break
                if proc.returncode is None:
                    proc.returncode = leader_rc if leader_rc is not None else 1
finally:
    signal.set_wakeup_fd(-1)
    os.close(wake_r)
    os.close(wake_w)

if sig_exit != 0:
    sys.exit(sig_exit)
sys.exit(leader_rc if leader_rc is not None else 1)
' "$repo_root" "$build_json_file" cargo "${cargo_args[@]}" &
    reaper_pid=$!

    trap 'on_build_signal 130' INT
    trap 'on_build_signal 143' TERM
    if (( pending_build_signal == 130 )); then
        on_build_signal 130
    elif (( pending_build_signal == 143 )); then
        on_build_signal 143
    fi

    build_rc=0
    while true; do
        wait_rc=0
        wait "$reaper_pid" || wait_rc=$?
        if (( wait_rc > 128 )) && kill -0 "$reaper_pid" 2>/dev/null; then
            continue
        fi
        build_rc=$wait_rc
        break
    done
    reaper_pid=""

    if (( pending_build_signal != 0 )); then
        exit "${pending_build_signal}"
    fi
    if [[ "$build_rc" -ne 0 ]]; then
        exit "$build_rc"
    fi

    parse_rc=0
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
    ) || parse_rc=$?
    cleanup_build
    trap 'exit 130' INT
    trap 'exit 143' TERM
    if (( pending_build_signal != 0 )); then
        exit "${pending_build_signal}"
    fi
    if [[ "$parse_rc" -ne 0 ]]; then
        exit "$parse_rc"
    fi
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

exec python3 "${script_dir}/test_port_forward_proxy.py" --harness-bin "$harness_bin" "${extra_args[@]}" "$@"
