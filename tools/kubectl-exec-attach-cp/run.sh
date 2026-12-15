#!/usr/bin/env bash
# RustKube Phase-1 build-graph gate `test-kubectl-exec-attach-cp`:
# Builds the live `rk-apiserver` HTTPS/HTTP2 harness (`client_go_harness`) with
# real mTLS authn, RBAC authz, built-in admission, and a live mTLS
# `rk-kubelet-streaming` server with real confined exec/attach behind
# `rk-apiserver`'s `node_proxy`, and runs real unmodified pinned `kubectl`
# binaries (v1.36 / v1.37 / v1.38) exec/attach/cp suites over BOTH WebSocket v5
# (`v5.channel.k8s.io`) and forced SPDY/3.1 (`v4.channel.k8s.io` + WS->SPDY
# node translation) plus the registered `exec-attach-cp` skew-harness group.
#
# Environment knobs:
#   RK_HARNESS_PROFILE=debug|release   Cargo profile for `client_go_harness` (default: debug)
#   RK_APISERVER_HARNESS_BIN=<path>    Use a pre-built harness binary instead of running cargo
#   KUBECTL_SLOTS=1.36,1.37,1.38       Subset of pinned kubectl minors (default: all pinned)
#   SKEW_HARNESS_CACHE=<dir>           Pinned binary cache directory
#
# Usage:
#   tools/kubectl-exec-attach-cp/run.sh [extra test_exec_attach_cp.py args...]
#
# Process model: after argument/env setup this script `exec`s a Python
# PR_SET_CHILD_SUBREAPER supervisor, so the caller-visible PID of `run.sh` IS
# the supervisor for BOTH the Cargo build and the test run. Signalling that PID
# directly (not just its process group) with SIGINT/SIGTERM cancels whichever
# phase is running, terminates and reaps every descendant (including ones that
# escaped into their own session), and exits 130/143.
set -euo pipefail
trap 'exit 130' INT
trap 'exit 143' TERM

script_dir=$(cd "$(dirname "$0")" && pwd)
repo_root=$(git -C "$script_dir/../.." rev-parse --show-toplevel 2>/dev/null || (cd "$script_dir/../.." && pwd))

# Default driver: the SHIPPED release `rustkube-server-single` (exec_release.py; its
# docstring lists the requirements, --fake-runtime / --node-local modes and the
# verdict rules). The legacy `client_go_harness` driver below runs only when
# RK_APISERVER_HARNESS_BIN is set (tools/kubectl-core-green does) or
# RK_KUBECTL_GATE_DRIVER=client-go-harness.
#   tools/kubectl-exec-attach-cp/run.sh [--fake-runtime] [--bin-dir <dir>] [...]   unprivileged pre-flight (never PASS)
#   tools/kubectl-exec-attach-cp/run.sh --node-local --bin-dir <dir> [...]         the gate (root, real containers)
#   tools/kubectl-exec-attach-cp/run.sh --self-test                                unit + mock-server tests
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
        # it `exec`s exec_release.py with `--bin-dir <dir of rustkube>`.
        exec python3 "${script_dir}/../kubectl-logs/rk_release_build.py" --gate test-kubectl-exec-attach-cp --repo-root "$repo_root" \
            -- "${script_dir}/exec_release.py" "${release_args[@]}" "$@"
    fi
    exec python3 "${script_dir}/exec_release.py" "${release_args[@]}" "$@"
fi

profile="${RK_HARNESS_PROFILE:-debug}"
cargo_args=(build --locked -p rk-apiserver --example client_go_harness --message-format=json-render-diagnostics)
if [[ "$profile" == "release" ]]; then
    cargo_args+=(--release)
elif [[ "$profile" != "debug" ]]; then
    echo "ERROR: unsupported RK_HARNESS_PROFILE=${profile} (expected debug or release)" >&2
    exit 1
fi
prebuilt_bin="${RK_APISERVER_HARNESS_BIN:-}"

test_args=()
if [[ -n "${KUBECTL_SLOTS:-}" ]]; then
    test_args+=(--kubectl "$KUBECTL_SLOTS")
fi
test_args+=("$@")

# Foreground PR_SET_CHILD_SUBREAPER supervisor (replaces this Bash process):
#  1) SIGINT/SIGTERM handlers + set_wakeup_fd are installed before any child
#     exists; the first signal is forwarded to the running phase's process
#     group, escalating to SIGKILL after a grace period.
#  2) The phase leader stays unreaped (waitid WNOWAIT) while its PGID is
#     signalled, so the PGID can never be recycled under us.
#  3) Afterwards every adopted descendant is rescanned, killed, and reaped
#     non-blockingly via waitpid(-1, WNOHANG) until ECHILD (zero zombies, never
#     blocking on a grandchild adopted after an earlier kill pass).
read -r -d '' supervisor_py <<'PY' || true
import ctypes
import fcntl
import json
import os
import select
import signal
import subprocess
import sys
import tempfile
import time

PR_SET_CHILD_SUBREAPER = 36
BUILD_TERM_GRACE_S = 2.0
TEST_TERM_GRACE_S = 10.0


class Supervisor:
    def __init__(self) -> None:
        self.sig = 0
        self.r_sig, self.w_sig = os.pipe()
        for fd in (self.r_sig, self.w_sig):
            flags = fcntl.fcntl(fd, fcntl.F_GETFL)
            fcntl.fcntl(fd, fcntl.F_SETFL, flags | os.O_NONBLOCK)
        signal.set_wakeup_fd(self.w_sig, warn_on_full_buffer=False)
        signal.signal(signal.SIGINT, self._on_sig)
        signal.signal(signal.SIGTERM, self._on_sig)
        libc = ctypes.CDLL(None, use_errno=True)
        if libc.prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) != 0:
            err = ctypes.get_errno()
            raise OSError(err, f"prctl(PR_SET_CHILD_SUBREAPER) failed: {os.strerror(err)}")

    def _on_sig(self, signum: int, _frame) -> None:
        if self.sig == 0:
            self.sig = signum

    def pause(self, timeout: float) -> None:
        if timeout > 0:
            try:
                select.select([self.r_sig], [], [], timeout)
            except InterruptedError:
                pass
        try:
            os.read(self.r_sig, 1024)
        except OSError:
            pass


def leader_exited_unreaped(pid: int) -> bool:
    try:
        return os.waitid(os.P_PID, pid, os.WEXITED | os.WNOWAIT | os.WNOHANG) is not None
    except ChildProcessError:
        return True


def proc_stat_fields(pid: int) -> list[str] | None:
    try:
        with open(f"/proc/{pid}/stat", "r", encoding="utf-8", errors="ignore") as fh:
            stat = fh.read()
    except OSError:
        return None
    idx = stat.rfind(")")
    if idx < 0:
        return None
    return stat[idx + 2 :].split()


def live_pids_where(pred) -> list[int]:
    out: list[int] = []
    try:
        entries = os.listdir("/proc")
    except OSError:
        return out
    for name in entries:
        if not name.isdigit():
            continue
        fields = proc_stat_fields(int(name))
        if not fields or len(fields) < 3 or fields[0] == "Z":
            continue
        try:
            if pred(int(name), int(fields[1]), int(fields[2])):
                out.append(int(name))
        except ValueError:
            continue
    return out


def group_has_live(pgid: int, leader_pid: int) -> bool:
    if not leader_exited_unreaped(leader_pid):
        return True
    return bool(live_pids_where(lambda p, _pp, pg: p != leader_pid and pg == pgid))


def killpg_quiet(pgid: int, sig: int) -> None:
    try:
        os.killpg(pgid, sig)
    except (ProcessLookupError, PermissionError):
        pass


def run_phase(sup: Supervisor, argv: list[str], grace: float, **popen_kw) -> int | None:
    """Run one phase in its own session; return its exit code, or None if cancelled."""
    if sup.sig:
        return None
    proc = subprocess.Popen(argv, start_new_session=True, **popen_kw)
    pid = proc.pid
    while not sup.sig and not leader_exited_unreaped(pid):
        sup.pause(0.05)
    # Leader is STILL unreaped here (PGID pinned): forward the signal (or clean up
    # leftover group members), escalate to SIGKILL, and only then reap the leader.
    if sup.sig or group_has_live(pid, pid):
        killpg_quiet(pid, sup.sig or signal.SIGTERM)
        deadline = time.monotonic() + grace
        while group_has_live(pid, pid) and time.monotonic() < deadline:
            sup.pause(min(0.05, max(0.0, deadline - time.monotonic())))
        kill_deadline = time.monotonic() + 2.0
        while group_has_live(pid, pid) and time.monotonic() < kill_deadline:
            killpg_quiet(pid, signal.SIGKILL)
            time.sleep(0.01)
    _wpid, status = os.waitpid(pid, 0)
    proc.returncode = os.waitstatus_to_exitcode(status)
    if sup.sig:
        return None
    rc = proc.returncode
    return 128 - rc if rc < 0 else rc


def reap_all_descendants() -> None:
    """Kill and reap every remaining (adopted) descendant until ECHILD."""
    me = os.getpid()
    sent_term: set[int] = set()
    term_deadline: float | None = None
    while True:
        try:
            wpid, _status = os.waitpid(-1, os.WNOHANG)
        except ChildProcessError:
            return
        if wpid > 0:
            continue
        now = time.monotonic()
        stragglers = live_pids_where(lambda _p, pp, _pg: pp == me)
        if term_deadline is None:
            term_deadline = now + 0.5
        for cp in stragglers:
            if now >= term_deadline:
                sig = signal.SIGKILL
            elif cp in sent_term:
                continue
            else:
                sig = signal.SIGTERM
                sent_term.add(cp)
            try:
                os.kill(cp, sig)
            except (ProcessLookupError, PermissionError):
                pass
        time.sleep(0.01)


def build_harness(sup: Supervisor, repo_root: str, cargo_args: list[str]) -> tuple[int | None, str]:
    print(
        "==> [test-kubectl-exec-attach-cp] building rk-apiserver example client_go_harness",
        flush=True,
    )
    with tempfile.TemporaryFile(mode="w+b") as json_fh:
        rc = run_phase(
            sup,
            ["cargo", *cargo_args],
            BUILD_TERM_GRACE_S,
            cwd=repo_root,
            stdin=subprocess.DEVNULL,
            stdout=json_fh,
        )
        if rc is None or rc != 0:
            return rc, ""
        json_fh.seek(0)
        exe = ""
        for raw_line in json_fh:
            line = raw_line.decode("utf-8", errors="replace").strip()
            if not line.startswith("{"):
                continue
            msg = json.loads(line)
            target = msg.get("target", {})
            if (
                msg.get("reason") == "compiler-artifact"
                and target.get("name") == "client_go_harness"
                and "example" in target.get("kind", [])
                and msg.get("executable")
            ):
                exe = str(msg["executable"])
    if not exe:
        print("ERROR: cargo did not report client_go_harness executable path", file=sys.stderr)
        return 1, ""
    return 0, exe


def main(sup: Supervisor) -> int:
    repo_root, test_py, prebuilt_bin, n_cargo = sys.argv[1:5]
    cargo_args = sys.argv[5 : 5 + int(n_cargo)]
    test_args = sys.argv[5 + int(n_cargo) :]
    try:
        harness_bin = prebuilt_bin
        if not harness_bin:
            rc, harness_bin = build_harness(sup, repo_root, cargo_args)
            if rc is None:
                return 128 + sup.sig
            if rc != 0:
                return rc
        if not (os.path.isfile(harness_bin) and os.access(harness_bin, os.X_OK)):
            print(f"ERROR: harness binary not found or not executable: {harness_bin}", file=sys.stderr)
            return 1
        rc = run_phase(
            sup,
            [sys.executable, test_py, "--harness-bin", harness_bin, *test_args],
            TEST_TERM_GRACE_S,
        )
        return 128 + sup.sig if rc is None else rc
    finally:
        reap_all_descendants()


try:
    supervisor = Supervisor()
except KeyboardInterrupt:
    sys.exit(130)
try:
    code = main(supervisor)
except KeyboardInterrupt:
    code = 130
if supervisor.sig:
    code = 128 + supervisor.sig
sys.exit(code)
PY

exec python3 -I -c "$supervisor_py" "$repo_root" "${script_dir}/test_exec_attach_cp.py" "$prebuilt_bin" \
    "${#cargo_args[@]}" "${cargo_args[@]}" "${test_args[@]}"
