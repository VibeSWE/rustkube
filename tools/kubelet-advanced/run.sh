#!/usr/bin/env bash
# RustKube Phase-3 build-graph gate of node `rk-kubelet-advanced`
# (native sidecars, in-place resize, node-pressure eviction, ephemeral
# containers, user namespaces, ComposeFS/EROFS image mounts) through the
# RELEASE `rustkube-server-single` binary and a real, unmodified upstream
# `kubectl` v1.37.
#
# Modes (see test_kubelet_advanced.py for the checks):
#   fake  `--fake-runtime`: no privileges needed. Kubelet state machines, API
#         server and kubectl are real; every check that needs real containers
#         is reported `skipped (<reason>)`, never `passed`. Produces a
#         `PREFLIGHT-PASS` / `PREFLIGHT-FAIL` result, NEVER a release verdict.
#   real  `--spawn-runtime` with real containers. Needs root, cgroup v2, a
#         static busybox, `unshare` and `ip`; everything runs in fresh
#         net+mount+pid namespaces and its own exclusively-created cgroup
#         subtree (same isolation as tools/first-pod-single-node), so nothing
#         leaks onto the host. Produces the release `PASS` / `FAIL` verdict.
#   auto  (default) `real` when its prerequisites are met, else `fake` with
#         the missing prerequisite recorded as the skip reason.
#
# Environment knobs:
#   RK_KUBELET_ADVANCED_MODE=auto|fake|real
#   RK_KUBELET_ADVANCED_BIN_DIR=<dir>   prebuilt binaries (skips cargo; Colab: RK_COLAB_PROFILE=gate)
#   RK_BUILD_PROFILE=gate|release       self-build profile (tools/lib/build-rk.sh: `rustkube` +
#                                       historical-name symlinks; default gate -> target/gate/,
#                                       release only for qualifying/measured runs)
#   RK_KUBELET_ADVANCED_REPORT=<path>   JSON report (default: <work>/report.json)
#   RK_KUBELET_ADVANCED_WORK=<dir>      work root (default: <repo>/target/kubelet-advanced)
#   RK_KUBELET_ADVANCED_CACHE=<dir>     download cache (default: ~/.cache/rustkube/kubelet-advanced)
#   KUBECTL=<path>                      upstream kubectl (default: pinned v1.37, sha256-verified)
#   BUSYBOX=<path>                      static busybox for the image (real mode)
#   CNI_BIN_DIR=<dir>                   CNI plugins (default: pinned archive, sha256-verified)
#   RK_REQUIRE_PRIVILEGED=1             fail instead of falling back to `fake`
#
# Usage: tools/kubelet-advanced/run.sh
set -euo pipefail

CNI_PLUGINS_VERSION="v1.9.0"
CNI_PLUGINS_SHA256_AMD64="58c03705426e929658f45a851df15a86d06ef680cacbf3f2dc127731ca265c28"
CNI_BRIDGE="rkadv0"
REG_PORT=5000

# Per-invocation acquired-resource tracking (cleaned up strictly on exit/signal).
declare -a DOWNLOAD_TMPS=()
CG_ROOT="${RK_KUBELET_ADVANCED_CGROUP_ROOT:-/sys/fs/cgroup}"
CG_ACQUIRED=""
CG_MOVED_SELF=0
ORIG_CG=""
TEARDOWN_ERRORS=""

# Logging must never abort teardown (e.g. if stderr is closed / EPIPE / ENOSPC).
log() { printf '[kubelet-advanced] %s\n' "$*" >&2 2>/dev/null || true; }
die() { log "FAIL: $*"; exit 1; }

append_teardown_error() {
    local msg=$1
    log "TEARDOWN ERROR: $msg"
    if [[ -n "$TEARDOWN_ERRORS" ]]; then
        TEARDOWN_ERRORS="${TEARDOWN_ERRORS}; ${msg}"
    else
        TEARDOWN_ERRORS="$msg"
    fi
}

# Remove an entry from DOWNLOAD_TMPS once atomically renamed or unlinked.
untrack_download_tmp() {
    local target=$1
    local -a kept=()
    local item
    for item in "${DOWNLOAD_TMPS[@]:-}"; do
        if [[ -n "$item" && "$item" != "$target" ]]; then
            kept+=("$item")
        fi
    done
    if (( ${#kept[@]} > 0 )); then
        DOWNLOAD_TMPS=("${kept[@]}")
    else
        DOWNLOAD_TMPS=()
    fi
}

# Downloads `url` to an exclusively-created per-invocation temp file in `dest`'s
# directory, verifies its sha256 checksum, sets optional `mode`, and atomically
# renames it onto `dest`. Safe under concurrent invocations.
fetch_pinned() { # url sha256 dest [mode]
    local url=$1 sum=$2 dest=$3 mode=${4:-}
    if [[ -f "$dest" && ! -L "$dest" ]] && echo "$sum  $dest" | sha256sum -c --status 2>/dev/null; then
        if [[ -n "$mode" && ! -x "$dest" ]]; then
            chmod "$mode" -- "$dest" 2>/dev/null || true
        fi
        return 0
    fi
    local parent
    parent=$(dirname -- "$dest")
    mkdir -p -- "$parent"
    local tmp
    tmp=$(mktemp "${dest}.tmp.XXXXXXXXXX")
    DOWNLOAD_TMPS+=("$tmp")
    log "downloading $url"
    if ! curl -fsSL --retry 3 -o "$tmp" -- "$url"; then
        rm -f -- "$tmp" || true
        untrack_download_tmp "$tmp"
        die "download failed for $url"
    fi
    if ! echo "$sum  $tmp" | sha256sum -c --status; then
        rm -f -- "$tmp" || true
        untrack_download_tmp "$tmp"
        die "sha256 mismatch for $url"
    fi
    if [[ -n "$mode" ]]; then
        if ! chmod "$mode" -- "$tmp"; then
            rm -f -- "$tmp" || true
            untrack_download_tmp "$tmp"
            die "chmod $mode failed for $tmp"
        fi
    fi
    if ! mv -f -- "$tmp" "$dest"; then
        rm -f -- "$tmp" || true
        untrack_download_tmp "$tmp"
        die "atomic rename failed for $dest"
    fi
    untrack_download_tmp "$tmp"
}

# Exclusively acquires a per-invocation cgroup subtree under `$CG_ROOT` and
# records it in `CG_ACQUIRED`. Never touches pre-existing directories.
acquire_cgroup_base() {
    local root=${1:-$CG_ROOT}
    CG_ROOT="$root"
    local base
    base=$(mktemp -d "${CG_ROOT}/rk-kubelet-advanced-XXXXXXXXXX")
    CG_ACQUIRED="$base"
    CG_BASE="$base"
    mkdir -- "$CG_BASE/harness"
}

# Removes ONLY the cgroup subtree recorded in `CG_ACQUIRED` (never siblings or
# symlinks). Never suppresses removal errors; returns 0 iff clean teardown.
teardown_cgroup_base() {
    local rc=0
    if [[ -z "$CG_ACQUIRED" ]]; then
        return 0
    fi
    # Refuse anything that is not a strict, non-symlink child we acquired.
    if [[ "$CG_ACQUIRED" != "${CG_ROOT}/rk-kubelet-advanced-"* || -L "$CG_ACQUIRED" ]]; then
        append_teardown_error "refusing to remove unexpected cgroup path: $CG_ACQUIRED"
        return 1
    fi
    if [[ ! -e "$CG_ACQUIRED" ]]; then
        CG_ACQUIRED=""
        return 0
    fi
    if [[ "$CG_MOVED_SELF" == 1 && -n "$ORIG_CG" ]]; then
        if ! printf '%s\n' "$$" > "$ORIG_CG/cgroup.procs" 2>/dev/null; then
            append_teardown_error "failed to move shell pid $$ back to $ORIG_CG/cgroup.procs"
            rc=1
        else
            CG_MOVED_SELF=0
        fi
    fi
    local leaked
    leaked=$(find "$CG_ACQUIRED" -mindepth 1 -type d ! -path "$CG_ACQUIRED/harness" ! -path "$CG_ACQUIRED/rustkube" 2>/dev/null || true)
    if [[ -n "$leaked" ]]; then
        append_teardown_error "leaked cgroups under $CG_ACQUIRED: $(printf '%s' "$leaked" | tr '\n' ' ')"
        rc=1
    fi
    local sub
    while IFS= read -r sub; do
        [[ -z "$sub" ]] && continue
        local err_out
        if ! err_out=$(rmdir -- "$sub" 2>&1); then
            append_teardown_error "failed to rmdir $sub: $err_out"
            rc=1
        fi
    done < <(find "$CG_ACQUIRED" -depth -mindepth 1 -type d 2>/dev/null)
    local base_err
    if ! base_err=$(rmdir -- "$CG_ACQUIRED" 2>&1); then
        append_teardown_error "failed to rmdir $CG_ACQUIRED: $base_err"
        rc=1
    fi
    if [[ -e "$CG_ACQUIRED" ]]; then
        append_teardown_error "cgroup base still exists after cleanup: $CG_ACQUIRED"
        rc=1
    else
        CG_ACQUIRED=""
    fi
    return "$rc"
}

cleanup_download_tmps() {
    local rc=0
    local f
    for f in "${DOWNLOAD_TMPS[@]:-}"; do
        [[ -z "$f" ]] && continue
        if [[ -e "$f" || -L "$f" ]]; then
            if ! rm -f -- "$f" 2>/dev/null || [[ -e "$f" || -L "$f" ]]; then
                append_teardown_error "failed to remove temp download $f"
                rc=1
            fi
        fi
    done
    DOWNLOAD_TMPS=()
    return "$rc"
}

mark_report_teardown_failure() {
    local report_path=${1:-${REPORT:-}}
    local reason=${2:-"host teardown failed"}
    if [[ -z "$report_path" || ! -f "$report_path" || -L "$report_path" ]]; then
        return 0
    fi
    python3 - "$report_path" "$reason" 2>/dev/null <<'PY' || true
import json, os, pathlib, sys, tempfile
path = pathlib.Path(sys.argv[1])
reason = sys.argv[2]
data = json.loads(path.read_text(encoding="utf-8"))
td = data.setdefault("teardown", {})
td["host_cleanup_ok"] = False
td["ok"] = False
td.setdefault("errors", []).append(reason)
data["release_pass"] = False
data["status"] = "PREFLIGHT-FAIL" if data.get("mode") == "fake" else "FAIL"
fd, tmp = tempfile.mkstemp(prefix=path.name + ".tmp.", dir=str(path.parent))
try:
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(json.dumps(data, indent=2) + "\n")
    os.replace(tmp, path)
except Exception:
    try:
        os.unlink(tmp)
    except OSError:
        pass
    raise
PY
}

outer_cleanup() {
    local orig_rc=$?
    local teardown_rc=0
    set +e
    if ! cleanup_download_tmps; then
        teardown_rc=1
    fi
    if ! teardown_cgroup_base; then
        teardown_rc=1
    fi
    if [[ "$teardown_rc" != 0 ]]; then
        mark_report_teardown_failure "${REPORT:-}" "${TEARDOWN_ERRORS:-teardown failed}"
        if [[ "$orig_rc" == 0 ]]; then
            exit 1
        fi
    fi
    exit "$orig_rc"
}

on_signal() {
    local sig=$1
    local code=$((128 + sig))
    log "received signal $sig; running teardown"
    exit "$code"
}

run_inner_phase() {
    : "${WORK:?}" "${BIN:?}" "${KUBECTL:?}" "${CNI_BIN_DIR:?}" "${CG_BASE:?}" "${IMAGE_DIR:?}" "${REPORT:?}" "${SCRIPT_DIR:?}" "${FIRST_POD:?}"
    local reg_pid=""
    inner_cleanup() {
        local rc=$?
        set +e
        pkill -KILL -x 'rustkube-anchor|rustkube-rt|rustkube-launch' 2>/dev/null || true
        if [[ -n "$reg_pid" ]]; then
            kill "$reg_pid" 2>/dev/null || true
            wait "$reg_pid" 2>/dev/null || true
        fi
        exit "$rc"
    }
    trap 'exit 130' INT
    trap 'exit 143' TERM
    trap inner_cleanup EXIT

    # Private /sys for this netns, keeping cgroupfs (as first-pod-single-node).
    mkdir -p "$WORK/.cgroupfs"
    if mount --rbind /sys/fs/cgroup "$WORK/.cgroupfs" 2>/dev/null \
        && mount -t sysfs sysfs /sys 2>/dev/null \
        && mount --move "$WORK/.cgroupfs" /sys/fs/cgroup 2>/dev/null; then
        :
    else
        log "note: could not remount /sys for the private netns (continuing with host sysfs view)"
    fi
    mount -t tmpfs -o mode=0755,nosuid,nodev tmpfs /run
    ip link set lo up

    mkdir -p "$WORK/cni/net.d" "$WORK/cni/ipam"
    cat > "$WORK/cni/net.d/10-rk-kubelet-advanced.conflist" <<CONF
{
  "cniVersion": "1.0.0",
  "name": "rk-kubelet-advanced",
  "plugins": [
    {
      "type": "bridge",
      "bridge": "$CNI_BRIDGE",
      "isGateway": true,
      "ipMasq": false,
      "hairpinMode": true,
      "ipam": {
        "type": "host-local",
        "dataDir": "$WORK/cni/ipam",
        "ranges": [[{"subnet": "10.244.0.0/24", "gateway": "10.244.0.1"}]],
        "routes": [{"dst": "0.0.0.0/0"}]
      }
    }
  ]
}
CONF

    python3 "$FIRST_POD/oci_registry.py" serve --dir "$IMAGE_DIR" --port "$REG_PORT" \
        --ready-file "$WORK/registry.ready" 2>"$WORK/registry.log" &
    reg_pid=$!
    local _i
    for _i in $(seq 1 100); do [[ -s "$WORK/registry.ready" ]] && break; sleep 0.05; done
    [[ -s "$WORK/registry.ready" ]] || die "local OCI registry did not start"

    local rc=0
    python3 "$SCRIPT_DIR/test_kubelet_advanced.py" --mode real \
        --bin-dir "$BIN" --kubectl "$KUBECTL" \
        --image "127.0.0.1:$REG_PORT/rustkube/first-pod:v1" --registry "127.0.0.1:$REG_PORT" \
        --cgroup-parent "$CG_BASE/rustkube" \
        --cni-conf-dir "$WORK/cni/net.d" --cni-bin-dir "$CNI_BIN_DIR" \
        --run-dir /run/rk-kubelet-advanced --work-dir "$WORK" --report-out "$REPORT" || rc=$?
    exit "$rc"
}

main() {
    local self script_dir repo_root first_pod
    self=$(readlink -f "$0")
    script_dir=$(dirname "$self")
    repo_root=$(cd "$script_dir/../.." && pwd)
    first_pod="$repo_root/tools/first-pod-single-node"

    if [[ "${1:-}" == "__inner" ]]; then
        SCRIPT_DIR="$script_dir" FIRST_POD="$first_pod" run_inner_phase
        return
    fi

    trap 'on_signal 2' INT
    trap 'on_signal 15' TERM
    trap outer_cleanup EXIT

    local mode="${RK_KUBELET_ADVANCED_MODE:-auto}"
    local skip_reason=""
    if [[ "$mode" == auto || "$mode" == real ]]; then
        BUSYBOX="${BUSYBOX:-$(command -v busybox || true)}"
        if [[ "$(id -u)" != 0 ]]; then
            skip_reason="not root (real containers need root for namespaces, cgroups and CNI)"
        elif [[ ! -f "${CG_ROOT}/cgroup.controllers" ]]; then
            skip_reason="cgroup v2 is not mounted at ${CG_ROOT}"
        elif ! command -v unshare >/dev/null || ! command -v ip >/dev/null; then
            skip_reason="unshare(1) / ip(8) not available"
        elif [[ -z "$BUSYBOX" ]] || ! file -L "$BUSYBOX" 2>/dev/null | grep -q 'statically linked'; then
            skip_reason="no static busybox for the hermetic image (set BUSYBOX=)"
        fi
        if [[ -z "$skip_reason" ]]; then
            mode=real
        elif [[ "$mode" == real || "${RK_REQUIRE_PRIVILEGED:-0}" == 1 ]]; then
            die "real mode required but unavailable: $skip_reason"
        else
            mode=fake
        fi
    elif [[ "$mode" == fake ]]; then
        skip_reason="fake mode was requested (RK_KUBELET_ADVANCED_MODE=fake)"
    else
        die "unsupported RK_KUBELET_ADVANCED_MODE=$mode"
    fi

    local cache="${RK_KUBELET_ADVANCED_CACHE:-$HOME/.cache/rustkube/kubelet-advanced}"
    mkdir -p -- "$cache"

    # ---- binaries (one `rustkube` build gives every name, fake and real) ----
    if [[ -n "${RK_KUBELET_ADVANCED_BIN_DIR:-}" ]]; then
        BIN=$(cd "$RK_KUBELET_ADVANCED_BIN_DIR" && pwd)
    else
        log "building rustkube with tools/lib/build-rk.sh"
        BIN=$("$repo_root/tools/lib/build-rk.sh" --default-profile gate --repo-root "$repo_root")
    fi
    local -a need=(rustkube-server-single)
    [[ "$mode" == real ]] && need+=(rustkube-anchor rustkube-rt rustkube-launch)
    local b
    for b in "${need[@]}"; do
        [[ -x "$BIN/$b" ]] || die "missing binary $BIN/$b"
    done

    # ---- kubectl (pinned upstream dl.k8s.io build) ----
    if [[ -z "${KUBECTL:-}" ]]; then
        local arch kurl ksum
        arch=$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')
        read -r kurl ksum < <(python3 - "$repo_root/tools/kubectl-skew-harness/versions.json" "linux/$arch" <<'PY'
import json, sys
a = json.load(open(sys.argv[1]))["kubectl"]["1.37"]["artifacts"][sys.argv[2]]
print(a["url"], a["sha256"])
PY
        )
        fetch_pinned "$kurl" "$ksum" "$cache/kubectl-1.37" 0755
        KUBECTL="$cache/kubectl-1.37"
    fi
    if "$KUBECTL" version --client 2>/dev/null | grep -q '+k3s'; then
        die "KUBECTL=$KUBECTL is a k3s build; use an upstream kubectl"
    fi

    local work_root="${RK_KUBELET_ADVANCED_WORK:-$repo_root/target/kubelet-advanced}"
    mkdir -p -- "$work_root"
    WORK=$(mktemp -d "$work_root/run-XXXXXX")
    REPORT="${RK_KUBELET_ADVANCED_REPORT:-$WORK/report.json}"
    log "mode=$mode bin=$BIN kubectl=$("$KUBECTL" version --client 2>/dev/null | head -n1) work=$WORK"

    if [[ "$mode" == fake ]]; then
        local rc=0
        python3 "$script_dir/test_kubelet_advanced.py" --mode fake --real-skip-reason "$skip_reason" \
            --bin-dir "$BIN" --kubectl "$KUBECTL" --work-dir "$WORK" --report-out "$REPORT" || rc=$?
        log "report: $REPORT"
        exit "$rc"
    fi

    # ---- real mode: CNI plugins, image, cgroup base, namespaces ----
    if [[ -z "${CNI_BIN_DIR:-}" ]]; then
        [[ "$(uname -m)" == x86_64 ]] || die "set CNI_BIN_DIR= (pinned CNI plugins are amd64 only)"
        local cni_tgz="$cache/cni-plugins-linux-amd64-$CNI_PLUGINS_VERSION.tgz"
        fetch_pinned "https://github.com/containernetworking/plugins/releases/download/$CNI_PLUGINS_VERSION/cni-plugins-linux-amd64-$CNI_PLUGINS_VERSION.tgz" \
            "$CNI_PLUGINS_SHA256_AMD64" "$cni_tgz" 0644
        CNI_BIN_DIR="$WORK/cni-bin"
        mkdir -p -- "$CNI_BIN_DIR"
        tar -xzf "$cni_tgz" -C "$CNI_BIN_DIR" ./bridge ./host-local ./loopback
    fi
    IMAGE_DIR="$WORK/image"
    python3 "$first_pod/oci_registry.py" build --busybox "$BUSYBOX" --out "$IMAGE_DIR" --marker rk-kubelet-advanced >/dev/null

    ORIG_CG="${CG_ROOT}$(cut -d: -f3 /proc/self/cgroup)"
    acquire_cgroup_base "$CG_ROOT"
    printf '%s\n' "$$" > "$CG_BASE/harness/cgroup.procs"
    CG_MOVED_SELF=1
    local c
    for c in memory pids cpu; do echo "+$c" > "$CG_BASE/cgroup.subtree_control" 2>/dev/null || true; done
    grep -qw memory "$CG_BASE/cgroup.subtree_control" && grep -qw pids "$CG_BASE/cgroup.subtree_control" \
        || die "cannot delegate memory+pids controllers under $CG_BASE"

    local links_before links_after
    links_before=$(ip -o link show | awk -F': ' '{print $2}' | sort)
    export WORK BIN KUBECTL CNI_BIN_DIR CG_BASE IMAGE_DIR REPORT
    local rc=0
    unshare --net --mount --pid --fork --mount-proc --propagation private bash "$self" __inner || rc=$?
    links_after=$(ip -o link show | awk -F': ' '{print $2}' | sort)
    if [[ "$links_before" != "$links_after" ]]; then
        append_teardown_error "host network links changed"
        mark_report_teardown_failure "$REPORT" "host network links changed"
        rc=1
    fi
    log "report: $REPORT"
    exit "$rc"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main "$@"
fi
