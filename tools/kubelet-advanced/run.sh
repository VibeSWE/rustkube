#!/usr/bin/env bash
# RustKube Phase-3 build-graph gate of node `rk-kubelet-advanced`
# (native sidecars, in-place resize, node-pressure eviction, ephemeral
# containers, user namespaces) through the RELEASE `rustkube-server-single`
# binary and a real, unmodified upstream `kubectl` v1.37.
#
# Modes (see test_kubelet_advanced.py for the checks):
#   fake  `--fake-runtime`: no privileges needed. Kubelet state machines, API
#         server and kubectl are real; every check that needs real containers
#         is reported `skipped (<reason>)`, never `passed`.
#   real  `--spawn-runtime` with real containers. Needs root, cgroup v2, a
#         static busybox, `unshare` and `ip`; everything runs in fresh
#         net+mount+pid namespaces and its own cgroup subtree (same isolation
#         as tools/first-pod-single-node), so nothing leaks onto the host.
#   auto  (default) `real` when its prerequisites are met, else `fake` with
#         the missing prerequisite recorded as the skip reason.
#
# Environment knobs:
#   RK_KUBELET_ADVANCED_MODE=auto|fake|real
#   RK_KUBELET_ADVANCED_BIN_DIR=<dir>   prebuilt release binaries (skips cargo)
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

self=$(readlink -f "$0")
script_dir=$(dirname "$self")
repo_root=$(cd "$script_dir/../.." && pwd)
first_pod="$repo_root/tools/first-pod-single-node"

CNI_PLUGINS_VERSION="v1.9.0"
CNI_PLUGINS_SHA256_AMD64="58c03705426e929658f45a851df15a86d06ef680cacbf3f2dc127731ca265c28"
CNI_BRIDGE="rkadv0"
REG_PORT=5000

log() { echo "[kubelet-advanced] $*" >&2; }
die() { echo "[kubelet-advanced] FAIL: $*" >&2; exit 1; }

fetch_pinned() { # url sha256 dest
    local url=$1 sum=$2 dest=$3
    if [[ -f "$dest" ]] && echo "$sum  $dest" | sha256sum -c --status; then return 0; fi
    log "downloading $url"
    curl -fsSL --retry 3 -o "$dest.tmp" "$url"
    echo "$sum  $dest.tmp" | sha256sum -c --status || { rm -f "$dest.tmp"; die "sha256 mismatch for $url"; }
    mv "$dest.tmp" "$dest"
}

# ---------------------------------------------------------------------------
# Inner phase (real mode): inside the fresh net+mount+pid namespaces.
# ---------------------------------------------------------------------------
if [[ "${1:-}" == "__inner" ]]; then
    : "${WORK:?}" "${BIN:?}" "${KUBECTL:?}" "${CNI_BIN_DIR:?}" "${CG_BASE:?}" "${IMAGE_DIR:?}" "${REPORT:?}"
    reg_pid=""
    inner_cleanup() {
        local rc=$?
        set +e
        pkill -KILL -x 'rustkube-anchor|rustkube-rt|rustkube-launch' 2>/dev/null
        [[ -n "$reg_pid" ]] && kill "$reg_pid" 2>/dev/null
        return "$rc"
    }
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

    python3 "$first_pod/oci_registry.py" serve --dir "$IMAGE_DIR" --port "$REG_PORT" \
        --ready-file "$WORK/registry.ready" 2>"$WORK/registry.log" &
    reg_pid=$!
    for _ in $(seq 1 100); do [[ -s "$WORK/registry.ready" ]] && break; sleep 0.05; done
    [[ -s "$WORK/registry.ready" ]] || die "local OCI registry did not start"

    rc=0
    python3 "$script_dir/test_kubelet_advanced.py" --mode real \
        --bin-dir "$BIN" --kubectl "$KUBECTL" \
        --image "127.0.0.1:$REG_PORT/rustkube/first-pod:v1" --registry "127.0.0.1:$REG_PORT" \
        --cgroup-parent "$CG_BASE/rustkube" \
        --cni-conf-dir "$WORK/cni/net.d" --cni-bin-dir "$CNI_BIN_DIR" \
        --run-dir /run/rk-kubelet-advanced --work-dir "$WORK" --report-out "$REPORT" || rc=$?
    exit "$rc"
fi

# ---------------------------------------------------------------------------
# Outer phase.
# ---------------------------------------------------------------------------
mode="${RK_KUBELET_ADVANCED_MODE:-auto}"
skip_reason=""
if [[ "$mode" == auto || "$mode" == real ]]; then
    BUSYBOX="${BUSYBOX:-$(command -v busybox || true)}"
    if [[ "$(id -u)" != 0 ]]; then
        skip_reason="not root (real containers need root for namespaces, cgroups and CNI)"
    elif [[ ! -f /sys/fs/cgroup/cgroup.controllers ]]; then
        skip_reason="cgroup v2 is not mounted at /sys/fs/cgroup"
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

cache="${RK_KUBELET_ADVANCED_CACHE:-$HOME/.cache/rustkube/kubelet-advanced}"
mkdir -p "$cache"

# ---- binaries (release) ----
if [[ -n "${RK_KUBELET_ADVANCED_BIN_DIR:-}" ]]; then
    BIN=$(cd "$RK_KUBELET_ADVANCED_BIN_DIR" && pwd)
else
    pkgs=(-p rustkube-server-single)
    [[ "$mode" == real ]] && pkgs+=(-p rustkube-anchor -p rustkube-rt)
    log "building ${pkgs[*]} (release)"
    (cd "$repo_root" && cargo build --locked --release "${pkgs[@]}") >&2
    BIN="${CARGO_TARGET_DIR:-$repo_root/target}/release"
fi
need=(rustkube-server-single)
[[ "$mode" == real ]] && need+=(rustkube-anchor rustkube-rt rustkube-launch)
for b in "${need[@]}"; do
    [[ -x "$BIN/$b" ]] || die "missing binary $BIN/$b"
done

# ---- kubectl (pinned upstream dl.k8s.io build) ----
if [[ -z "${KUBECTL:-}" ]]; then
    arch=$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')
    read -r kurl ksum < <(python3 - "$repo_root/tools/kubectl-skew-harness/versions.json" "linux/$arch" <<'PY'
import json, sys
a = json.load(open(sys.argv[1]))["kubectl"]["1.37"]["artifacts"][sys.argv[2]]
print(a["url"], a["sha256"])
PY
    )
    fetch_pinned "$kurl" "$ksum" "$cache/kubectl-1.37"
    chmod +x "$cache/kubectl-1.37"
    KUBECTL="$cache/kubectl-1.37"
fi
if "$KUBECTL" version --client 2>/dev/null | grep -q '+k3s'; then
    die "KUBECTL=$KUBECTL is a k3s build; use an upstream kubectl"
fi

work_root="${RK_KUBELET_ADVANCED_WORK:-$repo_root/target/kubelet-advanced}"
mkdir -p "$work_root"
WORK=$(mktemp -d "$work_root/run-XXXXXX")
REPORT="${RK_KUBELET_ADVANCED_REPORT:-$WORK/report.json}"
log "mode=$mode bin=$BIN kubectl=$("$KUBECTL" version --client 2>/dev/null | head -n1) work=$WORK"

if [[ "$mode" == fake ]]; then
    rc=0
    python3 "$script_dir/test_kubelet_advanced.py" --mode fake --real-skip-reason "$skip_reason" \
        --bin-dir "$BIN" --kubectl "$KUBECTL" --work-dir "$WORK" --report-out "$REPORT" || rc=$?
    log "report: $REPORT"
    exit "$rc"
fi

# ---- real mode: CNI plugins, image, cgroup base, namespaces ----
if [[ -z "${CNI_BIN_DIR:-}" ]]; then
    [[ "$(uname -m)" == x86_64 ]] || die "set CNI_BIN_DIR= (pinned CNI plugins are amd64 only)"
    cni_tgz="$cache/cni-plugins-linux-amd64-$CNI_PLUGINS_VERSION.tgz"
    fetch_pinned "https://github.com/containernetworking/plugins/releases/download/$CNI_PLUGINS_VERSION/cni-plugins-linux-amd64-$CNI_PLUGINS_VERSION.tgz" \
        "$CNI_PLUGINS_SHA256_AMD64" "$cni_tgz"
    CNI_BIN_DIR="$WORK/cni-bin"
    mkdir -p "$CNI_BIN_DIR"
    tar -xzf "$cni_tgz" -C "$CNI_BIN_DIR" ./bridge ./host-local ./loopback
fi
IMAGE_DIR="$WORK/image"
python3 "$first_pod/oci_registry.py" build --busybox "$BUSYBOX" --out "$IMAGE_DIR" --marker rk-kubelet-advanced >/dev/null

orig_cg="/sys/fs/cgroup$(cut -d: -f3 /proc/self/cgroup)"
CG_BASE="/sys/fs/cgroup/rk-kubelet-advanced-$$"
cg_created=""
outer_cleanup() {
    local rc=$?
    set +e
    # Only the cgroup base THIS run created is ever traversed or removed.
    if [[ "$cg_created" == 1 && -d "$CG_BASE" ]]; then
        echo $$ > "$orig_cg/cgroup.procs"
        find "$CG_BASE" -depth -mindepth 1 -type d -exec rmdir {} \; 2>/dev/null
        rmdir "$CG_BASE" 2>/dev/null
    fi
    return "$rc"
}
trap outer_cleanup EXIT
mkdir "$CG_BASE"
cg_created=1
mkdir -p "$CG_BASE/harness"
echo $$ > "$CG_BASE/harness/cgroup.procs"
for c in memory pids cpu; do echo "+$c" > "$CG_BASE/cgroup.subtree_control" 2>/dev/null || true; done
grep -qw memory "$CG_BASE/cgroup.subtree_control" && grep -qw pids "$CG_BASE/cgroup.subtree_control" \
    || die "cannot delegate memory+pids controllers under $CG_BASE"

links_before=$(ip -o link show | awk -F': ' '{print $2}' | sort)
export WORK BIN KUBECTL CNI_BIN_DIR CG_BASE IMAGE_DIR REPORT
rc=0
unshare --net --mount --pid --fork --mount-proc --propagation private bash "$self" __inner || rc=$?
links_after=$(ip -o link show | awk -F': ' '{print $2}' | sort)
[[ "$links_before" == "$links_after" ]] || die "host network links changed"
if find "$CG_BASE" -mindepth 1 -type d ! -path "$CG_BASE/harness" ! -path "$CG_BASE/rustkube" | grep -q .; then
    die "leaked cgroups under $CG_BASE"
fi
log "report: $REPORT"
exit "$rc"
