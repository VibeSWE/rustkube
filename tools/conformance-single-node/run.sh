#!/usr/bin/env bash
# RustKube unmodified CNCF Kubernetes v1.37.3 Conformance runner against
# `rustkube server --single-node --spawn-runtime`.
#
# Runs unmodified upstream `ginkgo` + `e2e.test` (pinned Kubernetes v1.37.3
# tarball, SHA-256 verified) strictly over native Kubernetes Protobuf
# (`--kube-api-content-type=application/vnd.kubernetes.protobuf`) against a
# live single-node RustKube server inside isolated Linux namespaces with stock
# CNI plugins (bridge + host-local), then evaluates/promotes
# `conformance/ledger.toml` via `cargo xtask conformance-ratchet verify`.
#
# Usage:
#   tools/conformance-single-node/run.sh [options]
#
# Options:
#   --promote               Promote newly passing specs in conformance/ledger.toml
#   --since <stamp>         Optional `since` value for promoted entries (default: HEAD short SHA)
#   --procs <N>             Parallel Ginkgo procs for non-[Serial] specs (default: 4)
#   --timeout <dur>         Ginkgo suite timeout per phase (default: 25m)
#   --focus <regex>         Ginkgo focus regex (default: \[Conformance\])
#   --skip-serial           Skip the [Serial] phase (implies --scoped on ratchet)
#   --scoped                Pass --scoped to conformance-ratchet verify
#   -h, --help              Show this help
#
# Environment knobs:
#   RK_PROFILE=release|debug        Cargo profile (default: release)
#   RK_CONFORMANCE_BIN_DIR=<dir>    Prebuilt rustkube{,-server-single,-anchor,-rt,-launch}
#   RK_CONFORMANCE_CACHE=<dir>      Download cache (default: ~/.cache/rustkube/conformance)
#   RK_CONFORMANCE_WORK=<dir>       Work root (default: <repo>/target/conformance-single-node)
#   RK_CONFORMANCE_KEEP=1           Keep work directory on exit
#   RK_ARCHIVE_DIR=<dir>            Ratchet archive root (default: target/conformance-runs)
set -euo pipefail

script_dir=$(cd "$(dirname "$0")" && pwd)
self="$script_dir/$(basename "$0")"
repo_root=$(git -C "$script_dir/../.." rev-parse --show-toplevel 2>/dev/null || (cd "$script_dir/../.." && pwd))

K8S_VERSION="v1.37.3"
K8S_TEST_URL="https://dl.k8s.io/${K8S_VERSION}/kubernetes-test-linux-amd64.tar.gz"
K8S_TEST_SHA256="57a065c5e43fb40a7cc8976290dee761b5563921f5b6641fe774814d28ba9b33"
REQUIRED_WIRE_CT="application/vnd.kubernetes.protobuf"

CNI_PLUGINS_VERSION="v1.9.0"
CNI_PLUGINS_SHA256_AMD64="58c03705426e929658f45a851df15a86d06ef680cacbf3f2dc127731ca265c28"

POD_CIDR="10.244.0.0/16"
CNI_SUBNET="10.244.0.0/24"
CNI_GATEWAY="10.244.0.1"
CNI_BRIDGE="rkconf0"
CNI_NET="rk-conformance"
NODE_NAME="rk-conformance-node"
API_PORT=6443

log() { printf '==> [conformance] %s\n' "$*" >&2; }
die() { printf 'FAIL [conformance] %s\n' "$*" >&2; exit 1; }

usage() {
    sed -n '2,29p' "$self" | sed 's/^# \{0,1\}//'
}

# --------------------------------------------------------------------------
# Inner phase: runs as (namespaced) root inside fresh net+mount+pid namespaces.
# --------------------------------------------------------------------------
inner() {
    : "${WORK:?}" "${BIN:?}" "${KUBECTL:?}" "${E2E_BIN:?}" "${GINKGO_BIN:?}" \
      "${CNI_BIN_DIR:?}" "${CG_BASE:?}" "${PROCS:?}" "${TIMEOUT:?}" "${FOCUS:?}" \
      "${SKIP_SERIAL:?}"

    data="$WORK/data"
    run="/run/rustkube"
    kc="$WORK/data/admin.kubeconfig"
    server_log="$WORK/server.log"
    server_pid=""

    stop_server() {
        [[ -n "$server_pid" ]] || return 0
        kill -TERM "$server_pid" 2>/dev/null || true
        ( sleep 30; kill -KILL "$server_pid" 2>/dev/null \
            && pkill -KILL -x 'rustkube-anchor|rustkube-rt|rustkube-launch' 2>/dev/null ) &
        local wd=$!
        wait "$server_pid" 2>/dev/null || true
        kill "$wd" 2>/dev/null || true
        wait "$wd" 2>/dev/null || true
        server_pid=""
    }

    inner_cleanup() {
        local rc=$?
        set +e
        stop_server
        pkill -KILL -x 'rustkube-anchor|rustkube-rt|rustkube-launch' 2>/dev/null
        return "$rc"
    }
    trap inner_cleanup EXIT

    mkdir -p "$WORK/.cgroupfs"
    if mount --rbind /sys/fs/cgroup "$WORK/.cgroupfs" 2>/dev/null \
        && mount -t sysfs sysfs /sys 2>/dev/null \
        && mount --move "$WORK/.cgroupfs" /sys/fs/cgroup 2>/dev/null; then
        :
    else
        log "note: could not remount /sys for private netns (continuing with host sysfs)"
    fi
    mount -t tmpfs -o mode=0755,nosuid,nodev tmpfs /run
    ip link set lo up

    cg_rt="$CG_BASE/rustkube"
    mkdir -p "$WORK/cni/net.d" "$WORK/cni/ipam"
    cat > "$WORK/cni/net.d/10-rk-conformance.conflist" <<CONF
{
  "cniVersion": "1.0.0",
  "name": "$CNI_NET",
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
        "ranges": [[{"subnet": "$CNI_SUBNET", "gateway": "$CNI_GATEWAY"}]],
        "routes": [{"dst": "0.0.0.0/0"}]
      }
    }
  ]
}
CONF

    # Put upstream kubectl on PATH for sig-cli / ServiceAccount tests.
    mkdir -p "$WORK/bin"
    ln -sf "$KUBECTL" "$WORK/bin/kubectl"
    export PATH="$WORK/bin:$PATH"

    log "starting rustkube server --single-node --spawn-runtime"
    "$BIN/rustkube" server --single-node --spawn-runtime \
        --data-dir "$data" \
        --bind-addr "127.0.0.1:$API_PORT" \
        --metrics-bind-addr "127.0.0.1:10260" \
        --node-name "$NODE_NAME" \
        --pod-cidr "$POD_CIDR" \
        --runtime-socket "$run/rt.sock" \
        --runtime-bin-dir "$BIN" \
        --rt-cgroup-parent "$cg_rt" \
        --cni-conf-dir "$WORK/cni/net.d" \
        --cni-bin-dir "$CNI_BIN_DIR" \
        --wal-fdatasync ${ALLOW_VOLATILE_WAL:+--allow-volatile-wal} \
        > "$server_log" 2>&1 &
    server_pid=$!

    local t0=$SECONDS
    until [[ -s "$kc" ]] && "$KUBECTL" --kubeconfig="$kc" --request-timeout=5s get --raw /readyz >/dev/null 2>&1; do
        kill -0 "$server_pid" 2>/dev/null || { tail -n 50 "$server_log" >&2; die "server exited during startup"; }
        (( SECONDS - t0 < 90 )) || { tail -n 50 "$server_log" >&2; die "timed out waiting for /readyz"; }
        sleep 0.2
    done
    until [[ "$("$KUBECTL" --kubeconfig="$kc" --request-timeout=5s get node "$NODE_NAME" \
            -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null)" == "True" ]]; do
        (( SECONDS - t0 < 90 )) || die "timed out waiting for Node Ready"
        sleep 0.2
    done
    log "Node $NODE_NAME Ready after $((SECONDS - t0))s"

    local t_start=$SECONDS
    log "Phase 1: non-[Serial] specs (focus=$FOCUS, procs=$PROCS, timeout=$TIMEOUT, wire=$REQUIRED_WIRE_CT)"
    "$GINKGO_BIN" \
        --procs="$PROCS" \
        --no-color \
        --timeout="$TIMEOUT" \
        --focus="$FOCUS" \
        --skip='\[Serial\]' \
        --json-report="$WORK/report-parallel.json" \
        --junit-report="$WORK/junit-parallel.xml" \
        "$E2E_BIN" -- \
        --kubeconfig="$kc" \
        --kube-api-content-type="$REQUIRED_WIRE_CT" \
        --kubectl-path="$KUBECTL" \
        --provider=local \
        --allowed-not-ready-nodes=0 \
        > "$WORK/ginkgo-parallel.log" 2>&1 || true

    if [[ "$SKIP_SERIAL" != "1" ]]; then
        log "Phase 2: [Serial] specs (focus=$FOCUS + [Serial], procs=1, timeout=$TIMEOUT, wire=$REQUIRED_WIRE_CT)"
        "$GINKGO_BIN" \
            --procs=1 \
            --no-color \
            --timeout="$TIMEOUT" \
            --focus="(${FOCUS}).*\[Serial\]|\[Serial\].*(${FOCUS})" \
            --json-report="$WORK/report-serial.json" \
            --junit-report="$WORK/junit-serial.xml" \
            "$E2E_BIN" -- \
            --kubeconfig="$kc" \
            --kube-api-content-type="$REQUIRED_WIRE_CT" \
            --kubectl-path="$KUBECTL" \
            --provider=local \
            --allowed-not-ready-nodes=0 \
            > "$WORK/ginkgo-serial.log" 2>&1 || true
    fi

    log "e2e phases finished in $((SECONDS - t_start))s"
    stop_server
    trap - EXIT
}

if [[ "${1:-}" == "__inner" ]]; then
    inner
    exit 0
fi

# --------------------------------------------------------------------------
# Outer phase: parse args, check privileges, build, fetch pinned tools, run.
# --------------------------------------------------------------------------
PROMOTE=0
SINCE=""
PROCS=4
TIMEOUT="25m"
FOCUS='\[Conformance\]'
SKIP_SERIAL=0
SCOPED=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --promote) PROMOTE=1; shift ;;
        --since) SINCE="${2:?--since requires a value}"; shift 2 ;;
        --procs) PROCS="${2:?--procs requires a value}"; shift 2 ;;
        --timeout) TIMEOUT="${2:?--timeout requires a value}"; shift 2 ;;
        --focus) FOCUS="${2:?--focus requires a value}"; shift 2 ;;
        --skip-serial) SKIP_SERIAL=1; SCOPED=1; shift ;;
        --scoped) SCOPED=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) die "unknown option '$1' (see --help)" ;;
    esac
done

cache="${RK_CONFORMANCE_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/rustkube/conformance}"
mkdir -p "$cache"

fetch_pinned() { # url sha256 dest
    local url=$1 sum=$2 dest=$3
    if [[ -f "$dest" ]] && echo "$sum  $dest" | sha256sum -c --status; then return 0; fi
    log "downloading $url"
    curl -fsSL --retry 3 -o "$dest.tmp" "$url"
    echo "$sum  $dest.tmp" | sha256sum -c --status || { rm -f "$dest.tmp"; die "sha256 mismatch for $url"; }
    mv "$dest.tmp" "$dest"
}

# ---- isolation mode (real runtime required; never --fake-runtime) ----
mode="" userns_map=()
if [[ "$(id -u)" == 0 ]]; then
    mode=root
elif unshare --user --map-auto --map-root-user --net --mount \
        sh -c '[ "$(cat /proc/self/setgroups)" = allow ]' 2>/dev/null; then
    mode=rootless userns_map=(--map-auto --map-root-user)
elif [[ -z "$(awk '/^Groups:/{ $1=""; print }' /proc/self/status | xargs)" ]] \
        && unshare --user --map-root-user --net --mount true 2>/dev/null; then
    mode=rootless userns_map=(--map-root-user)
else
    die "needs root or unprivileged user namespaces + delegated cgroup v2 for --spawn-runtime (refusing --fake-runtime for conformance)"
fi
[[ "$(stat -fc %T /sys/fs/cgroup)" == cgroup2fs ]] || die "cgroup v2 required"

if [[ "$mode" == rootless && -z "${RK_CONF_IN_SCOPE:-}" ]]; then
    command -v systemd-run >/dev/null || die "rootless mode needs systemd-run --user (cgroup delegation)"
    exec systemd-run --user --scope --quiet --collect -p Delegate=yes \
        env RK_CONF_IN_SCOPE=1 "$self" "$@"
fi

# ---- binaries ----
profile="${RK_PROFILE:-release}"
if [[ -n "${RK_CONFORMANCE_BIN_DIR:-}" ]]; then
    BIN=$(cd "$RK_CONFORMANCE_BIN_DIR" && pwd)
else
    log "building rustkube, rustkube-server-single, rustkube-anchor, rustkube-rt (profile=$profile) and xtask"
    cargo_args=(build --locked -p rustkube -p rustkube-server-single -p rustkube-anchor -p rustkube-rt)
    [[ "$profile" == release ]] && cargo_args+=(--release)
    (cd "$repo_root" && cargo "${cargo_args[@]}" && cargo build --locked -p xtask)
    target_dir=$(cd "$repo_root" && cargo metadata --format-version 1 --no-deps \
        | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')
    BIN="$target_dir/$([[ "$profile" == release ]] && echo release || echo debug)"
fi
for b in rustkube rustkube-server-single rustkube-anchor rustkube-rt rustkube-launch; do
    [[ -x "$BIN/$b" ]] || die "missing binary $BIN/$b"
done

# ---- pinned upstream v1.37.3 kubernetes-test tarball (e2e.test + ginkgo) ----
[[ "$(uname -m)" == x86_64 ]] || die "pinned conformance tarball is amd64-only"
k8s_tgz="$cache/kubernetes-test-linux-amd64-${K8S_VERSION}.tar.gz"
fetch_pinned "$K8S_TEST_URL" "$K8S_TEST_SHA256" "$k8s_tgz"
k8s_bin_dir="$cache/bin-${K8S_VERSION}"
if [[ ! -x "$k8s_bin_dir/e2e.test" || ! -x "$k8s_bin_dir/ginkgo" ]]; then
    mkdir -p "$k8s_bin_dir"
    tar -xzf "$k8s_tgz" -C "$k8s_bin_dir" --strip-components=3 \
        kubernetes/test/bin/e2e.test kubernetes/test/bin/ginkgo
fi
E2E_BIN="$k8s_bin_dir/e2e.test"
GINKGO_BIN="$k8s_bin_dir/ginkgo"

# ---- pinned upstream kubectl 1.37 ----
read -r kurl ksum < <(python3 - "$repo_root/tools/kubectl-skew-harness/versions.json" "linux/amd64" <<'PY'
import json, sys
a = json.load(open(sys.argv[1]))["kubectl"]["1.37"]["artifacts"][sys.argv[2]]
print(a["url"], a["sha256"])
PY
)
KUBECTL="$cache/kubectl-1.37"
fetch_pinned "$kurl" "$ksum" "$KUBECTL"
chmod +x "$KUBECTL"

# ---- pinned stock CNI plugins ----
cni_tgz="$cache/cni-plugins-linux-amd64-${CNI_PLUGINS_VERSION}.tgz"
fetch_pinned "https://github.com/containernetworking/plugins/releases/download/${CNI_PLUGINS_VERSION}/cni-plugins-linux-amd64-${CNI_PLUGINS_VERSION}.tgz" \
    "$CNI_PLUGINS_SHA256_AMD64" "$cni_tgz"

for t in python3 curl ip pgrep unshare; do command -v "$t" >/dev/null || die "missing tool: $t"; done

WORK=""
orig_cg="/sys/fs/cgroup$(cut -d: -f3 /proc/self/cgroup)"
CG_BASE="" cg_created=""
outer_cleanup() {
    local rc=$?
    set +e
    if [[ "$cg_created" == 1 && -n "$CG_BASE" && -d "$CG_BASE" ]]; then
        [[ "$mode" == root ]] && echo $$ > "$orig_cg/cgroup.procs"
        find "$CG_BASE" -depth -mindepth 1 -type d ! -path "$CG_BASE/harness" -exec rmdir {} \; 2>/dev/null
        [[ "$mode" == root ]] && rmdir "$CG_BASE/harness" 2>/dev/null
        [[ "$mode" == root ]] && rmdir "$CG_BASE" 2>/dev/null
    fi
    if [[ -n "$WORK" && "${RK_CONFORMANCE_KEEP:-0}" != 1 && "$rc" == 0 ]]; then
        rm -rf "$WORK" 2>/dev/null || unshare --user "${userns_map[@]}" rm -rf "$WORK" 2>/dev/null || true
    elif [[ -n "$WORK" ]]; then
        log "work dir kept: $WORK"
    fi
    return "$rc"
}
trap outer_cleanup EXIT

work_root="${RK_CONFORMANCE_WORK:-$repo_root/target/conformance-single-node}"
mkdir -p "$work_root"
WORK=$(mktemp -d "$work_root/run-XXXXXX")
CNI_BIN_DIR="$WORK/cni-bin"
mkdir "$CNI_BIN_DIR"
tar -xzf "$cni_tgz" -C "$CNI_BIN_DIR" ./bridge ./host-local ./loopback

ALLOW_VOLATILE_WAL=""
case "$(stat -fc %T "$WORK")" in tmpfs|ramfs) ALLOW_VOLATILE_WAL=1 ;; esac

if [[ "$mode" == root ]]; then
    CG_BASE="/sys/fs/cgroup/rk-conformance-$$"
    mkdir "$CG_BASE"
    cg_created=1
else
    CG_BASE="$orig_cg"
    [[ "${RK_CONF_IN_SCOPE:-}" == 1 ]] && cg_created=1
fi
mkdir -p "$CG_BASE/harness"
echo $$ > "$CG_BASE/harness/cgroup.procs"
for c in memory pids cpu; do echo "+$c" > "$CG_BASE/cgroup.subtree_control" 2>/dev/null || true; done
grep -qw memory "$CG_BASE/cgroup.subtree_control" && grep -qw pids "$CG_BASE/cgroup.subtree_control" \
    || die "cannot delegate memory+pids controllers under $CG_BASE"

ns_args=(--net --mount --pid --fork --mount-proc --propagation private)
[[ "$mode" == rootless ]] && ns_args=(--user "${userns_map[@]}" "${ns_args[@]}")
export WORK BIN KUBECTL E2E_BIN GINKGO_BIN CNI_BIN_DIR CG_BASE ALLOW_VOLATILE_WAL \
    PROCS TIMEOUT FOCUS SKIP_SERIAL

unshare "${ns_args[@]}" bash "$self" __inner

# Merge executed specs from parallel + serial Ginkgo JSON reports (filtering out
# unfocused `skipped`/`pending` entries from split phases so worst-severity
# aggregation in conformance-ratchet never shadows a real `passed` outcome).
MERGED_JSON="$WORK/merged-report.json"
python3 - "$WORK" "$MERGED_JSON" <<'PY'
import json, os, sys
work, out = sys.argv[1], sys.argv[2]
specs = []
suite_desc = "Kubernetes e2e suite"
for name in ("report-parallel.json", "report-serial.json"):
    p = os.path.join(work, name)
    if not os.path.isfile(p):
        continue
    for suite in json.load(open(p)):
        if suite.get("SuiteDescription"):
            suite_desc = suite["SuiteDescription"]
        for sp in suite.get("SpecReports") or []:
            if sp.get("LeafNodeType") != "It":
                continue
            if (sp.get("State") or "").lower() in ("skipped", "pending"):
                continue
            specs.append(sp)
if not specs:
    raise SystemExit("FAIL [conformance] zero executed specs found in Ginkgo JSON reports")
merged = [{
    "SuiteDescription": suite_desc,
    "SuiteSucceeded": all((s.get("State") or "").lower() == "passed" for s in specs),
    "SuiteConfig": {"DryRun": False},
    "SpecReports": specs,
}]
with open(out, "w") as f:
    json.dump(merged, f)
print(f"Merged {len(specs)} executed specs -> {out}", file=sys.stderr)
PY

# Apply report via `cargo xtask conformance-ratchet verify`
ratchet_args=(
    xtask conformance-ratchet verify
    --ledger "$repo_root/conformance/ledger.toml"
    --ginkgo-json "$MERGED_JSON"
    --archive-dir "${RK_ARCHIVE_DIR:-$repo_root/target/conformance-runs}"
)
[[ "$SCOPED" == 1 ]] && ratchet_args+=(--scoped)
[[ "$PROMOTE" == 1 ]] && ratchet_args+=(--promote)
[[ -n "$SINCE" ]] && ratchet_args+=(--since "$SINCE")

log "evaluating report via cargo ${ratchet_args[*]}"
(cd "$repo_root" && cargo "${ratchet_args[@]}")
