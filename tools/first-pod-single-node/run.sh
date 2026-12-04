#!/usr/bin/env bash
# RustKube Phase-1 critical-path milestone `first-pod-single-node`:
# "First pod running on RustKube alone" (docs/build-graph/graph.yaml).
#
# One `rustkube server --single-node --spawn-runtime` process (Raft store, HTTPS
# apiserver, rk-scheduler, rk-kubelet + rustkube-kubelet-rt + rk-cni) and the
# rustkube-anchor -> rustkube-rt -> rustkube-launch runtime it supervises run a
# real busybox `httpd` container in real Linux namespaces on a stock CNI
# bridge/host-local pod network. Zero k3s / containerd / runc / etcd.
#
# Everything runs inside fresh net+mount+pid namespaces (`unshare`), so the pod
# bridge, veths, mounts and processes can never leak onto the host:
#   * root:      unshare --net --mount --pid (cgroups under /sys/fs/cgroup)
#   * rootless:  unshare --user --map-root-user --net --mount --pid inside a
#                delegated `systemd-run --user --scope -p Delegate=yes` cgroup
#                (needs unprivileged user namespaces).
#
# Checks (each one fails the run):
#   EC1 pod Running with a CNI IP: phase Running, podIP inside the pod CIDR,
#       container pid alive in its own net/pid/mnt namespaces + pod cgroup,
#       veth on the bridge, host-local lease on disk, HTTP GET podIP:8080 OK.
#   EC2 status via GET: HTTPS GET with the generated admin client cert and
#       real `kubectl get nodes|pods -o wide`: nodeName set by rk-scheduler,
#       containerStatuses[0].ready, state.running.startedAt.
#   EC3 no K3s component: no k3s/containerd/runc/crun/etcd/dockerd/kubelet/
#       kube-apiserver process in the namespace; runtime = rustkube-* only.
#   EC4 clean teardown: `kubectl delete pod` -> 404, container exited, veth +
#       IP lease + sandbox netns pin + rootfs overlay + pod cgroup gone; SIGTERM
#       -> server exit 0, no rustkube-anchor/-rt/-launch left, no leaked links.
#
# Environment knobs:
#   RK_PROFILE=release|debug        cargo profile (default: release)
#   RK_FIRST_POD_BIN_DIR=<dir>      prebuilt rustkube{,-server-single,-anchor,-rt,-launch}
#                                   (skips cargo)
#   BUSYBOX=<path>                  static busybox for the image (default: `command -v busybox`)
#   KUBECTL=<path>                  upstream kubectl (default: pinned v1.37 from
#                                   tools/kubectl-skew-harness/versions.json, sha256-verified)
#   CNI_BIN_DIR=<dir>               stock CNI plugins (default: /opt/cni/bin, else pinned
#                                   containernetworking/plugins download)
#   RK_FIRST_POD_CACHE=<dir>        download cache (default: ~/.cache/rustkube/first-pod)
#   RK_FIRST_POD_WORK=<dir>         work root (default: <repo>/target/first-pod-single-node)
#   RK_FIRST_POD_KEEP=1             keep the run's work dir
#   RK_REQUIRE_PRIVILEGED=1         fail (exit 1) instead of skipping (exit 77) when neither
#                                   root nor unprivileged user namespaces are available
#
# Usage: tools/first-pod-single-node/run.sh
set -euo pipefail

script_dir=$(cd "$(dirname "$0")" && pwd)
self="$script_dir/$(basename "$0")"
repo_root=$(git -C "$script_dir/../.." rev-parse --show-toplevel 2>/dev/null || (cd "$script_dir/../.." && pwd))

POD_CIDR="10.244.0.0/16"
CNI_SUBNET="10.244.0.0/24"
CNI_GATEWAY="10.244.0.1"
CNI_BRIDGE="rkfp0"
CNI_NET="rk-first-pod"
NODE_NAME="rk-first-pod-node"
POD_NAME="first-pod"
API_PORT=6443
REG_PORT=5000
MARKER="rustkube-first-pod-ok"
CNI_PLUGINS_VERSION="v1.9.0"
CNI_PLUGINS_SHA256_AMD64="58c03705426e929658f45a851df15a86d06ef680cacbf3f2dc127731ca265c28"
FORBIDDEN_PROCS='^(k3s|k3s-server|k3s-agent|containerd|containerd-shim.*|runc|crun|etcd|dockerd|kubelet|kube-apiserver|kube-scheduler|conmon)$'

log() { printf '==> [first-pod] %s\n' "$*" >&2; }
die() { printf 'FAIL [first-pod] %s\n' "$*" >&2; exit 1; }
pass() { printf 'PASS [first-pod] %s\n' "$*" >&2; }

# --------------------------------------------------------------------------
# Inner phase: runs as (namespaced) root inside fresh net+mount+pid namespaces.
# --------------------------------------------------------------------------
inner() {
    : "${WORK:?}" "${BIN:?}" "${KUBECTL:?}" "${CNI_BIN_DIR:?}" "${CG_BASE:?}" "${IMAGE_DIR:?}"
    # rt.sock must fit sun_path (108 B): the runtime gets a private tmpfs /run.
    # Globals (not `local`): the EXIT trap runs after this function's scope is gone.
    data="$WORK/data" run="/run/rustkube" kc="$WORK/data/admin.kubeconfig"
    server_pid="" reg_pid="" ev="$WORK/evidence"
    mkdir -p "$ev"

    inner_cleanup() {
        local rc=$?
        set +e
        if [[ -n "$server_pid" ]] && kill -0 "$server_pid" 2>/dev/null; then
            kill -TERM "$server_pid"; wait "$server_pid"
        fi
        [[ -n "$reg_pid" ]] && kill "$reg_pid" 2>/dev/null
        if (( rc != 0 )); then
            echo "---- server log (tail) ----" >&2; tail -n 60 "$WORK/server.log" >&2
            echo "---- rustkube-rt log (tail) ----" >&2; tail -n 60 "$data/rustkube-rt.log" >&2
        fi
        return "$rc"
    }
    trap inner_cleanup EXIT

    # Private /sys for this netns (so sysfs shows only our links), keeping cgroupfs.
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

    # The harness lives in $CG_BASE/harness (set by the outer phase); rt owns $CG_BASE/rustkube.
    local cg_rt="$CG_BASE/rustkube"

    # CNI: stock bridge + host-local in a private conf/IPAM dir.
    mkdir -p "$WORK/cni/net.d" "$WORK/cni/ipam"
    cat > "$WORK/cni/net.d/10-rk-first-pod.conflist" <<EOF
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
EOF

    # Local OCI registry (plain HTTP, loopback of this netns only).
    python3 "$script_dir/oci_registry.py" serve --dir "$IMAGE_DIR" --port "$REG_PORT" \
        --ready-file "$WORK/registry.ready" 2>"$WORK/registry.log" &
    reg_pid=$!
    for _ in $(seq 1 100); do [[ -s "$WORK/registry.ready" ]] && break; sleep 0.05; done
    [[ -s "$WORK/registry.ready" ]] || die "local OCI registry did not start"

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
        --insecure-registry "127.0.0.1:$REG_PORT" \
        --wal-fdatasync ${ALLOW_VOLATILE_WAL:+--allow-volatile-wal} \
        > "$WORK/server.log" 2>&1 &
    server_pid=$!

    local t0=$SECONDS
    until [[ -s "$kc" ]] && "$KUBECTL" --kubeconfig="$kc" get --raw /readyz >/dev/null 2>&1; do
        kill -0 "$server_pid" 2>/dev/null || die "server exited during startup"
        (( SECONDS - t0 < 90 )) || die "timed out waiting for /readyz"
        sleep 0.2
    done
    pass "/readyz = ok after $((SECONDS - t0))s ($(grep -m1 'ready in' "$WORK/server.log" || true))"

    until [[ "$("$KUBECTL" --kubeconfig="$kc" get node "$NODE_NAME" \
            -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null)" == "True" ]]; do
        (( SECONDS - t0 < 90 )) || die "timed out waiting for Node Ready"
        sleep 0.2
    done
    "$KUBECTL" --kubeconfig="$kc" get nodes -o wide | tee "$ev/kubectl-get-nodes.txt" >&2
    pass "Node $NODE_NAME Ready"

    # Client cert / CA from the generated admin kubeconfig for raw HTTPS GETs.
    python3 - "$kc" "$WORK/tls" <<'PY'
import base64, os, sys, re
kc, out = sys.argv[1], sys.argv[2]
os.makedirs(out, mode=0o700, exist_ok=True)
text = open(kc).read()
for key, name in (("certificate-authority-data", "ca.crt"),
                  ("client-certificate-data", "client.crt"),
                  ("client-key-data", "client.key")):
    m = re.search(r"^\s*" + key + r":\s*(\S+)\s*$", text, re.M)
    if not m:
        raise SystemExit(f"{key} missing from {kc}")
    p = os.path.join(out, name)
    with open(os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as f:
        f.write(base64.b64decode(m.group(1)))
PY
    api_get() {
        curl -sS --cacert "$WORK/tls/ca.crt" --cert "$WORK/tls/client.crt" --key "$WORK/tls/client.key" \
            -o "$2" -w '%{http_code}' "https://127.0.0.1:$API_PORT$1"
    }

    # ---- Create the pod with real kubectl ----
    cat > "$WORK/pod.yaml" <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: $POD_NAME
  namespace: default
  labels:
    app: first-pod
spec:
  automountServiceAccountToken: false
  terminationGracePeriodSeconds: 5
  containers:
  - name: web
    image: 127.0.0.1:$REG_PORT/rustkube/first-pod:v1
    imagePullPolicy: IfNotPresent
    command: ["/bin/busybox", "httpd", "-f", "-v", "-p", "8080", "-h", "/www"]
    ports:
    - containerPort: 8080
EOF
    "$KUBECTL" --kubeconfig="$kc" apply -f "$WORK/pod.yaml" >&2
    t0=$SECONDS
    local pod_json="$WORK/pod.json" code
    while :; do
        code=$(api_get "/api/v1/namespaces/default/pods/$POD_NAME" "$pod_json" || true)
        if [[ "$code" == 200 ]] && python3 - "$pod_json" <<'PY'
import json, sys
p = json.load(open(sys.argv[1]))
cs = (p.get("status", {}).get("containerStatuses") or [{}])[0]
sys.exit(0 if p.get("status", {}).get("phase") == "Running" and cs.get("ready") else 1)
PY
        then break; fi
        (( SECONDS - t0 < 120 )) || { cat "$pod_json" >&2; die "pod did not reach Running+ready in 120s"; }
        sleep 0.25
    done
    pass "pod Running+ready after $((SECONDS - t0))s"

    # ---- EC2: status via HTTPS GET (admin client cert) ----
    cp "$pod_json" "$ev/pod.json"
    local fields pod_ip pod_uid
    fields=$(python3 - "$pod_json" "$NODE_NAME" "$POD_CIDR" "$CNI_SUBNET" <<'PY'
import ipaddress, json, sys
p = json.load(open(sys.argv[1])); node, cidr, subnet = sys.argv[2:5]
spec, st = p["spec"], p["status"]
cs = st["containerStatuses"][0]
errs = []
if spec.get("nodeName") != node: errs.append(f"spec.nodeName={spec.get('nodeName')!r} != {node!r}")
if st.get("phase") != "Running": errs.append(f"phase={st.get('phase')!r}")
ip = st.get("podIP") or ""
try:
    a = ipaddress.ip_address(ip)
    if a not in ipaddress.ip_network(cidr) or a not in ipaddress.ip_network(subnet):
        errs.append(f"podIP {ip} outside {cidr} / CNI subnet {subnet}")
except ValueError:
    errs.append(f"podIP {ip!r} is not an IP")
if [x.get("ip") for x in st.get("podIPs", [])][:1] != [ip]: errs.append(f"podIPs={st.get('podIPs')!r}")
if cs.get("ready") is not True: errs.append(f"containerStatuses[0].ready={cs.get('ready')!r}")
if not (cs.get("state", {}).get("running", {}) or {}).get("startedAt"): errs.append(f"state={cs.get('state')!r}")
if not cs.get("containerID"): errs.append("containerID empty")
conds = {c["type"]: c["status"] for c in st.get("conditions", [])}
for t in ("PodScheduled", "Initialized", "ContainersReady", "Ready"):
    if conds.get(t) != "True": errs.append(f"condition {t}={conds.get(t)!r}")
if errs:
    print("\n".join(errs), file=sys.stderr); sys.exit(1)
print(ip, p["metadata"]["uid"], cs["containerID"], cs["state"]["running"]["startedAt"], st.get("hostIP"))
PY
    ) || die "pod status assertions failed (see $ev/pod.json)"
    read -r pod_ip pod_uid _cid _started _hostip <<< "$fields"
    pass "HTTPS GET /api/v1/namespaces/default/pods/$POD_NAME: nodeName=$NODE_NAME phase=Running podIP=$pod_ip ready=true startedAt=$_started containerID=$_cid"
    "$KUBECTL" --kubeconfig="$kc" get pods -o wide | tee "$ev/kubectl-get-pods-wide.txt" >&2
    grep -qE "^$POD_NAME +1/1 +Running .* $pod_ip +$NODE_NAME " "$ev/kubectl-get-pods-wide.txt" \
        || die "kubectl get pods -o wide does not show 1/1 Running $pod_ip on $NODE_NAME"
    "$KUBECTL" --kubeconfig="$kc" get pod "$POD_NAME" -o json > "$ev/kubectl-get-pod.json"
    pass "kubectl get pods -o wide: 1/1 Running $pod_ip $NODE_NAME"

    # ---- EC1: real process, namespaces, cgroup, CNI wiring, reachability ----
    local cpid
    cpid=$(pgrep -f '^/bin/busybox httpd -f -v -p 8080' | head -n1 || true)
    [[ -n "$cpid" ]] || die "container process (busybox httpd) not found"
    local ns
    for ns in net pid mnt uts ipc; do
        [[ "$(readlink "/proc/$cpid/ns/$ns")" != "$(readlink "/proc/self/ns/$ns")" ]] \
            || die "container pid $cpid shares the host $ns namespace"
    done
    local ccg
    ccg=$(cut -d: -f3 "/proc/$cpid/cgroup")
    [[ "/sys/fs/cgroup$ccg" == "$cg_rt"/* ]] || die "container cgroup $ccg not under $cg_rt"
    [[ "$(cat "/proc/$cpid/root/www/index.html" 2>/dev/null)" == "$MARKER" ]] \
        || die "container rootfs is not the pulled image"
    pass "container pid=$cpid in own net/pid/mnt/uts/ipc namespaces, cgroup=$ccg, rootfs=OCI image"
    local veths
    veths=$(ip -o link show master "$CNI_BRIDGE" | awk -F': ' '{print $2}' | cut -d@ -f1)
    [[ -n "$veths" ]] || die "no veth attached to $CNI_BRIDGE"
    [[ -f "$WORK/cni/ipam/$CNI_NET/$pod_ip" ]] || die "no host-local lease for $pod_ip"
    ip -4 -o addr show dev "$CNI_BRIDGE" | grep -q "$CNI_GATEWAY/" || die "bridge has no gateway IP"
    local body
    body=$(curl -fsS --max-time 5 "http://$pod_ip:8080/") || die "HTTP GET http://$pod_ip:8080/ failed"
    [[ "$body" == "$MARKER" ]] || die "unexpected body from pod: $body"
    {
        echo "# ip -d link show $CNI_BRIDGE / master $CNI_BRIDGE"; ip -br link show "$CNI_BRIDGE"; ip -br link show master "$CNI_BRIDGE"
        echo "# ip -4 route"; ip -4 route
        echo "# pod netns (via /proc/$cpid/ns/net)"; nsenter --net="/proc/$cpid/ns/net" ip -4 -br addr
        echo "# curl http://$pod_ip:8080/"; echo "$body"
    } > "$ev/network.txt" 2>&1
    pass "CNI: veth $(echo "$veths" | tr '\n' ' ')on $CNI_BRIDGE, lease $pod_ip, HTTP GET http://$pod_ip:8080/ -> '$body'"

    # ---- EC3: zero K3s/containerd/runc/etcd ----
    ps -eo pid,ppid,comm,args > "$ev/ps.txt"
    if ps -eo comm= | grep -Eq "$FORBIDDEN_PROCS"; then
        cat "$ev/ps.txt" >&2; die "forbidden K3s/containerd/runc/etcd process present"
    fi
    for b in rustkube-anchor rustkube-rt; do
        pgrep -x "$b" >/dev/null || die "$b is not running"
    done
    pass "zero k3s/containerd/runc/crun/etcd/kubelet processes; runtime = rustkube-anchor + rustkube-rt"

    # ---- EC4a: kubectl delete pod -> clean pod teardown ----
    "$KUBECTL" --kubeconfig="$kc" delete pod "$POD_NAME" --wait=true --timeout=90s >&2
    t0=$SECONDS
    until [[ "$(api_get "/api/v1/namespaces/default/pods/$POD_NAME" /dev/null || true)" == 404 ]]; do
        (( SECONDS - t0 < 60 )) || die "pod still present after delete"
        sleep 0.2
    done
    ! kill -0 "$cpid" 2>/dev/null || die "container pid $cpid still alive after delete"
    t0=$SECONDS
    while ip -o link show master "$CNI_BRIDGE" | grep -q . \
        || [[ -e "$WORK/cni/ipam/$CNI_NET/$pod_ip" ]] \
        || [[ -e "$run/sandboxes/$pod_uid" ]] \
        || grep -q " $data/kubelet-rt/" /proc/self/mountinfo \
        || find "$cg_rt" -mindepth 1 -type d 2>/dev/null | grep -q .; do
        (( SECONDS - t0 < 30 )) || {
            ip -o link show master "$CNI_BRIDGE" >&2; ls -la "$WORK/cni/ipam/$CNI_NET" "$run/sandboxes" >&2 || true
            grep " $data/" /proc/self/mountinfo >&2 || true; find "$cg_rt" -mindepth 1 -type d >&2 || true
            die "pod resources not released after delete"
        }
        sleep 0.2
    done
    "$KUBECTL" --kubeconfig="$kc" get pods -o wide > "$ev/kubectl-get-pods-after-delete.txt" 2>&1 || true
    pass "kubectl delete pod: 404, container exited, veth + IP lease + netns pin + overlay + cgroup released"

    # ---- EC4b: SIGTERM -> exit 0, no leaked runtime processes ----
    kill -TERM "$server_pid"
    local src=0
    wait "$server_pid" || src=$?
    server_pid=""
    (( src == 0 )) || die "server exited with $src on SIGTERM"
    sleep 0.2
    if pgrep -x 'rustkube-anchor|rustkube-rt|rustkube-launch|busybox' >/dev/null; then
        ps -eo pid,ppid,comm,args >&2; die "leaked runtime/container processes after shutdown"
    fi
    if find "$cg_rt" -mindepth 1 -type d 2>/dev/null | grep -q .; then
        die "leaked cgroups under $cg_rt"
    fi
    if grep -q " $data/" /proc/self/mountinfo; then
        grep " $data/" /proc/self/mountinfo >&2; die "leaked mounts under $data"
    fi
    ip -o link show | grep -v -E ": (lo|$CNI_BRIDGE)[:@]" | grep -q . && { ip -o link show >&2; die "leaked links"; }
    grep -E 'runtime stopped|stopped$' "$WORK/server.log" >&2 || true
    pass "SIGTERM: rustkube-server-single exit 0, zero rustkube-anchor/-rt/-launch/container processes, zero leaked cgroups/mounts/veths"
    kill "$reg_pid" 2>/dev/null || true; wait "$reg_pid" 2>/dev/null || true; reg_pid=""
    trap - EXIT
}

if [[ "${1:-}" == "__inner" ]]; then
    inner
    exit 0
fi

# --------------------------------------------------------------------------
# Outer phase: build, fetch pinned tools, build image, pick isolation mode.
# --------------------------------------------------------------------------
cache="${RK_FIRST_POD_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/rustkube/first-pod}"
mkdir -p "$cache"

fetch_pinned() { # url sha256 dest
    local url=$1 sum=$2 dest=$3
    if [[ -f "$dest" ]] && echo "$sum  $dest" | sha256sum -c --status; then return 0; fi
    log "downloading $url"
    curl -fsSL --retry 3 -o "$dest.tmp" "$url"
    echo "$sum  $dest.tmp" | sha256sum -c --status || { rm -f "$dest.tmp"; die "sha256 mismatch for $url"; }
    mv "$dest.tmp" "$dest"
}

capability_report() {
    {
        echo "---- capability report ----"
        echo "id: $(id)"
        echo "kernel: $(uname -r)"
        echo "sudo -n: $(sudo -n true 2>&1 && echo ok || true)"
        echo "unprivileged_userns_clone: $(cat /proc/sys/kernel/unprivileged_userns_clone 2>/dev/null || echo n/a)"
        echo "apparmor_restrict_unprivileged_userns: $(cat /proc/sys/kernel/apparmor_restrict_unprivileged_userns 2>/dev/null || echo n/a)"
        echo "unshare -Ur: $(unshare --user --map-root-user true 2>&1 && echo ok || true)"
        echo "cgroup: $(stat -fc %T /sys/fs/cgroup) $(cat /proc/self/cgroup)"
        command -v capsh >/dev/null && capsh --print | head -n 2
    } >&2
}

# ---- isolation mode ----
mode=""
if [[ "$(id -u)" == 0 ]]; then
    mode=root
elif unshare --user --map-root-user --net --mount true 2>/dev/null; then
    mode=rootless
else
    capability_report
    msg="needs root or unprivileged user namespaces (real namespaces, veth/bridge and cgroups are required; no fake runtime)"
    if [[ "${RK_REQUIRE_PRIVILEGED:-0}" == 1 ]]; then die "$msg"; fi
    echo "SKIP [first-pod] $msg" >&2
    exit 77
fi
[[ "$(stat -fc %T /sys/fs/cgroup)" == cgroup2fs ]] || die "cgroup v2 required"

# Rootless: re-exec inside a delegated user scope so we may create cgroups.
if [[ "$mode" == rootless && -z "${RK_FP_IN_SCOPE:-}" ]]; then
    command -v systemd-run >/dev/null || die "rootless mode needs systemd-run --user (cgroup delegation)"
    log "rootless: re-executing inside a delegated systemd --user scope"
    exec systemd-run --user --scope --quiet --collect -p Delegate=yes \
        env RK_FP_IN_SCOPE=1 "$self" "$@"
fi

# ---- binaries ----
profile="${RK_PROFILE:-release}"
if [[ -n "${RK_FIRST_POD_BIN_DIR:-}" ]]; then
    BIN=$(cd "$RK_FIRST_POD_BIN_DIR" && pwd)
else
    log "building rustkube, rustkube-server-single, rustkube-anchor, rustkube-rt (profile=$profile)"
    cargo_args=(build --locked -p rustkube -p rustkube-server-single -p rustkube-anchor -p rustkube-rt)
    [[ "$profile" == release ]] && cargo_args+=(--release)
    (cd "$repo_root" && cargo "${cargo_args[@]}")
    target_dir=$(cd "$repo_root" && cargo metadata --format-version 1 --no-deps \
        | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')
    BIN="$target_dir/$([[ "$profile" == release ]] && echo release || echo debug)"
fi
for b in rustkube rustkube-server-single rustkube-anchor rustkube-rt rustkube-launch; do
    [[ -x "$BIN/$b" ]] || die "missing binary $BIN/$b"
done

# ---- kubectl (pinned upstream dl.k8s.io build; never a k3s-built kubectl) ----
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
    die "KUBECTL=$KUBECTL is a k3s build; use an upstream kubectl (unset KUBECTL for the pinned one)"
fi

# ---- stock CNI plugins (containernetworking/plugins; not part of K3s) ----
if [[ -z "${CNI_BIN_DIR:-}" ]]; then
    if [[ -x /opt/cni/bin/bridge && -x /opt/cni/bin/host-local ]]; then
        CNI_BIN_DIR=/opt/cni/bin
    else
        [[ "$(uname -m)" == x86_64 ]] || die "set CNI_BIN_DIR (pinned plugin download is amd64-only)"
        tgz="$cache/cni-plugins-linux-amd64-$CNI_PLUGINS_VERSION.tgz"
        fetch_pinned "https://github.com/containernetworking/plugins/releases/download/$CNI_PLUGINS_VERSION/cni-plugins-linux-amd64-$CNI_PLUGINS_VERSION.tgz" \
            "$CNI_PLUGINS_SHA256_AMD64" "$tgz"
        CNI_BIN_DIR="$cache/cni-plugins-$CNI_PLUGINS_VERSION"
        if [[ ! -x "$CNI_BIN_DIR/bridge" ]]; then
            mkdir -p "$CNI_BIN_DIR"; tar -xzf "$tgz" -C "$CNI_BIN_DIR" ./bridge ./host-local ./loopback
        fi
    fi
fi
for p in bridge host-local; do [[ -x "$CNI_BIN_DIR/$p" ]] || die "missing CNI plugin $CNI_BIN_DIR/$p"; done

# ---- tools used inside ----
for t in python3 curl ip nsenter pgrep unshare; do command -v "$t" >/dev/null || die "missing tool: $t"; done

# ---- work dir + image ----
work_root="${RK_FIRST_POD_WORK:-$repo_root/target/first-pod-single-node}"
mkdir -p "$work_root"
WORK=$(mktemp -d "$work_root/run-XXXXXX")
BUSYBOX="${BUSYBOX:-$(command -v busybox || true)}"
[[ -n "$BUSYBOX" ]] || die "static busybox required for the hermetic image (set BUSYBOX=)"
IMAGE_DIR="$WORK/image"
python3 "$script_dir/oci_registry.py" build --busybox "$BUSYBOX" --out "$IMAGE_DIR" --marker "$MARKER" >/dev/null
ALLOW_VOLATILE_WAL=""
case "$(stat -fc %T "$WORK")" in tmpfs|ramfs) ALLOW_VOLATILE_WAL=1 ;; esac

# ---- cgroup base ----
if [[ "$mode" == root ]]; then
    CG_BASE="/sys/fs/cgroup/rk-first-pod-$$"
    mkdir "$CG_BASE"
else
    CG_BASE="/sys/fs/cgroup$(cut -d: -f3 /proc/self/cgroup)"
fi
mkdir -p "$CG_BASE/harness"
echo $$ > "$CG_BASE/harness/cgroup.procs"
for c in memory pids cpu; do echo "+$c" > "$CG_BASE/cgroup.subtree_control" 2>/dev/null || true; done
grep -qw memory "$CG_BASE/cgroup.subtree_control" && grep -qw pids "$CG_BASE/cgroup.subtree_control" \
    || die "cannot delegate memory+pids controllers under $CG_BASE"

links_before=$(ip -o link show | awk -F': ' '{print $2}' | sort)

outer_cleanup() {
    local rc=$?
    set +e
    if [[ "$mode" == root ]]; then
        echo $$ > /sys/fs/cgroup/cgroup.procs
        find "$CG_BASE" -depth -mindepth 1 -type d -exec rmdir {} \; 2>/dev/null
        rmdir "$CG_BASE" 2>/dev/null
    fi
    if (( rc == 0 )) && [[ "${RK_FIRST_POD_KEEP:-0}" != 1 ]]; then
        # Overlay upper dirs written as namespaced root may need the namespace to delete.
        rm -rf "$WORK" 2>/dev/null \
            || unshare --user --map-root-user rm -rf "$WORK" 2>/dev/null \
            || log "note: could not fully remove $WORK"
    else
        log "work dir kept: $WORK"
    fi
    return "$rc"
}
trap outer_cleanup EXIT

log "mode=$mode bin=$BIN kubectl=$("$KUBECTL" version --client 2>/dev/null | head -n1) cni=$CNI_BIN_DIR work=$WORK"
ns_args=(--net --mount --pid --fork --mount-proc --propagation private)
[[ "$mode" == rootless ]] && ns_args=(--user --map-root-user "${ns_args[@]}")
export WORK BIN KUBECTL CNI_BIN_DIR CG_BASE IMAGE_DIR ALLOW_VOLATILE_WAL
unshare "${ns_args[@]}" bash "$self" __inner

links_after=$(ip -o link show | awk -F': ' '{print $2}' | sort)
[[ "$links_before" == "$links_after" ]] || die "host network links changed: $(diff <(echo "$links_before") <(echo "$links_after") || true)"
# rt's cgroup parent must be empty (no leaves, no processes): rmdir proves it.
if [[ -d "$CG_BASE/rustkube" ]]; then
    rmdir "$CG_BASE/rustkube" || die "rt cgroup parent $CG_BASE/rustkube is not empty"
fi
if find "$CG_BASE" -mindepth 1 -type d ! -path "$CG_BASE/harness" | grep -q .; then
    die "leaked cgroups under $CG_BASE"
fi
if [[ "${RK_FIRST_POD_KEEP:-0}" == 1 || -n "${RK_FIRST_POD_EVIDENCE:-}" ]]; then
    dest="${RK_FIRST_POD_EVIDENCE:-$WORK/evidence}"
    mkdir -p "$dest"; cp -r "$WORK/evidence/." "$dest/" 2>/dev/null || true
    log "evidence: $dest"
fi
pass "first-pod-single-node: ALL EXIT CRITERIA MET (mode=$mode)"
