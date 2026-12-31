# shellcheck shell=bash
# rk-driver.sh - RustKube's stand-in for upstream hack/make-rules/test-cmd.sh, run by
# rk-test-cmd.sh with cwd = the pinned upstream tree. It follows test-cmd.sh step by step; every
# place it differs carries the deviations.json id it implements. Inputs (env): RK_BIN, RK_DATA,
# RK_HERE, WHAT, KUBE_JUNIT_REPORT_DIR, ARTIFACTS.

set -o errexit
set -o nounset
set -o pipefail

# As test-cmd.sh (client-side knobs; harmless for a non-Go server).
KUBE_CACHE_MUTATION_DETECTOR="${KUBE_CACHE_MUTATION_DETECTOR:-true}"
export KUBE_CACHE_MUTATION_DETECTOR
KUBE_PANIC_WATCH_DECODE_ERROR="${KUBE_PANIC_WATCH_DECODE_ERROR:-true}"
export KUBE_PANIC_WATCH_DECODE_ERROR

KUBE_ROOT=.
# shellcheck source=/dev/null
source "${KUBE_ROOT}/hack/lib/init.sh"
# shellcheck source=/dev/null
source "${KUBE_ROOT}/hack/lib/test.sh"
# shellcheck source=/dev/null
source "${KUBE_ROOT}/test/cmd/legacy-script.sh"
# shellcheck source=shims.sh
source "${RK_HERE}/shims.sh"

# D-STORE: RustKube embeds its durable store; there is no etcd to start or clean up.
kube::etcd::start() { kube::log::status "D-STORE: RustKube embeds its store, no etcd"; }
kube::etcd::cleanup() { :; }

RK_PKI="${RK_DATA}/pki"

# D-SERVER: replaces test-cmd.sh run_kube_apiserver: one RustKube server, control plane only
# (test-cmd runs no kubelet either), API on 127.0.0.1:SECURE_API_PORT, test-cmd's service range,
# token-auth-file, client-ca-file, authorization-mode, and admission plugin configuration.
# D-ADDONS: built-ins upstream's bare kube-apiserver + kube-controller-manager do not have
# (CoreDNS add-on, metrics.k8s.io, the local CSI driver) are turned off so discovery and the
# default namespace look like upstream's.
run_kube_apiserver() {
  kube::log::status "Starting rustkube server (replaces kube-apiserver + kube-controller-manager)"
  mkdir -p "${RK_DATA}"
  # Upstream starts no scheduler. An asynchronous PodScheduled condition
  # changes resourceVersion between the two reads in the dry-run tests.
  "${RK_BIN}" server --no-agent --disable-scheduler --data-dir "${RK_DATA}" \
    --bind-addr "127.0.0.1:${SECURE_API_PORT}" \
    --service-cidr 10.0.0.0/24 \
    --disable coredns,metrics-api,csi \
    --token-auth-file=hack/testdata/auth-tokens.csv \
    --client-ca-file=hack/testdata/ca/ca.crt \
    --authorization-mode=RBAC,AlwaysAllow \
    --enable-admission-plugins=LimitRanger,ResourceQuota \
    --disable-admission-plugins=ServiceAccount,DefaultStorageClass,DefaultTolerationSeconds,MutatingAdmissionWebhook,ValidatingAdmissionWebhook,StorageObjectInUseProtection \
    > "${ARTIFACTS}/rustkube-server.log" 2>&1 &
  export APISERVER_PID=$!
  local _
  for _ in $(seq 1 120); do
    [[ -s "${RK_PKI}/admin.key" ]] && break
    kill -0 "${APISERVER_PID}" 2>/dev/null || kube::log::error_exit "rustkube server exited: $(tail -20 "${ARTIFACTS}/rustkube-server.log")"
    sleep 0.5
  done
  kube::util::wait_for_url "https://127.0.0.1:${SECURE_API_PORT}/healthz" "apiserver" 1 120 1 \
    --cert "${RK_PKI}/admin.crt" --key "${RK_PKI}/admin.key"
  # D-CERTDIR: kube-apiserver --cert-dir=${TMPDIR:-/tmp}/ writes its self-signed serving cert to
  # apiserver.crt there, which the kubectl config tests read (as file contents only).
  cp "${RK_PKI}/apiserver.crt" "${TMPDIR:-/tmp}/apiserver.crt"
  local who
  who=$(kubectl auth whoami -o jsonpath='{.status.userInfo.username}')
  [[ "${who}" == "admin" ]] || kube::log::error_exit "token-auth-file: expected user admin, got '${who}'"
}

# D-SERVER: replaces test-cmd.sh run_kube_controller_manager: RustKube's controllers run in the server
# process (started above). test-cmd waits for the KCM /healthz; the equivalent readiness signal
# here is the default ServiceAccount the in-process serviceaccount controller creates.
run_kube_controller_manager() {
  kube::log::status "Controllers run inside rustkube server; waiting for default/default ServiceAccount"
  kube::util::wait_for_success 60 1 "kubectl get serviceaccount default -n default -o name >/dev/null 2>&1" \
    || kube::log::error_exit "controllers not ready: no default ServiceAccount after 60s"
}

# Verbatim from test-cmd.sh (defined there, not in a sourced library).
function create_node() {
  kubectl create -f - << __EOF__
{
  "kind": "Node",
  "apiVersion": "v1",
  "metadata": {
    "name": "127.0.0.1",
    "annotations": {
      "save-managers": "true"
    }
  },
  "status": {
    "capacity": {
      "memory": "1Gi"
    }
  }
}
__EOF__
}

kube::log::status "Running kubectl tests for rustkube server"

setup

# D-VERSION: test-cmd first boots kube-apiserver with --version=<v>-custom and checks /version.
# RustKube has no version override flag; that pre-check is not run.

run_kube_apiserver
run_kube_controller_manager
create_node
# D-NODE-AGE: the node lifecycle controller (RustKube and upstream alike: 60s startup grace) marks
# the kubelet-less node 127.0.0.1 Unknown (conditions + unreachable taints) one minute after it is
# created. Upstream shards always get there before run_nodes_tests / the debug node tests (which
# assert on it); RustKube can be faster, so start the tests from that same node state.
kube::log::status "D-NODE-AGE: waiting for the node lifecycle controller to mark node 127.0.0.1"
kube::util::wait_for_success 120 2 "kubectl get node 127.0.0.1 -o jsonpath='{.status.conditions[*].type}' | grep -q Ready" \
  || kube::log::error_exit "node 127.0.0.1 got no conditions within 120s"
export SUPPORTED_RESOURCES=("*")
# WARNING (upstream): Do not wrap this call in a subshell to capture output.
runTests

kube::log::status "TESTS PASSED"
