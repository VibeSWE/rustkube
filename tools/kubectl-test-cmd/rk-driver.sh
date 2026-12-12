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
RK_CLIENT="${RK_DATA}/test-cmd-client"

# D-AUTHN: test-cmd authenticates as user "admin" (group system:masters) with the static token
# `admin-token` (--token-auth-file=hack/testdata/auth-tokens.csv). RustKube has no static token
# file, so the same identity is presented as an X.509 client cert (CN=admin, O=system:masters)
# from the RustKube cluster CA, added to the kubeconfig user that setup() created with that
# token. kubectl then sends both; RustKube authenticates x509 first, as kube-apiserver does.
# Requests that carry ONLY the token (curl -H 'Authorization: Bearer admin-token', exec plugins
# returning it, hand-written kubeconfigs) still fail: compare.py attributes those to D-AUTHN.
rk_issue_admin_cert() {
  mkdir -p "${RK_CLIENT}"
  chmod 0700 "${RK_CLIENT}"
  openssl ecparam -name prime256v1 -genkey -noout -out "${RK_CLIENT}/admin.key" 2>/dev/null
  openssl req -new -key "${RK_CLIENT}/admin.key" -subj "/O=system:masters/CN=admin" -out "${RK_CLIENT}/admin.csr"
  printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n' > "${RK_CLIENT}/ext.cnf"
  openssl x509 -req -sha256 -days 2 -in "${RK_CLIENT}/admin.csr" -CA "${RK_PKI}/ca.crt" -CAkey "${RK_PKI}/ca.key" \
    -set_serial "0x$(openssl rand -hex 16)" -extfile "${RK_CLIENT}/ext.cnf" -out "${RK_CLIENT}/admin.crt" 2>/dev/null
  kubectl config set-credentials test-admin --client-certificate="${RK_CLIENT}/admin.crt" \
    --client-key="${RK_CLIENT}/admin.key" --embed-certs=true
  local who
  who=$(kubectl auth whoami -o jsonpath='{.status.userInfo.username}')
  [[ "${who}" == "admin" ]] || kube::log::error_exit "D-AUTHN: expected user admin, got '${who}'"
}

# D-AUTHZ: test-cmd runs --authorization-mode=RBAC,AlwaysAllow, so any authenticated or anonymous
# request RBAC denies is still allowed. RustKube is RBAC-only; the closest equivalent is binding
# cluster-admin to system:authenticated and system:unauthenticated.
rk_always_allow() {
  kubectl create clusterrolebinding rk-test-cmd-always-allow --clusterrole=cluster-admin \
    --group=system:authenticated --group=system:unauthenticated
}

# D-SERVER: replaces test-cmd.sh run_kube_apiserver: one RustKube server, control plane only
# (test-cmd runs no kubelet either), API on 127.0.0.1:SECURE_API_PORT, test-cmd's service range.
# D-ADMISSION: RustKube's admission chain is fixed (test-cmd disables ServiceAccount,
# DefaultTolerationSeconds, ... on kube-apiserver); there is no flag to match it.
# D-ADDONS: built-ins upstream's bare kube-apiserver + kube-controller-manager do not have
# (CoreDNS add-on, metrics.k8s.io, the local CSI driver) are turned off so discovery and the
# default namespace look like upstream's.
run_kube_apiserver() {
  kube::log::status "Starting rustkube server (replaces kube-apiserver + kube-controller-manager)"
  mkdir -p "${RK_DATA}"
  "${RK_BIN}" server --no-agent --data-dir "${RK_DATA}" \
    --bind-addr "127.0.0.1:${SECURE_API_PORT}" \
    --service-cidr 10.0.0.0/24 \
    --disable coredns,metrics-api,csi \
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
  rk_issue_admin_cert
  rk_always_allow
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
