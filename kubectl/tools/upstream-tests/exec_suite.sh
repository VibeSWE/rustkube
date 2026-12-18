#!/usr/bin/env bash
# Bash harness wrapper for one upstream kubernetes test/cmd/*.sh function.
# Invoked by run_upstream_cmd.py with:
#   KUBE_ROOT, HARNESS_BIN_DIR, KUBE_OUTPUT_HOSTBIN, KUBECONFIG,
#   KUBE_MASTER_URL, SUITE_FILE, SUITE_FUNCTION, HOME, KUBE_TEMP, ...
set -o errexit
set -o nounset
set -o pipefail

: "${KUBE_ROOT:?KUBE_ROOT is required}"
: "${HARNESS_BIN_DIR:?HARNESS_BIN_DIR is required}"
: "${SUITE_FILE:?SUITE_FILE is required}"
: "${SUITE_FUNCTION:?SUITE_FUNCTION is required}"

export LANG=C
# Do not force LC_ALL/LC_MESSAGES: upstream test/cmd/legacy-script.sh only
# exports LANG=C, and help.sh overrides LANG per command to test translations.
unset LC_ALL LC_MESSAGES
export PATH="${HARNESS_BIN_DIR}:${PATH}"
export KUBE_OUTPUT_HOSTBIN="${KUBE_OUTPUT_HOSTBIN:-${HARNESS_BIN_DIR}}"
export KUBE_OUTPUT_BINPATH="${KUBE_OUTPUT_BINPATH:-${HARNESS_BIN_DIR}}"
export PROXY_HOST="${PROXY_HOST:-127.0.0.1}"
export SED="${SED:-sed}"

# Upstream test-cmd.sh sources hack/lib/init.sh then hack/lib/test.sh.
# init.sh recomputes KUBE_ROOT from its own location and resets
# THIS_PLATFORM_BIN to ${KUBE_ROOT}/_output/bin; override both after sourcing.
if [[ -f "${KUBE_ROOT}/hack/lib/init.sh" ]]; then
  set +o errexit
  set +o nounset
  # shellcheck source=/dev/null
  source "${KUBE_ROOT}/hack/lib/init.sh"
  set -o nounset
  set -o errexit
fi
KUBE_ROOT="$(cd "${KUBE_ROOT}" && pwd -P)"
export KUBE_ROOT
THIS_PLATFORM_BIN="${KUBE_OUTPUT_HOSTBIN}"
export THIS_PLATFORM_BIN
export PATH="${HARNESS_BIN_DIR}:${PATH}"

if [[ -f "${KUBE_ROOT}/hack/lib/test.sh" ]]; then
  set +o errexit
  set +o nounset
  # test.sh calls tput at source time; tolerate non-tty/unset TERM.
  # shellcheck source=/dev/null
  source "${KUBE_ROOT}/hack/lib/test.sh"
  set -o nounset
  set -o errexit
fi

# Fallback logging helpers for minimal/offline checkouts without hack/lib.
if ! declare -F kube::log::status >/dev/null 2>&1; then
  kube::log::status() { echo "+++ $*" >&2; }
fi
if ! declare -F kube::log::error_exit >/dev/null 2>&1; then
  kube::log::error_exit() { echo "!!! $*" >&2; exit 1; }
fi
if ! declare -F kube::util::wait_for_url >/dev/null 2>&1; then
  kube::util::wait_for_url() { return 0; }
fi

# Variables that upstream test/cmd/legacy-script.sh exports before calling
# each run_*_tests function.
export API_PORT="${API_PORT:-6443}"
export SECURE_API_PORT="${SECURE_API_PORT:-${API_PORT}}"
export KUBE_API_HOST="${KUBE_API_HOST:-127.0.0.1}"
export API_HOST="${API_HOST:-${KUBE_API_HOST}}"
export KUBE_MASTER_IP="${KUBE_MASTER_IP:-${API_HOST}}"
export KUBE_MASTER_URL="${KUBE_MASTER_URL:-https://127.0.0.1:${SECURE_API_PORT}}"
export ADMIN_TOKEN="${ADMIN_TOKEN:-admin-token}"
export CONTEXT="test"
export PROXY_HOST="${PROXY_HOST:-127.0.0.1}"
export SED="${SED:-sed}"
clusterroles="clusterroles"
configmaps="configmaps"
csr="csr"
cronjob="cronjobs"
deployments="deployments"
namespaces="namespaces"
nodes="nodes"
persistentvolumeclaims="persistentvolumeclaims"
persistentvolumes="persistentvolumes"
pods="pods"
podtemplates="podtemplates"
replicasets="replicasets"
replicationcontrollers="replicationcontrollers"
roles="roles"
secrets="secrets"
selfsubjectreviews="selfsubjectreviews"
serviceaccounts="serviceaccounts"
services="services"
statefulsets="statefulsets"
storageclass="storageclass"
subjectaccessreviews="subjectaccessreviews"
customresourcedefinitions="customresourcedefinitions"
daemonsets="daemonsets"
controllerrevisions="controllerrevisions"
job="jobs"

export IMAGE_NGINX="${IMAGE_NGINX:-registry.k8s.io/nginx:1.7.9}"
export IMAGE_DEPLOYMENT_R1="${IMAGE_DEPLOYMENT_R1:-registry.k8s.io/nginx:test-cmd}"
export IMAGE_DEPLOYMENT_R2="${IMAGE_DEPLOYMENT_R2:-${IMAGE_NGINX}}"
export IMAGE_PERL="${IMAGE_PERL:-registry.k8s.io/perl}"
export IMAGE_PAUSE_V2="${IMAGE_PAUSE_V2:-registry.k8s.io/pause:2.0}"
export IMAGE_DAEMONSET_R2="${IMAGE_DAEMONSET_R2:-registry.k8s.io/pause:latest}"
export IMAGE_DAEMONSET_R2_2="${IMAGE_DAEMONSET_R2_2:-registry.k8s.io/nginx:test-cmd}"
export IMAGE_STATEFULSET_R1="${IMAGE_STATEFULSET_R1:-registry.k8s.io/nginx-slim:0.7}"
export IMAGE_STATEFULSET_R2="${IMAGE_STATEFULSET_R2:-registry.k8s.io/nginx-slim:0.8}"

export id_field=".metadata.name"
export labels_field=".metadata.labels"
export annotations_field=".metadata.annotations"
export service_selector_field=".spec.selector"
export rc_replicas_field=".spec.replicas"
export rc_status_replicas_field=".status.replicas"
export rc_container_image_field=".spec.template.spec.containers"
export rs_replicas_field=".spec.replicas"
export port_field="(index .spec.ports 0).port"
export port_name="(index .spec.ports 0).name"
export second_port_field="(index .spec.ports 1).port"
export second_port_name="(index .spec.ports 1).name"
export image_field="(index .spec.containers 0).image"
export pod_container_name_field="(index .spec.containers 0).name"
export container_name_field="(index .spec.template.spec.containers 0).name"
export hpa_min_field=".spec.minReplicas"
export hpa_max_field=".spec.maxReplicas"
export hpa_cpu_field="(index .spec.metrics 0).resource.target.averageUtilization"
export template_labels=".spec.template.metadata.labels.name"
export statefulset_replicas_field=".spec.replicas"
export statefulset_observed_generation=".status.observedGeneration"
export job_parallelism_field=".spec.parallelism"
export deployment_replicas=".spec.replicas"
export secret_data=".data"
export secret_type=".type"
export change_cause_annotation='.*kubernetes.io/change-cause.*'
export pdb_min_available=".spec.minAvailable"
export pdb_max_unavailable=".spec.maxUnavailable"
export generation_field=".metadata.generation"
export container_len="(len .spec.template.spec.containers)"
export image_field0="(index .spec.template.spec.containers 0).image"
export image_field1="(index .spec.template.spec.containers 1).image"

CONTEXT="test"
kube_flags=( '--kubeconfig' "${KUBECONFIG:?KUBECONFIG is required}" )
if [[ -n "${KUBE_MASTER_URL:-}" ]]; then
  kube_flags=( '-s' "${KUBE_MASTER_URL}" '--insecure-skip-tls-verify' "${kube_flags[@]}" )
fi
if [[ -z "${ALLOW_SKEW:-}" ]]; then
  kube_flags+=('--match-server-version')
fi
kube_flags_without_token=( "${kube_flags[@]}" )
# token defined in hack/testdata/auth-tokens.csv
kube_flags_with_token=( "${kube_flags_without_token[@]}" "--token=${ADMIN_TOKEN}" )
export SUPPORTED_RESOURCES=("*")
foundError=""

# Compatibility subset of test/cmd/legacy-script.sh helpers.
create_and_use_new_namespace() {
  local ns_name
  ns_name="namespace-$(date +%s)-${RANDOM}"
  kube::log::status "Creating namespace ${ns_name}"
  kubectl create namespace "${ns_name}"
  kubectl config set-context "${CONTEXT}" --namespace="${ns_name}"
}

record_command() {
  "$@"
}

stop-proxy() {
  [[ -n "${PROXY_PORT-}" ]] && kube::log::status "Stopping proxy on port ${PROXY_PORT}"
  [[ -n "${PROXY_PID-}" ]] && kill -9 "${PROXY_PID}" 1>&2 2>/dev/null
  [[ -n "${PROXY_PORT_FILE-}" ]] && rm -f "${PROXY_PORT_FILE}"
  PROXY_PID=
  PROXY_PORT=
  PROXY_PORT_FILE=
}

start-proxy() {
  stop-proxy
  PROXY_PORT_FILE=$(mktemp proxy-port.out.XXXXX)
  kube::log::status "Starting kubectl proxy on random port; output file in ${PROXY_PORT_FILE}; args: ${1-}"
  if [ $# -eq 0 ]; then
    kubectl proxy --port=0 --www=. 1>"${PROXY_PORT_FILE}" 2>&1 &
  else
    kubectl proxy --port=0 --www=. --api-prefix="$1" 1>"${PROXY_PORT_FILE}" 2>&1 &
  fi
  PROXY_PID=$!
  PROXY_PORT=
  local attempts=0
  while [[ -z ${PROXY_PORT} ]]; do
    if (( attempts > 9 )); then
      kill "${PROXY_PID}" 2>/dev/null || true
      kube::log::error_exit "Couldn't start proxy. Failed to read port after ${attempts} tries. Got: $(cat "${PROXY_PORT_FILE}")"
    fi
    sleep .5
    kube::log::status "Attempt ${attempts} to read ${PROXY_PORT_FILE}..."
    PROXY_PORT=$(sed 's/.*Starting to serve on 127.0.0.1:\([0-9]*\)$/\1/'< "${PROXY_PORT_FILE}")
    attempts=$((attempts+1))
  done
  kube::log::status "kubectl proxy running on port ${PROXY_PORT}"
  if [ $# -eq 0 ]; then
    kube::util::wait_for_url "http://127.0.0.1:${PROXY_PORT}/healthz" "kubectl proxy"
  else
    kube::util::wait_for_url "http://127.0.0.1:${PROXY_PORT}/$1/healthz" "kubectl proxy --api-prefix=$1"
  fi
}

check-curl-proxy-code() {
  local status
  local -r address=$1
  local -r desired=$2
  local -r full_address="${PROXY_HOST}:${PROXY_PORT}${address}"
  status=$(curl -w "%{http_code}" --silent --output /dev/null "${full_address}")
  if [ "${status}" == "${desired}" ]; then
    return 0
  fi
  echo "For address ${full_address}, got ${status} but wanted ${desired}"
  return 1
}

kubectl-with-retry() {
  ERROR_FILE="${KUBE_TEMP}/kubectl-error"
  preserve_err_file=${PRESERVE_ERR_FILE:-false}
  for count in {0..3}; do
    kubectl "$@" 2> "${ERROR_FILE}" || true
    if grep -q "the object has been modified" "${ERROR_FILE}"; then
      kube::log::status "retry $1, error: $(cat "${ERROR_FILE}")"
      rm -f "${ERROR_FILE}"
      sleep $((2**count))
    else
      if [ "$preserve_err_file" != true ] ; then
        rm -f "${ERROR_FILE}"
      fi
      break
    fi
  done
}

wait-for-pods-with-label() {
  local i
  for i in $(seq 1 10); do
    kubeout=$(kubectl get po -l "$1" --output=go-template --template='{{range.items}}{{.metadata.name}}{{end}}' --sort-by metadata.name "${kube_flags[@]}")
    if [[ $kubeout = "$2" ]]; then
        return
    fi
    echo Waiting for pods: "$2", found "$kubeout"
    sleep "$i"
  done
  kube::log::error_exit "Timeout waiting for pods with label $1"
}

# Upstream cleanup kills the test-cmd cluster; only stop local proxy here.
cleanup() {
  stop-proxy
}

cd "${KUBE_ROOT}"

if [[ ! -f "${KUBE_ROOT}/test/cmd/${SUITE_FILE}" ]]; then
  echo "exec_suite: suite script not found: ${KUBE_ROOT}/test/cmd/${SUITE_FILE}" >&2
  exit 127
fi
set +o errexit
set +o nounset
# shellcheck source=/dev/null
source "${KUBE_ROOT}/test/cmd/${SUITE_FILE}"
set -o nounset
set -o errexit
set -o pipefail

if ! declare -F "${SUITE_FUNCTION}" >/dev/null 2>&1; then
  echo "exec_suite: function ${SUITE_FUNCTION} not defined by ${SUITE_FILE}" >&2
  exit 127
fi

# Some upstream suites omit create_and_use_new_namespace and rely on the
# namespace left active by the previous suite in legacy-script.sh. Our harness
# starts each suite in the default namespace, so reproduce that precondition.
if [[ "${SUITE_NEW_NAMESPACE:-0}" == "1" ]]; then
  create_and_use_new_namespace
fi

(
  set -o errexit
  set -o nounset
  set -o pipefail
  "${SUITE_FUNCTION}"
)
