# shellcheck shell=bash
# shellcheck disable=SC2154 # kube_flags is set by upstream runTests before any shim runs
# shims.sh - sourced by BOTH drivers (rk-test-cmd.sh and upstream-test-cmd.sh) before the upstream
# suite starts, so a shard can be run through upstream's own `WHAT=` loop in runTests (which calls
# `record_command run_<token>_tests`). Nothing here changes what a test does: each shim only gives
# a WHAT-reachable name to upstream code that runTests calls under another name (plan.py checks
# that every such name has a shim). Shim names are the junit test names compare.py reports.

# upstream: record_command run_secrets_test
run_secrets_test_tests() { run_secrets_test; }

# upstream: record_command run_kubectl_diff_same_names
run_kubectl_diff_same_names_tests() { run_kubectl_diff_same_names; }

# upstream: the two commands runTests runs inline (outside record_command, under errexit, so a
# failure there aborts a whole upstream run) right after run_RESTMapper_evaluation_tests: list every
# API resource, then `get -o name` every namespaced resource that supports list. Same commands.
run_inline_api_resources_get_all_tests() {
  set -o nounset
  set -o errexit
  kubectl "${kube_flags[@]}" api-resources
  kubectl "${kube_flags[@]}" api-resources --verbs=list --namespaced -o name | xargs -n 1 kubectl "${kube_flags[@]}" get -o name
  set +o nounset
  set +o errexit
}
