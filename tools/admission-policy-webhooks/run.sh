#!/usr/bin/env bash
# Release gate `rk-admission-policy-webhooks` (shipped-server definition of
# done): admissionregistration.k8s.io/v1 discovery plus live
# ValidatingAdmissionPolicy / MutatingAdmissionPolicy enforcement and
# Mutating/ValidatingWebhookConfiguration caBundle trust, failurePolicy,
# timeoutSeconds and reinvocationPolicy, driven through the RELEASE
# `rustkube-server-single` binary with the pinned kubectl v1.37.3.
#
# Environment knobs:
#   RK_SERVER_BIN_DIR=<dir>   Use a pre-built rustkube-server-single
#                             (default: build it with tools/lib/build-rk.sh)
#   RK_BUILD_PROFILE=gate|release  Self-build profile (tools/lib/build-rk.sh; default gate ->
#                             target/gate/; release only for qualifying/measured runs)
#   SKEW_HARNESS_CACHE=<dir>  Pinned kubectl cache directory
#
# Checks are explicit comparisons (no `assert`), so the gate also runs as
# `PYTHONOPTIMIZE=1 tools/admission-policy-webhooks/run.sh`.
#
# Usage:
#   tools/admission-policy-webhooks/run.sh [extra test_admission_policy_webhooks.py args...]
#   tools/admission-policy-webhooks/run.sh --self-test
set -euo pipefail

script_dir=$(cd "$(dirname "$0")" && pwd)
repo_root=$(cd "$script_dir/../.." && pwd)

for a in "$@"; do
    if [[ "$a" == "--self-test" ]]; then
        exec python3 "$script_dir/test_admission_policy_webhooks.py" --self-test
    fi
done

bin_dir="${RK_SERVER_BIN_DIR:-}"
if [[ -z "$bin_dir" ]]; then
    echo "==> [admission-policy-webhooks] building rustkube (tools/lib/build-rk.sh, default profile gate)"
    bin_dir=$("$repo_root/tools/lib/build-rk.sh" --default-profile gate --repo-root "$repo_root")
fi

exec python3 "$script_dir/test_admission_policy_webhooks.py" --bin-dir "$bin_dir" "$@"
