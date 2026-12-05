#!/usr/bin/env bash
# RustKube Phase-2 build-graph gate `test-kube-state-metrics`:
# Builds the live `rk-apiserver` TLS/HTTP2 harness example (`client_go_harness`)
# and the UNMODIFIED upstream kube-state-metrics release pinned below
# (`go install k8s.io/kube-state-metrics/v2@<version>`, cached per version),
# then runs the Go gate suite (`go test`): every default collector syncs, the
# seeded object set's `/metrics` matches `testdata/expected_metrics.txt`
# (UIDs / timestamps normalized), watches resume from bookmarks after a
# graceful watch end and a forced compaction (`410 Gone`) costs exactly one
# relist per expired collector.
#
# Environment knobs:
#   RK_HARNESS_PROFILE=debug|release   Cargo profile for `client_go_harness` (default: debug)
#   RK_APISERVER_HARNESS_BIN=<path>    Use a pre-built harness binary instead of running cargo
#   RK_KSM_BIN=<path>                  Use a pre-built kube-state-metrics binary (must report the pinned version)
#   RK_KSM_CACHE_DIR=<dir>             kube-state-metrics build cache (default: ${XDG_CACHE_HOME:-~/.cache}/rustkube/kube-state-metrics)
#   RK_KSM_REFERENCE_KUBECONFIG=<path> Optional: also run TestReferenceComparison (canonical metric values and
#                                      deterministic label values) against that reference cluster
#   RK_KSM_REFERENCE=upstream          Optional (throwaway sandbox only, needs SKEW_HARNESS_SANDBOX=1): boot the
#                                      pinned stock kube-apiserver + etcd of tools/kubectl-skew-harness
#                                      (versions.json, no controllers) on loopback, point
#                                      RK_KSM_REFERENCE_KUBECONFIG at it and tear it down afterwards
#   RK_KSM_REFERENCE_DIR=<dir>         Scratch dir of that control plane (default: a fresh temp dir)
#   RK_KSM_REFERENCE_VERSION=<vX.Y.Z>  Optional: fail unless the reference server reports this gitVersion
#                                      (set automatically by RK_KSM_REFERENCE=upstream)
#   UPDATE_GOLDEN=1                    Rewrite testdata/expected_metrics.txt from the RustKube run
#   CARGO_TARGET_DIR=<dir>             Honoured: the binary path comes from cargo's JSON artifacts
#   GO_TEST_FLAGS="..."                Extra flags forwarded to `go test` (default: "-v -count=1 -timeout 6m")
#
# Usage:
#   tools/kube-state-metrics/run.sh [extra go test args...]
set -euo pipefail

KSM_VERSION=v2.20.0

script_dir=$(cd "$(dirname "$0")" && pwd)
repo_root=$(git -C "$script_dir/../.." rev-parse --show-toplevel 2>/dev/null || (cd "$script_dir/../.." && pwd))

# Ensure Go and Cargo are discoverable on standard Linux and ephemeral sandbox install paths.
export PATH="$PATH:${HOME:-}/.cargo/bin:/usr/local/go/bin:${HOME:-}/.local/go/bin:${HOME:-}/.local/bin:${HOME:-}/go/bin"

if ! command -v go >/dev/null 2>&1; then
    echo "ERROR: 'go' toolchain not found in PATH (checked PATH, /usr/local/go/bin, ~/.local/go/bin)" >&2
    exit 1
fi

profile="${RK_HARNESS_PROFILE:-debug}"
if [[ -z "${RK_APISERVER_HARNESS_BIN:-}" ]]; then
    echo "==> [test-kube-state-metrics] building rk-apiserver example client_go_harness (profile=${profile})"
    cargo_args=(build --locked -p rk-apiserver --example client_go_harness --message-format=json-render-diagnostics)
    target_subdir=debug
    if [[ "$profile" == "release" ]]; then
        cargo_args+=(--release)
        target_subdir=release
    fi
    cargo_json=$(cd "$repo_root" && cargo "${cargo_args[@]}")
    harness_bin=$(printf '%s\n' "$cargo_json" \
        | grep '"reason":"compiler-artifact"' \
        | grep '"name":"client_go_harness"' \
        | sed -n 's/.*"executable":"\([^"]*\)".*/\1/p' \
        | tail -n 1 || true)
    if [[ -z "$harness_bin" ]]; then
        harness_bin="${CARGO_TARGET_DIR:-${repo_root}/target}/${target_subdir}/examples/client_go_harness"
        echo "WARN: cargo did not report a client_go_harness executable; falling back to ${harness_bin}" >&2
    fi
else
    harness_bin="${RK_APISERVER_HARNESS_BIN}"
fi
if [[ ! -x "$harness_bin" ]]; then
    echo "ERROR: harness binary not found or not executable: ${harness_bin}" >&2
    exit 1
fi
harness_bin=$(cd "$(dirname "$harness_bin")" && pwd)/$(basename "$harness_bin")
export RK_APISERVER_HARNESS_BIN="$harness_bin"

if [[ -z "${RK_KSM_BIN:-}" ]]; then
    ksm_dir="${RK_KSM_CACHE_DIR:-${XDG_CACHE_HOME:-${HOME}/.cache}/rustkube/kube-state-metrics}/${KSM_VERSION}"
    RK_KSM_BIN="${ksm_dir}/kube-state-metrics"
    if [[ ! -x "$RK_KSM_BIN" ]] || ! "$RK_KSM_BIN" version 2>&1 | grep -q "${KSM_VERSION}"; then
        echo "==> [test-kube-state-metrics] building upstream kube-state-metrics ${KSM_VERSION} into ${ksm_dir}"
        mkdir -p "$ksm_dir"
        # Module-mode install of the tagged release: no local go.mod, no
        # replace directives, upstream go.sum enforced via the checksum DB.
        (cd "$ksm_dir" && GOBIN="$ksm_dir" GOFLAGS=-mod=mod go install \
            -ldflags "-X github.com/prometheus/common/version.Version=${KSM_VERSION}" \
            "k8s.io/kube-state-metrics/v2@${KSM_VERSION}")
    fi
fi
export RK_KSM_BIN
echo "==> [test-kube-state-metrics] $("$RK_KSM_BIN" version 2>&1 | head -n 1)"

if [[ "${RK_KSM_REFERENCE:-}" == "upstream" ]]; then
    if [[ -n "${RK_KSM_REFERENCE_KUBECONFIG:-}" ]]; then
        echo "ERROR: RK_KSM_REFERENCE=upstream and RK_KSM_REFERENCE_KUBECONFIG are mutually exclusive" >&2
        exit 1
    fi
    skew="${repo_root}/tools/kubectl-skew-harness/run.py"
    ref_dir="${RK_KSM_REFERENCE_DIR:-$(mktemp -d "${TMPDIR:-/tmp}/rk-ksm-reference.XXXXXX")}"
    reference_down() {
        python3 "$skew" control-plane down --dir "$ref_dir" >&2 || true
    }
    trap reference_down EXIT
    echo "==> [test-kube-state-metrics] booting the pinned upstream reference control plane in ${ref_dir}"
    # `control-plane up` refuses to run outside a throwaway sandbox and
    # prints the admin kubeconfig path on its last line.
    RK_KSM_REFERENCE_KUBECONFIG=$(python3 "$skew" control-plane up --dir "$ref_dir" --no-controllers | tail -n 1)
    if [[ ! -s "$RK_KSM_REFERENCE_KUBECONFIG" ]]; then
        echo "ERROR: reference control plane did not produce a kubeconfig" >&2
        exit 1
    fi
    export RK_KSM_REFERENCE_KUBECONFIG
    # The Go suite fails unless the reference server reports exactly this pin.
    RK_KSM_REFERENCE_VERSION=$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["control_plane"]["kube-apiserver"]["version"])' \
        "${repo_root}/tools/kubectl-skew-harness/versions.json")
    export RK_KSM_REFERENCE_VERSION
    echo "==> [test-kube-state-metrics] reference kube-apiserver ${RK_KSM_REFERENCE_VERSION}: ${RK_KSM_REFERENCE_KUBECONFIG}"
fi

echo "==> [test-kube-state-metrics] running kube-state-metrics gate ($(go version))"
# shellcheck disable=SC2086
go_flags="${GO_TEST_FLAGS:--v -count=1 -timeout 6m}"
(cd "$script_dir" && go test ${go_flags} ./... "$@")
