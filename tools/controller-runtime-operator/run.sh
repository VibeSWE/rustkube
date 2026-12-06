#!/usr/bin/env bash
# RustKube Phase-2 build-graph gate `test-controller-runtime-operator`
# (shipped-server definition of done): runs a real Go
# `sigs.k8s.io/controller-runtime` operator plus client-go dynamic / metadata
# client suite (`go test -race ./...`) against the RELEASE
# `rustkube-server-single` binary. Each test boots
# `rustkube-server-single server --single-node` (durable RaftStore, real HTTPS,
# the admin mTLS kubeconfig the server writes) and talks to it only through
# that kubeconfig: CRD install + watch/cache, reconciler with finalizers,
# `/status` and `/scale` subresources, SSA, OwnerReference GC of CR children,
# CRD conversion webhooks, dynamic / metadata clients, RESTMapper, leader
# election, and admission webhooks (both mutatingwebhookconfigurations and
# validatingwebhookconfigurations in admissionregistration.k8s.io/v1 are
# required by default unless RK_OPERATOR_ALLOW_PARTIAL_NO_ADMISSION=1 is set).
#
# Environment knobs:
#   RK_SERVER_SINGLE_BIN=<path>      Use a pre-built release binary (skips cargo)
#   RK_OPERATOR_WEBHOOK_HOST=<ip>    Address the operator's webhook server binds
#                                    (default: first non-loopback IPv4; the shipped
#                                    server refuses loopback webhook destinations)
#   RK_OPERATOR_ARTIFACTS_DIR=<dir>  Keep server.log + audit.log of failed runs there
#   RK_OPERATOR_ALLOW_PARTIAL_NO_ADMISSION=1
#                                    Explicit opt-in to allow skipping admission
#                                    webhook tests when admissionregistration.k8s.io/v1
#                                    is unavailable (marks run partial: true)
#   GO_TEST_FLAGS="..."              Flags for `go test`
#                                    (default: "-v -race -count=1 -timeout 8m")
#
# Usage:
#   tools/controller-runtime-operator/run.sh [extra go test args...]
set -euo pipefail

script_dir=$(cd "$(dirname "$0")" && pwd)
repo_root=$(git -C "$script_dir/../.." rev-parse --show-toplevel 2>/dev/null || (cd "$script_dir/../.." && pwd))

# Ensure Go is discoverable on standard Linux and ephemeral sandbox install paths.
export PATH="$PATH:/usr/local/go/bin:${HOME:-}/.local/go/bin:${HOME:-}/.local/bin:${HOME:-}/go/bin"

if ! command -v go >/dev/null 2>&1; then
    echo "ERROR: 'go' toolchain not found in PATH (checked PATH, /usr/local/go/bin, ~/.local/go/bin)" >&2
    exit 1
fi

server_bin="${RK_SERVER_SINGLE_BIN:-}"
if [[ -z "$server_bin" ]]; then
    echo "==> [test-controller-runtime-operator] building rustkube-server-single (release)"
    (cd "$repo_root" && cargo build --locked --release -p rustkube-server-single --bin rustkube-server-single)
    target_dir=$(cd "$repo_root" && cargo metadata --locked --format-version 1 --no-deps \
        | python3 -c 'import json, sys; print(json.load(sys.stdin)["target_directory"])')
    server_bin="$target_dir/release/rustkube-server-single"
fi
if [[ ! -x "$server_bin" ]]; then
    echo "ERROR: release binary not found or not executable: ${server_bin}" >&2
    exit 1
fi
if command -v realpath >/dev/null 2>&1; then
    server_bin=$(realpath "$server_bin")
fi
export RK_SERVER_SINGLE_BIN="$server_bin"

echo "==> [test-controller-runtime-operator] server under test: ${server_bin}"
echo "    version: $("$server_bin" --version 2>&1 | head -n 1)"
if command -v sha256sum >/dev/null 2>&1; then
    echo "    sha256:  $(sha256sum "$server_bin" | cut -d' ' -f1)"
fi
if [[ "${RK_OPERATOR_ALLOW_PARTIAL_NO_ADMISSION:-}" == "1" || "${RK_OPERATOR_ALLOW_PARTIAL_NO_ADMISSION:-}" == "true" ]]; then
    echo "==> [test-controller-runtime-operator] WARNING: explicit partial mode enabled (partial: true; RK_OPERATOR_ALLOW_PARTIAL_NO_ADMISSION=${RK_OPERATOR_ALLOW_PARTIAL_NO_ADMISSION})"
fi
echo "==> [test-controller-runtime-operator] running controller-runtime operator suite ($(go version))"
# shellcheck disable=SC2086
go_flags="${GO_TEST_FLAGS:--v -race -count=1 -timeout 8m}"
(cd "$script_dir" && go test ${go_flags} ./... "$@")
