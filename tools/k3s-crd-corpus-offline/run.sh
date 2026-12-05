#!/usr/bin/env bash
# RustKube Phase-2 build-graph gate `test-k3s-crd-corpus-offline`:
# Compiles every CRD version's openAPIV3Schema (`rk-schema`, including scale
# subresources and additionalPrinterColumns) and every `x-kubernetes-validations`
# CEL rule (`rk-cel`, type-checked within KEP-2876 per-rule and per-CRD static
# cost budgets), then validates 100% of live Custom Resource instances across
# all matching CRD GVRs in `gvr-index.json` (Pass 1 decode+prune, Pass 2
# idempotent defaulting, Pass 3 structural validation, Pass 4 CREATE + no-op
# UPDATE CEL validation, plus scale/printer-column extraction).
#
# Privacy invariant:
#   Real cluster corpora MUST remain strictly local (passed via RK_K3S_CORPUS)
#   and are NEVER committed or synced to cloud VMs.
#
# Usage:
#   RK_K3S_CORPUS=/path/to/corpus tools/k3s-crd-corpus-offline/run.sh
#   tools/k3s-crd-corpus-offline/run.sh /path/to/corpus
#   tools/k3s-crd-corpus-offline/run.sh --synthetic
set -euo pipefail

script_dir=$(cd "$(dirname "$0")" && pwd)
repo_root=$(git -C "$script_dir/../.." rev-parse --show-toplevel 2>/dev/null || (cd "$script_dir/../.." && pwd))

mode="corpus"
corpus_dir="${RK_K3S_CORPUS:-}"

while (( $# > 0 )); do
    case "$1" in
        --synthetic)
            mode="synthetic"
            shift
            ;;
        -h|--help)
            sed -n '2,20p' "$0"
            exit 0
            ;;
        *)
            if [[ -n "$corpus_dir" && "$corpus_dir" != "$1" ]]; then
                echo "ERROR: unexpected extra argument: $1" >&2
                exit 2
            fi
            corpus_dir="$1"
            shift
            ;;
    esac
done

jobs="${RK_CARGO_JOBS:-2}"
if ! [[ "$jobs" =~ ^[1-9][0-9]*$ ]]; then
    echo "ERROR: RK_CARGO_JOBS must be a positive integer (got '$jobs')" >&2
    exit 2
fi

cd "$repo_root"

if [[ "$mode" == "synthetic" ]]; then
    echo "==> [test-k3s-crd-corpus-offline] running self-contained synthetic CRD/CR suite"
    exec env -u RK_K3S_CORPUS cargo test --locked -j "$jobs" -p rk-cel --test suite k3s_crd_corpus -- --nocapture
fi

if [[ -z "$corpus_dir" ]]; then
    echo "ERROR: RK_K3S_CORPUS must be set (or pass corpus directory / --synthetic)" >&2
    exit 2
fi
if [[ ! -d "$corpus_dir" ]]; then
    echo "ERROR: corpus directory does not exist" >&2
    exit 2
fi
if [[ ! -f "$corpus_dir/gvr-index.json" ]]; then
    echo "ERROR: corpus directory is missing gvr-index.json" >&2
    exit 2
fi

echo "==> [test-k3s-crd-corpus-offline] running offline CRD + CR corpus validation (jobs=${jobs})"
exec env RK_K3S_CORPUS="$corpus_dir" cargo test --locked -j "$jobs" -p rk-cel --test suite k3s_crd_corpus -- --nocapture
