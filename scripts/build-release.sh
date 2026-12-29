#!/usr/bin/env bash
# RustKube release build driver (ADR-020, transferred from Parseable PR A).
# Builds via ./dev (Forge, defaulting to VibeSWE/forge fork v0.2.3-rk4; toggle
# via RUSTKUBE_FORGE_SOURCE / FORGE_SOURCE=fork|upstream). Supports portable
# and CPU-tuned builds (x86-64-v3 / neoverse-n1) with lld ICF, optional RELR,
# and jemalloc page flushing.
set -euo pipefail
repo_root=$(cd "$(dirname "$0")/.." && pwd)
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$repo_root/target}"
export MALLOC_CONF="${MALLOC_CONF:-dirty_decay_ms:0,muzzy_decay_ms:0,background_thread:false,narenas:2}"

target=${CARGO_BUILD_TARGET:-$(rustc --print host-tuple)}
cpu=${RUSTKUBE_TARGET_CPU:-portable}
case "$target/$cpu" in
    x86_64-unknown-linux-gnu/portable|x86_64-unknown-linux-musl/portable)
        cpu=x86-64; cflag=-march=x86-64 ;;
    x86_64-unknown-linux-gnu/x86-64-v3|x86_64-unknown-linux-musl/x86-64-v3)
        cflag=-march=x86-64-v3 ;;
    aarch64-unknown-linux-gnu/portable|aarch64-unknown-linux-musl/portable)
        cpu=generic; cflag=-march=armv8-a ;;
    aarch64-unknown-linux-gnu/neoverse-n1|aarch64-unknown-linux-musl/neoverse-n1)
        cflag=-mcpu=neoverse-n1 ;;
    aarch64-apple-darwin/portable)
        cpu=apple-m1; cflag=-mcpu=apple-m1 ;;
    *)
        echo "Unsupported RustKube target/CPU: $target/$cpu" >&2
        exit 1 ;;
esac

pgo_generate=${RUSTKUBE_PGO_GENERATE:-}
pgo_use=${RUSTKUBE_PGO_USE:-}
if [[ -n "$pgo_generate" && -n "$pgo_use" ]]; then
    echo "RUSTKUBE_PGO_GENERATE and RUSTKUBE_PGO_USE are mutually exclusive" >&2
    exit 1
fi
if [[ -n "$pgo_use" && ! -s "$pgo_use" ]]; then
    echo "RUSTKUBE_PGO_USE must point to an existing non-empty .profdata file: $pgo_use" >&2
    exit 1
fi

# RUSTKUBE_SYMBOL_ORDER groups the functions an idle server runs, so far fewer
# executable pages stay resident: `auto` records them from a first build of the
# same configuration (tools/idle-order), a path reuses an earlier list.
symbol_order=${RUSTKUBE_SYMBOL_ORDER:-}
if [[ -n "$symbol_order" ]]; then
    if [[ "$symbol_order" != auto && ! -s "$symbol_order" ]]; then
        echo "RUSTKUBE_SYMBOL_ORDER must be auto or a non-empty list from tools/idle-order: $symbol_order" >&2
        exit 1
    fi
    if [[ "$target" != *-linux-gnu || "${RUSTKUBE_USE_LLD:-1}" != "1" ]] || ! command -v ld.lld >/dev/null 2>&1; then
        echo "RUSTKUBE_SYMBOL_ORDER needs lld and a linux-gnu target" >&2
        exit 1
    fi
fi

append_rustflag() {
    if [[ -n ${CARGO_ENCODED_RUSTFLAGS+x} ]]; then
        CARGO_ENCODED_RUSTFLAGS+=${CARGO_ENCODED_RUSTFLAGS:+$'\x1f'}
        export CARGO_ENCODED_RUSTFLAGS+="$1"
    else
        export RUSTFLAGS="${RUSTFLAGS:+$RUSTFLAGS }$1"
    fi
}

if [[ "$symbol_order" == auto ]]; then
    symbol_order=$CARGO_TARGET_DIR/idle-order.txt
    traced_profile=${RELEASE_PROFILE:-release}
    if [[ -z ${RELEASE_PROFILE:-} && -n "$pgo_generate$pgo_use" ]]; then traced_profile=release-pgo; fi
    rm -f "$symbol_order"
    # Keep symbols with a rustc flag: a changed Cargo profile (such as
    # CARGO_PROFILE_RELEASE_STRIP) renames every symbol, and no name would match.
    (
        append_rustflag "-Cstrip=none"
        RUSTKUBE_SYMBOL_ORDER='' "$repo_root/scripts/build-release.sh" "$@"
    )
    python3 -B "$repo_root/tools/idle-order/idle_order.py" \
        "$CARGO_TARGET_DIR/$target/$traced_profile/rustkube" "$symbol_order"
    [[ -s "$symbol_order" ]] || { echo "tools/idle-order recorded no functions" >&2; exit 1; }
fi
if [[ -n "$symbol_order" ]]; then
    symbol_order=$(realpath "$symbol_order")
fi

if [[ -n "$cflag" ]]; then
    append_rustflag "-Ctarget-cpu=$cpu"
    for flags in CFLAGS CXXFLAGS; do
        key="${flags}_${target//-/_}"
        export "$key=${!key:+${!key} }$cflag"
    done
fi

# Linux GNU ELF linker hygiene: section GC, safe ICF, optional RELR compact relative
# relocs (decoupled from lld via RUSTKUBE_USE_RELR so glibc 2.35 builds still
# get lld + safe ICF + text-section-prefix ordering), and hot/cold .text prefix
# preservation for minimal RssFile page working sets. Skip `-Wl,` flags on musl
# where rustc invokes rust-lld directly (and already passes --gc-sections).
if [[ "$target" == *-linux-gnu ]]; then
    append_rustflag "-Clink-arg=-Wl,--gc-sections"
    if [[ "${RUSTKUBE_USE_LLD:-1}" == "1" ]] && command -v ld.lld >/dev/null 2>&1; then
        append_rustflag "-Clink-arg=-fuse-ld=lld"
        append_rustflag "-Clink-arg=-Wl,--icf=safe"
        if [[ "${RUSTKUBE_USE_RELR:-1}" == "1" ]]; then
            append_rustflag "-Clink-arg=-Wl,-z,pack-relative-relocs"
        fi
        append_rustflag "-Clink-arg=-Wl,-z,keep-text-section-prefix"
        # Functions an idle server runs, first and together (tools/idle-order).
        if [[ -n "$symbol_order" ]]; then
            append_rustflag "-Clink-arg=-Wl,--symbol-ordering-file=$symbol_order"
            append_rustflag "-Clink-arg=-Wl,--no-warn-symbol-ordering"
        fi
    fi
fi

profile=${RELEASE_PROFILE:-release}
if [[ -n "$pgo_generate" ]]; then
    mkdir -p "$pgo_generate"
    profile=${RELEASE_PROFILE:-release-pgo}
    append_rustflag "-Cprofile-generate=$pgo_generate"
elif [[ -n "$pgo_use" ]]; then
    profile=${RELEASE_PROFILE:-release-pgo}
    append_rustflag "-Cprofile-use=$pgo_use"
    append_rustflag "-Cllvm-args=-pgo-warn-missing-function"
    if [[ "$target" == *-linux-* && "${RUSTKUBE_USE_LLD:-1}" == "1" ]] && command -v ld.lld >/dev/null 2>&1; then
        append_rustflag "-Clink-arg=-Wl,--call-graph-profile-sort=cdsort"
    fi
fi

# Drop DWARF `.eh_frame` unwind tables by default on the Forge fork (which honors
# -Cforce-unwind-tables=no under panic=abort); override with RUSTKUBE_UNWIND_TABLES=1.
# Opt-in nightly `-Z build-std=std,panic_abort` stays disabled by default.
forge_source=${RUSTKUBE_FORGE_SOURCE:-${FORGE_SOURCE:-fork}}
default_unwind=1
if [[ "$forge_source" == "fork" && "${RUSTKUBE_DEV_TOOL:-forge}" != "cargo" ]]; then
    default_unwind=0
fi
build_std_args=()
if [[ "${RUSTKUBE_BUILD_STD:-0}" == "1" ]]; then
    build_std_args=(-Z build-std=std,panic_abort)
    if [[ "${RUSTKUBE_UNWIND_TABLES:-0}" != "1" ]]; then
        append_rustflag "-Cforce-unwind-tables=no"
    fi
elif [[ "${RUSTKUBE_UNWIND_TABLES:-$default_unwind}" == "0" ]]; then
    append_rustflag "-Cforce-unwind-tables=no"
fi

# Phase-0 spike crates (`rk-*-spike`) are evidence-only and never shipped: keep their
# binaries (e.g. rk-runtime-spike's rustkube-anchor/rt/launch, rk-wal-spike's
# rk-wal-spike-bench) out of release artifacts.
exec "$repo_root/dev" build --locked --workspace \
    --exclude rk-apigen-spike --exclude rk-proxy-spike --exclude rk-raft-spike \
    --exclude rk-runtime-spike --exclude rk-wal-spike \
    --target "$target" --profile "$profile" "${build_std_args[@]}" "$@"
