#!/usr/bin/env bash
# RustKube release build driver (ADR-020, transferred from Parseable PR A).
# Builds via ./dev (Forge, defaulting to VibeSWE/forge fork v0.2.4-rk1; toggle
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

append_rustflag() {
    if [[ -n ${CARGO_ENCODED_RUSTFLAGS+x} ]]; then
        CARGO_ENCODED_RUSTFLAGS+=${CARGO_ENCODED_RUSTFLAGS:+$'\x1f'}
        export CARGO_ENCODED_RUSTFLAGS+="$1"
    else
        export RUSTFLAGS="${RUSTFLAGS:+$RUSTFLAGS }$1"
    fi
}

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
build=("$repo_root/dev" build --locked --workspace
    --exclude rk-apigen-spike --exclude rk-proxy-spike --exclude rk-raft-spike
    --exclude rk-runtime-spike --exclude rk-wal-spike
    --target "$target" --profile "$profile" "${build_std_args[@]}")

# Idle layout: an idle server calls ~5% of its functions, and every executable trim maps
# them back along with whatever shares their pages. Build once with symbols, record what
# an idle server calls, then build again with those functions next to each other. This
# doubles the build time. The list is made from this very build because Rust symbol hashes
# change too often for one made from another revision. PGO sets its own order, and the
# tracer needs a native x86_64 lld build.
#
# RUSTKUBE_IDLE_LAYOUT: 1 (default) as above, 0 off, or the path of a list saved by an
# earlier build of the same revision and toolchain, to repeat that build. The list used is
# left in <target dir>/idle-layout/<target>.order; releases keep it as a workflow artifact.
layout=${RUSTKUBE_IDLE_LAYOUT:-1}
layout_dir=$(realpath -m "$CARGO_TARGET_DIR")/idle-layout
new_order=$layout_dir/new.order
used_order=$layout_dir/$target.order
if [[ "$layout" != [01] ]]; then
    [[ -s "$layout" ]] || { echo "RUSTKUBE_IDLE_LAYOUT must be 0, 1 or a non-empty list: $layout" >&2; exit 1; }
    mkdir -p "$layout_dir"
    cp "$layout" "$new_order"
fi
rm -f "$used_order" # never leave the list of an earlier build next to this one
if [[ "$layout" != 0 && -z "$pgo_generate$pgo_use" && "$target" == x86_64-unknown-linux-gnu \
    && "$(uname -sm)" == "Linux x86_64" && "${RUSTKUBE_USE_LLD:-1}" == "1" \
    && ( $# == 0 || " $* " =~ [\ =]rustkube\  ) ]] && command -v ld.lld >/dev/null 2>&1; then
    if [[ "$layout_dir" == *[[:space:],]* ]]; then
        echo "The idle layout needs a target path without spaces or commas: $layout_dir (or set RUSTKUBE_IDLE_LAYOUT=0)" >&2
        exit 1
    fi
    mkdir -p "$layout_dir"
    layout_tool=$repo_root/tools/idle-layout/trace_idle.py
    server=$layout_dir/../$target/$profile/rustkube
    if [[ "$layout" == 1 ]]; then
        echo "==> [idle-layout] build with symbols" >&2
        # Symbol hashes depend on the profile, so CARGO_PROFILE_*_STRIP would rename them all.
        ( append_rustflag "-Cstrip=none"; "${build[@]}" --bin rustkube )
        echo "==> [idle-layout] trace an idle server (about 100 s)" >&2
        python3 -B "$layout_tool" --out "$new_order" --bin "$server"
    fi
    # The name holds the content hash, so a different list always relinks.
    order=$layout_dir/$(sha256sum "$new_order" | cut -c1-16).order
    mv "$new_order" "$order"
    append_rustflag "-Clink-arg=-Wl,--symbol-ordering-file=$order"
    # Other binaries of this build lack most listed functions.
    append_rustflag "-Clink-arg=-Wl,--no-warn-symbol-ordering"
    echo "==> [idle-layout] build in the order of $order" >&2
    "${build[@]}" "$@"
    echo "==> [idle-layout] check the result (about 45 s)" >&2
    python3 -B "$layout_tool" --verify --bin "$server"
    cp "$order" "$used_order"
    exit 0
elif [[ "$layout" != [01] ]]; then
    echo "RUSTKUBE_IDLE_LAYOUT=$layout needs a native x86_64 GNU build of rustkube with lld and without PGO" >&2
    exit 1
fi

exec "${build[@]}" "$@"
