#!/usr/bin/env bash
# Release gate for build-graph node `rk-apiserver-node-proxy`: the shipped
# release `rustkube-server-single --fake-runtime` serving pods/{log,exec,
# attach,portforward,proxy}, nodes/proxy and services/proxy to the real
# pinned kubectl v1.37.3 (WebSocket and SPDY/3.1), kubelet TLS verified
# against the cluster CA, RBAC on the exact subresource verb before any
# upgrade; then the same release server with `--spawn-runtime` (real
# rustkube-anchor + rustkube-rt + rustkube-launch, never the fake runtime) in
# fresh namespaces, where the real `kubectl attach -it` to a `tty: true` pod
# must deliver typed input and a terminal resize to the container payload.
# The real-runtime phase is part of the gate: it is never skipped (missing
# privileges, binaries, busybox or CNI plugins FAIL the run). See
# test_apiserver_node_proxy.py for the full check list.
#
# Environment knobs:
#   RK_SERVER_BIN=<path>      Use a pre-built release rustkube-server-single
#                             (default: `cargo build --locked --release`)
#   RK_RT_BIN_DIR=<dir>       Dir of release rustkube-anchor/-rt/-launch
#                             (default: the RK_SERVER_BIN dir)
#   SKEW_HARNESS_CACHE=<dir>  Pinned kubectl cache (tools/kubectl-skew-harness)
#   BUSYBOX=<path>            Static busybox for the tty pod image (default: PATH)
#   CNI_BIN_DIR=<dir>         Explicit (unverified) CNI plugins instead of the
#                             pinned, sha256-verified containernetworking/plugins
#   RK_NP_CACHE=<dir>         Download cache (default: ~/.cache/rustkube/apiserver-node-proxy)
#   RK_NP_REPORT=<path>       JSON verdict report (default: <repo>/target/apiserver-node-proxy/report.json;
#                             a `--report <path>` argument overrides it).
#                             Replaced first with an in-progress FAIL, so a stale
#                             PASS never survives; any prerequisite failure here
#                             publishes a FAIL (verdict, exit_code, error) to it.
#   RK_NP_RT_ISOLATION=root|rootless-auto|rootless-root
#                             Real-runtime namespaces (default: detected; rootless
#                             re-executes inside a delegated systemd --user scope)
#
# The suite never relies on Python `assert`; it is also run with
# `PYTHONOPTIMIZE=1` / `2`. Offline unit tests: `test_apiserver_node_proxy.py --self-test`.
# The default temp work dir is removed on exit; pass `--work-dir` to keep it.
#
# Usage:
#   tools/apiserver-node-proxy/run.sh [--node-ip <ip>] [--work-dir <dir>] [--report <path>]
set -eEuo pipefail

script_dir=$(cd "$(dirname "$0")" && pwd)
self="$script_dir/$(basename "$0")"
repo_root=$(git -C "$script_dir/../.." rev-parse --show-toplevel 2>/dev/null || (cd "$script_dir/../.." && pwd))

# Same pin as tools/first-pod-single-node (also checked by the Python harness).
CNI_PLUGINS_VERSION="v1.9.0"
CNI_PLUGINS_SHA256_AMD64="58c03705426e929658f45a851df15a86d06ef680cacbf3f2dc127731ca265c28"

log() { printf '==> [apiserver-node-proxy] %s\n' "$*" >&2; }

# ---- report first (R5 P1): before any prerequisite is checked ----
# R6 P1: a CLI `--report` overrides RK_NP_REPORT, resolved here as the
# harness's argparse does (`--report V` / `--report=V`, unambiguous prefixes
# down to `--re`, last one wins, nothing after `--`), so every write -- the
# in-progress placeholder, each prerequisite FAIL, the rootless re-exec and
# the harness -- uses the one effective report. The `--report` options are
# dropped from the forwarded arguments (`fwd`), which pass `--report "$report"`.
# A relative path is anchored at $PWD as is (no lexical `..` collapsing).
report="${RK_NP_REPORT:-$repo_root/target/apiserver-node-proxy/report.json}"
is_report_opt() { [[ ${#1} -ge 4 && "--report" == "$1"* ]]; }
fwd=()
want_report=""
while (( $# )); do
    a=$1; shift
    if [[ -n "$want_report" ]]; then
        want_report=""
        # argparse takes no option-like (`-x`) value: left for it to reject
        if [[ "$a" != -?* ]]; then report=$a; continue; fi
        fwd+=(--report)
    fi
    if [[ "$a" == -- ]]; then fwd+=("$a" "$@"); break; fi
    if is_report_opt "$a"; then want_report=1; continue; fi
    if [[ "$a" == --*=* ]] && is_report_opt "${a%%=*}"; then report=${a#*=}; continue; fi
    fwd+=("$a")
done
[[ -z "$want_report" ]] || fwd+=(--report)  # no value: left for argparse to reject
set -- ${fwd[@]+"${fwd[@]}"}
[[ "$report" == /* ]] || report="$PWD/$report"

json_str() { # JSON string literal of $1 (pure shell: python3 may be the missing prerequisite)
    local s=$1
    s=${s//\\/\\\\}; s=${s//\"/\\\"}; s=${s//$'\n'/\\n}; s=${s//$'\r'/\\r}; s=${s//$'\t'/\\t}
    s=$(printf '%s' "$s" | LC_ALL=C tr -d '\000-\037')
    printf '"%s"' "$s"
}
write_fail_report() { # exit_code(JSON) summary error -- atomic: temp + sync + rename
    local dir tmp=""
    dir=$(dirname -- "$report")
    mkdir -p -- "$dir" && tmp=$(mktemp -- "$dir/.$(basename -- "$report").XXXXXX") || return 1
    if printf '{\n "checks": {},\n "error": %s,\n "exit_code": %s,\n "gate": "apiserver-node-proxy",\n "summary": %s,\n "verdict": "FAIL"\n}\n' \
            "$(json_str "$3")" "$1" "$(json_str "$2")" > "$tmp" \
            && chmod 0644 -- "$tmp" && { sync -- "$tmp" 2>/dev/null || true; } && mv -f -- "$tmp" "$report"; then
        sync -- "$dir" 2>/dev/null || true
        return 0
    fi
    rm -f -- "$tmp"
    return 1
}

fail_reason=""
failed_cmd=""
build_json=""
die() { fail_reason="$*"; printf 'ERROR: [apiserver-node-proxy] %s\n' "$*" >&2; exit 1; }
on_exit() { # every exit before the harness is exec'd is a prerequisite FAIL
    local rc=$? why
    trap - EXIT ERR
    [[ -z "$build_json" ]] || rm -f -- "$build_json"
    if (( rc != 0 )); then
        why=${fail_reason:-"prerequisite step failed (exit $rc): ${failed_cmd:-unknown command}"}
        write_fail_report "$rc" "apiserver-node-proxy gate: FAIL, prerequisite: $why" "$why" \
            || printf 'ERROR: [apiserver-node-proxy] could not write the FAIL report %s\n' "$report" >&2
    fi
    exit "$rc"
}
trap 'failed_cmd=$BASH_COMMAND' ERR
trap on_exit EXIT
# A previous PASS must never outlive this run, however it ends (even SIGKILL).
write_fail_report null "apiserver-node-proxy gate: FAIL, run in progress (no verdict yet)" \
    "run in progress: no verdict published yet" || die "cannot write the report $report"

# ---- isolation of the real-runtime TTY phase (required, never skipped) ----
isolation="${RK_NP_RT_ISOLATION:-}"
if [[ -z "$isolation" ]]; then
    if [[ "$(id -u)" == 0 ]]; then
        isolation=root
    elif unshare --user --map-auto --map-root-user --net --mount \
            sh -c '[ "$(cat /proc/self/setgroups)" = allow ]' 2>/dev/null; then
        isolation=rootless-auto
    elif [[ -z "$(awk '/^Groups:/{ $1=""; print }' /proc/self/status | xargs)" ]] \
            && unshare --user --map-root-user --net --mount true 2>/dev/null; then
        isolation=rootless-root
    else
        die "the real-runtime TTY attach phase needs root, or unprivileged user namespaces with newuidmap/newgidmap (/etc/subuid,subgid) when the user has supplementary groups; it is never skipped"
    fi
fi
case "$isolation" in
    root|rootless-auto|rootless-root) ;;
    *) die "RK_NP_RT_ISOLATION=$isolation: want root, rootless-auto or rootless-root" ;;
esac
if [[ "$isolation" != root && -z "${RK_NP_IN_SCOPE:-}" ]]; then
    command -v systemd-run >/dev/null || die "rootless real-runtime phase needs systemd-run --user (cgroup delegation)"
    log "rootless: re-executing inside a delegated systemd --user scope"
    trap - EXIT ERR
    exec systemd-run --user --scope --quiet --collect -p Delegate=yes \
        env RK_NP_IN_SCOPE=1 RK_NP_RT_ISOLATION="$isolation" RK_NP_REPORT="$report" "$self" "$@"
fi

# ---- release binaries ----
server_bin="${RK_SERVER_BIN:-}"
rt_bin_dir="${RK_RT_BIN_DIR:-}"
if [[ -z "$server_bin" ]]; then
    log "cargo build --locked --release -p rustkube-server-single -p rustkube-anchor -p rustkube-rt"
    build_json=$(mktemp -- "${TMPDIR:-/tmp}/rk-np-cargo-build.XXXXXX")
    (cd "$repo_root" && cargo build --locked --release --message-format=json \
        -p rustkube-server-single -p rustkube-anchor -p rustkube-rt) > "$build_json"
    built_server=""
    built_anchor=""
    built_rt=""
    built_launch=""
    while IFS=$'\t' read -r art_name art_exe; do
        case "$art_name" in
            rustkube-server-single) built_server=$art_exe ;;
            rustkube-anchor) built_anchor=$art_exe ;;
            rustkube-rt) built_rt=$art_exe ;;
            rustkube-launch) built_launch=$art_exe ;;
        esac
    done < <(awk '
        /"reason"[[:space:]]*:[[:space:]]*"compiler-artifact"/ && /"kind"[[:space:]]*:[[:space:]]*\[[^]]*"bin"/ {
            line = $0
            if (match(line, /"executable"[[:space:]]*:[[:space:]]*"([^"\\]|\\.)*"/)) {
                exe = substr(line, RSTART, RLENGTH)
                sub(/^"executable"[[:space:]]*:[[:space:]]*"/, "", exe)
                sub(/"$/, "", exe)
                gsub(/\\"/, "\"", exe)
                gsub(/\\\\/, "\\", exe)
                name = exe
                sub(/^.*\//, "", name)
                if (match(line, /"target"[[:space:]]*:[[:space:]]*\{[^}]*"name"[[:space:]]*:[[:space:]]*"[^"]*"/)) {
                    t = substr(line, RSTART, RLENGTH)
                    if (match(t, /"name"[[:space:]]*:[[:space:]]*"[^"]*"/)) {
                        name = substr(t, RSTART, RLENGTH)
                        sub(/^"name"[[:space:]]*:[[:space:]]*"/, "", name)
                        sub(/"$/, "", name)
                    }
                }
                if (exe != "") printf "%s\t%s\n", name, exe
            }
        }
    ' "$build_json")
    rm -f -- "$build_json"
    build_json=""
    [[ -n "$built_server" ]] || die "cargo build did not report executable artifact for rustkube-server-single"
    server_bin="$built_server"
    if [[ -z "$rt_bin_dir" ]]; then
        for pair in "rustkube-anchor:$built_anchor" "rustkube-rt:$built_rt" "rustkube-launch:$built_launch"; do
            bname=${pair%%:*}
            bpath=${pair#*:}
            [[ -n "$bpath" ]] || die "cargo build did not report executable artifact for $bname"
            [[ -x "$bpath" ]] || die "built real-runtime binary not executable: $bpath"
            bdir=$(dirname -- "$bpath")
            if [[ -z "$rt_bin_dir" ]]; then
                rt_bin_dir="$bdir"
            elif [[ "$rt_bin_dir" != "$bdir" ]]; then
                die "built real-runtime binaries are in different directories: $rt_bin_dir vs $bdir ($bname)"
            fi
        done
    fi
fi
[[ -x "$server_bin" ]] || die "server binary not found or not executable: $server_bin"
rt_bin_dir="${rt_bin_dir:-$(dirname "$server_bin")}"
for b in rustkube-anchor rustkube-rt rustkube-launch; do
    [[ -x "$rt_bin_dir/$b" ]] || die "missing real-runtime binary $rt_bin_dir/$b (set RK_RT_BIN_DIR)"
done

# ---- stock CNI plugins: pinned + sha256-verified unless CNI_BIN_DIR ----
fetch_pinned() { # url sha256 dest
    local url=$1 sum=$2 dest=$3
    if [[ -f "$dest" ]] && echo "$sum  $dest" | sha256sum -c --status; then return 0; fi
    log "downloading $url"
    curl -fsSL --retry 3 -o "$dest.tmp" "$url"
    echo "$sum  $dest.tmp" | sha256sum -c --status || { rm -f "$dest.tmp"; die "sha256 mismatch for $url"; }
    mv "$dest.tmp" "$dest"
}
if [[ -n "${CNI_BIN_DIR:-}" ]]; then
    log "note: using unverified CNI plugins from CNI_BIN_DIR=$CNI_BIN_DIR (explicit override)"
    cni_args=(--cni-bin-dir "$CNI_BIN_DIR")
else
    [[ "$(uname -m)" == x86_64 ]] || die "set CNI_BIN_DIR (pinned plugin download is amd64-only)"
    cache="${RK_NP_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/rustkube/apiserver-node-proxy}"
    mkdir -p "$cache"
    cni_tgz="$cache/cni-plugins-linux-amd64-$CNI_PLUGINS_VERSION.tgz"
    fetch_pinned "https://github.com/containernetworking/plugins/releases/download/$CNI_PLUGINS_VERSION/cni-plugins-linux-amd64-$CNI_PLUGINS_VERSION.tgz" \
        "$CNI_PLUGINS_SHA256_AMD64" "$cni_tgz"
    cni_args=(--cni-tgz "$cni_tgz")
fi

busybox="${BUSYBOX:-$(command -v busybox || true)}"
[[ -n "$busybox" ]] || die "static busybox required for the tty pod image (set BUSYBOX=)"
command -v python3 >/dev/null || die "python3 is required to run the gate harness"

trap - EXIT ERR
exec python3 "$script_dir/test_apiserver_node_proxy.py" --server-bin "$server_bin" \
    --runtime-bin-dir "$rt_bin_dir" "${cni_args[@]}" --busybox "$busybox" \
    --rt-isolation "$isolation" --report "$report" "$@"
