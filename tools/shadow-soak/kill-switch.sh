#!/usr/bin/env bash
# One-command kill switch for the co-resident K3s -> RustKube shadow soak
# (Guardrail 3). Dependency-free twin of `shadow_soak.py kill-switch`.
#
# Usage (every host is a parameter; nothing host-specific lives here):
#   tools/shadow-soak/kill-switch.sh [--purge-data] [--host SSH_DEST]... [NODE...]
#
# Without --host it acts on THIS host; with --host (repeatable) it runs itself
# on each host through `ssh -o BatchMode=yes` as the same unprivileged user.
# On each host it stops and reset-faileds every loaded `rk-shadow-*` user unit
# (services and timers: the rk-shadow-<node> voters, rk-shadow-mirror and the
# health timer, the K3s watchdog) plus rk-shadow-<NODE>.service per NODE - NEVER
# any other unit: no sudo, no system manager, K3s / containerd untouched.
# --purge-data additionally deletes $HOME/rk-shadow/<NODE> for each NODE named,
# only once unit discovery worked and EVERY unit is proven inactive, never
# through a symlinked component and never outside <realpath $HOME>/rk-shadow/
# (no NODE named = nothing deleted; any doubt = nothing deleted).
# Exit: 0 everything stopped (and purged), 1 something still active / failed,
# 2 usage or refusal.
set -euo pipefail

# THE shared unit rule (shadow_soak.KILL_SWITCH_UNIT_ERE, [a-z0-9] class): a test
# proves this is byte-identical to the Python stop filter.
unit_re='^rk-shadow-[a-z0-9][a-z0-9.-]*\.(service|timer)$'
node_re='^[a-z0-9][a-z0-9.-]{0,62}$'

die() { echo "kill-switch: $*" >&2; exit 2; }

purge=0
hosts=()
nodes=()
while (($#)); do
  case "$1" in
    --purge-data) purge=1 ;;
    --host)
      (($# >= 2)) || die "--host needs a value"
      [[ $2 != -* && -n $2 ]] || die "invalid --host ${2@Q}"
      hosts+=("$2")
      shift
      ;;
    -h|--help) sed -n '2,19p' "$0"; exit 0 ;;
    -*) die "unknown option ${1@Q}" ;;
    *)
      [[ $1 =~ $node_re && $1 != mirror* && $1 != soak* && $1 != watchdog* ]] || die "invalid node name ${1@Q}"
      nodes+=("$1")
      ;;
  esac
  shift
done

# Never as root, never through sudo: voters are the invoking user's units.
if ((EUID == 0)) || [[ -n ${SUDO_UID:-} || -n ${SUDO_USER:-} ]]; then
  die "refusing to run as root or in a privilege-escalation session (user units only)"
fi

if ((${#hosts[@]})); then
  args=()
  ((purge)) && args+=(--purge-data)
  args+=("${nodes[@]}")
  rc=0
  for h in "${hosts[@]}"; do
    echo "== ${h}" >&2
    # Node names match $node_re (no shell metacharacters): safe on the remote side.
    ssh -o BatchMode=yes -- "$h" bash -s -- "${args[@]}" < "$0" || rc=1
  done
  exit "$rc"
fi

# systemctl --user is-active PROVES a unit stopped only with exit status 3 AND
# state inactive/failed (a never-loaded unit reports inactive too). Exit 0
# (active/reloading), activating/deactivating, unknown, or an unreachable user
# manager / D-Bus (exit 1, no state) is NOT proof: fail closed.
confirmed_inactive() {
  local out st=0
  out=$(systemctl --user is-active -- "$1") || st=$?
  [[ $st -eq 3 && ( $out == inactive || $out == failed ) ]]
}

# Every error below makes --purge-data refuse (safe=0): nothing is deleted
# unless unit discovery worked and every unit is proven stopped.
safe=1
rc=0
units=()
for n in "${nodes[@]}"; do
  units+=("rk-shadow-${n}.service")
done
list_st=0
listing=$(systemctl --user list-units --all --plain --no-legend --no-pager 'rk-shadow-*') || list_st=$?
if ((list_st != 0)); then
  echo "kill-switch: rk-shadow-* unit discovery failed (systemctl --user list-units exited ${list_st}); user manager unreachable?" >&2
  safe=0
  rc=1
fi
while read -r first second _rest; do
  [[ ${first:-} == "●" || ${first:-} == "*" ]] && first=$second
  [[ ${first:-} =~ $unit_re ]] && units+=("$first")
done <<< "$listing"

declare -A seen=()
for u in "${units[@]}"; do
  [[ -n ${seen[$u]:-} ]] && continue
  seen[$u]=1
  [[ $u =~ $unit_re ]] || die "refusing to touch unit ${u@Q} (only rk-shadow-* user units)"
  stop_st=0
  systemctl --user stop -- "$u" || stop_st=$?
  if ((stop_st != 0 && stop_st != 5)); then  # 5 = unit not loaded: nothing to stop
    echo "kill-switch: systemctl --user stop ${u} exited ${stop_st}" >&2
    safe=0
    rc=1
  fi
  systemctl --user reset-failed -- "$u" 2>/dev/null || true  # best effort: never decides anything
  if confirmed_inactive "$u"; then
    echo "stopped ${u}"
  else
    echo "kill-switch: ${u} is STILL active (or its state is unprovable)" >&2
    safe=0
    rc=1
  fi
done

if ((purge)); then
  ((safe)) || { echo "kill-switch: refusing --purge-data: not every rk-shadow-* unit is proven stopped" >&2; exit 1; }
  [[ ${HOME:-} == /* && ${HOME} != / ]] || die "refusing to purge: HOME=${HOME:-} is not an absolute non-root dir"
  home_real=$(realpath -e -- "$HOME") || die "refusing to purge: cannot canonicalize HOME=${HOME}"
  [[ $home_real == /* && $home_real != / && -d $home_real ]] || die "refusing to purge: HOME resolves to ${home_real@Q}"
  root="${home_real:?}/rk-shadow"
  for n in "${nodes[@]}"; do
    if ! confirmed_inactive "rk-shadow-${n}.service"; then
      echo "kill-switch: rk-shadow-${n}.service not proven inactive; keeping its data" >&2
      rc=1
      continue
    fi
    target="${root:?}/${n:?}"
    # walk EVERY component from the canonical HOME down: none may be a symlink
    walk_ok=1
    absent=0
    for p in "$root" "$target"; do
      if [[ -L $p ]]; then
        echo "kill-switch: ${p} is a symlink; refusing to purge through it" >&2
        walk_ok=0
        break
      fi
      if [[ ! -e $p ]]; then
        absent=1
        break
      fi
    done
    if ((!walk_ok)); then
      rc=1
      continue
    fi
    if ((absent)); then
      echo "nothing to purge at ${target}"
      continue
    fi
    real=$(realpath -e -- "$target") || { echo "kill-switch: cannot canonicalize ${target}" >&2; rc=1; continue; }
    if [[ $real != "$target" || $real != "$root"/* || $real == "$root" || $real == "$home_real" || $real == / ]]; then
      echo "kill-switch: ${target} resolves to ${real}, outside ${root}/; refusing" >&2
      rc=1
      continue
    fi
    rm -rf --one-file-system -- "${real:?}"
    echo "purged ${real}"
  done
fi
exit "$rc"
