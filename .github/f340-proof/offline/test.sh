#!/usr/bin/env bash
# Offline checks of reboot.sh's sampling logic (no cluster, fake clock, fake kubectl): run `bash test.sh` from this dir.
#  sc1  new-boot beats but only the PRE-cut CoreDNS Running|True       -> all_at never (no qualified post-cut CoreDNS)
#  sc2  old Completed CoreDNS row sorts before the replacement         -> replacement qualifies (1/2), all_at from it
#  scc1 stale until +30, MISSING to +37, fresh from +38                -> no_stale_running PASS (fresh_at 38 <= 40)
#  scc2 stale until +30, MISSING to +44, fresh from +46                -> FAIL, freshness not proven within 40 s
#  scc3 API never answers                                              -> FAIL, never a valid fresh observation
#  dns  outgoing-boot success, failure, nonzero exec WITH a Name: line, unmarked success, new boot -> only the new-boot
#       rc-0 success is accepted (fixtures run under set -e like reboot.sh's background samplers)
set -uo pipefail
cd "$(dirname "$0")" || exit 1; R=../reboot.sh; bad=0
{ awk '/^now\(\) /,/^now\(\) /' $R; awk '/^off\(\) /,/^off\(\) /' $R; awk '/^node_ok_state\(\) /,/^node_ok_state\(\) /' $R
  awk '/^coredns_new\(\) /,/if best is not None/' $R; awk '/^dns_sampler\(\) /,/sleep 1; done; }/' $R; } >fn.sh
awk '/^# Every observation is timestamped/,/^done$/' $R >loop.sh
awk '/^# PASS needs: last stale report/,/freshness not proven/' $R >verdict.sh
chk() { if grep -qE -- "$2" <<<"$3"; then echo "ok   $1"; else echo "FAIL $1: want /$2/ got: $3"; bad=1; fi; }
chk sc1 'all_at=never ' "$(bash run-loop.sh sc1.sh)"
chk sc2 'all_at=20 cd_start=1797260045 cd_n=1/2 ' "$(bash run-loop.sh sc2.sh)"
chk scc1 'no_stale_running PASS .*fresh observation after it at \+38s' "$(bash run-loop.sh scc1.sh)"
chk scc2 'no_stale_running FAIL freshness not proven' "$(bash run-loop.sh scc2.sh)"
chk scc3 'no_stale_running FAIL freshness not proven.*samples valid 0' "$(bash run-loop.sh scc3.sh)"
d=$(bash run-dns.sh)
chk dns-order '^ok-oldboot f340-a boot=oldboot\|fail pod/f340-a boot=newboot' "$(head -2 <<<"$d" | tr '\n' '|')"
chk dns-accept 'exec calls: 5' "$d"
chk dns-nonzero-not-credited '^fail pod/f340-a boot=newboot rc=1$' "$(sed -n 3p <<<"$d")"
chk dns-noboot 'ok-noboot f340-a boot=none' "$d"
rm -f fn.sh loop.sh verdict.sh
exit $bad
