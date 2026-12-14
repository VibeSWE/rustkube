#!/usr/bin/env bash
# shellcheck disable=SC1090,SC1091,SC2034,SC2154
# offline driver: fake clock; scenario file defines podview_at <t> / ns_at <t> / nb_at <t>
set -euo pipefail
source ./fn.sh
SC=$1; source "./$SC"
BASE=1797260000; T_CUT_E="$BASE.000"; T_CUT=$(TZ=UTC /usr/bin/date -d @$BASE +%FT%TZ)
FAKE=$((BASE + 30)); T_RZ=$FAKE; O=$(mktemp -d); B1=newboot
date() { case "$1" in +%s) echo "$FAKE";; +%s.%N) echo "$FAKE.000000000";; *) /usr/bin/date "$@";; esac; }
sleep() { FAKE=$((FAKE + ${1%.*})); }
podview() { local t=$((FAKE - T_RZ)); FAKE=$((FAKE + 1)); podview_at "$t"; }   # a podview takes 1 s
node_state() { ns_at $((FAKE - T_RZ)); }
nb_count() { nb_at $((FAKE - T_RZ)) "$1"; }
source ./loop.sh
case_line() { echo "CASE $*"; }
source ./verdict.sh
echo "all_at=${all_at:-never} cd_start=${cd_start:-} cd_n=${cd_n:-} stale_last=$stale_last fresh_at=${fresh_at:-never} gap_miss=$gap_miss miss=$miss valid=$valid node_ok=$([ -n "$node_ok_e" ] && echo $(( ${node_ok_e%.*} - T_RZ )) || echo never)"
rm -rf "${O:?}"
