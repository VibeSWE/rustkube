# shellcheck shell=bash disable=SC2034,SC2154,SC1091
iso() { TZ=UTC /usr/bin/date -d @$1 +%FT%TZ; }
PRE=$(iso 1797250000)
fresh_rows() { local st; st=$(iso $((1797260000 + 20))); printf 'f340-a|ua|Running|True|1|c2|%s|255|Unknown|\nf340-b|ub|Running|True|1|c3|%s|255|Unknown|\nf340-d-x|ud|Running|True|0|c4|%s|||\n' "$st" "$st" "$st"; }
stale_rows() { printf 'f340-a|ua|Running|True|0|c0|%s|||\nf340-b|ub|Running|True|0|c1|%s|||\nf340-d-x|ud|Running|True|0|c5|%s|||\n' "$PRE" "$PRE" "$PRE"; }
ns_at() { echo "True|"; }
nb_at() { echo 5; }
