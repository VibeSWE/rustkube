# shellcheck shell=bash disable=SC2034,SC2154,SC1091
source ./common.sh
podview_at() { if [ "$1" -le 30 ]; then stale_rows; elif [ "$1" -le 44 ]; then return 1; else fresh_rows; fi; echo "coredns-n|un|Running|True|0|cn|$(iso $((1797260000 + 45)))|||"; }
