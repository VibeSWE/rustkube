# shellcheck shell=bash disable=SC2034,SC2154,SC1091
source ./common.sh
podview_at() { fresh_rows; echo "coredns-aaa-old|uc|Succeeded|False|0|cc||0|Completed|"
  if [ "$1" -ge 20 ]; then echo "coredns-zzz-new|un|Running|True|0|cn|$(iso $((1797260000 + 45)))|||"; else echo "coredns-zzz-new|un|Pending|False|0|||||"; fi; }
