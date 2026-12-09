#!/bin/sh
set -e
Q=200
iptables -t mangle -C OUTPUT -p tcp --dport 443 -j NFQUEUE --queue-num $Q --queue-bypass 2>/dev/null || \
  iptables -t mangle -A OUTPUT -p tcp --dport 443 -j NFQUEUE --queue-num $Q --queue-bypass
exec /opt/zapret/nfq/nfqws --qnum=$Q \
  --filter-tcp=443 --hostlist=/opt/zapret/lists/yt.txt \
    --dpi-desync=fakedsplit --dpi-desync-ttl=6 --dpi-desync-split-pos=midsld \
  --new \
  --filter-tcp=443 --hostlist=/opt/zapret/lists/googlevideo.txt \
    --dpi-desync=fakedsplit --dpi-desync-ttl=6 --dpi-desync-split-pos=midsld \
  --new \
  --filter-tcp=443 --hostlist=/opt/zapret/lists/discord.txt \
    --dpi-desync=fakedsplit --dpi-desync-ttl=6 --dpi-desync-split-pos=midsld
