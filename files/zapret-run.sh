#!/bin/sh
# zapret: обход DPI для YouTube. NFQUEUE ставится ТОЛЬКО на пакеты,
# которые xray отправил через outbound "yt" (SO_MARK=1). VPN-туннель,
# банки, маркетплейсы и остальной трафик через nfqws не идут.
set -e
Q=200
MARK=1
D=/opt/zapret

S=$(cat "$D/strategy" 2>/dev/null || echo general)
case "$S" in
  soft) ARGS="--dpi-desync=fakedsplit --dpi-desync-ttl=7 --dpi-desync-split-pos=midsld" ;;
  *)    ARGS="--dpi-desync=fakedsplit --dpi-desync-ttl=6 --dpi-desync-split-pos=midsld" ;;
esac

# убрать устаревшее правило «весь 443» и возможный дубль
iptables -t mangle -D OUTPUT -p tcp --dport 443 -j NFQUEUE --queue-num $Q --queue-bypass 2>/dev/null || true
iptables -t mangle -C OUTPUT -m mark --mark $MARK -p tcp --dport 443 -j NFQUEUE --queue-num $Q --queue-bypass 2>/dev/null || \
  iptables -t mangle -A OUTPUT -m mark --mark $MARK -p tcp --dport 443 -j NFQUEUE --queue-num $Q --queue-bypass

exec "$D/nfq/nfqws" --qnum=$Q \
  --filter-tcp=443 --hostlist="$D/lists/yt.txt" $ARGS \
  --new \
  --filter-tcp=443 --hostlist="$D/lists/googlevideo.txt" $ARGS
