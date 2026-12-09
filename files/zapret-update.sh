#!/bin/sh
# Обновление zapret с GitHub: качает последний релиз bol-van/zapret,
# меняет только бинарники и служебные скрипты. Конфиг, списки и
# выбранная стратегия (/opt/zapret/strategy) не трогаются.
set -eu
D=/opt/zapret
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT

URL=$(curl -fsSL https://api.github.com/repos/bol-van/zapret/releases/latest \
  | python3 -c 'import sys,json;d=json.load(sys.stdin);print(next(a["browser_download_url"] for a in d["assets"] if a["name"].startswith("zapret-v") and a["name"].endswith(".tar.gz") and "openwrt" not in a["name"]))')
VER=$(basename "$URL")
echo "Скачиваю $VER"
curl -fsSL -o "$T/z.tgz" "$URL"
tar xzf "$T/z.tgz" -C "$T"
SRC=$(ls -d "$T"/zapret-* | head -1)

cp -f "$D/nfq/nfqws" "$T/nfqws.bak"
cp -f "$SRC/binaries/linux-arm/nfqws" "$D/nfq/nfqws"
[ -f "$SRC/binaries/linux-arm/tpws" ]   && cp -f "$SRC/binaries/linux-arm/tpws"   "$D/tpws/tpws"   || true
[ -f "$SRC/binaries/linux-arm/mdig" ]   && cp -f "$SRC/binaries/linux-arm/mdig"   "$D/mdig/mdig"   || true
[ -f "$SRC/binaries/linux-arm/ip2net" ] && cp -f "$SRC/binaries/linux-arm/ip2net" "$D/ip2net/ip2net" || true
chmod +x "$D/nfq/nfqws" "$D/tpws/tpws" "$D/mdig/mdig" "$D/ip2net/ip2net" 2>/dev/null || true

# служебные файлы (blockcheck и т.п.), не задевая config и lists
cp -f "$SRC/blockcheck.sh" "$D/blockcheck.sh" 2>/dev/null || true
cp -rf "$SRC/common" "$SRC/init.d" "$SRC/docs" "$D/" 2>/dev/null || true

if ! "$D/nfq/nfqws" --version >/dev/null 2>&1; then
  cp -f "$T/nfqws.bak" "$D/nfq/nfqws"
  echo "Новый бинарник не запустился — откатил старый"
  exit 1
fi

systemctl restart zapret
sleep 2
systemctl is-active --quiet zapret || { echo "zapret не поднялся после обновления"; exit 1; }
"$D/nfq/nfqws" --version 2>&1 | head -1
