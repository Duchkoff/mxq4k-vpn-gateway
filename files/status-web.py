#!/usr/bin/env python3
import subprocess, http.server, socketserver, json, urllib.parse, urllib.request, base64, os, re, uuid, socket, time, threading, fcntl
from concurrent.futures import ThreadPoolExecutor, as_completed

XRAY_CFG = "/usr/local/etc/xray/config.json"
SERVERS = "/usr/local/etc/xray/servers.json"
SUBS = "/usr/local/etc/xray/subs.json"
ACTIVE = "/usr/local/etc/xray/active"
HWID_FILE = "/usr/local/etc/xray/hwid"
AUTO_SPEED = "/usr/local/etc/xray/auto-speed"
SPEED_URL = "https://speed.cloudflare.com/__down?bytes=3000000"
# zapret: обход DPI для YouTube. nfqws видит только трафик outbound "yt" (SO_MARK).
ZAPRET_DIR = "/opt/zapret"
ZAPRET_STRATEGY = ZAPRET_DIR + "/strategy"
ZAPRET_MARK = 1
ZAPRET_STRATEGIES = [("general", "general · fakedsplit ttl=6"),
                     ("soft", "soft · fakedsplit ttl=7 (запасная)")]
# YouTube: "zapret" — обход DPI без VPN, "vpn" — через основной VPN-сервер
YT_MODE = "/usr/local/etc/xray/yt-mode"
# watchdog: следит, что VPN реально работает, и переключает сервер/прямой доступ
WATCHDOG_FILE = "/usr/local/etc/xray/watchdog"   # записать 0, чтобы выключить
WATCHDOG_INTERVAL = 30
WATCHDOG_FAILS = 4
WATCH_TEST_URL_FULL = "https://1.1.1.1/cdn-cgi/trace"
WATCH_TEST_URL_BYPASS = "https://www.facebook.com/robots.txt"
APPLY_LOCK_FILE = "/run/gateway-apply.lock"

JOBS = {}          # job_name -> (status_text, done)
JOBS_LOCK = threading.Lock()
APPLY_LOCK = threading.Lock()
SUB_JOB_LOCK = threading.Lock()
APPLY_JOB_LOCK = threading.Lock()
SPEED_JOB_LOCK = threading.Lock()

def sh(c):
    try:
        return subprocess.check_output(c, shell=True, stderr=subprocess.DEVNULL, timeout=10).decode().strip()
    except Exception:
        return "?"

# ---------- vless parsing ----------

def parse_vless(link):
    link = link.strip()
    if not link.startswith("vless://"):
        return None
    rest = link[len("vless://"):]
    main, _, tail = rest.partition("?")
    query, _, frag = tail.partition("#")
    uid, _, hostport = main.partition("@")
    addr, _, port = hostport.rpartition(":")
    if not uid or not addr:
        return None
    uid = urllib.parse.unquote(uid)
    if addr in ("0.0.0.0", "") or uid.startswith("00000000"):
        return None  # заглушки подписок
    q = urllib.parse.parse_qs(query)
    name = urllib.parse.unquote(frag) or addr
    sec = q.get("security", ["none"])[0]
    user = {"id": uid, "encryption": q.get("encryption", ["none"])[0]}
    if q.get("flow"):
        user["flow"] = q["flow"][0]
    out = {
        "protocol": "vless",
        "settings": {"vnext": [{"address": addr, "port": int(port or 443), "users": [user]}]},
        "streamSettings": {"network": q.get("type", ["tcp"])[0], "security": sec},
    }
    if sec == "reality":
        out["streamSettings"]["realitySettings"] = {
            "serverName": q.get("sni", ["www.microsoft.com"])[0],
            "publicKey": q.get("pbk", [""])[0],
            "shortId": q.get("sid", [""])[0],
        }
    elif sec == "tls":
        out["streamSettings"]["tlsSettings"] = {"serverName": q.get("sni", [addr])[0]}
    return {"name": name, "link": link, "outbound": out}

def decode_subscription(text):
    text = text.strip()
    if "://" not in text.split("\n")[0] and len(text) > 40:
        try:
            pad = "=" * (-len(text) % 4)
            text = base64.urlsafe_b64decode(text + pad).decode("utf-8", "ignore")
        except Exception:
            pass
    return [l.strip() for l in re.split(r"[\r\n]+", text) if l.strip().startswith("vless://")]

# ---------- storage ----------

def load_servers():
    try:
        return json.load(open(SERVERS))
    except Exception:
        return []

def save_servers(s):
    tmp = SERVERS + ".tmp"
    with open(tmp, "w") as f:
        json.dump(s, f, indent=1)
    os.replace(tmp, SERVERS)

def load_subs():
    try:
        return json.load(open(SUBS))
    except Exception:
        return []

def save_subs(s):
    with open(SUBS, "w") as f:
        json.dump(s, f, indent=1)

def get_active():
    """-> (index, mode) ; index=-1 = прямой доступ"""
    try:
        t = open(ACTIVE).read().strip()
        if t == "-1" or not t:
            return -1, "bypass"
        i, _, m = t.partition(":")
        return int(i), (m or "bypass")
    except Exception:
        return -1, "bypass"

def set_active(i, mode="bypass"):
    open(ACTIVE, "w").write("-1" if i < 0 else (str(i) + ":" + mode))

def get_hwid():
    try:
        return open(HWID_FILE).read().strip()
    except Exception:
        h = str(uuid.uuid4())
        open(HWID_FILE, "w").write(h)
        return h

def _test_and_apply(cfg, plan=None):
    # A subscription refresh and a button click may overlap; serialize restarts.
    # Also lock across processes (status-web + sub-update).
    with APPLY_LOCK:
        lockf = open(APPLY_LOCK_FILE, "w")
        try:
            fcntl.flock(lockf, fcntl.LOCK_EX)
            tmp = XRAY_CFG + ".tmp.json"
            with open(tmp, "w") as f:
                json.dump(cfg, f, indent=2)
            r = subprocess.run(["/opt/xray/xray", "run", "-test", "-c", tmp], capture_output=True, timeout=30)
            if r.returncode != 0:
                os.remove(tmp)
                raise ValueError("xray не принял конфиг: " + (r.stderr.decode(errors="ignore") or r.stdout.decode(errors="ignore"))[-200:])
            # Validate first, then reconfigure sidecar; otherwise a bad config leaves
            # sing-box stopped while old xray config still points at it.
            write_singbox(plan or {})
            os.replace(tmp, XRAY_CFG)
            subprocess.run("systemctl enable xray && systemctl restart xray", shell=True, capture_output=True)
        finally:
            try:
                fcntl.flock(lockf, fcntl.LOCK_UN)
            finally:
                lockf.close()

# русские сервисы — ВСЕГДА напрямую (геоблоки: яндекс-музыка, банки и т.д.)
RU_DIRECT = ["geosite:category-ru", "geosite:category-bank-ru", "geosite:tbank-ru",
             "geosite:yandex", "geosite:vk", "geosite:ok", "geosite:mailru",
             "geosite:avito", "geosite:ozon", "geosite:wildberries", "geosite:kinopoisk",
             "geosite:sberbank", "domain:avito.ru", "domain:avito.st", "domain:itsaol.com",
             # маркетплейсы и их CDN — картинки/API всегда напрямую, иначе в приложениях
             # (Ozon, Avito, WB, Мегамаркет) с включённым VPN не грузятся картинки
             "domain:ozone.ru", "domain:ozonusercontent.com", "domain:ozon.by", "domain:ozon.kz",
             "domain:ozon-st.cdn.ngenix.net", "domain:ngenix.net",
             "domain:wbstatic.net", "domain:wbstatic.ru", "domain:wbbasket.ru", "domain:wbcdn.ru",
             "domain:wb.ru", "domain:wildberries.ru",
             "domain:megamarket.ru", "domain:mgnl.ru", "domain:megamarket.tech",
             "domain:market.yandex.ru", "domain:avatars.mds.yandex.net",
             "domain:dns-shop.ru", "domain:citilink.ru", "domain:mvideo.ru", "domain:eldorado.ru",
             "domain:lamoda.ru", "domain:goldapple.ru", "domain:detmir.ru", "domain:sportmaster.ru",
             "domain:tbank.ru", "domain:tinkoff.ru", "domain:tinkoff.net", "domain:tinkoff-osago.com",
             "domain:alfabank.ru", "domain:alfabank.st", "domain:alfa.me", "domain:alfadirect.ru",
             "domain:gosuslugi.ru"]
# gemini/AI — на отдельный сервер (если в пуле есть сервер с GEMINI в имени)
# Важно: приложение Gemini ходит не только на gemini.google.com, но и на аккаунты,
# Google API, Firebase и статику — иначе часть трафика уходит в общий VPN или напрямую.
GEMINI_DOMAINS = ["domain:gemini.google.com", "domain:gemini.google", "domain:bard.google.com",
                  "domain:aistudio.google.com", "domain:ai.google.dev", "domain:makersuite.google.com",
                  "domain:generativelanguage.googleapis.com",
                  "domain:alkalicore-pa.clients6.google.com", "domain:alkalimakersuite-pa.clients6.google.com",
                  "domain:proactivebackend-pa.googleapis.com", "domain:robinfrontend-pa.googleapis.com",
                  "domain:content-push.googleapis.com", "domain:clients6.google.com",
                  "domain:labs.google", "domain:notebooklm.google.com", "domain:googlelabs.com",
                  "domain:deepmind.com", "domain:deepmind.google",
                  "domain:antigravity.google", "domain:antigravity.google.com", "domain:antigravity.googleapis.com",
                  # аккаунт/авторизация и API, без которых приложение не работает
                  "domain:accounts.google.com", "domain:oauth2.googleapis.com", "domain:www.googleapis.com",
                  "domain:play.googleapis.com", "domain:firebaseinstallations.googleapis.com",
                  "domain:firebaselogging-pa.googleapis.com", "domain:firebaseremoteconfig.googleapis.com",
                  "domain:identitytoolkit.googleapis.com", "domain:securetoken.googleapis.com",
                  # статика и телеметрия интерфейса (лёгкие запросы; крупные загрузки Play — на gvt1/gvt2)
                  "domain:www.google.com", "domain:www.gstatic.com", "domain:ssl.gstatic.com",
                  "domain:fonts.gstatic.com", "domain:www.google-analytics.com", "domain:www.googletagmanager.com",
                  "domain:lh3.googleusercontent.com"]
# youtube — отдельный выбор сервера
YOUTUBE_DOMAINS = ["geosite:youtube", "domain:googlevideo.com", "domain:ytimg.com", "domain:ytimg.net",
                   "domain:ytimg.co", "domain:ggpht.com"]
# игры — отдельный выбор сервера (только реально заблокированные/режущие РФ)
GAMES_DOMAINS = ["domain:roblox.com", "domain:rbxcdn.com", "domain:rbxcdnlive.com", "domain:rbxcloud.com",
                 "domain:supercell.com", "domain:supercellid.com", "domain:clashofclans.com", "domain:clashroyale.com",
                 "domain:brawlstars.com", "domain:haydaygame.com", "domain:boombeachgame.com", "domain:squadbusters.com",
                 "domain:garena.com", "domain:garenanow.com", "domain:gcloudcs.com",
                 "domain:hoyoverse.com", "domain:giitkgame.com"]

# категории с отдельным выбором сервера: имя -> домены
CATEGORIES = {"gemini": GEMINI_DOMAINS, "games": GAMES_DOMAINS, "youtube": YOUTUBE_DOMAINS}
CATEGORY_TITLES = {"gemini": "Gemini / AI", "games": "Игры", "youtube": "YouTube"}
ROUTES = "/usr/local/etc/xray/routes.json"  # {"gemini": idx|-1, "games": ..., "youtube": ...}
ANDROID_CHECK_DOMAINS = ["domain:connectivitycheck.gstatic.com", "domain:connectivitycheck.android.com",
                         "domain:clients3.google.com"]

def load_routes():
    try:
        r = json.load(open(ROUTES))
        return {c: int(r.get(c, -1)) for c in CATEGORIES}
    except Exception:
        return {c: -1 for c in CATEGORIES}

def save_routes(r):
    tmp = ROUTES + ".tmp"
    with open(tmp, "w") as f:
        json.dump(r, f)
    os.replace(tmp, ROUTES)

def auto_speed_on():
    try:
        return open(AUTO_SPEED).read().strip() != "0"
    except Exception:
        return True

def set_auto_speed(on):
    tmp = AUTO_SPEED + ".tmp"
    with open(tmp, "w") as f:
        f.write("1" if on else "0")
    os.replace(tmp, AUTO_SPEED)

def zapret_strategy():
    try:
        v = open(ZAPRET_STRATEGY).read().strip()
        return v if v in dict(ZAPRET_STRATEGIES) else "general"
    except Exception:
        return "general"

def _youtube_ok():
    """Проверка YouTube через сам шлюз (xray -> outbound yt с меткой -> nfqws)."""
    try:
        r = subprocess.run(["curl", "-s", "-m", "8", "-o", "/dev/null", "-w", "%{http_code}",
                            "-x", "http://127.0.0.1:10809", "https://www.youtube.com/"],
                           capture_output=True, text=True, timeout=12)
        return r.stdout.strip() == "200"
    except Exception:
        return False

def _zapret_restart():
    subprocess.run("systemctl restart zapret", shell=True, capture_output=True)
    return sh("systemctl is-active zapret")

def set_zapret_strategy(name):
    if name not in dict(ZAPRET_STRATEGIES):
        raise ValueError("неизвестная стратегия zapret")
    old = zapret_strategy()
    if name == old:
        return name + " (уже выбрана)"
    open(ZAPRET_STRATEGY, "w").write(name + "\n")
    subprocess.run("systemctl restart zapret", shell=True, capture_output=True)
    # ждём, пока nfqws поднимется и YouTube реально откроется; иначе откат
    for _ in range(12):
        time.sleep(1)
        if sh("systemctl is-active zapret") == "active" and _youtube_ok():
            return name
    open(ZAPRET_STRATEGY, "w").write(old + "\n")
    subprocess.run("systemctl restart zapret", shell=True, capture_output=True)
    raise ValueError("стратегия " + name + " не прошла проверку YouTube, вернул " + old)

def restart_zapret():
    st = _zapret_restart()
    if st != "active":
        raise ValueError("zapret не поднялся: " + st)
    return "активен" if _youtube_ok() else "активен, но YouTube не отвечает"

def zapret_update():
    r = subprocess.run([ZAPRET_DIR + "/update-zapret.sh"], capture_output=True, text=True, timeout=180)
    out = (r.stdout or r.stderr or "").strip().splitlines()
    if r.returncode != 0:
        raise ValueError("обновление не удалось: " + (out[-1] if out else "?"))
    return out[-1] if out else "zapret обновлён"

# ---------- YouTube: zapret или VPN ----------

def get_yt_mode():
    """'zapret' — обход DPI без VPN, 'vpn' — YouTube через основной VPN-сервер."""
    try:
        v = open(YT_MODE).read().strip()
    except Exception:
        v = "zapret"
    return v if v in ("zapret", "vpn") else "zapret"

def set_yt_mode(m):
    if m not in ("zapret", "vpn"):
        raise ValueError("неизвестный режим YouTube")
    tmp = YT_MODE + ".tmp"
    with open(tmp, "w") as f:
        f.write(m + "\n")
    os.replace(tmp, YT_MODE)

def apply_yt_mode(m):
    """Сохранить режим и пересобрать конфиг xray на текущем сервере."""
    set_yt_mode(m)
    act, mode = get_active()
    if act >= 0:
        apply_server(act, mode)
    else:
        apply_direct()
    # xray с большим списком домена поднимается несколько секунд — проверяем с ожиданием
    ok = False
    for _ in range(15):
        if _youtube_ok():
            ok = True
            break
        time.sleep(1)
    if m == "vpn":
        return "YouTube через VPN" + (" · проверка OK" if ok else " · проверка не прошла")
    return "YouTube через zapret" + (" · проверка OK" if ok else " · проверка не прошла")
# заблокированное/замедленное — через VPN в режиме "обход" (youtube/игры/gemini вынесены в категории выше)
BLOCKED_BASE = ["geosite:facebook", "geosite:instagram", "geosite:twitter",
                "geosite:discord", "geosite:openai", "geosite:github", "geosite:spotify",
                "geosite:telegram", "geosite:whatsapp", "domain:googleusercontent.com"]
# IP-сети сервисов, которые провайдер режет/блокирует (для трафика без SNI/ECH)
BLOCKED_IPS = ["geoip:telegram", "geoip:twitter", "geoip:facebook"]
# российские IP — напрямую (ускоряет RU-сайты, до которых дошли по IP)
RU_IPS = ["geoip:ru"]
# сами ушли из РФ / режут российских пользователей
BLOCKED_LEFT = ["domain:soundcloud.com", "domain:sndcdn.com", "domain:netflix.com", "domain:nflxvideo.net",
                "domain:nflximg.net", "domain:crunchyroll.com", "domain:crunchyrollcdn.com", "domain:hbo.com",
                "domain:max.com", "domain:disneyplus.com", "domain:dazn.com", "domain:twitch.tv", "domain:ttvnw.net"]
# список заблокированных РКН ресурсов (no-russia-hosts), обновляется sub-update
BLOCKED_EXTRA_FILE = "/usr/local/etc/xray/blocked-extra.txt"

def blocked_domains():
    doms = list(BLOCKED_LEFT)
    try:
        with open(BLOCKED_EXTRA_FILE) as f:
            for line in f:
                line = line.strip().lower()
                if line and not line.startswith("#"):
                    doms.append("domain:" + line)
    except FileNotFoundError:
        pass
    return BLOCKED_BASE + doms

def find_gemini_idx(servers):
    for i, s in enumerate(servers):
        if "GEMINI" in s["name"].upper():
            return i
    return -1

# ---------- hysteria2 через sing-box сайдкар ----------
# xray не умеет hysteria2 -> поднимаем sing-box с SOCKS-инбаундами на 127.0.0.1,
# xray шлёт такой трафик socks-outbound-ом на нужный порт
HY2_PORT_BASE = 12080
SINGBOX_CFG = "/usr/local/etc/sing-box/config.json"

def ob_for(s, tag, plan):
    """xray-outbound для сервера; hysteria2 -> SOCKS на sing-box (записывается в plan)"""
    if "hy2" in s:
        port = HY2_PORT_BASE + len(plan)
        plan[tag] = (port, s["hy2"])
        return {"protocol": "socks",
                "settings": {"servers": [{"address": "127.0.0.1", "port": port}]},
                "tag": tag}
    ob = dict(s["outbound"], tag=tag)
    # Fragment the VPN ClientHello through a freedom outbound to avoid SNI DPI.
    rs = ob.get("streamSettings")
    if rs is not None:
        rs = dict(rs)
        so = dict(rs.get("sockopt") or {})
        so["dialerProxy"] = "frag"
        rs["sockopt"] = so
        ob["streamSettings"] = rs
    return ob

def write_singbox(plan):
    if not plan:
        subprocess.run("systemctl stop sing-box", shell=True, capture_output=True)
        return
    inbounds, outbounds, rules = [], [], []
    for tag, (port, hy2) in plan.items():
        inbounds.append({"type": "socks", "tag": "in-" + tag,
                         "listen": "127.0.0.1", "listen_port": port})
        outbounds.append({"type": "hysteria2", "tag": "hy-" + tag,
                          "server": hy2["address"], "server_port": hy2["port"],
                          "password": hy2["password"],
                          "tls": {"enabled": True,
                                  "server_name": hy2.get("sni") or hy2["address"],
                                  "alpn": ["h3"]}})
        rules.append({"inbound": "in-" + tag, "outbound": "hy-" + tag})
    outbounds.append({"type": "direct", "tag": "direct"})
    cfg = {"log": {"level": "warn"}, "inbounds": inbounds,
           "outbounds": outbounds, "route": {"rules": rules, "final": "direct"}}
    tmp = SINGBOX_CFG + ".tmp"
    with open(tmp, "w") as f:
        json.dump(cfg, f, indent=1)
    os.replace(tmp, SINGBOX_CFG)
    subprocess.run("systemctl enable sing-box && systemctl restart sing-box",
                   shell=True, capture_output=True)

def full_config(main_s, mode, gemini_s=None, routes=None):
    """mode: 'full' — всё через VPN; 'bypass' — только заблокированное через VPN, остальное напрямую.
    main_s=None — прямой доступ (VPN выкл). routes: {категория: idx|-1}.
    Возвращает (config, plan) — plan: {tag: (port, hy2)} для sing-box."""
    routes = routes or {}
    outbounds = []
    rules = []
    plan = {}
    gemini_tag = "main"
    outbounds.append({"protocol": "freedom", "tag": "direct"})
    outbounds.append({"protocol": "freedom", "tag": "frag",
                      "settings": {"fragment": {"packets": "tlshello",
                                                    "length": "50-100", "interval": "10-20"}}})
    # отдельный outbound для YouTube: SO_MARK -> только эти пакеты попадают в NFQUEUE zapret,
    # VPN и российские сайты nfqws не трогает вовсе
    outbounds.append({"protocol": "freedom", "tag": "yt",
                      "streamSettings": {"sockopt": {"mark": ZAPRET_MARK}}})
    if main_s is None:
        outbounds.append({"protocol": "freedom", "tag": "main"})
    else:
        outbounds.append(ob_for(main_s, "main", plan))

    # Внутренний DNS xray (127.0.0.1:53 -> dnsmasq/stubby) всегда напрямую.
    # В режиме "full" дефолтный outbound — main (VPN), и без этого правила
    # резолв доменов вне явных списков уходил на 127.0.0.1:53 удалённого
    # VPN-сервера: каждый новый домен ждал ~4 с таймаута -> «нет интернета».
    rules.append({"type": "field", "ip": ["127.0.0.0/8"], "outboundTag": "direct"})

    # Проверки связности Android — всегда напрямую, до правил категорий,
    # иначе при недоступном VPN Android решит, что «нет интернета».
    rules.append({"type": "field", "domain": ANDROID_CHECK_DOMAINS, "outboundTag": "direct"})

    # один VPN-сервер на всё. YouTube — по выбранному режиму (zapret или VPN),
    # остальные заблокированные — через единственный VPN-сервер.
    ytm = get_yt_mode()
    for cat, doms in CATEGORIES.items():
        # YouTube: режим vpn имеет смысл только когда VPN включён,
        # иначе остаётся обход DPI через zapret.
        if cat == "youtube":
            tag = "main" if (ytm == "vpn" and main_s is not None) else "yt"
        else:
            tag = "main"
        rules.append({"type": "field", "domain": doms, "outboundTag": tag})

    rules.append({"type": "field", "domain": RU_DIRECT, "outboundTag": "direct"})
    if mode == "bypass":
        rules.append({"type": "field", "domain": blocked_domains(), "outboundTag": "main"})
        rules.append({"type": "field", "ip": BLOCKED_IPS, "outboundTag": "main"})
        first = "direct"
    else:
        first = "main"
    rules.append({"type": "field", "ip": RU_IPS, "outboundTag": "direct"})
    # первым должен быть дефолтный outbound
    outbounds.sort(key=lambda o: 0 if o["tag"] == first else 1)

    return {
        "log": {"loglevel": "warning"},
        # Resolve through local dnsmasq/stubby instead of the ISP resolver.
        "dns": {"servers": ["127.0.0.1"]},
        "inbounds": [
            {"listen": "0.0.0.0", "port": 10808, "protocol": "socks", "settings": {"udp": True}},
            {"listen": "0.0.0.0", "port": 10809, "protocol": "http"},
            {
                "listen": "0.0.0.0", "port": 12345, "protocol": "dokodemo-door",
                "settings": {"network": "tcp,udp", "followRedirect": True},
                "sniffing": {"enabled": True, "destOverride": ["http", "tls"]},
            },
        ],
        "outbounds": outbounds,
        "routing": {"domainStrategy": "IPIfNonMatch", "rules": rules},
    }, plan

def apply_server(i, mode="bypass"):
    servers = load_servers()
    if i < 0 or i >= len(servers):
        raise ValueError("нет такого сервера")
    gi = find_gemini_idx(servers)
    gemini_s = servers[gi] if (gi >= 0 and gi != i) else None
    cfg, plan = full_config(servers[i], mode, gemini_s, load_routes())
    _test_and_apply(cfg, plan)
    set_active(i, mode)
    return servers[i]["name"]

def apply_direct():
    """xray продолжает слушать 12345/10808/10809, но гонит трафик напрямую (без VPN)"""
    cfg, plan = full_config(None, "full", None, {c: -1 for c in CATEGORIES})
    _test_and_apply(cfg, plan)
    set_active(-1)

def disconnect():
    try:
        apply_direct()
    except Exception:
        # если сменить конфиг не вышло — хотя бы не оставлять повисшим
        subprocess.run(["systemctl", "disable", "--now", "xray"], capture_output=True)
        set_active(-1)

def reconnect():
    i, mode = get_active()
    if i < 0:
        raise ValueError("нечего включать — выбери сервер")
    servers = load_servers()
    if i >= len(servers):
        raise ValueError("сервер из списка пропал")
    return apply_server(i, mode) + (" (обход)" if mode == "bypass" else " (весь трафик)")

def add_link(link, sub_name=""):
    s = parse_vless(link)
    if not s:
        raise ValueError("не похоже на vless:// ссылку")
    s["sub"] = sub_name
    servers = load_servers()
    for e in servers:
        if e["link"] == link:
            return servers.index(e)
    servers.append(s)
    save_servers(servers)
    return len(servers) - 1

# ---------- subscription fetch (background) ----------

def fetch_sub_sync(url):
    url = url.strip()
    text = None
    try:
        # USER_AGENT из белого списка клиентов подписок; значение проверено на панели.
        req = urllib.request.Request(url, headers={"User-Agent": "v2rayNG/1.8.5", "x-hwid": get_hwid()})
        with urllib.request.urlopen(req, timeout=20) as r:
            text = r.read(4 * 1024 * 1024 + 1).decode("utf-8", "ignore")
        if len(text) > 4 * 1024 * 1024:
            raise ValueError("ответ подписки больше 4 МБ")
    except Exception as e:
        raise ValueError("не скачалась: " + str(e))
    subs = load_subs()
    if url not in subs:
        subs.append(url)
    old_servers = load_servers()
    old_by_link = {e.get("link"): e for e in old_servers if e.get("link")}
    fresh = []
    have = set()
    stripped = text.strip()
    if stripped.startswith("[") or stripped.startswith("{"):
        d = json.loads(stripped)
        if isinstance(d, dict):
            d = [d]
        for o in d:
            remark = (o.get("remarks") or "").strip()
            remark = re.sub(r"\s*➪\s*", " ", remark)
            remark = re.sub(r"\s+", " ", remark).strip()
            cands = [b for b in o.get("outbounds", [])
                     if b.get("protocol") == "vless" and b.get("settings", {}).get("vnext")]
            if not cands:
                # hysteria2-only сервер -> идёт через sing-box сайдкар
                hb = next((b for b in o.get("outbounds", []) if b.get("protocol") == "hysteria"), None)
                if hb:
                    st = hb.get("streamSettings", {})
                    hy = st.get("hysteriaSettings", {})
                    tls = st.get("tlsSettings", {})
                    hy2 = {"address": hb["settings"]["address"],
                           "port": int(hb["settings"]["port"]),
                           "password": hy.get("auth", ""),
                           "sni": tls.get("serverName", "")}
                    key = json.dumps(hb, sort_keys=True)
                    if key not in have:
                        item = {"name": remark or hy2["address"],
                                "link": key, "hy2": hy2, "sub": url}
                        if key in old_by_link:
                            for f in ("ping", "speed"):
                                if f in old_by_link[key]:
                                    item[f] = old_by_link[key][f]
                        fresh.append(item)
                        have.add(key)
                continue
            ob = cands[0]
            rs = ob.get("streamSettings", {})
            if "realitySettings" in rs:
                rs["realitySettings"] = {k: v for k, v in rs["realitySettings"].items()
                                         if k in ("serverName", "publicKey", "shortId", "spiderX")}
            ob2 = {k: ob[k] for k in ("protocol", "settings", "streamSettings") if k in ob}
            key = json.dumps(ob2, sort_keys=True)
            if key in have:
                continue
            item = {"name": remark or ob2["settings"]["vnext"][0]["address"],
                    "link": key, "outbound": ob2, "sub": url}
            if key in old_by_link:
                for f in ("ping", "speed"):
                    if f in old_by_link[key]:
                        item[f] = old_by_link[key][f]
            fresh.append(item)
            have.add(key)
        if not fresh:
            raise ValueError("подписка не дала серверов (лимит устройств? блокировка HWID?)")
    else:
        links = [l for l in decode_subscription(text) if parse_vless(l)]
        if not links:
            raise ValueError("в подписке нет рабочих vless-ссылок")
        for l in links:
            if l in have:
                continue
            s = parse_vless(l)
            s["sub"] = url
            if l in old_by_link:
                for f in ("ping", "speed"):
                    if f in old_by_link[l]:
                        s[f] = old_by_link[l][f]
            fresh.append(s)
            have.add(l)
    if not fresh:
        raise ValueError("подписка не дала серверов")

    # Replace only this subscription after a non-empty response has been parsed.
    first = next((i for i, s in enumerate(old_servers) if s.get("sub") == url), len(old_servers))
    servers = [s for s in old_servers if s.get("sub") != url]
    first = min(first, len(servers))
    for item in reversed(fresh):
        if item.get("link") not in {s.get("link") for s in servers}:
            servers.insert(first, item)

    old_active, active_mode = get_active()
    active_link = old_servers[old_active].get("link") if 0 <= old_active < len(old_servers) else None
    route_links = {}
    for cat, idx in load_routes().items():
        route_links[cat] = old_servers[idx].get("link") if 0 <= idx < len(old_servers) else None

    save_servers(servers)
    save_subs(subs)
    routes = load_routes()
    for cat, link in route_links.items():
        routes[cat] = next((i for i, s in enumerate(servers) if link and s.get("link") == link), -1)
    save_routes(routes)

    new_active = next((i for i, s in enumerate(servers) if active_link and s.get("link") == active_link), -1)
    if new_active < 0 and 0 <= old_active < len(old_servers) and old_servers[old_active].get("sub") == url:
        new_active = next((i for i, s in enumerate(servers) if s.get("sub") == url), -1)
        if new_active >= 0:
            apply_server(new_active, active_mode)
    if new_active >= 0:
        set_active(new_active, active_mode)
    return len(fresh)

def refresh_all_async():
    """Обновить все подписки разом (кнопка в панели)"""
    if not SUB_JOB_LOCK.acquire(False):
        return False
    def job():
        try:
            with JOBS_LOCK:
                JOBS["sub"] = ("Обновляю все подписки...", False)
            total, errs = 0, []
            for u in load_subs():
                try:
                    total += fetch_sub_sync(u)
                except Exception as e:
                    errs.append(str(e)[:80])
            msg = "OK: актуальных серверов: " + str(total)
            if errs:
                msg += "; ошибки: " + "; ".join(errs)
            with JOBS_LOCK:
                JOBS["sub"] = (msg, True)
        finally:
            SUB_JOB_LOCK.release()
    threading.Thread(target=job, daemon=True).start()
    return True

def fetch_sub_async(url):
    if not SUB_JOB_LOCK.acquire(False):
        return False
    def job():
        try:
            with JOBS_LOCK:
                JOBS["sub"] = ("Загружаю подписку...", False)
            n = fetch_sub_sync(url)
            with JOBS_LOCK:
                JOBS["sub"] = ("OK: серверов в подписке: " + str(n), True)
        except Exception as e:
            with JOBS_LOCK:
                JOBS["sub"] = ("Ошибка загрузки подписки: " + str(e), True)
        finally:
            SUB_JOB_LOCK.release()
    threading.Thread(target=job, daemon=True).start()
    return True

def job_status():
    with JOBS_LOCK:
        for k in ("speed", "sub", "apply", "ping"):
            st = JOBS.get(k)
            if st and not st[1]:
                return st
        return JOBS.get("apply") or JOBS.get("speed") or JOBS.get("sub") or JOBS.get("ping")

def apply_async(label, action):
    if not APPLY_JOB_LOCK.acquire(False):
        return False
    with JOBS_LOCK:
        JOBS["apply"] = (label, False)
    def job():
        try:
            result = action()
            msg = "Готово: " + str(result)
        except Exception as e:
            msg = "Ошибка применения: " + str(e)
        finally:
            with JOBS_LOCK:
                JOBS["apply"] = (msg, True)
            APPLY_JOB_LOCK.release()
    try:
        threading.Thread(target=job, daemon=True).start()
    except Exception:
        APPLY_JOB_LOCK.release()
        raise
    return True

# ---------- ping ----------

def ping_one(s):
    if "hy2" in s:
        host, port = s["hy2"]["address"], s["hy2"]["port"]
    else:
        v = s["outbound"]["settings"]["vnext"][0]
        host, port = v["address"], int(v["port"])
    t0 = time.time()
    try:
        with socket.create_connection((host, port), timeout=3):
            return str(int((time.time() - t0) * 1000))
    except Exception:
        return "—"

def ping_all_async():
    def job():
        with JOBS_LOCK:
            JOBS["ping"] = ("Пинганую серверы...", False)
        servers = load_servers()
        with ThreadPoolExecutor(max_workers=12) as ex:
            results = list(ex.map(ping_one, servers))
        for s, r in zip(servers, results):
            s["ping"] = r
        save_servers(servers)
        ok = sum(1 for r in results if r != "—")
        with JOBS_LOCK:
            JOBS["ping"] = ("OK: отвечают {}/{}".format(ok, len(servers)), True)
    threading.Thread(target=job, daemon=True).start()

# ---------- скорость ----------

def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p

def wait_port(port, timeout=5):
    end = time.time() + timeout
    while time.time() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.3):
                return True
        except Exception:
            time.sleep(0.15)
    return False

def speed_one(s, idx):
    """Скачать тестовый файл через конкретный outbound. None — не измерить."""
    if "hy2" in s:
        return None  # hysteria2 идёт через sing-box, отдельный тест не поднимаем
    plan = {}
    ob = ob_for(s, "speed", plan)
    frag = {"protocol": "freedom", "tag": "frag",
            "settings": {"fragment": {"packets": "tlshello", "length": "50-100", "interval": "10-20"}}}
    port = free_port()
    cfg = {"log": {"loglevel": "warning"},
           "dns": {"servers": ["127.0.0.1"]},
           "inbounds": [{"listen": "127.0.0.1", "port": port, "protocol": "socks",
                         "settings": {"udp": False}}],
           "outbounds": [ob, frag],
           "routing": {"domainStrategy": "AsIs", "rules": []}}
    path = "/tmp/speed-%d.json" % idx
    try:
        with open(path, "w") as f:
            json.dump(cfg, f, indent=1)
        os.chmod(path, 0o600)
        p = subprocess.Popen(["/opt/xray/xray", "run", "-c", path],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            if not wait_port(port, 5):
                return None
            r = subprocess.run(["curl", "-sS", "-m", "15", "-o", "/dev/null",
                                "-w", "%{http_code} %{size_download} %{time_total}",
                                "--socks5-hostname", "127.0.0.1:%d" % port, SPEED_URL],
                               capture_output=True, text=True, timeout=22)
            parts = r.stdout.split()
            if r.returncode != 0 or len(parts) != 3:
                return None
            code, size, secs = parts[0], int(parts[1]), float(parts[2])
            if code != "200" or size < 250000 or secs <= 0.05:
                return None
            return round(size * 8 / secs / 1e6, 1)
        finally:
            p.terminate()
            try:
                p.wait(timeout=5)
            except Exception:
                p.kill()
    except Exception:
        return None
    finally:
        try:
            os.remove(path)
        except Exception:
            pass

def speed_all_async():
    if not SPEED_JOB_LOCK.acquire(False):
        return False
    def job():
        try:
            servers = load_servers()
            with JOBS_LOCK:
                JOBS["speed"] = ("Проверяю доступность серверов...", False)
            with ThreadPoolExecutor(max_workers=12) as ex:
                pings = list(ex.map(ping_one, servers))
            for s, p in zip(servers, pings):
                s["ping"] = p
                if "hy2" in s or p == "—":
                    s["speed"] = None
            save_servers(servers)
            cand = [i for i, s in enumerate(servers) if "hy2" not in s and s.get("ping") != "—"]
            total = len(cand)
            if total:
                with ThreadPoolExecutor(max_workers=3) as ex:
                    futs = {ex.submit(speed_one, servers[i], i): i for i in cand}
                    for n, f in enumerate(as_completed(futs), 1):
                        i = futs[f]
                        servers[i]["speed"] = f.result()
                        with JOBS_LOCK:
                            JOBS["speed"] = ("Скорость %d/%d: %s" % (n, total, servers[i]["name"]), False)
                        save_servers(servers)
            ok = [i for i, s in enumerate(servers) if isinstance(s.get("speed"), (int, float))]
            msg = "OK: скорость измерена у %d/%d (доступно %d)" % (len(ok), len(servers), total)
            with JOBS_LOCK:
                JOBS["speed"] = (msg, True)
        except Exception as e:
            with JOBS_LOCK:
                JOBS["speed"] = ("Ошибка теста скорости: " + str(e), True)
        finally:
            SPEED_JOB_LOCK.release()
    threading.Thread(target=job, daemon=True).start()
    return True

# ---------- watchdog: восстановление связи при падении VPN ----------

def watchdog_enabled():
    try:
        return open(WATCHDOG_FILE).read().strip() != "0"
    except Exception:
        return True

def _http_answer(code):
    # Любой HTTP-ответ (2xx..5xx) значит, что туннель до сервера работает;
    # 000/пусто — сетевой таймаут/отказ.
    return len(code) == 3 and code.isdigit()

def _proxy_ok(url, timeout=10):
    try:
        r = subprocess.run(
            ["curl", "-sk", "-m", str(timeout), "-o", "/dev/null",
             "-w", "%{http_code}", "-x", "http://127.0.0.1:10809", url],
            capture_output=True, text=True, timeout=timeout + 4)
        return _http_answer(r.stdout.strip())
    except Exception:
        return False

def _vpn_health_ok(mode):
    # Проверяем именно трафик, который идёт через outbound main (VPN).
    return _proxy_ok(WATCH_TEST_URL_BYPASS if mode == "bypass" else WATCH_TEST_URL_FULL)

def _probe_server(s, idx, timeout=8):
    """Проверить сервер реальным HTTPS-запросом через временный xray (как speed_one)."""
    if "hy2" in s:
        return False
    path = "/tmp/watchdog-probe-%d-%d.json" % (idx, os.getpid())
    try:
        ob = ob_for(s, "probe", {})
        frag = {"protocol": "freedom", "tag": "frag",
                "settings": {"fragment": {"packets": "tlshello", "length": "50-100", "interval": "10-20"}}}
        port = free_port()
        cfg = {"log": {"loglevel": "warning"},
               "dns": {"servers": ["127.0.0.1"]},
               "inbounds": [{"listen": "127.0.0.1", "port": port, "protocol": "socks",
                             "settings": {"udp": False}}],
               "outbounds": [ob, frag],
               "routing": {"domainStrategy": "AsIs", "rules": []}}
        with open(path, "w") as f:
            json.dump(cfg, f, indent=1)
        os.chmod(path, 0o600)
        p = subprocess.Popen(["/opt/xray/xray", "run", "-c", path],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            if not wait_port(port, 4):
                return False
            r = subprocess.run(["curl", "-sk", "-m", str(timeout), "-o", "/dev/null",
                                "-w", "%{http_code}", "--socks5-hostname",
                                "127.0.0.1:%d" % port,
                                "https://1.1.1.1/cdn-cgi/trace"],
                               capture_output=True, text=True, timeout=timeout + 4)
            return _http_answer(r.stdout.strip())
        finally:
            p.terminate()
            try:
                p.wait(timeout=3)
            except Exception:
                p.kill()
    except Exception:
        return False
    finally:
        try:
            os.remove(path)
        except Exception:
            pass

def _find_working_server(servers, exclude):
    order = [i for i in range(len(servers)) if i != exclude and "hy2" not in servers[i]]
    def rank(i):
        s = servers[i]
        good_speed = isinstance(s.get("speed"), (int, float)) and s["speed"] > 0
        alive_ping = s.get("ping") not in (None, "", "—")
        return (0 if good_speed else 1, 0 if alive_ping else 1, i)
    order.sort(key=rank)
    for start in range(0, len(order), 4):
        batch = order[start:start + 4]
        with ThreadPoolExecutor(max_workers=len(batch)) as ex:
            futs = {ex.submit(_probe_server, servers[i], i): i for i in batch}
            for f in as_completed(futs):
                try:
                    if f.result():
                        return futs[f]
                except Exception:
                    pass
    return -1

def _watchdog_recover(act, mode):
    servers = load_servers()
    if 0 <= act < len(servers) and _probe_server(servers[act], act):
        name = apply_server(act, mode)
        msg = "VPN: переподключил " + name
    else:
        ni = _find_working_server(servers, act)
        if ni >= 0:
            name = apply_server(ni, mode)
            msg = "VPN: сервер не отвечал, переключил на " + name
        else:
            apply_direct()
            msg = "VPN: ни один сервер не отвечает, включил прямой доступ"
    print(time.strftime("%F %T"), "watchdog:", msg, flush=True)
    with JOBS_LOCK:
        JOBS["apply"] = (msg, True)

def watchdog_loop():
    fails = 0
    last_recover = 0.0
    while True:
        time.sleep(WATCHDOG_INTERVAL)
        try:
            if not watchdog_enabled():
                fails = 0
                continue
            act, mode = get_active()
            if act < 0:
                fails = 0
                continue
            # не мешаем ручному применению, тесту скорости и обновлению подписки
            if APPLY_JOB_LOCK.locked() or SPEED_JOB_LOCK.locked() or SUB_JOB_LOCK.locked():
                continue
            if _vpn_health_ok(mode):
                fails = 0
                continue
            fails += 1
            print(time.strftime("%F %T"), "watchdog: проверка VPN не прошла (%d/%d)" % (fails, WATCHDOG_FAILS), flush=True)
            if fails < WATCHDOG_FAILS or time.time() - last_recover < 180:
                continue
            fails = 0
            last_recover = time.time()
            if not APPLY_JOB_LOCK.acquire(False):
                continue
            try:
                with JOBS_LOCK:
                    JOBS["apply"] = ("Проверяю VPN-серверы...", False)
                _watchdog_recover(act, mode)
            except Exception as e:
                print(time.strftime("%F %T"), "watchdog error:", e, flush=True)
                with JOBS_LOCK:
                    JOBS["apply"] = ("Watchdog: ошибка " + str(e)[:120], True)
            finally:
                APPLY_JOB_LOCK.release()
        except Exception as e:
            print(time.strftime("%F %T"), "watchdog error:", e, flush=True)

# ---------- page ----------

def esc(s):
    return str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")

def page(msg="", msgok=True):
    ip = sh("hostname -I | awk '{print $1}'")
    eth = sh("ip -4 addr show eth0 2>/dev/null | grep inet | awk '{print $2}'")
    xray = sh("systemctl is-active xray")
    up = sh("uptime -p")
    load1 = sh("cut -d' ' -f1 /proc/loadavg")
    mem = sh("free -m | awk '/Mem:/{print $3\"/\"$2}'")
    disk = sh("df -h / | awk 'NR==2{print $3\"/\"$2\" \"$5}'")
    temp = sh("awk '{printf \"%.0f\", $1/1000}' /sys/class/thermal/thermal_zone0/temp")
    servers = load_servers()
    subs = load_subs()
    act, cur_mode = get_active()
    running = any(not j[1] for j in [job_status() or ("", True)] )
    auto = '<meta http-equiv="refresh" content="3">' if running else ""

    connected = (0 <= act < len(servers)) and xray == "active"
    cur = ""
    if 0 <= act < len(servers):
        cur = esc(servers[act]["name"])
    if connected:
        xstate, xdot = "подключён", "dot-ok"
    elif xray == "active":
        xstate, xdot = "прямой доступ", "dot-wn"
    else:
        xstate, xdot = esc(xray), "dot-bd"

    # toggle button
    if connected:
        toggle = '<form class=inline method=post><button class="danger big" name=disconnect value=1>Отключить VPN</button></form>'
    else:
        toggle = '<form class=inline method=post><button class="okbtn big" name=reconnect value=1>Включить VPN</button></form>'

    # subscription chips
    chips = ""
    for n, u in enumerate(subs, 1):
        cnt = sum(1 for s in servers if s.get("sub") == u)
        chips += ('<div class=card><div class=row><div><b>Подписка ' + str(n) + '</b> ' +
                  '<small>· ' + str(cnt) + ' серверов</small></div>' +
                  '<form class=inline method=post><button class=danger name=delsub value="' + str(n - 1) + '">Удалить</button></form></div></div>')
    if not subs:
        chips = '<p class=hint>Подписок нет.</p>'

    # server cards
    cards = ""
    for i, s in enumerate(servers):
        if s.get("sub"):
            addr = "из подписки"
        elif "hy2" in s:
            addr = s["hy2"]["address"] + ":" + str(s["hy2"]["port"]) + " (hy2)"
        else:
            v = s["outbound"]["settings"]["vnext"][0]
            addr = v["address"] + ":" + str(v["port"])
        on = (i == act and connected)
        cls = "card srv" + (" on" if on else "")
        ping = s.get("ping")
        if on:
            right = '<span class=badge>ПОДКЛЮЧЕНО</span>'
        else:
            right = ('<button name=use value="' + str(i) + ':bypass">Обход</button>'
                     '<button class=primary name=use value="' + str(i) + ':full">Весь трафик</button>')
        if ping:
            right += '<span class=ping>' + esc(ping) + ' мс</span>'
        speed = s.get("speed")
        if isinstance(speed, (int, float)):
            right += '<span class=speed>' + ("%.1f" % speed) + ' Мбит/с</span>'
        cards += ('<div class="' + cls + '"><div class=row><div><div class=srvname>' + esc(s["name"]) +
                  '</div><div class=srvaddr>' + esc(addr) + '</div></div>' +
                  '<form class="inline actions" method=post>' + right + '</form></div></div>')
    if not servers:
        cards = '<p class=hint>Серверов нет — добавь ссылку или подписку ниже.</p>'

    # zapret (обход DPI для YouTube)
    zst = sh("systemctl is-active zapret")
    zstrat = zapret_strategy()
    zopts = "".join('<option value="' + k + '"' + (" selected" if k == zstrat else "") + '>' + esc(t) + '</option>'
                    for k, t in ZAPRET_STRATEGIES)
    zbadge = '<span class="badge">АКТИВЕН</span>' if zst == "active" else '<span class="badge" style="background:rgba(248,81,73,.16);color:#ff9d97;border-color:rgba(248,81,73,.4)">' + esc(zst) + '</span>'
    ytcur = get_yt_mode()
    ytbtns = ('<form method=post style="margin-top:8px;display:flex;flex-wrap:wrap;gap:8px;align-items:center">'
              '<span style="font-size:13px;color:var(--mu)">YouTube:</span>'
              '<button name=ytmode value=zapret' + (' class=okbtn' if ytcur == "zapret" else '') + '>через zapret</button>'
              '<button name=ytmode value=vpn' + (' class=okbtn' if ytcur == "vpn" else '') + '>через VPN</button>'
              '<span class=srvaddr style="margin-left:2px">' + ('обход DPI' if ytcur == "zapret" else 'основной VPN-сервер') + '</span></form>')
    zapret_html = ('<h2>Zapret <small style="text-transform:none;letter-spacing:0;font-weight:400">· YouTube: zapret или VPN</small></h2>'
                   '<div class=card><div class=row><div><div class=srvname>Обход DPI ' + zbadge + '</div>'
                   '<div class=srvaddr>nfqws видит только YouTube-трафик (mark ' + str(ZAPRET_MARK) + '), VPN и RU-сайты не трогает</div></div></div>'
                   + ytbtns +
                   '<form method=post style="margin-top:10px;display:flex;flex-wrap:wrap;gap:8px;align-items:center">'
                   '<select name="strategy" style="flex:1;min-width:180px;margin:0">' + zopts + '</select>'
                   '<button name=zapret_set value=1>Сменить стратегию</button>'
                   '<button name=zapret_restart value=1>Перезапустить</button></form>'
                   '<form class=inline method=post style="margin-top:8px">'
                   '<button name=zapret_update value=1>Обновить zapret с GitHub</button></form></div>')

    js = job_status()
    jobhtml = ('<p class="job">' + esc(js[0]) + '</p>') if js else ""

    cats_html = ""

    return """<!doctype html><html lang=ru><head><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1">""" + auto + """
<title>MXQ 4K · шлюз</title>
<style>
:root{--bg:#0b0f14;--panel:#141b24;--panel2:#18212c;--bd:#26303c;--tx:#e6edf3;--mu:#8b98a9;--ac:#2f81f7;--ok:#3fb950;--wn:#d29922;--bd2:#f85149}
*{box-sizing:border-box}
body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,system-ui,sans-serif;max-width:720px;margin:0 auto;padding:18px 16px 48px;background:var(--bg);color:var(--tx);line-height:1.5;-webkit-text-size-adjust:100%}
h1{font-size:20px;margin:0;letter-spacing:.2px}
h1 span{color:var(--mu);font-weight:400;font-size:12px;display:block;margin-top:2px}
h2{font-size:12px;letter-spacing:.1em;text-transform:uppercase;color:var(--mu);margin:28px 0 10px;font-weight:700}
.top{display:flex;align-items:flex-start;justify-content:space-between;gap:14px;margin-bottom:16px}
.pill{display:inline-flex;align-items:center;gap:8px;padding:7px 13px;border-radius:999px;font-size:13px;font-weight:600;background:var(--panel);border:1px solid var(--bd);white-space:nowrap}
.pill i{width:8px;height:8px;border-radius:50%;display:block}
.dot-ok{background:var(--ok);box-shadow:0 0 0 4px rgba(63,185,80,.16)}
.dot-wn{background:var(--wn);box-shadow:0 0 0 4px rgba(210,153,34,.16)}
.dot-bd{background:var(--bd2);box-shadow:0 0 0 4px rgba(248,81,73,.16)}
.stats{display:grid;grid-template-columns:repeat(3,1fr);gap:8px}
.stat{background:var(--panel);border:1px solid var(--bd);border-radius:12px;padding:9px 11px;min-width:0}
.stat .k{font-size:10px;letter-spacing:.07em;text-transform:uppercase;color:var(--mu);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.stat .v{font-size:14px;font-weight:600;margin-top:2px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.msg{border-radius:10px;padding:10px 13px;margin:12px 0;font-size:14px}
.ok{background:rgba(63,185,80,.12);border:1px solid rgba(63,185,80,.35)}
.err{background:rgba(248,81,73,.12);border:1px solid rgba(248,81,73,.4)}
.job{background:rgba(47,129,247,.12);border:1px solid rgba(47,129,247,.35);border-radius:10px;padding:10px 13px;margin:12px 0;font-size:14px}
.hint{color:var(--mu);font-size:13px}
.card{background:var(--panel);border:1px solid var(--bd);border-radius:12px;padding:12px 14px;margin:8px 0}
.card.srv.on{border-color:rgba(63,185,80,.55);background:linear-gradient(180deg,rgba(63,185,80,.10),var(--panel))}
.row{display:flex;justify-content:space-between;align-items:center;gap:12px}
.srvname{font-weight:600;font-size:15px}
.srvaddr{color:var(--mu);font-size:12px;word-break:break-all}
.suburl{word-break:break-all}
.catname{font-weight:600}
.actions{display:flex;flex-wrap:wrap;gap:6px;justify-content:flex-end;align-items:center}
.badge{background:rgba(63,185,80,.16);color:#7ee2a0;border:1px solid rgba(63,185,80,.4);border-radius:999px;padding:4px 11px;font-size:11px;font-weight:700;letter-spacing:.05em;white-space:nowrap}
.ping{color:#7fd4c1;font-size:12px;font-weight:600}
.speed{color:#d2a8ff;font-size:12px;font-weight:600}
small{color:var(--mu)}
input{width:100%;padding:12px 13px;margin:6px 0;font-size:15px;border-radius:10px;border:1px solid var(--bd);background:var(--panel2);color:var(--tx)}
input:focus{outline:none;border-color:var(--ac);box-shadow:0 0 0 3px rgba(47,129,247,.2)}
select{width:100%;padding:10px 11px;margin:6px 0;font-size:14px;border-radius:10px;border:1px solid var(--bd);background:var(--panel2);color:var(--tx)}
button{padding:9px 16px;background:#2a3441;color:var(--tx);border:1px solid var(--bd);border-radius:9px;font-size:14px;font-weight:600;cursor:pointer;white-space:nowrap;transition:filter .15s,transform .05s}
button:hover{filter:brightness(1.15)}
button:active{transform:translateY(1px)}
button.primary{background:var(--ac);border-color:transparent;color:#fff}
button.okbtn{background:#238636;border-color:transparent;color:#fff}
button.danger{background:#8e2420;border-color:transparent;color:#fff}
button.big{width:100%;padding:13px;font-size:15px}
form.inline{margin:0}
details{background:var(--panel);border:1px solid var(--bd);border-radius:12px;padding:12px 14px;margin:12px 0}
summary{cursor:pointer;font-weight:600}
code{background:var(--panel2);padding:1px 6px;border-radius:5px;font-size:13px}
ol{padding-left:20px}
@media(max-width:430px){.stats{grid-template-columns:repeat(2,1fr)}.top{flex-direction:column;gap:10px}}
</style></head><body>
<div class=top>
  <h1>MXQ 4K шлюз<span>Rockchip RK3229 · VPN gateway</span></h1>
  <div class=pill><i class="' + xdot + '"></i>""" + xstate + """</div>
</div>
""" + (('<div class="msg ' + ("ok" if msgok else "err") + '">' + esc(msg) + '</div>') if msg else "") + jobhtml + """
<div class=stats>
  <div class=stat><div class=k>IP (кабель)</div><div class=v>""" + esc(eth) + """</div></div>
  <div class=stat><div class=k>Нагрузка</div><div class=v>""" + esc(load1) + """</div></div>
  <div class=stat><div class=k>ОЗУ</div><div class=v>""" + esc(mem) + """ МБ</div></div>
  <div class=stat><div class=k>Диск (SD)</div><div class=v>""" + esc(disk) + """</div></div>
  <div class=stat><div class=k>Температура</div><div class=v>""" + esc(temp) + """ °C</div></div>
  <div class=stat><div class=k>Uptime</div><div class=v>""" + esc(up) + """</div></div>
</div>
<div style="margin:14px 0 6px">""" + toggle + """</div>
<p class=hint style="margin:10px 0 0">SOCKS5 <b>""" + esc(ip) + """:10808</b> · HTTP <b>""" + esc(ip) + """:10809</b> · сервер: <b>""" + (cur or "—") + """</b>""" + ((" · " + ("обход" if cur_mode == "bypass" else "весь трафик")) if connected else "") + """</p>
<h2>Подписки</h2>
""" + chips + """
<form method=post><input name=link placeholder="vless://... или https://... (подписка)" autocomplete=off>
<button class="primary big" type=submit>Добавить</button></form>
<div class=actions style="margin-top:8px;justify-content:flex-start">
<form class=inline method=post><button name=refresh value=1>Обновить подписки</button></form>
<form class=inline method=post><button class=danger name=clear value=1>Удалить всё</button></form>
</div>
<h2>Серверы <small style="text-transform:none;letter-spacing:0;font-weight:400">· """ + str(len(servers)) + """ шт.</small></h2>
<form class=inline method=post style="margin-bottom:10px;display:flex;flex-wrap:wrap;gap:8px;align-items:center">
<button name=ping value=1>Тест пинга</button>
<button name=speed value=1>Тест скорости</button>
</form>
""" + cards + """
""" + zapret_html + """
<details><summary>Как настроить шлюз на устройстве</summary>
<p>Чтобы <b>весь</b> трафик устройства шёл через VPN:</p>
<ol>
<li>Задай устройству статический IP <code>192.168.3.x</code> (свободный, не .59), маска <code>255.255.255.0</code>.</li>
<li>Шлюз (gateway): <code>""" + esc(ip) + """</code> — это IP приставки.</li>
<li>DNS: любой, например <code>1.1.1.1</code> (перехватывается туннелем).</li>
</ol>
<p>Проверка: открой <code>2ip.ru</code> — страна должна смениться на страну VPN-сервера.</p>
<p>На Android: Wi-Fi → сеть → Дополнительно → IP «Статический».<br>
На Windows: Параметры адаптера → IPv4 → вручную.</p>
<p>Вернуть обычный интернет — снова включи DHCP на устройстве.</p>
</details>
</body></html>"""

class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self._send(page())

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        data = urllib.parse.parse_qs(self.rfile.read(length).decode())
        msg, ok = "", True
        try:
            if data.get("disconnect"):
                msg = "Отключение запущено" if apply_async("Отключаю VPN...", disconnect) else "Применение уже выполняется"
            elif data.get("reconnect"):
                msg = "Подключение запущено" if apply_async("Подключаю VPN...", reconnect) else "Применение уже выполняется"
            elif data.get("delsub"):
                try:
                    si = int(data.get("delsub", ["-1"])[0])
                except ValueError:
                    si = -1
                subs = load_subs()
                if not (0 <= si < len(subs)):
                    raise ValueError("подписка не найдена")
                u = subs[si]
                old_i, old_mode = get_active()
                subs.remove(u)
                save_subs(subs)
                servers = load_servers()
                old_link = servers[old_i].get("link") if 0 <= old_i < len(servers) else None
                removed = sum(1 for s in servers if s.get("sub") == u)
                old_routes = load_routes()
                route_links = {
                    cat: servers[idx].get("link") if 0 <= idx < len(servers) else None
                    for cat, idx in old_routes.items()
                }
                servers = [s for s in servers if s.get("sub") != u]
                save_servers(servers)
                save_routes({
                    cat: next((i for i, s in enumerate(servers) if s.get("link") == link), -1)
                    for cat, link in route_links.items()
                })
                replacement = next((i for i, s in enumerate(servers) if s.get("link") == old_link), -1)
                if replacement >= 0:
                    action = lambda: apply_server(replacement, old_mode)
                elif servers:
                    action = lambda: apply_server(0, "bypass")
                else:
                    action = apply_direct
                started = apply_async("Переключаю сервер после удаления подписки...", action)
                msg = "Подписка удалена, серверов убрано: " + str(removed) + ("; применяю конфиг" if started else "; применение уже выполняется")
            elif data.get("refresh"):
                msg = ("Подписки обновляются в фоне, страница обновится" if refresh_all_async()
                       else "Обновление уже выполняется")
            elif data.get("clear"):
                save_servers([])
                save_subs([])
                disconnect()
                msg = "Всё очищено"
            elif data.get("ping"):
                ping_all_async()
                msg = "Пинг запущен, страница обновится"
            elif data.get("speed"):
                msg = ("Тест скорости запущен, страница обновится" if speed_all_async()
                       else "Тест скорости уже выполняется")
            elif data.get("zapret_set"):
                name = data.get("strategy", ["general"])[0]
                msg = ("Меняю стратегию zapret на " + name + "..." if
                       apply_async("Меняю стратегию zapret на " + name + "...",
                                   lambda n=name: set_zapret_strategy(n))
                       else "Подождите: другое применение уже выполняется")
            elif data.get("zapret_restart"):
                msg = ("Перезапускаю zapret..." if
                       apply_async("Перезапускаю zapret...", restart_zapret)
                       else "Подождите: другое применение уже выполняется")
            elif data.get("zapret_update"):
                msg = ("Обновление zapret запущено, страница обновится"
                       if apply_async("Обновляю zapret с GitHub...", zapret_update)
                       else "Подождите: другое применение уже выполняется")
            elif data.get("ytmode"):
                m = data.get("ytmode", ["zapret"])[0]
                if m not in ("zapret", "vpn"):
                    raise ValueError("неизвестный режим YouTube")
                label = "Переключаю YouTube на " + ("VPN..." if m == "vpn" else "zapret...")
                msg = (label if apply_async(label, lambda m=m: apply_yt_mode(m))
                       else "Подождите: другое применение уже выполняется")
            elif data.get("cat"):
                cat = data.get("cat", [""])[0]
                if cat not in CATEGORIES:
                    raise ValueError("неизвестная категория")
                routes = load_routes()
                routes[cat] = int(data.get("srv", ["-1"])[0])
                save_routes(routes)
                act, _ = get_active()
                if act >= 0:
                    started = apply_async("Применяю сервер категории...", reconnect)
                    msg = CATEGORY_TITLES[cat] + (": сервер сохранён, применяю" if started else ": сохранено, другое применение уже выполняется")
                else:
                    msg = CATEGORY_TITLES[cat] + ": сервер сохранён (применится при включении VPN)"
            elif data.get("use"):
                v = data["use"][0]
                si, _, m = v.partition(":")
                si, mode = int(si), (m or "bypass")
                servers = load_servers()
                name = servers[si]["name"] if 0 <= si < len(servers) else "сервер"
                label = "Переключаю на " + name + "..."
                msg = (label if apply_async(label, lambda: apply_server(si, mode))
                       else "Подождите: конфигурация уже применяется")
            elif data.get("link"):
                link = data.get("link", [""])[0].strip()
                if link.startswith("http"):
                    msg = ("Подписка загружается в фоне..." if fetch_sub_async(link)
                           else "Дождитесь завершения текущего обновления")
                else:
                    i = add_link(link)
                    msg = "Добавлено и подключено: " + apply_server(i)
        except Exception as e:
            msg, ok = str(e), False
        self._send(page(msg, ok))

    def _send(self, body):
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(body.encode("utf-8"))

    def log_message(self, *a):
        pass

class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

def main():
    threading.Thread(target=watchdog_loop, daemon=True).start()
    Server(("0.0.0.0", 8080), H).serve_forever()

if __name__ == "__main__":
    main()
