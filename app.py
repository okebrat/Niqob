#!/usr/bin/env python3
"""Domen proxy panel: Caddy reverse proxy (avtomatik SSL). Faqat standart kutubxona."""
import base64, hashlib, hmac, html, http.client, ipaddress, json, os, re, secrets, shutil, socket, ssl, subprocess, sys, tempfile, textwrap, threading, time, urllib.parse, urllib.request, zlib
from concurrent.futures import ThreadPoolExecutor, wait
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import stats

BASE = Path(__file__).resolve().parent
DATA = Path(os.getenv("DATA_FILE", BASE / "domains.json"))
CONF_DIR = Path(os.getenv("CADDY_CONF_DIR", "/etc/caddy/panel"))
CADDYFILE = os.getenv("CADDYFILE", "/etc/caddy/Caddyfile")
CERTS = Path(os.getenv("CERT_DIR", "/etc/caddy/panel-certs"))   # foydalanuvchi sertifikatlari
DRY = os.getenv("DRY_RUN") == "1"          # sinov rejimi: caddy chaqirilmaydi
USER = os.getenv("PANEL_USER", "admin")
PASSWORD = os.getenv("PANEL_PASSWORD", "")
DOMAIN_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$")

ANUBIS_PORT = 8923      # Caddy -> Anubis
BACKEND_PORT = 8924     # Anubis -> Caddy (ichki) -> origin
PANEL_LANG = os.getenv("PANEL_LANG", "en")   # Telegram xabarlari tili: uz, en, ru, kk, uk, be

def L(uz, en, ru, kk, uk, be):
    """Panelda oxirgi tanlangan til; tanlanmagan bo'lsa PANEL_LANG."""
    try:
        lang = LANG_FILE.read_text().strip()
    except OSError:
        lang = PANEL_LANG
    return {"uz": uz, "ru": ru, "kk": kk, "uk": uk, "be": be}.get(lang, en)

def set_lang(lang):
    if lang in LANGS:
        LANG_FILE.write_text(lang)
lock = threading.Lock()
anubis_lock = threading.Lock()
CF_FILE = DATA.parent / "cloudflare-ips.txt"
LANG_FILE = DATA.parent / "lang.txt"
TG_FILE = DATA.parent / "telegram.json"     # panelda kiritilgan Telegram sozlamasi
CF_URLS = ("https://www.cloudflare.com/ips-v4", "https://www.cloudflare.com/ips-v6")
ANUBIS_ENV = Path("/etc/anubis/panel.env")
POLICY = Path(os.getenv("POLICY_PATH", "/etc/anubis/panel-policy.yaml"))
WAF_FILE = DATA.parent / "waf.json"          # paneldagi "WAF" oynasi; update-bots.py shundan qoida tuzadi
# bot -> standart holati (True: tekshiruvsiz o'tadi). Nomlar update-bots.py dagi bilan bir xil
BOTS = {"google": True, "bing": True, "yandex": True, "duckduckgo": True, "apple": True, "pagespeed": True,
        "ai-search": True, "social": True, "ai-training": False, "google-ads": False, "baidu": False, "check-host": False}
BOT_GROUP = {"google-special": "google", "oai-search": "ai-search", "chatgpt-user": "ai-search", "claude": "ai-search", "perplexity": "ai-search", "social-preview": "social"}
fails = {}       # parol taxmin qilishga qarshi: ip -> [urinishlar, blok tugash vaqti]
alerts = {}      # domen -> {"fails": n, "down": bool}
monitor = {}
domains = json.loads(DATA.read_text()) if DATA.exists() else {}
for d in domains.values():
    d.pop("word", None)          # eski "kalit so'z": endi monitoring xatoni o'zi topadi

SESSIONS = DATA.parent / "sessions.json"     # faqat tokenlarning xeshi saqlanadi

def token_key(token):
    # parol o'zgarsa, barcha eski sessiyalar o'z-o'zidan bekor bo'ladi
    return hmac.new(f"{USER}:{PASSWORD}".encode(), token.encode(), hashlib.sha256).hexdigest()

def load_sessions():
    try:
        return {k: v for k, v in json.loads(SESSIONS.read_text()).items() if v > time.time()}
    except (OSError, ValueError):
        return {}

sessions = load_sessions()

def save_sessions():
    for k in [k for k, v in list(sessions.items()) if v <= time.time()]:
        sessions.pop(k, None)
    tmp = SESSIONS.with_suffix(".tmp")
    tmp.touch(mode=0o600)
    tmp.write_text(json.dumps(sessions))
    tmp.replace(SESSIONS)

def save():
    tmp = DATA.with_suffix(".tmp")
    tmp.write_text(json.dumps(domains, indent=2))
    tmp.replace(DATA)

def run(*cmd):
    if DRY:
        return
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
    if p.returncode:
        raise RuntimeError((p.stderr or p.stdout).strip()[-600:])

def tg_load():
    """Panelda saqlangan sozlama; bo'lmasa /etc/niqob.env dagi TG_TOKEN/TG_CHAT."""
    if TG_FILE.exists():
        return json.loads(TG_FILE.read_text())
    return {"token": os.getenv("TG_TOKEN", ""), "chat": os.getenv("TG_CHAT", "")}

def tg_call(token, method, params=None):
    data = urllib.parse.urlencode(params or {}).encode()
    try:
        with urllib.request.urlopen(f"https://api.telegram.org/bot{token}/{method}", data, timeout=10) as r:
            return json.load(r)["result"]
    except Exception as e:
        print("Telegram xatosi:", type(e).__name__, file=sys.stderr)   # token logga tushmasin
        return None

def notify(text, cfg=None):
    """Telegramga xabar yuboradi. Muvaffaqiyatli bo'lsa True."""
    cfg = cfg or tg_load()
    if not (cfg["token"] and cfg["chat"]):
        return False
    return tg_call(cfg["token"], "sendMessage", {"chat_id": cfg["chat"], "text": text}) is not None

def tg_write(cfg):
    tmp = TG_FILE.with_suffix(".tmp")
    tmp.touch(mode=0o600)
    tmp.chmod(0o600)
    tmp.write_text(json.dumps(cfg))
    tmp.replace(TG_FILE)

TOKEN_RE = re.compile(r"\d{5,20}:[A-Za-z0-9_-]{30,80}")
CHAT_RE = re.compile(r"-?\d{1,20}|@[A-Za-z0-9_]{4,32}")

def tg_save(body):
    """Panel orqali sozlash. Sinov xabari ketsagina saqlanadi."""
    if body.get("remove"):
        return tg_write({"token": "", "chat": ""})
    old = tg_load()
    token = str(body.get("token") or "").strip() or old["token"]
    chat = str(body.get("chat") or "").strip()
    if not TOKEN_RE.fullmatch(token):
        raise ValueError("Bot tokeni noto'g'ri")
    if not chat and token == old["token"]:
        chat = old["chat"]
    if not chat:    # botga yozgan oxirgi shaxsiy chat
        updates = tg_call(token, "getUpdates")
        if updates is None:
            raise ValueError("Telegram tokenni qabul qilmadi")
        chats = [u["message"]["chat"] for u in updates if u.get("message")]
        chats = [c for c in chats if c.get("type") == "private"]
        if not chats:
            raise ValueError("Chat topilmadi. Avval botingizga /start yuboring")
        chat = str(chats[-1]["id"])
    if not CHAT_RE.fullmatch(chat):
        raise ValueError("Chat ID noto'g'ri")
    cfg = {"token": token, "chat": chat}
    if not notify(L("Niqob: Proxy panel — test xabari", "Niqob: Proxy panel — test message", "Niqob: Proxy panel — тестовое сообщение", "Niqob: Proxy panel — сынақ хабарламасы", "Niqob: Proxy panel — тестове повідомлення", "Niqob: Proxy panel — тэставае паведамленне"), cfg):
        raise ValueError("Xabar yuborilmadi. Token va chat ID ni tekshiring")
    tg_write(cfg)

def track(name, state):
    s = alerts.setdefault(name, {"fails": 0, "down": False})
    if state["online"]:
        s["fails"] = 0
        if s["down"] and notify(L(f"✅ Niqob: {name} yana ishlayapti", f"✅ Niqob: {name} is back online", f"✅ Niqob: {name} снова работает", f"✅ Niqob: {name} қайта жұмыс істеп тұр", f"✅ Niqob: {name} знову працює", f"✅ Niqob: {name} зноў працуе")):
            s["down"] = False
    else:
        s["fails"] += 1
        if s["fails"] < 2 or s["down"]:             # bitta tasodifiy xato uchun xabar yo'q
            return
        if "page" in state:
            what = state["page"] or L("bo'sh sahifa", "blank page", "пустая страница", "бос бет", "порожня сторінка", "пустая старонка")
            s["down"] = notify(L(f"🔴 Niqob: {name} ochiladi, lekin sayt o'rnida xato turibdi: {what}",
                                 f"🔴 Niqob: {name} opens, but shows an error instead of the site: {what}",
                                 f"🔴 Niqob: {name} открывается, но вместо сайта ошибка: {what}",
                                 f"🔴 Niqob: {name} ашылады, бірақ сайттың орнында қате тұр: {what}",
                                 f"🔴 Niqob: {name} відкривається, але замість сайту помилка: {what}",
                                 f"🔴 Niqob: {name} адкрываецца, але замест сайта памылка: {what}"))
        else:
            s["down"] = notify(L(f"🔴 Niqob: {name} javob bermayapti", f"🔴 Niqob: {name} is not responding", f"🔴 Niqob: {name} не отвечает", f"🔴 Niqob: {name} жауап бермей тұр", f"🔴 Niqob: {name} не відповідає", f"🔴 Niqob: {name} не адказвае"))

def server_ip():
    if os.getenv("SERVER_IP"):
        return os.getenv("SERVER_IP")
    try:        # public-panel.sh so'ragan ochiq IP: NAT ortida tarmoq kartasidagi IP boshqa bo'ladi
        m = re.match(r"https://([0-9.]+):8443\b", (CONF_DIR / "00-admin.caddy").read_text())
        if m:
            return m[1]
    except OSError:
        pass
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("192.0.2.1", 9))             # paket yuborilmaydi
            return s.getsockname()[0]
    except OSError:
        return ""

PROC = Path("/proc")
_load = {}                                     # oldingi o'lchov: tezlik va CPU farqdan hisoblanadi

def sysinfo():
    """Panel serverining holati /proc dan; faqat panel so'raganda o'qiladi."""
    cpu = [int(x) for x in (PROC / "stat").read_text().split("\n", 1)[0].split()[1:9]]
    mem = dict(l.split(":", 1) for l in (PROC / "meminfo").read_text().splitlines())
    ram_total, ram_free = (int(mem[k].split()[0]) * 1024 for k in ("MemTotal", "MemAvailable"))
    rx = tx = 0
    for line in (PROC / "net/dev").read_text().splitlines()[2:]:
        name, data = line.split(":", 1)
        if name.strip() != "lo":
            f = data.split()
            rx, tx = rx + int(f[0]), tx + int(f[8])
    disk = shutil.disk_usage("/")
    now, total, idle = time.monotonic(), sum(cpu), cpu[3] + cpu[4]
    old = _load.get("sample")
    if not old or now - old[0] >= 2:            # ikki oyna ochiq bo'lsa ham oraliq juda qisqarmasin
        rates = None
        if old and now - old[0] < 60 and total > old[1]:
            dt = now - old[0]
            rates = {"cpu": round(100 * (1 - (idle - old[2]) / (total - old[1]))),
                     "rx": max(0, rx - old[3]) / dt, "tx": max(0, tx - old[4]) / dt}
        _load.update(sample=(now, total, idle, rx, tx), rates=rates)
    return {**(_load["rates"] or {"cpu": None, "rx": None, "tx": None}),
            "ram": [ram_total - ram_free, ram_total], "disk": [disk.used, disk.total]}

def dns_check(name):
    if not DOMAIN_RE.match(name):
        raise ValueError("Domen noto'g'ri")
    try:
        ips = sorted({i[4][0] for i in socket.getaddrinfo(name, 80, socket.AF_INET)})
    except OSError:
        ips = []
    mine, behind = server_ip(), False
    if ips and ips != [mine]:
        try:
            nets = [ipaddress.ip_network(x) for x in cf_ranges()]
            behind = any(ipaddress.ip_address(i) in n for i in ips for n in nets)
        except ValueError:
            pass
    return {"ips": ips, "server": mine, "ok": ips == [mine], "cloudflare": behind}

def other_ipv6(host):
    """Boshqa serverga qaragan AAAA yozuvlari: Let's Encrypt va IPv6'li mehmonlar avval o'sha yoqqa boradi."""
    try:
        return sorted({i[4][0] for i in socket.getaddrinfo(host, 80, socket.AF_INET6) if not is_own_ip(i[4][0])})
    except (OSError, ValueError):
        return []

def covers(name, host):
    if not custom(name):
        return True                                   # sertifikatni Caddy o'zi oladi
    return "does match" in openssl("-in", str(CERTS / name / "fullchain.pem"), "-checkhost", host)

def refresh_cloudflare():
    """Kuniga bir marta: ro'yxat o'zgargan bo'lsa config'larni yangilaydi."""
    if not any(d.get("cf") for d in domains.values()):
        return
    old = cf_ranges()
    if cf_ranges(refresh=True) != old:
        update_confs(lambda name, d: d.get("cf"))

def expiry_loop():
    while True:
        try:
            refresh_cloudflare()
        except Exception as e:
            print("Cloudflare:", e, file=sys.stderr)
        for name, d in list(domains.items()):
            path = CERTS / name / "fullchain.pem"    # faqat o'z sertifikatlari; qolganini Caddy yangilaydi
            try:
                if d["ssl"] and path.exists() and "will not expire" not in openssl("-in", str(path), "-checkend", str(14 * 86400)):
                    notify(L(f"⚠️ Niqob: {name}: SSL muddati 14 kundan kam qoldi yoki tugagan",
                             f"⚠️ Niqob: {name}: SSL expires within 14 days or has expired",
                             f"⚠️ Niqob: {name}: SSL истекает менее чем через 14 дней или уже истёк", f"⚠️ Niqob: {name}: SSL мерзімі 14 күннен аз уақытта бітеді немесе өтіп кеткен", f"⚠️ Niqob: {name}: SSL спливає менш ніж за 14 днів або вже сплив", f"⚠️ Niqob: {name}: тэрмін SSL заканчваецца менш чым праз 14 дзён або ўжо скончыўся"))
            except Exception as e:
                print("SSL tekshiruvi xatosi:", e, file=sys.stderr)
        time.sleep(86400)

def custom(name):
    return (CERTS / name / "fullchain.pem").exists()

def share_with_caddy(name):
    """Caddy 'caddy' foydalanuvchisida ishlaydi: unga faqat o'qish huquqi beriladi."""
    if DRY or not custom(name):
        return
    for path, mode in ((CERTS, 0o750), (CERTS / name, 0o750),
                       (CERTS / name / "fullchain.pem", 0o640), (CERTS / name / "privkey.pem", 0o640)):
        shutil.chown(path, group="caddy")
        path.chmod(mode)

def openssl(*args):
    return subprocess.run(["openssl", "x509", "-noout", *args], capture_output=True, text=True, timeout=10).stdout

def install_cert(name, cert, key):
    """Sertifikat va kalitni tekshirib saqlaydi."""
    cert, key = str(cert).strip() + "\n", str(key).strip() + "\n"
    CERTS.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=CERTS) as tmp:
        c, k = Path(tmp, "fullchain.pem"), Path(tmp, "privkey.pem")
        for path, text in ((c, cert), (k, key)):
            path.touch(mode=0o600)
            path.write_text(text)
        try:
            ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(c, k, password=lambda: "")
        except (ssl.SSLError, ValueError, OSError):
            raise ValueError("Sertifikat yoki kalit noto'g'ri, bir-biriga mos emas yoki kalit parol bilan shifrlangan")
        if "does match" not in openssl("-in", str(c), "-checkhost", name):
            raise ValueError(f"Bu sertifikat {name} domeni uchun emas")
        if "will not expire" not in openssl("-in", str(c), "-checkend", "0"):
            raise ValueError("Sertifikat muddati tugagan")
        (CERTS / name).mkdir(mode=0o700, exist_ok=True)
        c.replace(CERTS / name / "fullchain.pem")
        k.replace(CERTS / name / "privkey.pem")

def cert_info(name):
    if not custom(name):
        return None
    raw = openssl("-in", str(CERTS / name / "fullchain.pem"), "-enddate").strip().split("=", 1)[-1]
    return datetime.fromtimestamp(ssl.cert_time_to_seconds(raw)).strftime("%d.%m.%Y")

certs = {}                # domen -> (tekshirilgan vaqt, sertifikat tugash vaqti yoki None)

def live_cert(name, addr=("127.0.0.1", 443)):
    """Caddy hozir shu domenga berayotgan sertifikat: (tugash vaqti, umumiy muddati). Yaroqlisi bo'lmasa (None, None)."""
    try:
        with socket.create_connection(addr, timeout=5) as raw:
            with ssl.create_default_context().wrap_socket(raw, server_hostname=name) as s:
                cert = s.getpeercert()
                until = ssl.cert_time_to_seconds(cert["notAfter"])
                return until, until - ssl.cert_time_to_seconds(cert["notBefore"])
    except (OSError, ValueError, KeyError):
        return None, None

ssl_wait = {}             # avtomatik sertifikati yo'q domen -> {"since", "next", "here", "asked"}
ssl_told = {}             # domen -> oxirgi ogohlantirish vaqti

def points_here(host, d):
    """DNS shu serverga qaraganmi. Cloudflare rejimida haqiqiy manzil ko'rinmaydi, Cloudflare'ning o'zi ham hisob.
    Boshqa domenga yo'naltirilgan domenda bu rejim yo'q, unda ham Cloudflare yetarli."""
    dns = dns_check(host)
    return bool(dns["ok"] or dns["cloudflare"] and (d.get("cf") or d.get("to")))

def ssl_watch(name, d, until, life):
    """Avtomatik SSL yangilanmasa yoki olinmasa, kuniga ko'pi bilan bir marta ogohlantiradi.
    True: Caddy sertifikat olishga darrov qayta urinishi kerak."""
    now, again = time.monotonic(), False
    if until:
        ssl_wait.pop(name, None)
        # Caddy muddatning 1/3 qismi qolganda yangilaydi; 1/6 qolsa, demak yangilay olmayapti
        if until - time.time() >= life / 6:
            ssl_told.pop(name, None)
            return False
    else:
        w = ssl_wait.setdefault(name, {"since": now, "next": now, "here": None, "asked": False})
        if now < w["next"]:
            return False
        w["next"] = now + 120
        here, before = points_here(main_host(name, d), d), w["here"]
        w["here"] = here
        if not here:                    # DNS hali bu serverga qaramagan: sertifikat bo'lmasligi tabiiy
            w.update(since=now, asked=False)
            return False
        if before is False:             # DNS endigina keldi: Caddy'ning navbatdagi urinishi 6 soatgacha kechikishi mumkin
            w["since"] = now
        if before is False or not w["asked"] and now - w["since"] >= 600:
            w["asked"] = again = True
        if now - w["since"] < 3600:
            return again
    if now - ssl_told.get(name, float("-inf")) < 86400:
        return again
    if until:
        n = max(0, int((until - time.time()) // 86400))
        text = L(f"⚠️ Niqob: {name}: SSL avtomatik yangilanmayapti, {n} kun qoldi. Domen DNS'i shu serverga qaraganini tekshiring",
                 f"⚠️ Niqob: {name}: SSL is not renewing automatically, days left: {n}. Check that the domain's DNS points to this server",
                 f"⚠️ Niqob: {name}: SSL не продлевается автоматически, осталось дней: {n}. Проверьте, что DNS домена указывает на этот сервер",
                 f"⚠️ Niqob: {name}: SSL автоматты түрде жаңартылмай жатыр, {n} күн қалды. Домен DNS-і осы серверге бағытталғанын тексеріңіз",
                 f"⚠️ Niqob: {name}: SSL не подовжується автоматично, залишилося днів: {n}. Перевірте, що DNS домену вказує на цей сервер",
                 f"⚠️ Niqob: {name}: SSL не падаўжаецца аўтаматычна, засталося дзён: {n}. Праверце, што DNS дамена паказвае на гэты сервер")
    else:
        text = L(f"⚠️ Niqob: {name}: SSL sertifikati olinmadi, sayt HTTPS orqali ochilmaydi. ",
                 f"⚠️ Niqob: {name}: no SSL certificate, the site does not open over HTTPS. ",
                 f"⚠️ Niqob: {name}: SSL-сертификат не получен, сайт не открывается по HTTPS. ",
                 f"⚠️ Niqob: {name}: SSL сертификаты алынбады, сайт HTTPS арқылы ашылмайды. ",
                 f"⚠️ Niqob: {name}: SSL-сертифікат не отримано, сайт не відкривається через HTTPS. ",
                 f"⚠️ Niqob: {name}: SSL-сертыфікат не атрыманы, сайт не адкрываецца праз HTTPS. ")
        behind = dns_check(main_host(name, d))["cloudflare"]
        v6 = [] if behind or d.get("cf") else other_ipv6(main_host(name, d))
        if v6:
            text += L(f"AAAA (IPv6) yozuvi boshqa serverga qaragan ({v6[0]}), uni o'chiring",
                      f"The AAAA (IPv6) record points to another server ({v6[0]}), delete it",
                      f"Запись AAAA (IPv6) указывает на другой сервер ({v6[0]}), удалите её",
                      f"AAAA (IPv6) жазбасы басқа серверге бағытталған ({v6[0]}), оны өшіріңіз",
                      f"Запис AAAA (IPv6) вказує на інший сервер ({v6[0]}), видаліть його",
                      f"Запіс AAAA (IPv6) паказвае на іншы сервер ({v6[0]}), выдаліце яго")
        else:
            if behind:                      # haqiqiy manzilni faqat Cloudflare biladi
                text += L("Cloudflare'dagi A yozuvi shu serverga qaraganini tekshiring. ",
                          "Check that the A record in Cloudflare points to this server. ",
                          "Проверьте, что запись A в Cloudflare указывает на этот сервер. ",
                          "Cloudflare-дегі A жазбасы осы серверге бағытталғанын тексеріңіз. ",
                          "Перевірте, що запис A у Cloudflare вказує на цей сервер. ",
                          "Праверце, што запіс A у Cloudflare паказвае на гэты сервер. ")
            text += L("Sababi serverda: journalctl -u caddy", "The reason is on the server: journalctl -u caddy",
                      "Причина на сервере: journalctl -u caddy", "Себебі серверде: journalctl -u caddy",
                      "Причина на сервері: journalctl -u caddy", "Прычына на серверы: journalctl -u caddy")
    if notify(text):
        ssl_told[name] = now
    return again

def ssl_days(name, d):
    """Qolgan kunlar. None: hali tekshirilmagan, -1: sertifikat yo'q yoki yaroqsiz."""
    if not d["ssl"] or name not in certs:
        return None
    until = certs[name][1]
    return -1 if until is None else max(-1, int((until - time.time()) // 86400))

ssl_retry = {"want": False, "last": float("-inf")}

def cert_pass():
    for name, d in list(domains.items()):
        if not d["ssl"]:
            forget_cert(name)
            continue
        at, until = certs.get(name, (float("-inf"), None))
        if time.monotonic() - at < (3600 if until else 30):          # yangi domenda tez-tez, keyin soatda bir
            continue
        until, life = (None, None) if DRY else live_cert(main_host(name, d))
        certs[name] = (time.monotonic(), until)
        try:
            if not DRY and not custom(name) and ssl_watch(name, d, until, life):     # o'z sertifikatlarini expiry_loop kuzatadi
                ssl_retry["want"] = True
        except Exception as e:
            print("SSL kuzatuvi xatosi:", e, file=sys.stderr)
    # hamma kutayotgan domen uchun bitta yangilash; Let's Encrypt chekloviga urilmaslik uchun 30 daqiqada ko'pi bilan bir marta
    if ssl_retry["want"] and time.monotonic() - ssl_retry["last"] >= 1800:
        ssl_retry.update(want=False, last=time.monotonic())
        with lock:
            reload_caddy()

def cert_loop():
    while True:
        try:
            cert_pass()
        except Exception as e:
            print("Sertifikat tekshiruvi xatosi:", e, file=sys.stderr)
        time.sleep(5)

def anubis_up():
    if DRY:
        return True
    try:
        socket.create_connection(("127.0.0.1", ANUBIS_PORT), timeout=2).close()
        # bot qoidalarisiz (standart holda) yoqilmaydi: qidiruv botlari to'silib qolishi mumkin
        return "POLICY_FNAME=" in ANUBIS_ENV.read_text()
    except OSError:
        return False

# Shu matnlar ichida uchraydigan nom bilan ruxsat berilsa, oddiy brauzerlar (va ularga o'xshatilgan botlar) ham o'tib ketadi
BROWSERS = ("mozilla/5.0 (windows nt 10.0; win64; x64) applewebkit/537.36 (khtml, like gecko) chrome/140.0.0.0 safari/537.36 edg/140.0.0.0 opr/120.0.0.0 "
            "mozilla/5.0 (iphone; cpu iphone os 18_0 like mac os x) applewebkit/605.1.15 (khtml, like gecko) version/18.0 mobile/15e148 safari/604.1 "
            "mozilla/5.0 (macintosh; intel mac os x 10_15_7) mozilla/5.0 (x11; linux x86_64; rv:140.0) gecko/20100101 firefox/140.0 "
            "mozilla/5.0 (linux; android 15; k) mozilla/5.0 (compatible; opera")

WAF_BLOCKS = ("hosting", "programs", "vpn")     # serverlar, skriptlar, VPN


def waf_entry(kind, value, deny=False):
    """O'z ruxsatini (yoki taqiqini) tekshiradi va bir xil ko'rinishga keltiradi."""
    value = " ".join(str(value or "").split())
    if kind == "ip":
        try:
            net = ipaddress.ip_network(value, strict=False)
        except ValueError:
            raise ValueError(f"IP manzil noto'g'ri: {value[:60]}")
        if net.prefixlen < (8 if net.version == 4 else 16):
            raise ValueError(f"IP oraliq juda keng: {value[:60]}")
        value = str(net.network_address if net.num_addresses == 1 else net)
    elif kind == "path" and not deny:
        if "://" in value:
            value = urllib.parse.urlsplit(value).path
        elif not value.startswith("/") and bare(value.split("/", 1)[0].lower()) in {bare(n) for n in domains}:
            value = "/" + value.partition("/")[2]          # "sayt.uz/api/" deb yozilgan
        value = "/" + urllib.parse.unquote(re.split(r"[?#]", value, maxsplit=1)[0]).lstrip("/")
        if value == "/":
            raise ValueError("Butun saytga ruxsat berib bo'lmaydi. Sahifa manzilini yozing, masalan /api/")
        if ".." in value or "//" in value or len(value) > 200 or re.search(r"[\s\x00-\x1f]", value):
            raise ValueError(f"Sahifa manzili noto'g'ri: {value[:60]}")
    elif kind == "agent":
        if not 3 <= len(value) <= 100:
            raise ValueError("Bot nomi 3-100 belgi bo'lsin")
        if value.lower() in BROWSERS:
            raise ValueError(f"Bu nom oddiy brauzerlarda ham bor, hamma mehmon to'siladi: {value}" if deny else
                             f"Bu nom oddiy brauzerlarda ham bor, himoya ochilib qoladi: {value}")
    else:
        raise ValueError("Noma'lum amal")
    return {"type": kind, "value": value}

def waf_rules():
    try:
        saved = json.loads(WAF_FILE.read_text())
    except (OSError, ValueError):
        saved = {}
    return {"bots": {**BOTS, **{k: v for k, v in saved.get("bots", {}).items() if k in BOTS}}, "allow": saved.get("allow", []), "deny": saved.get("deny", []),
            **{k: saved.get(k) is True for k in WAF_BLOCKS}}

def waf_named():
    """Faqat nomiga qarab o'tkaziladigan botlar: IP ro'yxati umuman yo'q yoki shu serverga hali yuklanmagan."""
    out = {"social", "ai-training", "check-host"}
    try:
        for b in json.loads(POLICY.read_text())["bots"]:
            name = b.get("name", "")
            if name.startswith("allow-") and b.get("user_agent_regex") and not b.get("remote_addresses") and not b.get("expression"):
                name = name[6:]
                out.add(BOT_GROUP.get(name, name))
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        pass
    return sorted(out & set(BOTS))

def waf_parse(body):
    """Kelgan sozlama -> faylga yoziladigan ko'rinish (standartdan farq qilganlari)."""
    bots, lists = body.get("bots"), {"allow": body.get("allow"), "deny": body.get("deny") or []}
    if not isinstance(bots, dict) or any(not isinstance(rows, list) or len(rows) > 100 for rows in lists.values()):
        raise ValueError("So'rov noto'g'ri")
    own = {"allow": [], "deny": []}
    for k, rows in lists.items():
        for r in rows:
            r = waf_entry(r.get("type"), r.get("value"), k == "deny") if isinstance(r, dict) else None
            if r and k == "deny" and r in own["allow"]:
                raise ValueError(f"Ruxsatda ham, taqiqda ham bor: {r['value']}")
            if r and r not in own[k]:
                own[k].append(r)
    return {"bots": {k: bool(bots[k]) for k in BOTS if k in bots and bool(bots[k]) != BOTS[k]}, "allow": own["allow"],
            **({"deny": own["deny"]} if own["deny"] else {}), **{k: True for k in WAF_BLOCKS if body.get(k) is True}}

def waf_write(data):
    tmp = WAF_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=1))
    tmp.replace(WAF_FILE)

def waf_apply():
    """Qoidalarni qayta tuzadi. Anubis yangisi bilan ishga tushmasa, skript eskisini qaytaradi."""
    if DRY:
        return
    p = subprocess.run([sys.executable, "-I", str(BASE / "update-bots.py")], capture_output=True, text=True, timeout=180,
                       env={**os.environ, "RULES_PATH": str(WAF_FILE), "DOMAINS_PATH": str(DATA)})
    if p.returncode:
        print("WAF qoidalari:", (p.stderr or p.stdout).strip()[-1500:], file=sys.stderr)
        raise ValueError("Qoidalar saqlanmadi, eskilari ishlayapti. Sababi serverda: journalctl -u niqob")

def waf_save(body):
    data = waf_parse(body)
    if not anubis_up():
        raise ValueError("Anubis ishlamayapti. README dagi o'rnatish bo'limiga qarang")
    if not anubis_lock.acquire(blocking=False):
        raise ValueError("Oldingi o'zgarish hali tugamadi, biroz kuting")
    try:
        old = WAF_FILE.read_bytes() if WAF_FILE.exists() else None
        waf_write(data)
        try:
            waf_apply()
        except Exception:
            WAF_FILE.unlink() if old is None else WAF_FILE.write_bytes(old)
            raise
    finally:
        anubis_lock.release()

def install_anubis():
    """Faqat tayyor skriptlarni ishga tushiradi: foydalanuvchidan hech qanday qiymat olinmaydi."""
    if not anubis_lock.acquire(blocking=False):
        raise ValueError("Anubis allaqachon o'rnatilmoqda")
    try:
        # needrestart o'rnatish paytida panelni qayta ishga tushirib yubormasin
        env = {**os.environ, "DEBIAN_FRONTEND": "noninteractive", "NEEDRESTART_SUSPEND": "1"}
        def step(*cmd):
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=600, env=env)
            if p.returncode:
                raise RuntimeError((p.stderr or p.stdout).strip()[-500:])
            return p.stdout.strip()
        with tempfile.TemporaryDirectory() as tmp:
            os.chmod(tmp, 0o755)            # apt fayllarni o'qiy olishi uchun
            arch = step("dpkg", "--print-architecture")
            deb = step(sys.executable, "-I", str(BASE / "get-anubis.py"), arch, tmp)
            step("bash", str(BASE / "install-anubis.sh"), deb)
    finally:
        anubis_lock.release()

def cf_fetch():
    out = []
    for url in CF_URLS:
        req = urllib.request.Request(url, headers={"User-Agent": "niqob"})
        with urllib.request.urlopen(req, timeout=15) as r:
            out += [str(ipaddress.ip_network(x)) for x in r.read().decode().split()]
    if not out:
        raise ValueError("empty list")
    return out

cf_pause = [float("-inf")]

def cf_ranges(refresh=False):
    """Cloudflare IP ro'yxati (rasmiy manbadan, faylda saqlanadi)."""
    if refresh or not CF_FILE.exists():
        if not refresh and time.monotonic() < cf_pause[0]:      # Cloudflare yopiq tarmoqda har safar kutib qolmasin
            raise ValueError("Cloudflare IP ro'yxati olinmadi")
        try:
            CF_FILE.write_text("\n".join(cf_fetch()))
        except Exception:
            cf_pause[0] = time.monotonic() + 3600
            if not CF_FILE.exists():
                raise ValueError("Cloudflare IP ro'yxati olinmadi")
    return CF_FILE.read_text().split()

OWN_IP = "Origin IP panel serverining o'ziga tegishli. Sayt turgan serverning IP manzilini yozing."

def is_own_ip(ip):
    """Panel o'ziga proksi qilsa, so'rov cheksiz aylanadi (502)."""
    addr = ipaddress.ip_address(ip)
    addr = getattr(addr, "ipv4_mapped", None) or addr
    if addr.is_loopback or addr.is_unspecified or str(addr) == server_ip():
        return True
    try:    # faqat shu serverga tegishli manzilga bind qilib bo'ladi
        with socket.socket(socket.AF_INET6 if addr.version == 6 else socket.AF_INET) as s:
            s.bind((str(addr), 0))
        return True
    except OSError:
        return False

def main_host(name, d):
    """Sayt xizmat qiladigan asosiy nom: "domen -> www" rejimida www.domen."""
    return f"www.{name}" if d.get("www") and d.get("www_main") else name

class Ask(ValueError):
    """Xato emas, shubha: foydalanuvchi tasdiqlasa ("force"), davom etiladi."""

def bare(host):
    return host.removeprefix("www.")

def new_home(value, name):
    """Yangi domen manzili. "yangi.uz" ham, "https://yangi.uz/sahifa" ham bo'laveradi. Natija: "https://yangi.uz"."""
    value = str(value or "").strip().lower()
    try:
        u = urllib.parse.urlsplit(value if "://" in value else f"https://{value}")
        scheme, host = u.scheme, (u.hostname or "").rstrip(".")
    except ValueError:
        scheme = host = ""
    if scheme not in ("http", "https") or len(value.split()) != 1 or not DOMAIN_RE.fullmatch(host):
        raise ValueError("Domen noto'g'ri (masalan: example.com)")
    if bare(host) == bare(name):
        raise ValueError("Yangi domen boshqa bo'lishi kerak")
    for key in (host, bare(host)):
        if key in domains:                       # paneldagi domen: ortiqcha http -> https -> www qadamlarisiz
            return f"{'https' if domains[key]['ssl'] else 'http'}://{main_host(key, domains[key])}"
    return f"{scheme}://{host}"

def no_loop(name, to, known):
    """Yo'naltirishlar zanjiri (A -> B -> A) boshiga qaytmasin."""
    seen = {bare(name)}
    while to:
        host = urllib.parse.urlsplit(to).hostname
        if bare(host) in seen:
            raise ValueError("Yo'naltirishlar aylanib shu domenga qaytadi, sayt ochilmay qoladi")
        seen.add(bare(host))
        to = (known.get(host) or known.get(bare(host)) or {}).get("to")

def probe(to, name):
    """Yangi domen ochiladimi va eski domenga qaytarmaydimi: aks holda ikkala domen ham ishlamay qoladi."""
    u = urllib.parse.urlsplit(to)
    host, https = u.hostname, u.scheme == "https"
    dead = Ask(f"{host} hozir ochilmayapti. Avval yangi domen ishlashi kerak")
    key = host if host in domains else bare(host)
    d = domains.get(key)
    dns = dns_check(host)
    if not dns["ips"] or d and d["paused"]:
        raise dead
    at = "127.0.0.1" if dns["ok"] else dns["ips"][0]
    if https and not live_cert(host, (at, 443))[0]:
        raise dead
    if d and d.get("to"):
        return
    try:
        code, _, _, away = home(key, d or {"ip": at, "port": 443 if https else 80, "ssl": https, "www": True, "www_main": host.startswith("www.")}, lambda text: True)
    except Exception:
        raise dead
    if away and bare(away) == bare(name):
        raise ValueError(f"{host} hozir {away} ga qaytaryapti, sayt cheksiz aylanib qoladi. Avval saytning o'z sozlamasida asosiy manzilni yangi domenga o'zgartiring")
    if code >= 500:
        raise dead

def redirect_to(body, name):
    """Foydalanuvchi yozgan yangi domenni tekshiradi (tarmoq so'rovi bor, lock ichida chaqirilmaydi)."""
    to = new_home(body["to"], name)
    no_loop(name, to, domains)
    if not DRY and not body.get("force"):
        probe(to, name)
    return to

def set_redirect(body):
    """Domenni butunlay boshqa domenga yo'naltiradi. to bo'sh: sayt yana o'z serveridan ochiladi."""
    name = body.get("domain")
    if name not in domains:
        raise ValueError("Domen topilmadi")
    to = redirect_to(body, name) if body.get("to") else ""
    with lock:
        if name not in domains:
            raise ValueError("Domen topilmadi")
        d = {k: v for k, v in domains[name].items() if k != "to"}
        if to:
            d["to"] = to
        elif not d["ip"]:                        # faqat yo'naltirish uchun qo'shilgan domen
            raise ValueError('Avval "IP / port" tugmasida sayt turgan serverning IP manzilini yozing')
        else:
            d.pop("www_no", None)
            if d.pop("www_auto", False):         # www ni panel o'zi qo'shgan edi: avvalgi holat qaytadi
                d["www"] = d["www_main"] = False
        try:
            apply(name, d)
        except Exception:
            write_conf(name, render(name, domains[name]))
            raise
        domains[name] = d
        monitor.pop(name, None)
        alerts.pop(name, None)
        save()
    www_failed.discard(name)
    if watched(d):
        threading.Thread(target=check, args=(name, d), daemon=True).start()
    threading.Thread(target=www_pass, daemon=True).start()

www_failed = set()        # Caddy www bilan qabul qilmagan domenlar: har safar qayta urinilmaydi

def www_missing(name, d):
    """Domen boshqa domenga yo'naltirilgan, www DNS'i ham shu serverda, lekin panelda www yoqilmagan: www havolalar ochilmaydi."""
    www = f"www.{name}"
    if not d.get("to") or d["paused"] or d.get("www") or d.get("www_no") or name.startswith("www.") or www in domains or name in www_failed:
        return False
    dns = dns_check(www)
    # Cloudflare haqiqiy manzilni ko'rsatmaydi: domenning o'zi ham o'sha yerda bo'lsa, www ham shu serverniki
    return (dns["ok"] or dns["cloudflare"] and dns_check(name)["cloudflare"]) and (not d["ssl"] or covers(name, www))

def www_pass():
    """Shunday domenlarga www ni o'zi qo'shadi. DNS keyinroq to'g'rilansa ham, keyingi safar payqaydi."""
    for name in list(domains):
        try:
            d = domains[name]
            if not www_missing(name, d):
                continue
            with lock:
                if domains.get(name) != d or f"www.{name}" in domains:       # shu orada o'zgardi
                    continue
                new = {**d, "www": True, "www_main": False, "www_auto": True}
                try:
                    apply(name, new)
                except Exception:
                    www_failed.add(name)
                    write_conf(name, render(name, d))
                    raise
                domains[name] = new
                save()
        except Exception as e:
            print("www:", name, e, file=sys.stderr)

def www_loop():
    while True:
        if not DRY:
            www_pass()
        time.sleep(300)

def watched(d):
    """Monitoring yoqilganmi. Yo'naltirilgan domenda tekshiradigan sayt yo'q."""
    return d.get("mon", True) and not d.get("to")

def www_mode(value):
    """'' o'chiq, 'from' www->domen, 'to' domen->www."""
    return "from" if value is True else value if value in ("from", "to") else ""

def proxy(name, d, headers, matcher=""):
    ip = f"[{d['ip']}]" if ":" in d["ip"] else d["ip"]
    https = d["port"] in (443, 8443)
    out = f"\treverse_proxy {matcher}{'https' if https else 'http'}://{ip}:{d['port']} {{\n"
    out += "".join(f"\t\theader_up {h}\n" for h in [f"Host {name}", *headers])
    if https:   # origin odatda self-signed sertifikatda bo'ladi
        out += f"\t\ttransport http {{\n\t\t\ttls_server_name {name}\n\t\t\ttls_insecure_skip_verify\n\t\t}}\n"
    return out + "\t}\n"

# Yo'naltirish muddati: usiz brauzer 301 ni doim eslab qoladi, sozlama o'zgarsa ham eskisiga yuboraveradi
REDIR = "\theader Cache-Control max-age=3600\n\tredir {}{{uri}} permanent\n"

def render(name, d):
    logged = d.get("stats", True)
    if logged:
        stats.prepare(name)
    host = main_host(name, d)                    # log va sertifikat fayllari name bo'yicha qoladi
    address = host if d["ssl"] else f"http://{host}"
    tls = f"\ttls {CERTS/name}/fullchain.pem {CERTS/name}/privkey.pem\n" if d["ssl"] and custom(name) else ""
    waf = d.get("waf") and d["ssl"] and not d["paused"]
    # Alt-Svc: clear — brauzerga HTTP/3 taklif qilinmaydi, avval eslab qolgani ham unutiladi
    h3 = "\theader Alt-Svc clear\n" if d["ssl"] and d.get("h3") is False else ""
    log = stats.log_block(name) if logged else ""
    if d.get("to") and not d["paused"]:          # butunlay boshqa domenga, sahifa manzili saqlanadi
        hosts = ", ".join(h if d["ssl"] else f"http://{h}" for h in [name] + ([f"www.{name}"] if d.get("www") else []))
        return f"{hosts} {{\n{tls}{h3}{log}{REDIR.format(d['to'])}}}\n"
    internal = ""
    if d["paused"]:
        body = "\trespond 503\n"
    else:
        body = "\trequest_body {\n\t\tmax_size 100MB\n\t}\n\tencode zstd gzip\n"
        visitor = [("", ["X-Real-IP {remote_host}"])]
        if d.get("cf"):
            # CF-Connecting-IP ga faqat so'rov Cloudflare'dan kelsa ishoniladi
            body += f"\t@cf remote_ip {' '.join(cf_ranges())}\n"
            real = "{http.request.header.CF-Connecting-IP}"
            visitor = [("@cf ", [f"X-Real-IP {real}", f"X-Forwarded-For {real}"]),
                       ("", ["X-Real-IP {remote_host}", "-CF-Connecting-IP"])]
        for matcher, headers in visitor:
            if waf:
                lines = "".join(f"\t\theader_up {h}\n" for h in [f"Host {host}", *headers])
                body += f"\treverse_proxy {matcher}127.0.0.1:{ANUBIS_PORT} {{\n{lines}\t}}\n"
            else:
                body += proxy(host, d, headers, matcher)
        if waf:
            inner = ["X-Real-IP {header.X-Real-IP}", "X-Forwarded-For {header.X-Real-IP}", "X-Forwarded-Proto https"]
            internal = f"http://{host}:{BACKEND_PORT} {{\n\tbind 127.0.0.1\n{proxy(host, d, inner)}}}\n"
    out = f"{address} {{\n{tls}{h3}{log}{body}}}\n"
    if d.get("www"):
        scheme = "https" if d["ssl"] else "http"
        other = name if host != name else f"www.{name}"
        source = other if d["ssl"] else f"http://{other}"
        out += f"{source} {{\n{tls}{h3}{REDIR.format(f'{scheme}://{host}')}}}\n"
    return out + internal

def reload_caddy():
    run("caddy", "validate", "--config", CADDYFILE, "--adapter", "caddyfile")
    # --force: matn o'zgarmasa ham Caddy yangilangan sertifikat fayllarini o'qiydi va SSL olishga darrov qayta urinadi
    run("caddy", "reload", "--config", CADDYFILE, "--adapter", "caddyfile", "--force")

def write_confs(texts):
    """{domen: config} ni yozib, Caddy'ni bir marta yangilaydi; qabul qilmasa eskisiga qaytaradi. None -> o'chirish."""
    paths = {name: CONF_DIR / f"dp-{name}.caddy" for name in texts}
    old = {name: path.read_text() if path.exists() else None for name, path in paths.items()}
    def put(values):
        for name, value in values.items():
            if value is None:
                paths[name].unlink(missing_ok=True)
            else:
                paths[name].write_text(value)
                paths[name].chmod(0o644)
    try:
        put(texts)
        reload_caddy()
    except Exception:
        put(old)
        raise

def write_conf(name, text):
    write_confs({name: text})

def write_all(texts):
    """Ko'p domen: Caddy bir marta yangilanadi. Rad etsa, bittalab yoziladi: bitta domen sabab hammasi qolib ketmasin.
    Yozilmaganlari: {domen: xato}."""
    try:
        if texts:
            write_confs(texts)
        return {}
    except Exception:
        bad = {}
        for name, text in texts.items():
            try:
                write_conf(name, text)
            except Exception as e:
                bad[name] = e
        return bad

def conf(name, d):
    if d["ssl"] and custom(name):
        hosts = [name] + ([f"www.{name}"] if d.get("www") else [])
        if not all(covers(name, h) for h in hosts):
            raise ValueError(f"Sertifikatingiz www.{name} ni qamramaydi")
        share_with_caddy(name)
    return render(name, d)

def forget_cert(name):
    """Sertifikat holati qaytadan tekshiriladi (yangi domen yoki o'zgargan sozlama)."""
    certs.pop(name, None)
    ssl_wait.pop(name, None)

def apply(name, d):
    write_conf(name, conf(name, d))
    forget_cert(name)

def update_confs(which=lambda name, d: True):
    """Matni o'zgargan config'larni qayta yozadi (xato bo'lsa, o'sha domenning eski config'i qoladi)."""
    with lock:
        texts = {}
        for name, d in list(domains.items()):
            try:
                path = CONF_DIR / f"dp-{name}.caddy"
                if which(name, d) and (not path.exists() or path.read_text() != render(name, d)):
                    texts[name] = conf(name, d)
            except Exception as e:
                print(f"{name}: {e}", file=sys.stderr)
        for name, e in write_all(texts).items():
            print(f"{name}: {e}", file=sys.stderr)

class OriginHTTPS(http.client.HTTPSConnection):
    """IP'ga ulanadi, lekin Caddy kabi sayt nomini (SNI) aytadi. Sertifikat tekshirilmaydi: origin'da ko'pincha self-signed."""
    def __init__(self, ip, port, host, timeout):
        super().__init__(ip, port, timeout=timeout)
        self.site, self.tls = host, ssl._create_unverified_context()
    def connect(self):
        http.client.HTTPConnection.connect(self)
        self.sock = self.tls.wrap_socket(self.sock, server_hostname=self.site)

def connect(d, host):
    if d["port"] in (443, 8443):
        return OriginHTTPS(d["ip"], d["port"], host, timeout=8)
    return http.client.HTTPConnection(d["ip"], d["port"], timeout=8)

PAGE_LIMIT = 2 * 1024 * 1024

def read_page(r, deadline, done):
    """Javob matni. done(matn) rost bo'lishi bilan o'qish to'xtaydi: trafik behuda ketmasin."""
    unzip = zlib.decompressobj(47) if (r.getheader("Content-Encoding") or "").lower() == "gzip" else None
    raw, look = bytearray(), 4096
    while True:
        part = r.read1(65536)
        raw += unzip.decompress(part, PAGE_LIMIT) if unzip else part
        end = not part or len(raw) >= PAGE_LIMIT or time.time() > deadline
        if end or len(raw) >= look:
            meta = re.search(rb"charset=[\"']?([\w-]+)", raw[:4096], re.I)
            for charset in (r.headers.get_content_charset(), meta and meta[1].decode(), "utf-8"):
                try:
                    text = raw.decode(charset, "replace") if charset else None
                except LookupError:
                    continue
                if text is not None:
                    break
            if end or done(text):
                return text
            look = len(raw) * 2

def home(name, d, done):
    """Origin'dagi bosh sahifa: (status, javob vaqti ms, matn, boshqa domenga yo'naltirsa uning nomi).
    Shu sayt ichidagi yo'naltirishlar kuzatiladi."""
    host, path, start, ms, away = main_host(name, d), "/", time.time(), None, None
    for hop in range(4):
        c = connect(d, host)
        try:
            c.request("GET", path, headers={**as_proxy(d, host), "User-Agent": "Mozilla/5.0 (compatible; Niqob monitoring)",
                                            "Accept": "text/html,*/*;q=0.8", "Accept-Encoding": "gzip"})
            r = c.getresponse()
            ms = ms or max(1, int((time.time() - start) * 1000))
            if r.status in (301, 302, 303, 307, 308) and hop < 3:
                to = urllib.parse.urlsplit(urllib.parse.urljoin(f"http://{host}{path}", r.getheader("Location") or ""))
                target = urllib.parse.quote((to.path or "/") + (f"?{to.query}" if to.query else ""), safe="/%?=&;:+,@!$'()*~[]", encoding="latin-1")
                if to.hostname not in (name, f"www.{name}"):
                    away = to.hostname
                elif (to.hostname, target) != (host, path):
                    host, path = to.hostname, target
                    continue
            return r.status, ms, read_page(r, start + 20, done), away
        finally:
            c.close()

def as_proxy(d, host):
    """Caddy qo'shadigan headerlar: ularsiz ba'zi saytlar HTTPS'ga cheksiz yo'naltiradi va tekshiruv yolg'on signal beradi."""
    return {"Host": host, "X-Forwarded-Host": host, "X-Forwarded-Proto": "https" if d["ssl"] else "http"}

# Sayt "200" javob beradi-yu, ichida xato turadi. SHORT dan uzun sahifada qidirilmaydi: maqoladagi "Fatal error" signal bermasin
SHORT = 3000
ERRORS = re.compile(r"mysqli? (?:fatal )?error|error establishing a database connection|database (?:connection )?error|"
                    r"(?:can't|could not|cannot|failed to|unable to) connect to (?:the |local )?(?:database|mysql)|sqlstate\[|"
                    r"access denied for user|too many connections|server has gone away|"
                    r"(?:fatal|parse) error ?:|uncaught \w*(?:exception|error)|allowed memory size of|maximum execution time of|"
                    r"account (?:has been |is )?suspended|bandwidth limit exceeded|internal server error|bad gateway|gateway time-?out|"
                    r"ошибка (?:подключения|соединения|при подключении) (?:к|с) баз|помилка (?:підключення|з'єднання)", re.I)
# server endi o'rnatilgandagi standart sahifalar: sayt fayllari yoki sozlamasi yo'qolgan
STUBS = re.compile(r"welcome to (?:nginx|openresty)|apache2 \w+ default page|test page for the|http server test page|"
                   r"it works!|caddy works|iis windows|default web site page|site is created successfully", re.I)
PLAIN = r"/?(?:!doctype|html|head|body|title|meta|br|p|div|center)\b"      # bo'sh sahifada ham bo'ladigan teglar

def visible(page):
    """Ekranda ko'rinadigan matn (sahifa oxirigacha o'qilmagan bo'lishi mumkin)."""
    page = re.sub(r"<!--.*?(?:-->|$)|<(script|style|title)\b.*?(?:</\1\s*>|$)|<[^>]*(?:>|$)", " ", page, flags=re.S | re.I)
    return " ".join(html.unescape(page).split())

def usual(page):
    """Sahifa yetarlicha uzun: xato sahifasi emas, davomini o'qish shart emas."""
    return len(page) > 65536 or len(visible(page)) >= SHORT

def brief(text):
    return textwrap.shorten(text, 90, placeholder=" …") if len(text.split(" ", 1)[0]) < 80 else text[:80]

def page_error(page):
    """Sayt o'rnida turgan xato matni; bo'sh sahifa: "", hammasi joyida: None."""
    m = re.search(r"<title[^>]*>([^<]*)</title", page, re.I)
    title, text = " ".join(html.unescape(m[1]).split()) if m else "", visible(page)
    if STUBS.match(title) or STUBS.match(text) and len(text) < SHORT:
        return brief(title or text)
    if not text:
        return None if re.search(rf"<(?!{PLAIN})[a-z!/]|http-equiv=.?refresh", re.sub(r"<!--.*?(?:-->|$)", "", page, flags=re.S), re.I) else ""
    m = None if usual(page) else ERRORS.search(f"{title} {text}")
    return brief(f"{title} {text}"[m.start():]) if m else None

def check(name, d):
    state = {"online": False, "ms": None}
    try:
        code, ms, text, _ = home(name, d, usual)
        state = {"online": code < 500, "ms": ms}
        wrong = page_error(text) if code == 200 else None
        if wrong is not None:
            state.update(online=False, page=wrong)
    except Exception:
        pass
    now = domains.get(name)
    if not now or now.get("to"):                # tekshiruv paytida domen o'chirilgan yoki yo'naltirilgan
        return
    monitor[name] = state
    if now.get("mon", True):
        track(name, state)

def monitor_loop():
    last = {}
    while True:
        now = time.monotonic()
        for name, d in list(domains.items()):
            if watched(d) and now - last.get(name, float("-inf")) >= d.get("interval", 30):
                last[name] = now
                threading.Thread(target=check, args=(name, d), daemon=True).start()
        time.sleep(1)

REPO_API = "https://api.github.com/repos/okebrat/Niqob/commits/main"
CHANGES = "https://api.github.com/repos/okebrat/Niqob/contents/changes.json?ref={}"      # {}: commit, shuning uchun eskirib qolmaydi
NUMBER = "https://api.github.com/repos/okebrat/Niqob/contents/VERSION?ref={}"
LANGS = ("uz", "en", "ru", "kk", "uk", "be")

def version():
    """update.sh/install.sh yozgan commit; noma'lum bo'lsa bo'sh."""
    try:
        return (BASE / "commit").read_text().strip()[:40]
    except OSError:
        return ""

def version_date():
    try:
        return (BASE / "date").read_text().strip()[:10]
    except OSError:
        return ""

def number(text):
    """"1.2.3" ko'rinishidagi versiya raqami; boshqa narsa bo'lsa bo'sh."""
    return text.strip() if re.fullmatch(r"\d{1,4}\.\d{1,4}\.\d{1,4}", text.strip(), re.A) else ""

def version_number():
    try:
        return number((BASE / "VERSION").read_text())
    except (OSError, ValueError):
        return ""

def latest_number(latest):
    """GitHub'dagi versiya raqami. Olinmasa bo'sh: yangilashga xalaqit bermaydi."""
    try:
        req = urllib.request.Request(NUMBER.format(latest), headers={"User-Agent": "niqob", "Accept": "application/vnd.github.raw+json"})
        with urllib.request.urlopen(req, timeout=10) as r:
            return number(r.read(100).decode())
    except Exception as e:
        print("VERSION:", e, file=sys.stderr)
        return ""

def news(latest):
    """O'rnatilgan versiyadan keyingi o'zgarishlar, yangisi birinchi, "mayda tuzatishlar" ("small") oxirida.
    Olinmasa bo'sh: yangilashga xalaqit bermaydi."""
    try:
        have = max(x["n"] for x in json.loads((BASE / "changes.json").read_text()))
    except (OSError, ValueError, KeyError, TypeError):
        have = 0
    try:
        req = urllib.request.Request(CHANGES.format(latest), headers={"User-Agent": "niqob", "Accept": "application/vnd.github.raw+json"})
        with urllib.request.urlopen(req, timeout=10) as r:
            rows = [x for x in json.loads(r.read(1000000)) if x["n"] > have]
        return [{k: str(x[k])[:400] for k in LANGS if x.get(k)} for x in sorted(rows, key=lambda x: (bool(x.get("small")), -x["n"]))[:20]]
    except Exception as e:
        print("changes.json:", e, file=sys.stderr)
        return []

def check_update():
    """Faqat tekshiradi: hech narsa yuklab olmaydi va o'rnatmaydi."""
    req = urllib.request.Request(REPO_API, headers={"User-Agent": "niqob", "Accept": "application/vnd.github.sha"})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            latest = r.read(100).decode().strip()
    except Exception:
        raise ValueError("GitHub bilan bog'lanib bo'lmadi")
    if not re.fullmatch(r"[0-9a-f]{40}", latest):
        raise ValueError("GitHub bilan bog'lanib bo'lmadi")
    current, have = version(), version_number()
    new = current != latest
    to = latest_number(latest) if new else have
    if have and have == to:             # raqam o'zgarmagan: faqat hujjatlar yangilangan, o'rnatiladigan narsa yo'q
        new = False
    return {"current": current[:7], "latest": latest[:7], "from": have, "to": to, "new": new, "can": bool(source_dir()), "news": news(latest) if new else []}

# Alohida transient unit'da ishlaydi: update.sh panelni qayta ishga tushirganda u to'xtab qolmaydi.
# git pull repo egasi nomidan bajariladi, aks holda .git ichida root'ga tegishli fayllar qoladi.
# 3: yangi versiya ishga tushmadi, update.sh oldingisini qaytardi.
UPDATE_SCRIPT = """exec >"$2/update.log" 2>&1
own=$(stat -c %U "$1")
home=$(getent passwd "$own" | cut -d: -f6)
if runuser -u "$own" -- env HOME="$home" git -C "$1" pull --ff-only && bash "$1/update.sh"; then
  echo ok > "$2/update.status"
elif [ $? = 3 ]; then
  echo back > "$2/update.status"
else
  echo fail > "$2/update.status"
fi"""

def source_dir():
    """Repo joylashgan papka (install.sh/update.sh yozadi); topilmasa None."""
    try:
        src = Path((BASE / "src").read_text().strip())
        return src if (src / "update.sh").is_file() and (src / ".git").is_dir() else None
    except OSError:
        return None

def start_update():
    src = source_dir()
    if not src:
        raise ValueError("Repo papkasi topilmadi. Bir marta serverda yangilang")
    if update_state()["state"] == "running":
        raise ValueError("Yangilanish allaqachon ketyapti")
    (BASE / "update.status").write_text("running")
    (BASE / "update.step").write_text("1")
    r = subprocess.run(["systemd-run", "--unit=niqob-update", "--collect", "--quiet", "/bin/bash", "-c",
                        UPDATE_SCRIPT, "niqob-update", str(src), str(BASE)], capture_output=True, text=True, timeout=20)
    if r.returncode:
        (BASE / "update.status").write_text("fail")
        (BASE / "update.log").write_text(r.stderr)
        raise ValueError("Yangilanishni boshlab bo'lmadi")

def update_state():
    def read(name):
        try:
            return (BASE / name).read_text(errors="replace").strip()
        except OSError:
            return ""
    state = read("update.status")
    if state == "running" and subprocess.run(["systemctl", "is-active", "--quiet", "niqob-update"]).returncode:
        state = read("update.status")       # hozirgina tugagan bo'lishi mumkin
        if state == "running":
            state = "fail"
    step = read("update.step")
    return {"state": state, "step": int(step) if step in ("1", "2", "3") else 0, "log": read("update.log")[-1500:]}

def origin(body):
    """Origin IP va portni tekshiradi."""
    try:
        ip = str(ipaddress.ip_address(str(body.get("ip", "")).strip()))
    except ValueError:
        raise ValueError("IP manzil noto'g'ri")
    if "%" in ip:
        raise ValueError("IP manzil noto'g'ri")
    if is_own_ip(ip):
        raise ValueError(OWN_IP)
    try:
        port = int(body.get("port", 80))
    except (TypeError, ValueError):
        port = 0
    if not 1 <= port <= 65535:
        raise ValueError("Port 1-65535 oralig'ida bo'lsin")
    return ip, port

def add(body):
    name = str(body.get("domain", "")).strip().lower()
    if not DOMAIN_RE.match(name):
        raise ValueError("Domen noto'g'ri (masalan: example.com)")
    to = new_home(body["to"], name) if body.get("to") else ""
    ip, port = ("", 80) if to else origin(body)
    mode = "" if name.startswith("www.") else www_mode(body.get("www"))
    www = bool(mode)
    taken = set(domains) | {f"www.{n}" for n, x in domains.items() if x.get("www")}
    if name in taken or (www and f"www.{name}" in taken):
        raise ValueError("Bu domen allaqachon qo'shilgan")
    d = {"ip": ip, "port": port, "ssl": bool(body.get("ssl")), "paused": False, "www": www, "www_main": mode == "to", "waf": False, "cf": bool(body.get("cf")),
         "added": datetime.now().strftime("%d.%m.%Y, %H:%M"), **({"to": to} if to else {})}
    shutil.rmtree(CERTS / name, ignore_errors=True)
    try:
        if d["cf"]:
            cf_ranges(refresh=True)
        if body.get("cert") or body.get("key"):
            install_cert(name, body.get("cert", ""), body.get("key", ""))
            d["ssl"] = True
        apply(name, d)
    except Exception:
        write_conf(name, None)
        shutil.rmtree(CERTS / name, ignore_errors=True)
        raise
    domains[name] = d
    save()
    if watched(d):
        threading.Thread(target=check, args=(name, d)).start()
    threading.Thread(target=www_pass, daemon=True).start()
    waf_origins()

def action(body):
    name, act = body.get("domain"), body.get("action")
    if name not in domains:
        raise ValueError("Domen topilmadi")
    if act == "delete":
        write_conf(name, None)
        shutil.rmtree(CERTS / name, ignore_errors=True)
        del domains[name]
        stats.forget(name)
        monitor.pop(name, None)
        alerts.pop(name, None)
        ssl_told.pop(name, None)
        forget_cert(name)
    elif act == "monitor":
        try:
            interval = int(body.get("interval"))
        except (TypeError, ValueError):
            interval = 0
        if not 10 <= interval <= 86400:
            raise ValueError("Oraliq 10 soniyadan 24 soatgacha bo'lsin")
        d = {**domains[name], "mon": bool(body.get("mon")), "interval": interval}
        domains[name] = d
        monitor.pop(name, None)
        alerts.pop(name, None)
        if watched(d):
            threading.Thread(target=check, args=(name, d)).start()
    elif act in ("cert", "uncert"):
        d = {**domains[name], "ssl": True}
        old = {p: p.read_bytes() for p in (CERTS / name).glob("*.pem")}
        try:
            if act == "cert":
                install_cert(name, body.get("cert", ""), body.get("key", ""))
            else:
                shutil.rmtree(CERTS / name, ignore_errors=True)
            apply(name, d)
        except Exception:
            shutil.rmtree(CERTS / name, ignore_errors=True)
            for p, raw in old.items():
                p.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                p.touch(mode=0o600)
                p.write_bytes(raw)
            write_conf(name, render(name, domains[name]))
            raise
        domains[name] = d
    elif act in ("pause", "ssl", "refresh", "www", "waf", "cf", "h3", "stats", "edit"):
        d = dict(domains[name])
        if act == "pause": d["paused"] = not d["paused"]
        if act == "edit":
            d["ip"], d["port"] = origin(body)
            monitor.pop(name, None)
        if act == "stats": d["stats"] = not d.get("stats", True)
        if act == "h3": d["h3"] = not d.get("h3", True)
        if act == "ssl":
            if d["ssl"] and d.get("waf"):
                if not d.get("to"):
                    raise ValueError("Avval WAF'ni o'chiring: u faqat SSL bilan ishlaydi")
                d["waf"] = False                 # yo'naltirilgan domenda WAF tugmasi ko'rinmaydi
            d["ssl"] = not d["ssl"]
        if act == "waf":
            if not d.get("waf"):
                if not d["ssl"]:
                    raise ValueError("WAF uchun avval SSL'ni yoqing")
                if not anubis_up():
                    raise ValueError("Anubis ishlamayapti. README dagi o'rnatish bo'limiga qarang")
            d["waf"] = not d.get("waf")
        if act == "www":
            mode = www_mode(body.get("mode"))
            if mode and name.startswith("www."):
                raise ValueError("Bu domen uchun www yo'naltirish mumkin emas")
            if mode and f"www.{name}" in domains:
                raise ValueError(f"Avval alohida qo'shilgan www.{name} qatorini o'chiring")
            d["www"], d["www_main"] = bool(mode), mode == "to"
            d.pop("www_auto", None)
            d.pop("www_no", None)
            if not mode and d.get("to"):
                d["www_no"] = True               # yo'naltirilgan domenda o'zi o'chirdi: panel qayta yoqmaydi
            monitor.pop(name, None)
        if act == "cf":
            if not d.get("cf"):
                cf_ranges(refresh=True)
            d["cf"] = not d.get("cf")
        try:
            apply(name, d)
        except Exception:
            write_conf(name, render(name, domains[name]))
            raise
        domains[name] = d
        if act == "stats" and not d["stats"]:
            stats.forget(name)      # loglar va yig'ilgan raqamlar o'chiriladi
        if watched(d):
            threading.Thread(target=check, args=(name, d)).start()
    else:
        raise ValueError("Noma'lum amal")
    save()
    if act == "edit":
        waf_origins()

# Zaxira fayli: MAGIC + salt + AES-256 (openssl) + HMAC. Kalitlar panel parolidan scrypt bilan olinadi.
MAGIC = b"NIQOB1\n"
BAD_FILE, BAD_PASSWORD = "Bu Niqob zaxira fayli emas", "Parol noto'g'ri yoki fayl buzilgan"
BAD_OWN = "Fayl boshqa parol bilan olingan yoki buzilgan. Fayl olingan panelning parolini yozing"
backups = {}              # yuklab olish havolasi: id -> (tugash vaqti, fayl)

def file_keys(password, salt):
    k = hashlib.scrypt(password.strip().encode(), salt=salt, n=2**15, r=8, p=1, maxmem=2**26, dklen=64)
    return k[:32].hex().encode(), k[32:]

def aes(mode, data, key):
    r, w = os.pipe()                    # kalit jarayonlar ro'yxatida ko'rinmasin
    os.write(w, key)
    os.close(w)
    try:
        p = subprocess.run(["openssl", "enc", mode, "-aes-256-cbc", "-pbkdf2", "-pass", f"fd:{r}"],
                           input=data, capture_output=True, timeout=60, pass_fds=(r,))
    finally:
        os.close(r)
    if p.returncode:
        raise RuntimeError(p.stderr.decode(errors="replace").strip()[-300:])
    return p.stdout

def seal(data, password):
    salt = secrets.token_bytes(16)
    key, mac = file_keys(password, salt)
    body = MAGIC + salt + aes("-e", data, key)
    return body + hmac.digest(mac, body, "sha256")

def unseal(blob, password):
    if not blob.startswith(MAGIC) or len(blob) < len(MAGIC) + 80:
        raise ValueError(BAD_FILE)
    body, salt = blob[:-32], blob[len(MAGIC):][:16]
    key, mac = file_keys(password, salt)
    if not hmac.compare_digest(hmac.digest(mac, body, "sha256"), blob[-32:]):
        raise ValueError(BAD_PASSWORD)
    return aes("-d", body[len(MAGIC) + 16:], key)

def make_backup():
    """Domenlar, o'z sertifikatlari va Telegram. Panel paroli va statistika faylga kirmaydi."""
    if not domains:
        raise ValueError("Panelda hali domen yo'q")
    out = {}
    for name, d in domains.items():
        out[name] = dict(d)
        if custom(name):
            out[name].update(cert=(CERTS / name / "fullchain.pem").read_text(), key=(CERTS / name / "privkey.pem").read_text())
    blob = seal(zlib.compress(json.dumps({"ip": server_ip(), "domains": out, "telegram": tg_load(), **({"waf": waf_rules()} if WAF_FILE.exists() else {})}).encode()), PASSWORD)
    now = time.time()
    for k in [k for k, (until, _) in backups.items() if until < now] + list(backups)[:-2]:
        backups.pop(k, None)
    link = secrets.token_urlsafe(24)
    backups[link] = (now + 600, blob)
    return {"id": link, "name": f"niqob-backup-{datetime.now():%Y-%m-%d}.niqob"}

def clean(name, d):
    """Fayldagi sozlama: faqat ma'lum maydonlar, har biri tekshirilgan holda."""
    to = new_home(d["to"], name) if d.get("to") else ""
    ip, port = ("", 80) if to and not d.get("ip") else origin(d)
    www = d.get("www") is True and not name.startswith("www.")
    out = {"ip": ip, "port": port, "ssl": d.get("ssl") is True, "paused": d.get("paused") is True,
           "www": www, "www_main": www and d.get("www_main") is True, "cf": d.get("cf") is True,
           "waf": d.get("waf") is True and d.get("ssl") is True,
           "mon": d.get("mon") is not False, "stats": d.get("stats") is not False, "h3": d.get("h3") is not False,
           "added": d["added"] if re.fullmatch(r"\d\d\.\d\d\.\d{4}, \d\d:\d\d", str(d.get("added"))) else datetime.now().strftime("%d.%m.%Y, %H:%M")}
    interval = d.get("interval", 30)
    out["interval"] = interval if type(interval) is int and 10 <= interval <= 86400 else 30
    if to:
        out["to"] = to
    if to and www and d.get("www_auto") is True:
        out["www_auto"] = True
    if to and not www and d.get("www_no") is True:
        out["www_no"] = True
    return out

def restore(body):
    """Fayldagi domenlarni qo'shadi. Panelda bor domenlarga tegmaydi."""
    try:
        blob = base64.b64decode(str(body.get("file") or ""), validate=True)
    except ValueError:
        raise ValueError(BAD_FILE)
    password = str(body.get("password") or "").strip()      # bo'sh: fayl shu panelning o'zida olingan
    try:
        raw = unseal(blob, password or PASSWORD)
    except ValueError as e:
        raise ValueError(BAD_OWN if str(e) == BAD_PASSWORD and not password else str(e))
    try:
        box = json.loads(zlib.decompressobj().decompress(raw, 64 * 1024 * 1024))
        items = list(box["domains"].items())
    except (zlib.error, ValueError, KeyError, TypeError, AttributeError):
        raise ValueError(BAD_FILE)
    out = {"added": [], "skipped": [], "nowaf": [], "failed": [], "telegram": False, "rules": False, "ip": server_ip()}
    out["moved"] = box.get("ip") != out["ip"]           # fayl boshqa serverda olingan
    taken = set(domains) | {f"www.{n}" for n, x in domains.items() if x.get("www")}
    waf, new, texts = anubis_up(), {}, {}
    if any(isinstance(d, dict) and d.get("cf") for _, d in items):
        cf_ranges(refresh=True)
    def failed(name, e):
        new.pop(name, None)
        shutil.rmtree(CERTS / name, ignore_errors=True)
        out["failed"].append([name, str(e)])
    for name, d in items:
        if name in taken:
            out["skipped"].append(name)
            continue
        if not DOMAIN_RE.fullmatch(name) or not isinstance(d, dict):
            out["failed"].append([str(name)[:80], "Domen noto'g'ri (masalan: example.com)"])
            continue
        try:
            n = clean(name, d)
            if n["www"] and f"www.{name}" in taken:
                raise ValueError("Bu domen allaqachon qo'shilgan")
            no_loop(name, n.get("to"), {**domains, **new})
            if n["waf"] and not waf:
                n["waf"] = False
                out["nowaf"].append(name)
            shutil.rmtree(CERTS / name, ignore_errors=True)
            if d.get("cert") and d.get("key"):
                install_cert(name, d["cert"], d["key"])
            texts[name], new[name] = conf(name, n), n
            taken |= {name} | ({f"www.{name}"} if n["www"] else set())
        except (ValueError, RuntimeError, OSError, subprocess.TimeoutExpired) as e:
            failed(name, e)
    for name, e in write_all(texts).items():
        failed(name, e)
    for name in new:
        forget_cert(name)
    domains.update(new)
    save()
    out["added"] = list(new)
    out["nowaf"] = [n for n in out["nowaf"] if n in new]
    tg, old = box.get("telegram"), tg_load()
    if isinstance(tg, dict) and not (old["token"] and old["chat"]):
        token, chat = str(tg.get("token") or ""), str(tg.get("chat") or "")
        if TOKEN_RE.fullmatch(token) and CHAT_RE.fullmatch(chat):
            tg_write({"token": token, "chat": chat})
            out["telegram"] = True
    if isinstance(box.get("waf"), dict) and not WAF_FILE.exists():      # bu panelda qoida o'zgartirilgan bo'lsa, tegilmaydi
        try:
            waf_write(waf_parse(box["waf"]))
            out["rules"] = True
            if waf:
                threading.Thread(target=waf_later, daemon=True).start()
        except ValueError as e:
            print("WAF qoidalari:", e, file=sys.stderr)
    if new and not out["rules"]:
        waf_origins()
    return out

def waf_origins():
    """Serverlar yoki dasturlar to'silgan bo'lsa, sayt turgan yangi server ruxsatlarga qo'shiladi (uning cron'i saytni ochadi)."""
    rules = waf_rules()
    if any(rules[k] for k in WAF_BLOCKS) and anubis_up():
        threading.Thread(target=waf_later, daemon=True).start()

def waf_later():
    try:
        with anubis_lock:
            waf_apply()
    except Exception as e:
        print("WAF qoidalari:", e, file=sys.stderr)

def need_dns(names, moved):
    """Tiklangan domenlarning DNS'i hali bu serverga qaramagan nomlari. Cloudflare haqiqiy manzilni ko'rsatmaydi:
    server almashgan bo'lsa, uni ham eslatamiz."""
    hosts = [h for n in names for h in ([n, f"www.{n}"] if domains.get(n, {}).get("www") else [n])]
    def fine(host):
        dns = dns_check(host)
        return dns["ok"] or dns["cloudflare"] and not moved
    pool = ThreadPoolExecutor(16)
    jobs = {h: pool.submit(fine, h) for h in hosts}
    wait(jobs.values(), timeout=10)
    pool.shutdown(wait=False, cancel_futures=True)
    return [h for h, j in jobs.items() if not (j.done() and not j.cancelled() and not j.exception() and j.result())]

class Handler(BaseHTTPRequestHandler):
    def send(self, code, data, ctype="application/json", cookie=None, filename=None):
        raw = data if isinstance(data, bytes) else json.dumps(data).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype if filename else ctype + "; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Frame-Options", "DENY")
        if cookie:
            self.send_header("Set-Cookie", cookie)
        if filename:
            self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        self.end_headers()
        self.wfile.write(raw)

    def token(self):
        for part in self.headers.get("Cookie", "").split(";"):
            key, _, value = part.strip().partition("=")
            if key == "niqob_session":
                return value
        return ""

    def authed(self):
        token = self.token()
        return bool(token) and sessions.get(token_key(token), 0) > time.time()

    def cookie(self, value, max_age=None):
        secure = "; Secure" if self.headers.get("X-Real-IP") else ""    # Caddy orqali = HTTPS
        age = "" if max_age is None else f"; Max-Age={max_age}"
        return f"niqob_session={value}; Path=/; HttpOnly; SameSite=Lax{secure}{age}"

    def login(self, body):
        ip = self.headers.get("X-Real-IP") or self.client_address[0]   # Caddy bu headerni o'zi yozadi
        count, until = fails.get(ip, (0, 0))
        if until > time.monotonic():
            return self.send(429, {"error": "Too many failed logins. Try again in 15 minutes."})
        ok = hmac.compare_digest(str(body.get("user", "")).encode(), USER.encode())
        ok &= hmac.compare_digest(str(body.get("password", "")).encode(), PASSWORD.encode())
        if not ok:
            count += 1
            fails[ip] = (0, time.monotonic() + 900) if count >= 5 else (count, 0)
            if count >= 5:
                threading.Thread(target=notify, args=(L(f"Niqob: {ip} dan 5 marta xato kirish, 15 daqiqaga bloklandi",
                                                  f"Niqob: 5 failed logins from {ip}, blocked for 15 minutes",
                                                  f"Niqob: 5 неудачных входов с {ip}, блокировка на 15 минут", f"Niqob: {ip} мекенжайынан 5 сәтсіз кіру, 15 минутқа бұғатталды", f"Niqob: 5 невдалих входів з {ip}, блокування на 15 хвилин", f"Niqob: 5 няўдалых уваходаў з {ip}, блакіроўка на 15 хвілін"),), daemon=True).start()
            time.sleep(1)
            return self.send(401, {"error": "Wrong login or password"})
        fails.pop(ip, None)
        remember = bool(body.get("remember"))
        token = secrets.token_urlsafe(32)
        with lock:
            sessions[token_key(token)] = time.time() + (30 * 86400 if remember else 12 * 3600)
            save_sessions()
        self.send(200, {"ok": True}, cookie=self.cookie(token, 30 * 86400 if remember else None))

    def do_GET(self):
        if self.path == "/":
            page = "index.html" if self.authed() else "login.html"
            return self.send(200, (BASE / page).read_bytes(), "text/html")
        if not self.authed():
            return self.send(401, {"error": "Kirish talab qilinadi"})
        if self.path.startswith("/api/dns?"):
            name = urllib.parse.parse_qs(self.path.split("?", 1)[1]).get("domain", [""])[0].strip().lower()
            try:
                dns = dns_check(name)
                self.send(200, {**dns, "ipv6": [] if dns["cloudflare"] else other_ipv6(name)})
            except ValueError as e:
                self.send(400, {"error": str(e)})
        elif self.path.startswith("/api/stats?"):
            name = urllib.parse.parse_qs(self.path.split("?", 1)[1]).get("domain", [""])[0]
            if name not in domains:
                return self.send(404, {"error": "Topilmadi"})
            self.send(200, stats.detail(name))
        elif self.path.startswith("/api/backup?"):
            until, blob = backups.get(urllib.parse.parse_qs(self.path.split("?", 1)[1]).get("id", [""])[0], (0, b""))
            if until < time.time():
                return self.send(404, {"error": "Topilmadi"})
            self.send(200, blob, "application/octet-stream", filename=f"niqob-backup-{datetime.now():%Y-%m-%d}.niqob")
        elif self.path == "/api/server":
            self.send(200, {"ip": server_ip()})
        elif self.path == "/api/load":
            self.send(200, sysinfo())
        elif self.path == "/api/version":
            self.send(200, {"current": version()[:7], "version": version_number(), "date": version_date()})
        elif self.path == "/api/update-check":
            try:
                self.send(200, check_update())
            except ValueError as e:
                self.send(400, {"error": str(e)})
        elif self.path == "/api/update-state":
            self.send(200, update_state())
        elif self.path == "/api/tg":        # tokenning o'zi brauzerga qaytarilmaydi
            cfg = tg_load()
            self.send(200, {"token_set": bool(cfg["token"]), "chat": cfg["chat"]})
        elif self.path == "/api/waf":
            self.send(200, {"up": anubis_up(), "named": waf_named(), **waf_rules()})
        elif self.path == "/api/domains":
            self.send(200, [{"domain": n, **d, "mon": d.get("mon", True), "interval": d.get("interval", 30),
                             "monitor": monitor.get(n) if watched(d) else None, "custom": cert_info(n), "ssl_days": ssl_days(n, d), "stats": stats.summary(n) if d.get("stats", True) else None} for n, d in list(domains.items())])
        else:
            self.send(404, {"error": "Topilmadi"})

    def do_POST(self):
        if self.path != "/api/login" and not self.authed():
            return self.send(401, {"error": "Kirish talab qilinadi"})
        if self.headers.get("X-Panel") != "1":      # CSRF himoyasi
            return self.send(403, {"error": "Ruxsat yo'q"})
        try:
            size = int(self.headers.get("Content-Length", 0))
            if not 0 < size <= (12 * 1024 * 1024 if self.path == "/api/restore" else 65536): raise ValueError("So'rov noto'g'ri")
            body = json.loads(self.rfile.read(size))
            if self.path == "/api/login":
                return self.login(body)
            if self.path == "/api/logout":
                with lock:
                    sessions.pop(token_key(self.token()), None)
                    save_sessions()
                return self.send(200, {"ok": True}, cookie=self.cookie("", 0))
            if self.path == "/api/lang":
                set_lang(body.get("lang"))
                return self.send(200, {"ok": True})
            if self.path == "/api/tg":
                set_lang(body.get("lang"))
                with lock:
                    tg_save(body)
                return self.send(200, {"ok": True})
            if self.path == "/api/update":
                if not DRY:
                    with lock:
                        start_update()
                return self.send(200, {"ok": True})
            if self.path == "/api/waf":
                waf_save(body)
                return self.send(200, {"ok": True})
            if self.path == "/api/redirect":
                set_redirect(body)
                return self.send(200, {"ok": True})
            if self.path == "/api/backup":
                with lock:
                    result = make_backup()
                return self.send(200, result)
            if self.path == "/api/restore":
                with lock:
                    result = restore(body)
                result["dns"] = need_dns(result["added"], result.pop("moved"))
                return self.send(200, result)
            if self.path == "/api/anubis":
                if not DRY:
                    install_anubis()
                return self.send(200, {"ok": True})
            fn = {"/api/add": add, "/api/action": action}.get(self.path)
            if not fn: return self.send(404, {"error": "Topilmadi"})
            if fn is add and body.get("to"):
                body["to"] = redirect_to(body, str(body.get("domain", "")).strip().lower())
            with lock:
                fn(body)
            self.send(200, {"ok": True})
        except (ValueError, RuntimeError, OSError, subprocess.TimeoutExpired) as e:
            self.send(400, {"error": str(e), "ask": isinstance(e, Ask)})

def stats_loop():
    update_confs()                      # panel yangilangan bo'lsa, eski domenlar ham yangi ko'rinishga o'tadi
    while True:
        try:
            stats.collect(domains)
        except Exception as e:
            print("stats:", e, file=sys.stderr)
        time.sleep(15)

if __name__ == "__main__":
    if len(PASSWORD) < 8:
        sys.exit("PANEL_PASSWORD must be at least 8 characters")
    CONF_DIR.mkdir(parents=True, exist_ok=True)
    threading.Thread(target=monitor_loop, daemon=True).start()
    threading.Thread(target=expiry_loop, daemon=True).start()
    threading.Thread(target=stats_loop, daemon=True).start()
    threading.Thread(target=cert_loop, daemon=True).start()
    threading.Thread(target=www_loop, daemon=True).start()
    ThreadingHTTPServer(("127.0.0.1", int(os.getenv("PANEL_PORT", 8088))), Handler).serve_forever()
