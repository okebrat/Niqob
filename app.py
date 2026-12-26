#!/usr/bin/env python3
"""Domen proxy panel: Caddy reverse proxy (avtomatik SSL). Faqat standart kutubxona."""
import hashlib, hmac, http.client, ipaddress, json, os, re, secrets, shutil, socket, ssl, subprocess, sys, tempfile, threading, time, urllib.parse, urllib.request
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
    if lang in ("uz", "en", "ru", "kk", "uk", "be"):
        LANG_FILE.write_text(lang)
lock = threading.Lock()
anubis_lock = threading.Lock()
CF_FILE = DATA.parent / "cloudflare-ips.txt"
LANG_FILE = DATA.parent / "lang.txt"
TG_FILE = DATA.parent / "telegram.json"     # panelda kiritilgan Telegram sozlamasi
CF_URLS = ("https://www.cloudflare.com/ips-v4", "https://www.cloudflare.com/ips-v6")
ANUBIS_ENV = Path("/etc/anubis/panel.env")
fails = {}       # parol taxmin qilishga qarshi: ip -> [urinishlar, blok tugash vaqti]
alerts = {}      # domen -> {"fails": n, "down": bool}
monitor = {}
domains = json.loads(DATA.read_text()) if DATA.exists() else {}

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

def tg_save(body):
    """Panel orqali sozlash. Sinov xabari ketsagina saqlanadi."""
    if body.get("remove"):
        return tg_write({"token": "", "chat": ""})
    old = tg_load()
    token = str(body.get("token") or "").strip() or old["token"]
    chat = str(body.get("chat") or "").strip()
    if not re.fullmatch(r"\d{5,20}:[A-Za-z0-9_-]{30,80}", token):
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
    if not re.fullmatch(r"-?\d{1,20}|@[A-Za-z0-9_]{4,32}", chat):
        raise ValueError("Chat ID noto'g'ri")
    cfg = {"token": token, "chat": chat}
    if not notify(L("Niqob: Proxy panel — test xabari", "Niqob: Proxy panel — test message", "Niqob: Proxy panel — тестовое сообщение", "Niqob: Proxy panel — сынақ хабарламасы", "Niqob: Proxy panel — тестове повідомлення", "Niqob: Proxy panel — тэставае паведамленне"), cfg):
        raise ValueError("Xabar yuborilmadi. Token va chat ID ni tekshiring")
    tg_write(cfg)

def track(name, online):
    s = alerts.setdefault(name, {"fails": 0, "down": False})
    if online:
        s["fails"] = 0
        if s["down"] and notify(L(f"✅ Niqob: {name} yana ishlayapti", f"✅ Niqob: {name} is back online", f"✅ Niqob: {name} снова работает", f"✅ Niqob: {name} қайта жұмыс істеп тұр", f"✅ Niqob: {name} знову працює", f"✅ Niqob: {name} зноў працуе")):
            s["down"] = False
    else:
        s["fails"] += 1
        if s["fails"] >= 2 and not s["down"]:       # bitta tasodifiy xato uchun xabar yo'q
            s["down"] = notify(L(f"🔴 Niqob: {name} javob bermayapti", f"🔴 Niqob: {name} is not responding", f"🔴 Niqob: {name} не отвечает", f"🔴 Niqob: {name} жауап бермей тұр", f"🔴 Niqob: {name} не відповідає", f"🔴 Niqob: {name} не адказвае"))

def server_ip():
    if os.getenv("SERVER_IP"):
        return os.getenv("SERVER_IP")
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
    mine = server_ip()
    try:
        nets = [ipaddress.ip_network(x) for x in cf_ranges()]
        behind = any(ipaddress.ip_address(i) in n for i in ips for n in nets)
    except ValueError:
        behind = False
    return {"ips": ips, "server": mine, "ok": ips == [mine], "cloudflare": behind}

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
        with lock:
            for name, d in list(domains.items()):
                if d.get("cf"):
                    apply(name, d)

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

def live_expiry(name, addr=("127.0.0.1", 443)):
    """Caddy hozir shu domenga berayotgan sertifikatning tugash vaqti; yaroqli sertifikat bo'lmasa None."""
    try:
        with socket.create_connection(addr, timeout=5) as raw:
            with ssl.create_default_context().wrap_socket(raw, server_hostname=name) as s:
                return ssl.cert_time_to_seconds(s.getpeercert()["notAfter"])
    except (OSError, ValueError, KeyError):
        return None

def ssl_days(name, d):
    """Qolgan kunlar. None: hali tekshirilmagan, -1: sertifikat yo'q yoki yaroqsiz."""
    if not d["ssl"] or name not in certs:
        return None
    until = certs[name][1]
    return -1 if until is None else max(-1, int((until - time.time()) // 86400))

def cert_loop():
    while True:
        for name, d in list(domains.items()):
            if not d["ssl"]:
                certs.pop(name, None)
                continue
            at, until = certs.get(name, (float("-inf"), None))
            if time.monotonic() - at >= (3600 if until else 30):     # yangi domenda tez-tez, keyin soatda bir
                certs[name] = (time.monotonic(), None if DRY else live_expiry(main_host(name, d)))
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

def cf_ranges(refresh=False):
    """Cloudflare IP ro'yxati (rasmiy manbadan, faylda saqlanadi)."""
    if refresh or not CF_FILE.exists():
        try:
            CF_FILE.write_text("\n".join(cf_fetch()))
        except Exception:
            if not CF_FILE.exists():
                raise ValueError("Cloudflare IP ro'yxati olinmadi")
    return CF_FILE.read_text().split()

OWN_IP = "Origin IP panel serverining o'ziga tegishli. Sayt turgan serverning IP manzilini yozing."

def is_own_ip(ip):
    """Panel o'ziga proksi qilsa, so'rov cheksiz aylanadi (502)."""
    addr = ipaddress.ip_address(ip)
    addr = getattr(addr, "ipv4_mapped", None) or addr
    if addr.is_loopback or addr.is_unspecified:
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

def render(name, d):
    logged = d.get("stats", True)
    if logged:
        stats.prepare(name)
    host = main_host(name, d)                    # log va sertifikat fayllari name bo'yicha qoladi
    address = host if d["ssl"] else f"http://{host}"
    tls = f"\ttls {CERTS/name}/fullchain.pem {CERTS/name}/privkey.pem\n" if d["ssl"] and custom(name) else ""
    waf = d.get("waf") and d["ssl"] and not d["paused"]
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
    out = f"{address} {{\n{tls}{stats.log_block(name) if logged else ''}{body}}}\n"
    if d.get("www"):
        scheme = "https" if d["ssl"] else "http"
        other = name if host != name else f"www.{name}"
        source = other if d["ssl"] else f"http://{other}"
        out += f"{source} {{\n{tls}\tredir {scheme}://{host}{{uri}} permanent\n}}\n"
    return out + internal

def reload_caddy():
    run("caddy", "validate", "--config", CADDYFILE, "--adapter", "caddyfile")
    run("caddy", "reload", "--config", CADDYFILE, "--adapter", "caddyfile")

def write_conf(name, text):
    """Config yozadi; Caddy qabul qilmasa eskisiga qaytaradi. text=None -> o'chirish."""
    path = CONF_DIR / f"dp-{name}.caddy"
    old = path.read_text() if path.exists() else None
    def put(value):
        if value is None:
            path.unlink(missing_ok=True)
        else:
            path.write_text(value)
            path.chmod(0o644)
    put(text)
    try:
        reload_caddy()
    except Exception:
        put(old)
        raise

def apply(name, d):
    if d["ssl"] and custom(name):
        hosts = [name] + ([f"www.{name}"] if d.get("www") else [])
        if not all(covers(name, h) for h in hosts):
            raise ValueError(f"Sertifikatingiz www.{name} ni qamramaydi")
        share_with_caddy(name)
    write_conf(name, render(name, d))
    certs.pop(name, None)

def check(name, d):
    start = time.time()
    try:
        if d["port"] in (443, 8443):
            # faqat "tirikmi" tekshiruvi: origin ko'pincha self-signed sertifikatda bo'ladi
            ctx = ssl._create_unverified_context()
            c = http.client.HTTPSConnection(d["ip"], d["port"], timeout=8, context=ctx)
        else:
            c = http.client.HTTPConnection(d["ip"], d["port"], timeout=8)
        c.request("HEAD", "/", headers={"Host": main_host(name, d)})
        code = c.getresponse().status
        c.close()
        monitor[name] = {"online": code < 500, "ms": int((time.time() - start) * 1000)}
    except Exception:
        monitor[name] = {"online": False, "ms": None}
    if domains.get(name, {}).get("mon", True) and name in domains:
        track(name, monitor[name]["online"])

def monitor_loop():
    last = {}
    while True:
        now = time.monotonic()
        for name, d in list(domains.items()):
            if d.get("mon", True) and now - last.get(name, float("-inf")) >= d.get("interval", 30):
                last[name] = now
                threading.Thread(target=check, args=(name, d), daemon=True).start()
        time.sleep(1)

REPO_API = "https://api.github.com/repos/okebrat/Niqob/commits/main"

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

def check_update():
    """Faqat tekshiradi: hech narsa yuklab olmaydi va o'rnatmaydi."""
    req = urllib.request.Request(REPO_API, headers={"User-Agent": "niqob", "Accept": "application/vnd.github.sha"})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            latest = r.read(100).decode().strip()
    except Exception:
        raise ValueError("GitHub bilan bog'lanib bo'lmadi")
    current = version()
    return {"current": current[:7], "latest": latest[:7], "new": current != latest, "can": bool(source_dir())}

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
    return {"state": state, "log": read("update.log")[-1500:]}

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
    ip, port = origin(body)
    mode = "" if name.startswith("www.") else www_mode(body.get("www"))
    www = bool(mode)
    taken = set(domains) | {f"www.{n}" for n, x in domains.items() if x.get("www")}
    if name in taken or (www and f"www.{name}" in taken):
        raise ValueError("Bu domen allaqachon qo'shilgan")
    d = {"ip": ip, "port": port, "ssl": bool(body.get("ssl")), "paused": False, "www": www, "www_main": mode == "to", "waf": False, "cf": bool(body.get("cf")),
         "added": datetime.now().strftime("%d.%m.%Y, %H:%M")}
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
    threading.Thread(target=check, args=(name, d)).start()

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
        if d["mon"]:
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
    elif act in ("pause", "ssl", "refresh", "www", "waf", "cf", "stats", "edit"):
        d = dict(domains[name])
        if act == "pause": d["paused"] = not d["paused"]
        if act == "edit":
            d["ip"], d["port"] = origin(body)
            monitor.pop(name, None)
        if act == "stats": d["stats"] = not d.get("stats", True)
        if act == "ssl":
            if d["ssl"] and d.get("waf"):
                raise ValueError("Avval WAF'ni o'chiring: u faqat SSL bilan ishlaydi")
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
        if d.get("mon", True):
            threading.Thread(target=check, args=(name, d)).start()
    else:
        raise ValueError("Noma'lum amal")
    save()

class Handler(BaseHTTPRequestHandler):
    def send(self, code, data, ctype="application/json", cookie=None):
        raw = data if isinstance(data, bytes) else json.dumps(data).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype + "; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Frame-Options", "DENY")
        if cookie:
            self.send_header("Set-Cookie", cookie)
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
                self.send(200, dns_check(name))
            except ValueError as e:
                self.send(400, {"error": str(e)})
        elif self.path.startswith("/api/stats?"):
            name = urllib.parse.parse_qs(self.path.split("?", 1)[1]).get("domain", [""])[0]
            if name not in domains:
                return self.send(404, {"error": "Topilmadi"})
            self.send(200, stats.detail(name))
        elif self.path == "/api/server":
            self.send(200, {"ip": server_ip()})
        elif self.path == "/api/load":
            self.send(200, sysinfo())
        elif self.path == "/api/version":
            self.send(200, {"current": version()[:7], "date": version_date()})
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
        elif self.path == "/api/domains":
            self.send(200, [{"domain": n, **d, "mon": d.get("mon", True), "interval": d.get("interval", 30),
                             "monitor": monitor.get(n) if d.get("mon", True) else None, "custom": cert_info(n), "ssl_days": ssl_days(n, d), "stats": stats.summary(n) if d.get("stats", True) else None} for n, d in list(domains.items())])
        else:
            self.send(404, {"error": "Topilmadi"})

    def do_POST(self):
        if self.path != "/api/login" and not self.authed():
            return self.send(401, {"error": "Kirish talab qilinadi"})
        if self.headers.get("X-Panel") != "1":      # CSRF himoyasi
            return self.send(403, {"error": "Ruxsat yo'q"})
        try:
            size = int(self.headers.get("Content-Length", 0))
            if not 0 < size <= 65536: raise ValueError("So'rov noto'g'ri")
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
            if self.path == "/api/anubis":
                if not DRY:
                    install_anubis()
                return self.send(200, {"ok": True})
            fn = {"/api/add": add, "/api/action": action}.get(self.path)
            if not fn: return self.send(404, {"error": "Topilmadi"})
            with lock:
                fn(body)
            self.send(200, {"ok": True})
        except (ValueError, RuntimeError, OSError, subprocess.TimeoutExpired) as e:
            self.send(400, {"error": str(e)})

def stats_loop():
    # yangilanishdan keyin eski domenlarga ham log yoqiladi (xato bo'lsa eski config qoladi)
    with lock:
        for name, d in list(domains.items()):
            try:
                path = CONF_DIR / f"dp-{name}.caddy"
                if not path.exists() or path.read_text() != render(name, d):
                    apply(name, d)
            except Exception as e:
                print(f"{name}: {e}", file=sys.stderr)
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
    ThreadingHTTPServer(("127.0.0.1", int(os.getenv("PANEL_PORT", 8088))), Handler).serve_forever()
