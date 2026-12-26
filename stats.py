"""So'rovlar statistikasi: Caddy access loglaridan faqat jamlangan raqamlar."""
import hashlib, json, os, shutil, threading, time
from datetime import datetime, timedelta
from pathlib import Path

DRY = os.getenv("DRY_RUN") == "1"
FILE = Path(os.getenv("DATA_FILE", Path(__file__).resolve().parent / "domains.json")).parent / "stats.json"
LOG_DIR = Path(os.getenv("LOG_DIR") or (FILE.parent / "logs" if DRY else "/var/log/caddy/niqob"))
DAYS = 7
MAX_IPS = 50000      # bir kunda eslab qolinadigan unikal IP chegarasi
lock = threading.Lock()
try:
    data = json.loads(FILE.read_text())
except (OSError, ValueError):
    data = {}

def log_path(name):
    return LOG_DIR / f"{name}.log"

def prepare(name):
    """Log faylni oldindan 'caddy' nomiga yaratadi: aks holda root bilan ishlagan
    'caddy validate' uni root nomiga ochib, Caddy xizmati yoza olmay qoladi."""
    LOG_DIR.mkdir(mode=0o750, parents=True, exist_ok=True)
    path = log_path(name)
    path.touch(mode=0o640)
    if not DRY:
        shutil.chown(LOG_DIR, "caddy", "caddy")
        shutil.chown(path, "caddy", "caddy")

def log_block(name):
    return (f"\tlog {{\n\t\toutput file {log_path(name)} {{\n\t\t\troll_size 20MiB\n\t\t\troll_keep 2\n"
            "\t\t}\n\t\tformat json\n\t}\n")

def add(s, line, cf):
    try:
        e = json.loads(line.lstrip(b"\0"))   # bo'shatilgandan keyin boshida nollar qolishi mumkin
        when = datetime.fromtimestamp(float(e["ts"]))
        req, status = e["request"], int(e["status"])
        ip = (cf and req.get("headers", {}).get("Cf-Connecting-Ip", [""])[0]) or req.get("client_ip") or req.get("remote_ip", "")
        size = int(e.get("size", 0))
    except (ValueError, KeyError, TypeError, IndexError):
        return
    hour = s["hours"].setdefault(when.strftime("%Y-%m-%d %H"), [0, 0, 0, 0])   # so'rov, bayt, 4xx, 5xx
    hour[0] += 1
    hour[1] += size
    hour[2] += 400 <= status < 500
    hour[3] += status >= 500
    day = s["ips"].setdefault(when.strftime("%Y-%m-%d"), [])
    if isinstance(day, list):
        s.setdefault("_seen", {}).setdefault(when.strftime("%Y-%m-%d"), set(day))
        seen = s["_seen"][when.strftime("%Y-%m-%d")]
        digest = hashlib.sha256(ip.encode()).hexdigest()[:16]
        if digest not in seen and len(seen) < MAX_IPS:
            seen.add(digest)
            day.append(digest)

def read(s, path, offset, cf):
    with open(path, "rb") as f:
        if offset > os.fstat(f.fileno()).st_size:
            offset = 0
        f.seek(offset)
        for line in f:
            if not line.endswith(b"\n"):
                break            # yarim yozilgan qator keyingi safar o'qiladi
            add(s, line, cf)
            offset += len(line)
    return offset

def collect(domains):
    today = datetime.now().strftime("%Y-%m-%d")
    oldest = (datetime.now() - timedelta(days=DAYS - 1)).strftime("%Y-%m-%d")
    with lock:
        for name, d in list(domains.items()):
            path = log_path(name)
            if not d.get("stats", True) or not path.exists():
                continue
            s = data.setdefault(name, {"pos": None, "hours": {}, "ips": {}})
            inode, offset = path.stat().st_ino, 0
            if s["pos"]:
                old, offset = s["pos"]
                if old != inode:     # log aylantirilgan: eskisining qolganini o'qib olamiz
                    for rolled in LOG_DIR.glob(f"{name}-*.log"):
                        if rolled.stat().st_ino == old:
                            read(s, rolled, offset, d.get("cf"))
                    offset = 0
            s["pos"] = [inode, read(s, path, offset, d.get("cf"))]
            s["hours"] = {k: v for k, v in s["hours"].items() if k[:10] >= oldest}
            for day in [k for k in s["ips"] if k < oldest]:
                del s["ips"][day]
            for day, value in s["ips"].items():
                if day < today and isinstance(value, list):
                    s["ips"][day] = len(value)      # o'tgan kunlar: faqat soni qoladi
        tmp = FILE.with_suffix(".tmp")      # yozish paytida to'xtab qolsa, eski fayl buzilmaydi
        tmp.touch(mode=0o600)
        tmp.write_text(json.dumps({n: {k: v for k, v in s.items() if k != "_seen"} for n, s in data.items()}))
        tmp.replace(FILE)

def summary(name):
    """Bugungi so'rovlar va oxirgi 24 soat (soatlab)."""
    now = datetime.now()
    with lock:
        hours = data.get(name, {}).get("hours", {})
        today = sum(v[0] for k, v in hours.items() if k[:10] == now.strftime("%Y-%m-%d"))
        spark = [hours.get((now - timedelta(hours=i)).strftime("%Y-%m-%d %H"), [0])[0] for i in range(23, -1, -1)]
    return {"today": today, "spark": spark}

def detail(name):
    out = []
    with lock:
        s = data.get(name, {"hours": {}, "ips": {}})
        for i in range(DAYS - 1, -1, -1):
            when = datetime.now() - timedelta(days=i)
            day = when.strftime("%Y-%m-%d")
            rows = [v for k, v in s["hours"].items() if k[:10] == day]
            total = [sum(col) for col in zip(*rows)] if rows else [0, 0, 0, 0]
            ips = s["ips"].get(day, 0)
            out.append({"day": when.strftime("%d.%m"), "requests": total[0], "bytes": total[1],
                        "ips": ips if isinstance(ips, int) else len(ips), "e4": total[2], "e5": total[3]})
    return {"tz": time.strftime("%Z"), "days": out}

def forget(name):
    with lock:
        data.pop(name, None)
        for path in LOG_DIR.glob(f"{name}-*.log*"):
            path.unlink(missing_ok=True)
        # Joriy log o'chirilmaydi, faqat bo'shatiladi: Caddy uni reload'dan keyin ham
        # ochiq tutadi va o'chirilgan faylga yozishda davom etib qoladi.
        if log_path(name).exists():
            os.truncate(log_path(name), 0)
