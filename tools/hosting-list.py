#!/usr/bin/env python3
"""Builds hosting.txt (networks of hosting companies and clouds, where servers live and not people) and vpn.txt (VPN services).
  git clone --depth 1 https://github.com/ipverse/as-ip-blocks      (networks and their kinds, CC0)
  git clone --depth 1 https://github.com/X4BNet/lists_vpn          (a second opinion: which networks are hosting, MIT)
  python3 tools/hosting-list.py as-ip-blocks lists_vpn
A missed server is not a disaster, a blocked provider is: when in doubt, a network is left out.
GitHub does this every month (.github/workflows/hosting.yml) with nobody looking, so then big new networks are left out
and a strange result is not saved. After a check by hand add --all."""
import bisect, datetime, ipaddress, json, re, sys
from pathlib import Path

KEY = re.compile(r"\bhost(?!el)|hosting|host\b|\bservers?\b|cloud|\bvps|\bvds|data[ -]?cent|\bidc\b|dedicat|\bcolo(cation|\b)|\brack(space|\b)|bare ?metal", re.I)
# Providers of ordinary people call themselves "cloud" too
PROVIDER = re.compile(r"tele[ck]om|broadband|wireless|fib(er|re)|mobile|cable|\bisp\b|internet service|wi-?fi|telefon|universit|school|\bbank", re.I)
# People come from these addresses: Apple Private Relay, WARP, Opera Mini, office proxies; and robots of search and messengers
PEOPLE = re.compile(r"cloudflare|akamai|fastly|\bapple\b|\bopera\b|zscaler|netskope|iboss|umbrella|telegram|mail\.ru|vkontakte|\bvk\b|yandex(?!.?cloud)"
                    r"|facebook|twitter|google|imperva|radware|ddos|cdnvideo", re.I)
# Checked by hand. Providers (or mixed networks) that the lists call hosting
OUT = {3561, 6939, 8068, 8069, 29119, 29067, 24725, 37611, 60476, 61280, 198605, 202276, 9891, 28124, 28338, 42325, 52245, 52276, 52468, 52840, 53013, 53108, 61462, 262243, 263798, 265292, 265620}
# Small networks marked as hosting are taken without a word like "cloud" in the name, unless the name looks like a provider
SMALL = re.compile(r"internet|\bnet\b|network|communicat|connect|provider|online|link|satellite|\bleo\b|fibra|mobil|whatsapp|meta-|\bwifi", re.I)
# In these countries a mistake hits most visitors of our users: only networks checked by hand
CAREFUL = set("UZ KZ KG TJ TM RU BY UA AZ AM GE MD".split())
CHECKED = {210079, 48287, 39494, 211183, 42632, 213520, 43647, 199274, 207713, 56864, 25455, 51264, 204427, 197165, 203284, 43773, 211642, 204576,
           211830, 198953, 201119, 197765, 41745, 50053, 205431, 207513, 49276, 202984, 44820, 207619}
# Big networks, also checked by hand: hosting companies that carry traffic of others too
BIG = {30058, 40065, 13768, 13767, 398465, 979, 62874, 20278, 984, 29222, 906, 138915, 138195, 932, 53356, 397423, 18229, 62610, 18186, 150436, 33425,
       15703, 199610, 50624, 61098, 38719, 26464, 15817, 205275, 202779, 59437, 31673, 20860, 9370,
       54600, 7684, 9371, 139341, 14492, 131921, 16371, 396986, 7296, 59371, 149981, 215540, 14135, 15598, 48854, 17378}
# Hosting, VPN and proxy sellers that the data calls providers or ordinary companies
MISLABELED = {200017, 214208, 212384, 212335, 211373, 211440, 212609, 212669, 211415, 213476, 211439, 198566, 209043, 206264, 215607, 3258, 9312, 43641, 209604,
              206804, 212336, 213122, 132335, 210538, 399629, 199967, 211381, 215197, 45382, 214504, 47521, 49879, 215691, 56504, 59787, 205733, 215749, 203810,
              50520, 207758, 394738, 61251, 201924, 214790, 49870, 204785, 42846, 200239, 209711, 207279, 218391}
# Hosting companies that the rules above miss: Linode, Google Cloud and others
IN = {63949, 396982, 4785, 6698, 9123, 23724, 35048, 43180, 50340, 58461, 135061, 137409, 149020, 197450, 197695, 198610, 210976, 399804}
BY_HAND = IN | BIG | CHECKED | MISLABELED

# Providers of people that must never be in the list, and clouds that must be: if not, the data or the rules are broken
OPEN = (8193, 34718, 41202, 31203, 12389, 8402, 8359, 31133, 12958, 9198, 21299, 29355, 6697, 25106, 42772, 6849, 15895, 13188, 24722, 8449, 29049, 8926,
        16010, 13335, 36183, 15169, 13238, 47764, 62041, 714, 7922, 3320, 3215, 9121, 16135, 3209, 55836, 9498, 4134, 4837, 9808, 2516, 17676, 4766,
        3352, 3269, 2856, 6167, 7018, 21928, 20115, 1221, 27699, 8151, 5384, 25019, 5617)
MUST = (16509, 14618, 396982, 8075, 24940, 16276, 14061, 51167, 20473, 63949, 31898, 9123, 198610, 49505, 200350, 47583, 9009, 45102, 132203)

# VPN services that github.com/X4BNet/lists_vpn does not have or has only in part
RELAYS = ("104.28.0.0/16", "2a09:bac0::/29",            # Cloudflare WARP
          "2a02:26f7::/32", "2606:54c0::/32",           # Apple Private Relay, its IPv4 is in the list
          "77.111.244.0/22")                            # Opera VPN

def vpn_list(vpn, target, owners, control, options):
    """Known VPN services. A range that is announced by an internet provider of people is left out."""
    nets, left = [ipaddress.ip_network(n) for n in RELAYS], 0
    for f in ("ipv4", "ipv6"):
        for line in (Path(vpn) / f"output/vpn/{f}.txt").read_text().split():
            n = ipaddress.ip_network(line)
            kind = next((k for p in range(n.prefixlen, 7, -1) if (k := owners.get((n.version, p, int(n.network_address) >> n.max_prefixlen - p)))), "")
            if kind == "isp":
                left += 1
            else:
                nets.append(n)
    out = [n for v in (4, 6) for n in ipaddress.collapse_addresses(x for x in nets if x.version == v)]
    now, before = spans(out), spans(ipaddress.ip_network(n) for n in target.read_text().splitlines() if n[0] != "#") if target.exists() else []
    size, was = (sum(b - a + 1 for a, b in x) for x in (now, before))
    wrong = [f"AS{a}" for a in OPEN if a not in (13335, 36183) and covered(control[a], now)[0] > 0.02]
    if wrong or len(out) < 5000 or any(n.prefixlen < (12 if n.version == 4 else 19) for n in out) or was and not 0.7 < size / was < 1.4 and "--all" not in options:
        sys.exit(f"The VPN list looks wrong, not saved: {wrong}, {len(out)} ranges, {was} addresses became {size}")
    print("VPN:", len(out), "ranges,", size, "IPv4 addresses,", left, "ranges of providers left out")
    return out

def save(target, out, title):
    if target.exists() and out == [ipaddress.ip_network(n) for n in target.read_text().splitlines() if n[0] != "#"]:
        return print(target.name, "is unchanged")
    target.write_text(f"# {datetime.date.today():%d.%m.%Y}: {title}\n" + "".join(f"{n}\n" for n in out))
    print(target.name, len(out), "ranges,", target.stat().st_size // 1024, "KB")

def spans(nets):
    return sorted((int(n.network_address), int(n.broadcast_address)) for n in nets if n.version == 4)

def covered(prefixes, taken):
    """Which part of the addresses is in the list, and how many addresses there are."""
    total = inside = 0
    for a, b in spans(map(ipaddress.ip_network, prefixes)):
        total += b - a + 1
        i = max(bisect.bisect_right(taken, (a, 1 << 32)) - 1, 0)
        while i < len(taken) and taken[i][0] <= b:
            inside += max(0, min(b, taken[i][1]) - max(a, taken[i][0]) + 1)
            i += 1
    return inside / total if total else 0, total

def share(prefixes, other):
    """Which part of the addresses the second list also calls hosting."""
    total = both = 0
    for p in prefixes:
        n = ipaddress.ip_network(p)
        total += n.num_addresses
        if any(int(n.network_address) >> (32 - l) << (32 - l) in starts for l, starts in other.items() if l <= n.prefixlen):
            both += n.num_addresses
    return both / total if total else 0

def main(blocks, vpn, *options):
    target = Path(__file__).resolve().parent.parent / "hosting.txt"
    old = [ipaddress.ip_network(n) for n in target.read_text().splitlines() if n[0] != "#"]
    before, control, other = spans(old), {}, {}
    for line in (Path(vpn) / "output/datacenter/ipv4.txt").read_text().splitlines():
        if line[:1].isdigit():
            n = ipaddress.ip_network(line.strip())
            other.setdefault(n.prefixlen, set()).add(int(n.network_address))
    known = {int(n) for n in re.findall(r"^AS(\d+)", (Path(vpn) / "input/datacenter/ASN.txt").read_text(), re.M)}
    nets, count, owners = [], 0, {}
    for f in Path(blocks).glob("as/*/aggregated.json"):
        d = json.loads(f.read_text())
        asn, m = d["asn"], d["metadata"]
        v4 = d["prefixes"].get("ipv4") or []
        for p in (n for v in d["prefixes"].values() for n in v or []):
            n = ipaddress.ip_network(p)
            owners[n.version, n.prefixlen, int(n.network_address) >> n.max_prefixlen - n.prefixlen] = m.get("category") or "?"
        if asn in OPEN or asn in MUST:
            control[asn] = v4
        name, kind, role = f"{m.get('handle') or ''} {m.get('description') or ''}", m.get("category"), m.get("networkRole")
        cloudy = KEY.search(name) and not PROVIDER.search(name)
        good = asn in BY_HAND or not PEOPLE.search(name) and asn not in OUT and (
            asn in known and kind != "isp" or
            kind == "hosting" and role in ("stub", "content_network", "access_provider") and cloudy or
            m.get("countryCode") not in CAREFUL and not PROVIDER.search(name) and (
                kind == "hosting" and role == "stub" and not SMALL.search(name) or
                kind != "isp" and share(v4, other) >= 0.8))
        if good and "--all" not in options and asn not in BY_HAND:
            part, total = covered(v4, before)
            if part < 0.5 and total > (8192 if m.get("countryCode") in CAREFUL else 262144):
                print(f"New and big, left out until checked by hand: AS{asn} {name}, {m.get('countryCode')}, {total} addresses")
                continue
        if good:
            count += 1
            nets += [ipaddress.ip_network(n) for v in d["prefixes"].values() for n in v or []]
    out = [n for v in (4, 6) for n in ipaddress.collapse_addresses(x for x in nets if x.version == v)]
    if count < 1000 or any(n.prefixlen < (8 if n.version == 4 else 19) for n in out):
        sys.exit(f"Looks wrong: {count} networks, {[str(n) for n in out if n.prefixlen < 8]}")
    now = spans(out)
    wrong = [f"AS{a}" for a in OPEN if covered(control[a], now)[0] > 0.1] + [f"no AS{a}" for a in MUST if covered(control[a], now)[0] < 0.9]
    size, was = (sum(b - a + 1 for a, b in x) for x in (now, before))
    if wrong or not 0.8 < size / was < 1.25 and "--all" not in options:
        sys.exit(f"Looks wrong, not saved: {wrong}, {was} addresses became {size}")
    vpns = vpn_list(vpn, target.with_name("vpn.txt"), owners, control, options)
    save(target, out, f"{count} hosting companies and clouds. Data: github.com/ipverse/as-ip-blocks (CC0), github.com/X4BNet/lists_vpn (MIT)")
    save(target.with_name("vpn.txt"), vpns, "VPN services. Data: github.com/X4BNet/lists_vpn (MIT)")

if __name__ == "__main__":
    main(*sys.argv[1:])
