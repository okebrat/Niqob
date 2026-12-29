#!/usr/bin/env python3
"""Builds hosting.txt: networks of hosting companies and clouds, where servers live and not people.
  git clone --depth 1 https://github.com/ipverse/as-ip-blocks      (networks and their kinds, CC0)
  git clone --depth 1 https://github.com/X4BNet/lists_vpn          (a second opinion: which networks are hosting, MIT)
  python3 tools/hosting-list.py as-ip-blocks lists_vpn
A missed server is not a disaster, a blocked provider is: when in doubt, a network is left out."""
import datetime, ipaddress, json, re, sys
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
           211830, 198953, 201119, 197765}
# Big networks, also checked by hand: hosting companies that carry traffic of others too
BIG = {30058, 40065, 13768, 13767, 398465, 979, 62874, 20278, 984, 29222, 906, 138915, 138195, 932, 53356, 397423, 18229, 62610, 18186, 150436, 33425,
       15703, 199610, 50624, 61098, 38719, 26464, 15817, 205275, 202779, 59437, 31673, 20860, 9370,
       54600, 7684, 9371, 139341, 14492, 131921, 16371, 396986, 7296, 59371, 149981, 215540, 14135, 15598, 48854}
# Hosting companies that the rules above miss: Linode, Google Cloud and others
IN = {63949, 396982, 4785, 6698, 9123, 23724, 35048, 43180, 50340, 58461, 135061, 137409, 149020, 197450, 197695, 198610, 210976, 399804}

def share(prefixes, other):
    """Which part of the addresses the second list also calls hosting."""
    total = both = 0
    for p in prefixes:
        n = ipaddress.ip_network(p)
        total += n.num_addresses
        if any(int(n.network_address) >> (32 - l) << (32 - l) in starts for l, starts in other.items() if l <= n.prefixlen):
            both += n.num_addresses
    return both / total if total else 0

def main(blocks, vpn):
    other = {}
    for line in (Path(vpn) / "output/datacenter/ipv4.txt").read_text().splitlines():
        if line[:1].isdigit():
            n = ipaddress.ip_network(line.strip())
            other.setdefault(n.prefixlen, set()).add(int(n.network_address))
    known = {int(n) for n in re.findall(r"^AS(\d+)", (Path(vpn) / "input/datacenter/ASN.txt").read_text(), re.M)}
    nets, count = [], 0
    for f in Path(blocks).glob("as/*/aggregated.json"):
        d = json.loads(f.read_text())
        asn, m = d["asn"], d["metadata"]
        name, kind, role = f"{m.get('handle') or ''} {m.get('description') or ''}", m.get("category"), m.get("networkRole")
        cloudy = KEY.search(name) and not PROVIDER.search(name)
        good = asn in IN | BIG | CHECKED or not PEOPLE.search(name) and asn not in OUT and (
            asn in known and kind != "isp" or
            kind == "hosting" and role in ("stub", "content_network", "access_provider") and cloudy or
            m.get("countryCode") not in CAREFUL and not PROVIDER.search(name) and (
                kind == "hosting" and role == "stub" and not SMALL.search(name) or
                kind != "isp" and share(d["prefixes"].get("ipv4") or [], other) >= 0.8))
        if good:
            count += 1
            nets += [ipaddress.ip_network(n) for v in d["prefixes"].values() for n in v or []]
    out = [n for v in (4, 6) for n in ipaddress.collapse_addresses(x for x in nets if x.version == v)]
    if count < 1000 or any(n.prefixlen < (8 if n.version == 4 else 19) for n in out):
        sys.exit(f"Looks wrong: {count} networks, {[str(n) for n in out if n.prefixlen < 8]}")
    target = Path(__file__).resolve().parent.parent / "hosting.txt"
    target.write_text(f"# {datetime.date.today():%d.%m.%Y}: {count} hosting companies and clouds. Data: github.com/ipverse/as-ip-blocks (CC0), "
                      "github.com/X4BNet/lists_vpn (MIT)\n" + "".join(f"{n}\n" for n in out))
    print(count, "networks,", len(out), "ranges,", target.stat().st_size // 1024, "KB")

if __name__ == "__main__":
    main(*sys.argv[1:3])
