#!/usr/bin/env python3
"""Builds hosting.txt: networks of hosting companies and clouds, where servers live and not people.
  git clone --depth 1 https://github.com/ipverse/as-ip-blocks      (networks and their kinds, CC0)
  git clone --depth 1 https://github.com/X4BNet/lists_vpn          (input/datacenter/ASN.txt, MIT)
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
OUT = {3561, 6939, 8068, 8069, 29119, 29067, 24725, 37611, 60476, 61280, 198605, 202276, 20860, 9370, 9891, 28124, 28338, 42325, 52245, 52276, 52468, 52840, 53013, 53108, 61462, 262243, 263798, 265292, 265620}
# Hosting companies that the rules above miss: Linode, Google Cloud and others
IN = {63949, 396982, 4785, 6698, 9123, 23724, 35048, 43180, 50340, 58461, 135061, 137409, 149020, 197450, 197695, 198610, 210976, 399804}

def main(blocks, vpn):
    known = {int(n) for n in re.findall(r"^AS(\d+)", (Path(vpn) / "input/datacenter/ASN.txt").read_text(), re.M)}
    nets, count = [], 0
    for f in Path(blocks).glob("as/*/aggregated.json"):
        d = json.loads(f.read_text())
        asn, m = d["asn"], d["metadata"]
        name, kind, role = f"{m.get('handle') or ''} {m.get('description') or ''}", m.get("category"), m.get("networkRole")
        good = asn in IN or not PEOPLE.search(name) and asn not in OUT and (
            asn in known and kind != "isp" or
            kind == "hosting" and role in ("stub", "content_network", "access_provider") and KEY.search(name) and not PROVIDER.search(name))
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
