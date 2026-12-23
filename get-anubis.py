#!/usr/bin/env python3
"""Downloads the latest stable Anubis .deb from the official GitHub release and checks its SHA-256.
Usage: get-anubis.py ARCH DEST_DIR  -> prints the file path"""
import hashlib, json, sys, urllib.request
from pathlib import Path

API = "https://api.github.com/repos/TecharoHQ/anubis/releases/latest"
PREFIX = "https://github.com/TecharoHQ/anubis/releases/download/"

def get(url):
    req = urllib.request.Request(url, headers={"User-Agent": "niqob"})
    with urllib.request.urlopen(req, timeout=120) as r:
        return r.read()

def download(arch, dest, fetch=get):
    for a in json.loads(fetch(API))["assets"]:
        name, url, digest = a["name"], a["browser_download_url"], a.get("digest") or ""
        if name.startswith("anubis") and name.endswith(f"{arch}.deb") and Path(name).name == name:
            if not url.startswith(PREFIX) or not digest.startswith("sha256:"):
                raise SystemExit("No trusted URL or checksum for " + name)
            data = fetch(url)
            if hashlib.sha256(data).hexdigest() != digest[7:]:
                raise SystemExit("Checksum mismatch, not installing")
            path = Path(dest) / name
            path.write_bytes(data)
            return path
    raise SystemExit("No Anubis .deb found for " + arch)

if __name__ == "__main__":
    print(download(sys.argv[1], sys.argv[2]))
