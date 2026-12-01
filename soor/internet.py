"""What does the internet see of this home? Uses Shodan's free InternetDB (no key needed).

Only the home's public IP address is sent. InternetDB data is a snapshot of
Shodan's last scan, which can be weeks or months old.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request

IP_URL = "https://api.ipify.org?format=json"
INTERNETDB = "https://internetdb.shodan.io/"


def _get_json(url: str, timeout: int = 10):
    req = urllib.request.Request(url, headers={"User-Agent": "soor-home-scanner"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8"))


def public_ip() -> str | None:
    try:
        return _get_json(IP_URL).get("ip")
    except Exception:
        return None


def exposure(ip: str | None = None) -> dict:
    ip = ip or public_ip()
    if not ip:
        return {"error": "no-ip"}
    try:
        data = _get_json(INTERNETDB + ip)
    except urllib.error.HTTPError as e:
        if e.code == 404:                       # Shodan has seen nothing open: good news
            return {"ip": ip, "ports": [], "vulns": [], "hostnames": [], "seen": False}
        return {"ip": ip, "error": f"http-{e.code}"}
    except Exception as e:
        return {"ip": ip, "error": type(e).__name__}
    return {"ip": ip, "ports": sorted(data.get("ports", [])), "vulns": sorted(data.get("vulns", [])),
            "hostnames": data.get("hostnames", [])[:5], "tags": data.get("tags", []), "seen": True}
