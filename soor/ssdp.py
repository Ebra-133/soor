"""UPnP / SSDP discovery: smart TVs, routers, media boxes and cameras announce what they are."""

from __future__ import annotations

import re
import socket
import time
import urllib.request
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlparse

MSEARCH = ("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\n"
           "MX: 2\r\nST: ssdp:all\r\n\r\n").encode()


def parse_response(data: bytes) -> dict[str, str]:
    headers = {}
    for line in data.decode("utf-8", "replace").split("\r\n")[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    return headers


def parse_description(xml_text: str) -> dict[str, str]:
    """friendlyName, manufacturer, modelName, deviceType from a UPnP device description."""
    xml_text = re.sub(r'\sxmlns(:\w+)?="[^"]+"', "", xml_text, count=0)  # drop namespaces
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return {}
    dev = root.find(".//device")
    if dev is None:
        return {}
    out = {}
    for key in ("friendlyName", "manufacturer", "modelName", "modelNumber", "deviceType"):
        el = dev.find(key)
        if el is not None and el.text:
            out[key] = el.text.strip()[:80]
    types = [e.text or "" for e in root.iter("deviceType")] + [e.text or "" for e in root.iter("serviceType")]
    out["igd"] = any("InternetGatewayDevice" in t or "WANIPConnection" in t or "WANPPPConnection" in t for t in types)
    return out


def _fetch(url: str) -> str:
    try:
        with urllib.request.urlopen(url, timeout=3) as r:
            return r.read(200_000).decode("utf-8", "replace")
    except Exception:
        return ""


def discover(wait: float = 3.0) -> dict[str, dict]:
    """IP -> merged UPnP description of the devices that answered."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
    sock.settimeout(0.5)
    found: dict[str, set[str]] = {}
    try:
        sock.sendto(MSEARCH, ("239.255.255.250", 1900))
        end = time.time() + wait
        while time.time() < end:
            try:
                data, (ip, _) = sock.recvfrom(65535)
            except socket.timeout:
                continue
            loc = parse_response(data).get("location")
            if loc and urlparse(loc).hostname == ip:          # only trust descriptions served by the device itself
                found.setdefault(ip, set()).add(loc)
    except OSError:
        pass
    finally:
        sock.close()

    result: dict[str, dict] = {}

    def describe(item):
        ip, locs = item
        merged = {}
        for loc in list(locs)[:4]:
            d = parse_description(_fetch(loc))
            for k, v in d.items():
                if k == "igd":
                    merged["igd"] = merged.get("igd", False) or v
                else:
                    merged.setdefault(k, v)
        return ip, merged

    with ThreadPoolExecutor(max_workers=16) as pool:
        for ip, info in pool.map(describe, found.items()):
            result[ip] = info
    return result
