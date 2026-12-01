"""Check which services each device offers, and read their greeting ("banner")."""

from __future__ import annotations

import re
import socket
import ssl
from concurrent.futures import ThreadPoolExecutor

PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 53: "DNS", 80: "HTTP", 81: "HTTP", 135: "MS-RPC",
    139: "NetBIOS", 443: "HTTPS", 445: "SMB", 515: "LPD printer", 548: "AFP", 554: "RTSP video",
    631: "IPP printer", 1883: "MQTT", 2323: "Telnet", 3306: "MySQL", 3389: "Remote Desktop",
    5000: "HTTP/UPnP", 5001: "HTTPS (NAS)", 5432: "PostgreSQL", 5555: "Android debug (ADB)",
    5900: "VNC", 6379: "Redis", 7000: "AirPlay", 8000: "HTTP", 8008: "Chromecast", 8009: "Chromecast",
    8080: "HTTP", 8081: "HTTP", 8443: "HTTPS", 8888: "HTTP", 9000: "HTTP", 9100: "Printer (raw)",
    27017: "MongoDB", 34567: "XMEye camera", 37777: "Dahua camera", 49152: "UPnP", 62078: "Apple device sync",
}
HTTP_PORTS = {80, 81, 5000, 8000, 8008, 8080, 8081, 8888, 9000, 49152}
HTTPS_PORTS = {443, 5001, 8443}
FAST_PORTS = [21, 22, 23, 80, 443, 445, 554, 3389, 5555, 8080, 9100, 34567, 37777, 62078]


def is_open(ip: str, port: int, timeout: float = 0.6) -> bool:
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except OSError:
        return False


def _recv(sock, limit=4096, timeout=1.5) -> bytes:
    sock.settimeout(timeout)
    data = b""
    try:
        while len(data) < limit:
            chunk = sock.recv(limit - len(data))
            if not chunk:
                break
            data += chunk
    except OSError:
        pass
    return data


def http_info(ip: str, port: int, tls: bool) -> dict:
    """Server header, page title, and whether the page asks for a password."""
    info: dict = {}
    try:
        raw = socket.create_connection((ip, port), timeout=1.5)
        sock = raw
        if tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE          # home devices use self-signed certificates
            sock = ctx.wrap_socket(raw, server_hostname=ip)
        sock.sendall(f"GET / HTTP/1.0\r\nHost: {ip}\r\nUser-Agent: soor-home-scanner\r\n\r\n".encode())
        data = _recv(sock, 16384).decode("utf-8", "replace")
        sock.close()
    except (OSError, ssl.SSLError):
        return info
    head, _, body = data.partition("\r\n\r\n")
    m = re.search(r"^server:[ \t]*(\S.*?)[ \t]*\r?$", head, re.I | re.M)   # never run into the next header
    if m:
        info["server"] = m.group(1).strip()[:60]
    m = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
    if m:
        info["title"] = re.sub(r"\s+", " ", m.group(1)).strip()[:60]
    info["login"] = bool(re.search(r"type=[\"']?password", body, re.I) or
                         re.search(r"^www-authenticate:", head, re.I | re.M))
    m = re.search(r"^HTTP/\S+\s+(\d+)", head)
    if m:
        info["status"] = int(m.group(1))
    return info


def text_banner(ip: str, port: int, send: bytes = b"") -> str:
    try:
        with socket.create_connection((ip, port), timeout=1.5) as s:
            if send:
                s.sendall(send)
            data = _recv(s, 512, 1.5)
    except OSError:
        return ""
    text = data.decode("utf-8", "replace")
    text = re.sub(r"[^\x20-\x7e؀-ۿ]+", " ", text)   # drop telnet control bytes
    return re.sub(r"\s+", " ", text).strip()[:80]


def scan_host(ip: str, ports: list[int] | None = None) -> dict[int, dict]:
    ports = ports or list(PORTS)
    with ThreadPoolExecutor(max_workers=32) as pool:
        flags = list(pool.map(lambda p: is_open(ip, p), ports))
    found: dict[int, dict] = {}
    for port, ok in zip(ports, flags):
        if not ok:
            continue
        info = {"service": PORTS.get(port, "?")}
        if port in HTTP_PORTS:
            info.update(http_info(ip, port, tls=False))
        elif port in HTTPS_PORTS:
            info.update(http_info(ip, port, tls=True))
        elif port in (21, 22, 23, 2323):
            b = text_banner(ip, port)
            if b:
                info["banner"] = b
        elif port == 554:
            b = text_banner(ip, port, f"OPTIONS rtsp://{ip}:554/ RTSP/1.0\r\nCSeq: 1\r\n\r\n".encode())
            m = re.search(r"Server:\s*([^\r\n]+?)(?:\s+\w+:|$)", b)
            if m:
                info["server"] = m.group(1)[:60]
        found[port] = info
    return found
