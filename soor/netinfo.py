"""Find the local network: this computer's address, the subnet and the router."""

from __future__ import annotations

import ipaddress
import platform
import re
import socket
import subprocess

WINDOWS = platform.system() == "Windows"


def run(cmd: list[str], timeout: float = 10) -> str:
    """Run a command and return its text output ('' if it is missing or fails)."""
    try:
        out = subprocess.run(cmd, capture_output=True, timeout=timeout,
                             creationflags=0x08000000 if WINDOWS else 0)  # no console window
        raw = out.stdout or b""
    except (OSError, subprocess.SubprocessError):
        return ""
    for enc in ("utf-8", "cp1256", "cp437", "latin-1"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", "replace")


def local_ip() -> str | None:
    """The address this computer uses on the LAN (no packet is actually sent)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("10.255.255.255", 1))
        return s.getsockname()[0]
    except OSError:
        return None
    finally:
        s.close()


def parse_ipconfig_mask(text: str, ip: str) -> str | None:
    """Find the subnet mask printed after our address in `ipconfig` output."""
    lines = text.splitlines()
    for i, line in enumerate(lines):
        if ip in line:
            for nxt in lines[i + 1:i + 4]:
                m = re.search(r"(\d{1,3}(?:\.\d{1,3}){3})\s*$", nxt)
                if m and m.group(1).startswith("255."):
                    return m.group(1)
    return None


def parse_gateway(text: str) -> str | None:
    """Default gateway from `ipconfig`, `ip route` or `netstat -rn` output."""
    ipv4 = r"(\d{1,3}(?:\.\d{1,3}){3})"
    m = re.search(r"default via " + ipv4, text)                           # Linux
    if m:
        return m.group(1)
    lines = text.splitlines()
    for i, line in enumerate(lines):                                       # Windows (any language)
        if "gateway" in line.lower() or "عبّارة" in line or "العبارة" in line or "البوابة" in line:
            m = re.search(ipv4 + r"\s*$", line)
            if m and not m.group(1).startswith("0."):
                return m.group(1)
            # after an IPv6 gateway, Windows prints the IPv4 one alone on the next line
            for nxt in lines[i + 1:i + 3]:
                m = re.fullmatch(r"\s*" + ipv4 + r"\s*", nxt)
                if m and not m.group(1).startswith("0."):
                    return m.group(1)
    m = re.search(r"^(?:default|0\.0\.0\.0)\s+" + ipv4, text, re.M)     # macOS/BSD
    return m.group(1) if m else None


def network_info(cidr: str | None = None) -> dict:
    ip = local_ip()
    gateway = None
    mask = None
    if WINDOWS:
        text = run(["ipconfig"])
        gateway = parse_gateway(text)
        mask = parse_ipconfig_mask(text, ip) if ip else None
    else:
        gateway = parse_gateway(run(["ip", "route"]) or run(["netstat", "-rn"]))
    if cidr:
        net = ipaddress.ip_network(cidr, strict=False)
    elif ip:
        prefix = ipaddress.IPv4Network(f"0.0.0.0/{mask}").prefixlen if mask else 24
        net = ipaddress.ip_network(f"{ip}/{max(prefix, 22)}", strict=False)  # never sweep more than 1,024 addresses
    else:
        raise SystemExit("Could not find this computer's network address. Use --cidr, e.g. --cidr 192.168.1.0/24")
    return {"ip": ip, "gateway": gateway, "network": net}


def is_safe_target(net: ipaddress.IPv4Network) -> bool:
    """Only private (home/office) or loopback ranges may be scanned."""
    return net.is_private or net.is_loopback
