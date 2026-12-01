"""Find live devices: ping + quick TCP probes, then read the ARP table for MAC addresses."""

from __future__ import annotations

import ipaddress
import re
import socket
from concurrent.futures import ThreadPoolExecutor

from .netinfo import WINDOWS, run

# Ports that almost every kind of device answers on (or actively refuses: that also proves it is alive).
PROBE_PORTS = [80, 443, 22, 445, 139, 135, 554, 8080, 62078, 5000, 9100, 7000, 8008]


def tcp_alive(ip: str, port: int, timeout: float = 0.4) -> bool | None:
    """True = open, False = closed but the host answered, None = no answer."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect((ip, port))
        return True
    except ConnectionRefusedError:
        return False
    except OSError:
        return None
    finally:
        s.close()


def ping(ip: str) -> bool:
    cmd = ["ping", "-n", "1", "-w", "600", ip] if WINDOWS else ["ping", "-c", "1", "-W", "1", ip]
    out = run(cmd, timeout=3)
    return "ttl=" in out.lower()          # Windows returns 0 even for "unreachable", so read the reply


def probe(ip: str) -> tuple[str, bool, list[int]]:
    open_ports = []
    alive = False
    for port in PROBE_PORTS:
        r = tcp_alive(ip, port)
        if r is not None:
            alive = True
            if r:
                open_ports.append(port)
            if len(open_ports) >= 2:
                break
    if not alive:
        alive = ping(ip)
    return ip, alive, open_ports


def sweep(net: ipaddress.IPv4Network, workers: int = 128, progress=None) -> dict[str, list[int]]:
    hosts = [str(h) for h in net.hosts()] if net.num_addresses > 2 else [str(h) for h in net]
    alive: dict[str, list[int]] = {}
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for n, (ip, ok, ports) in enumerate(pool.map(probe, hosts), 1):
            if ok:
                alive[ip] = ports
            if progress:
                progress(n, len(hosts))
    return alive


MAC_RE = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])[^\n]*?\b((?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2})\b", re.I)


def parse_arp(text: str) -> dict[str, str]:
    """IP -> MAC from `arp -a` (Windows/macOS) or `ip neigh` (Linux)."""
    table = {}
    for line in text.splitlines():
        m = MAC_RE.search(line)
        if m:
            mac = m.group(2).lower().replace("-", ":")
            if mac not in ("ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00") and not mac.startswith("01:00:5e"):
                table[m.group(1)] = mac
    return table


def arp_table() -> dict[str, str]:
    return parse_arp(run(["arp", "-a"]) or run(["ip", "neigh"]))


def hostname(ip: str) -> str | None:
    try:
        name = socket.gethostbyaddr(ip)[0]
        return None if name == ip else name
    except (OSError, UnicodeError):
        return None


def random_mac(mac: str | None) -> bool:
    """Phones and laptops use 'private' random MACs: the locally-administered bit is set."""
    return bool(mac) and int(mac.split(":")[0], 16) & 0b10 != 0
