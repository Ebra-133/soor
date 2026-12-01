"""Run a full scan and return one result dictionary (used by the CLI and the report)."""

from __future__ import annotations

import threading
import time
from concurrent.futures import ThreadPoolExecutor

from . import classify, discover, internet, inventory, ports, risks, ssdp, vendors
from .netinfo import is_safe_target, network_info


def scan(cidr: str | None = None, fast: bool = False, check_internet: bool = True,
         use_vendor_db: bool = True, progress=None, remember: bool = True) -> dict:
    started = time.time()
    info = network_info(cidr)
    net = info["network"]
    if not is_safe_target(net):
        raise SystemExit(f"{net} is not a private home/office network. Soor only scans networks you own.")

    say = progress or (lambda *a: None)
    upnp: dict = {}
    t = threading.Thread(target=lambda: upnp.update(ssdp.discover()), daemon=True)
    t.start()

    say("sweep", 0, net.num_addresses)
    alive = discover.sweep(net, progress=lambda n, total: say("sweep", n, total))
    for extra in (info["ip"], info["gateway"]):
        if extra and extra not in alive and discover.ipaddress.ip_address(extra) in net:
            alive[extra] = []
    t.join(timeout=8)
    for ip in upnp:
        if ip not in alive and discover.ipaddress.ip_address(ip) in net:
            alive[ip] = []

    arp = discover.arp_table()
    oui = vendors.load(download=use_vendor_db)
    devices = []
    for ip in sorted(alive, key=lambda x: tuple(int(p) for p in x.split("."))):
        mac = arp.get(ip)
        devices.append({
            "ip": ip, "mac": mac, "vendor": vendors.lookup(mac, oui),
            "random_mac": discover.random_mac(mac), "is_gateway": ip == info["gateway"],
            "is_self": ip == info["ip"], "upnp": upnp.get(ip, {}),
        })

    port_list = ports.FAST_PORTS if fast else None

    def deep(dev):
        dev["hostname"] = discover.hostname(dev["ip"])
        dev["ports"] = ports.scan_host(dev["ip"], port_list)
        return dev

    with ThreadPoolExecutor(max_workers=8) as pool:
        for n, _ in enumerate(pool.map(deep, devices), 1):
            say("ports", n, len(devices))

    first_scan = inventory.update(devices) if remember else True
    for dev in devices:
        dev["type"] = classify.classify(dev)
        dev["findings"] = risks.device_findings(dev)

    exposure = None
    if check_internet:
        say("internet", 0, 1)
        exposure = internet.exposure()
        say("internet", 1, 1)
    public = risks.internet_findings(exposure)

    every = [f for d in devices for f in d["findings"]] + public
    return {
        "network": str(net), "this_ip": info["ip"], "gateway": info["gateway"],
        "devices": devices, "internet": exposure, "internet_findings": public,
        "score": risks.score(every), "first_scan": first_scan,
        "counts": {s: sum(f["severity"] == s for f in every) for s in risks.ORDER},
        "time": time.strftime("%Y-%m-%d %H:%M"), "seconds": round(time.time() - started, 1),
    }
