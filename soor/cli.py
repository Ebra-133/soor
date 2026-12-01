"""
Soor (سور): home network security check.

    python -m soor                 full scan, opens the HTML report
    python -m soor --fast          fewer ports, quicker
    python -m soor --no-internet   skip the public-address check (Shodan InternetDB)
    python -m soor --watch 10      every 10 minutes, alert when a new device joins
    python -m soor --cidr 192.168.1.0/24
"""

from __future__ import annotations

import argparse
import json
import sys
import time
import webbrowser
from pathlib import Path

from . import __version__, discover, inventory
from .classify import TYPES
from .netinfo import is_safe_target, network_info
from .risks import ORDER

COL = {"critical": "\033[91m", "high": "\033[33m", "medium": "\033[93m", "low": "\033[37m", "info": "\033[36m"}
RESET = "\033[0m"


def progress(stage, n, total):
    label = {"sweep": "Finding devices", "ports": "Checking devices", "internet": "Checking your public address"}[stage]
    if total:
        bar = int(28 * n / total)
        print(f"\r  {label:<30} [{'#' * bar}{'.' * (28 - bar)}] {n}/{total}", end="", flush=True)
        if n == total:
            print()
    else:
        print(f"  {label} ...", flush=True)


def summary(r, color):
    paint = (lambda s, sev: COL[sev] + s + RESET) if color else (lambda s, sev: s)
    print(f"\n  Network {r['network']}   router {r['gateway']}   this computer {r['this_ip']}")
    issues = "  ".join(f"{k} {v}" for k, v in r["counts"].items() if v)
    print(f"  {len(r['devices'])} devices · score {r['score']}/100" + (f" · {issues}" if issues else "") + "\n")
    for d in r["devices"]:
        name = (d.get("upnp") or {}).get("friendlyName") or d.get("hostname") or d.get("vendor") or "-"
        ports = ",".join(str(p) for p in d["ports"]) or "-"
        print(f"  {d['ip']:<15} {TYPES[d['type']][1]:<20} {name[:28]:<28} ports {ports}" + ("  [NEW]" if d.get("new") else ""))
        for f in sorted(d["findings"], key=lambda f: ORDER.index(f["severity"])):
            print("      " + paint(f"{f['severity'].upper():<8}", f["severity"]) + " " + f["en"]["title"])
    for f in r["internet_findings"]:
        print("  INTERNET " + paint(f"{f['severity'].upper():<8}", f["severity"]) + " " + f["en"]["title"])
    if r["first_scan"]:
        print("\n  First scan: device list saved. Next time Soor will flag new devices.")


def watch(args, minutes):
    info = network_info(args.cidr)
    if not is_safe_target(info["network"]):
        sys.exit("Soor only scans private networks you own.")
    print(f"Watching {info['network']} every {minutes} min for new devices. Ctrl+C to stop.")
    while True:
        alive = discover.sweep(info["network"])
        arp = discover.arp_table()
        devs = [{"ip": ip, "mac": arp.get(ip), "random_mac": discover.random_mac(arp.get(ip)),
                 "hostname": discover.hostname(ip)} for ip in alive]
        inventory.update(devs)
        stamp = time.strftime("%H:%M")
        new = [d for d in devs if d["new"]]
        for d in new:
            print(f"\a[{stamp}] NEW DEVICE: {d['ip']}  {d['mac'] or ''}  {d['hostname'] or ''}")
        if not new:
            print(f"[{stamp}] {len(devs)} devices, nothing new")
        time.sleep(minutes * 60)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="soor", description="Home network security check (Arabic/English report).")
    ap.add_argument("--cidr", help="network to scan, e.g. 192.168.1.0/24 (default: auto)")
    ap.add_argument("--fast", action="store_true", help="check fewer ports")
    ap.add_argument("--no-internet", action="store_true", help="skip the public-address check")
    ap.add_argument("--no-vendor-download", action="store_true", help="don't download the IEEE maker list")
    ap.add_argument("--out", default="soor-report.html", help="report file (default soor-report.html)")
    ap.add_argument("--json", action="store_true", help="print the raw result as JSON")
    ap.add_argument("--no-open", action="store_true", help="don't open the report in the browser")
    ap.add_argument("--watch", type=float, metavar="MIN", help="keep watching for new devices every MIN minutes")
    ap.add_argument("--version", action="version", version=f"soor {__version__}")
    args = ap.parse_args(argv)

    if args.watch:
        try:
            watch(args, args.watch)
        except KeyboardInterrupt:
            print("\nStopped.")
        return 0

    from .scanner import scan
    from . import report
    print(f"Soor {__version__} · scan only networks you own or are allowed to test.\n")
    r = scan(args.cidr, fast=args.fast, check_internet=not args.no_internet,
             use_vendor_db=not args.no_vendor_download, progress=None if args.json else progress)
    if args.json:
        print(json.dumps(r, ensure_ascii=False, indent=1, default=str))
        return 0
    summary(r, sys.stdout.isatty())
    path = report.write(r, args.out).resolve()
    print(f"\n  Report: {path}")
    if not args.no_open:
        webbrowser.open(path.as_uri())
    return 0
