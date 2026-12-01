"""MAC address -> manufacturer, using the official IEEE list (downloaded once, then cached)."""

from __future__ import annotations

import csv
import io
import time
import urllib.request
from pathlib import Path

IEEE_URL = "https://standards-oui.ieee.org/oui/oui.csv"
CACHE = Path.home() / ".soor" / "oui.csv"
MAX_AGE = 90 * 86400


def parse_oui_csv(text: str) -> dict[str, str]:
    table = {}
    for row in csv.reader(io.StringIO(text)):
        if len(row) >= 3 and len(row[1]) == 6 and row[1] != "Assignment":
            table[row[1].upper()] = row[2].strip()
    return table


def load(download: bool = True) -> dict[str, str]:
    fresh = CACHE.exists() and time.time() - CACHE.stat().st_mtime < MAX_AGE
    if download and not fresh:
        try:
            req = urllib.request.Request(IEEE_URL, headers={"User-Agent": "soor-home-scanner"})
            with urllib.request.urlopen(req, timeout=30) as r:
                data = r.read()
            CACHE.parent.mkdir(parents=True, exist_ok=True)
            CACHE.write_bytes(data)
        except Exception:
            pass
    if CACHE.exists():
        return parse_oui_csv(CACHE.read_text(encoding="utf-8", errors="replace"))
    return {}


def lookup(mac: str | None, table: dict[str, str]) -> str | None:
    if not mac:
        return None
    return table.get(mac.replace(":", "").upper()[:6])
