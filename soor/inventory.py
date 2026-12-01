"""Remember the devices seen on the network, to spot new ones next time."""

from __future__ import annotations

import json
import time
from pathlib import Path

PATH = Path.home() / ".soor" / "known_devices.json"


def key(dev: dict) -> str:
    # Random ("private") MACs change, so fall back to the hostname or address for those.
    if dev.get("mac") and not dev.get("random_mac"):
        return "mac:" + dev["mac"]
    return "host:" + (dev.get("hostname") or dev["ip"])


def load(path: Path = PATH) -> dict | None:
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def update(devices: list[dict], path: Path = PATH) -> bool:
    """Mark new devices (dev['new']) and save. Returns True if this was the first scan."""
    known = load(path)
    first = known is None
    known = known or {}
    now = time.strftime("%Y-%m-%d %H:%M")
    for dev in devices:
        k = key(dev)
        dev["new"] = not first and k not in known
        entry = known.setdefault(k, {"first_seen": now})
        entry.update({"last_seen": now, "ip": dev["ip"], "name": dev.get("hostname") or dev.get("vendor") or ""})
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(known, ensure_ascii=False, indent=1), encoding="utf-8")
    return first
