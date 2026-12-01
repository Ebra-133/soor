"""Guess what kind of device it is from its ports, maker, UPnP description and web page."""

from __future__ import annotations

CAMERA_MAKERS = ("hikvision", "dahua", "ezviz", "reolink", "imou", "xiongmai", "hangzhou", "uniview",
                 "foscam", "amcrest", "wyze", "tapo", "yi technology")
PRINTER_MAKERS = ("brother", "canon", "epson", "seiko epson", "kyocera", "xerox", "lexmark", "ricoh")
TV_MAKERS = ("samsung", "lg electronics", "sony", "tcl", "hisense", "roku", "vizio", "philips", "xiaomi")
NAS_MAKERS = ("synology", "qnap", "western digital", "buffalo", "asustor")
IOT_MAKERS = ("espressif", "tuya", "shelly", "sonoff", "itead", "broadlink", "ring", "nest", "ecobee")
SPEAKER_MAKERS = ("amazon", "google", "sonos")
COMPUTER_MAKERS = ("intel", "dell", "lenovo", "hp inc", "hewlett packard", "asustek", "micro-star", "gigabyte",
                   "liteon", "azurewave", "rivet networks", "killer", "realtek", "microsoft", "acer")
ROUTER_MAKERS = ("tp-link", "huawei", "zte", "netgear", "asus", "d-link", "linksys", "mikrotik", "ubiquiti",
                 "nokia", "sagemcom", "technicolor", "arcadyan", "zyxel")

TYPES = {
    "router": ("الراوتر", "Router"), "camera": ("كاميرا", "Camera"), "printer": ("طابعة", "Printer"),
    "tv": ("تلفزيون / جهاز وسائط", "TV / media device"), "nas": ("جهاز تخزين", "Storage (NAS)"),
    "phone": ("جوال أو جهاز لوحي", "Phone or tablet"), "computer": ("كمبيوتر", "Computer"),
    "iot": ("جهاز ذكي", "Smart home device"), "speaker": ("سماعة ذكية", "Smart speaker"),
    "this": ("هذا الجهاز", "This computer"), "unknown": ("جهاز غير معروف", "Unknown device"),
}


def classify(dev: dict) -> str:
    ports = set(dev.get("ports", {}))
    vendor = (dev.get("vendor") or "").lower()
    upnp = dev.get("upnp") or {}
    text = " ".join([vendor, upnp.get("manufacturer", ""), upnp.get("modelName", ""),
                     upnp.get("friendlyName", ""), upnp.get("deviceType", "")] +
                    [str(p.get("title", "")) + " " + str(p.get("server", "")) for p in dev.get("ports", {}).values()]).lower()
    has = lambda words: any(w in text for w in words)

    if dev.get("is_self"):
        return "this"
    if dev.get("is_gateway") or upnp.get("igd"):
        return "router"
    if ports & {554, 34567, 37777} or has(CAMERA_MAKERS) or "camera" in text or "nvr" in text:
        return "camera"
    if ports & {9100, 631, 515} or has(PRINTER_MAKERS) or "printer" in text:
        return "printer"
    if has(NAS_MAKERS) or ({5000, 5001} <= ports and 445 in ports):
        return "nas"
    if ports & {8008, 8009, 7000} or "mediarenderer" in text or "tv" in upnp.get("friendlyName", "").lower().split() or has(TV_MAKERS) and not ports & {445, 3389}:
        return "tv"
    if has(SPEAKER_MAKERS) and not ports & {445, 3389, 22}:
        return "speaker"
    if has(IOT_MAKERS):
        return "iot"
    if 62078 in ports or ("apple" in vendor and not ports & {445, 22, 5900}):
        return "phone"
    if ports & {445, 139, 135, 3389, 5900, 22} or has(COMPUTER_MAKERS):
        return "computer"
    # Private (random) MAC with nothing open, or only UPnP / Apple sync: a phone or tablet.
    if dev.get("random_mac") and ports <= {49152, 62078, 7000, 5353}:
        return "phone"
    if has(ROUTER_MAKERS + ("skyworth",)) and ports & {53, 80, 443}:
        return "router"
    return "unknown"
