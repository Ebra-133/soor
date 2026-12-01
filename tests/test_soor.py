import ipaddress
import os
import tempfile
import unittest
from pathlib import Path

from soor import classify, discover, inventory, risks, ssdp, vendors
from soor.netinfo import is_safe_target, parse_gateway, parse_ipconfig_mask

IPCONFIG_EN = """
Wireless LAN adapter Wi-Fi:

   Connection-specific DNS Suffix  . : home
   IPv4 Address. . . . . . . . . . . : 192.168.1.23
   Subnet Mask . . . . . . . . . . . : 255.255.255.0
   Default Gateway . . . . . . . . . : fe80::1%12
                                       192.168.1.1
"""
IPCONFIG_EN_SIMPLE = """
   IPv4 Address. . . . . . . . . . . : 10.0.0.15
   Subnet Mask . . . . . . . . . . . : 255.255.252.0
   Default Gateway . . . . . . . . . : 10.0.0.1
"""
IPCONFIG_AR = """
   عنوان IPv4. . . . . . . . . . . : 192.168.100.7
   قناع الشبكة الفرعية . . . . . . : 255.255.255.0
   العبارة الافتراضية . . . . . . . : 192.168.100.1
"""
ARP_WINDOWS = """
Interface: 192.168.1.23 --- 0x7
  Internet Address      Physical Address      Type
  192.168.1.1           50-c7-bf-11-22-33     dynamic
  192.168.1.40          c0-56-e3-aa-bb-cc     dynamic
  192.168.1.255         ff-ff-ff-ff-ff-ff     static
  224.0.0.22            01-00-5e-00-00-16     static
"""
IP_NEIGH = "192.168.1.1 dev wlan0 lladdr 50:c7:bf:11:22:33 REACHABLE\n192.168.1.9 dev wlan0  FAILED\n"
UPNP_XML = """<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0"><device>
<deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
<friendlyName>Archer C6</friendlyName><manufacturer>TP-Link</manufacturer><modelName>Archer C6</modelName>
<deviceList><device><deviceType>urn:schemas-upnp-org:device:WANDevice:1</deviceType></device></deviceList>
</device></root>"""


class TestParsing(unittest.TestCase):
    def test_ipconfig(self):
        self.assertEqual(parse_gateway(IPCONFIG_EN), "192.168.1.1")
        self.assertEqual(parse_ipconfig_mask(IPCONFIG_EN, "192.168.1.23"), "255.255.255.0")
        self.assertEqual(parse_gateway(IPCONFIG_EN_SIMPLE), "10.0.0.1")
        self.assertEqual(parse_ipconfig_mask(IPCONFIG_EN_SIMPLE, "10.0.0.15"), "255.255.252.0")

    def test_ipconfig_arabic_windows(self):
        self.assertEqual(parse_gateway(IPCONFIG_AR), "192.168.100.1")
        self.assertEqual(parse_ipconfig_mask(IPCONFIG_AR, "192.168.100.7"), "255.255.255.0")

    def test_linux_route(self):
        self.assertEqual(parse_gateway("default via 192.168.0.1 dev wlan0 proto dhcp"), "192.168.0.1")

    def test_arp(self):
        t = discover.parse_arp(ARP_WINDOWS)
        self.assertEqual(t, {"192.168.1.1": "50:c7:bf:11:22:33", "192.168.1.40": "c0:56:e3:aa:bb:cc"})
        self.assertEqual(discover.parse_arp(IP_NEIGH), {"192.168.1.1": "50:c7:bf:11:22:33"})

    def test_random_mac(self):
        self.assertTrue(discover.random_mac("da:a1:19:00:00:01"))
        self.assertFalse(discover.random_mac("50:c7:bf:11:22:33"))
        self.assertFalse(discover.random_mac(None))

    def test_vendor_csv(self):
        csv = 'Registry,Assignment,Organization Name,Organization Address\nMA-L,50C7BF,"TP-LINK TECHNOLOGIES CO.,LTD.",Shenzhen\n'
        table = vendors.parse_oui_csv(csv)
        self.assertEqual(vendors.lookup("50:c7:bf:11:22:33", table), "TP-LINK TECHNOLOGIES CO.,LTD.")
        self.assertIsNone(vendors.lookup("00:00:00:11:22:33", table))

    def test_upnp_description(self):
        d = ssdp.parse_description(UPNP_XML)
        self.assertEqual(d["friendlyName"], "Archer C6")
        self.assertTrue(d["igd"])
        self.assertEqual(ssdp.parse_response(b"HTTP/1.1 200 OK\r\nLOCATION: http://192.168.1.1:1900/igd.xml\r\n\r\n")["location"],
                         "http://192.168.1.1:1900/igd.xml")


class TestHttpParsing(unittest.TestCase):
    def test_empty_server_header_does_not_swallow_next_line(self):
        import re
        from soor import ports
        head = "HTTP/1.1 200 OK\r\nServer: \r\nConnection: close\r\n"
        m = re.search(r"^server:[ \t]*(\S.*?)[ \t]*\r?$", head, re.I | re.M)
        self.assertIsNone(m)
        m = re.search(r"^server:[ \t]*(\S.*?)[ \t]*\r?$", "HTTP/1.1 200 OK\r\nServer: Microsoft-IIS/10.0\r\n", re.I | re.M)
        self.assertEqual(m.group(1), "Microsoft-IIS/10.0")


class TestSafety(unittest.TestCase):
    def test_only_private_networks(self):
        self.assertTrue(is_safe_target(ipaddress.ip_network("192.168.1.0/24")))
        self.assertTrue(is_safe_target(ipaddress.ip_network("10.0.0.0/22")))
        self.assertFalse(is_safe_target(ipaddress.ip_network("8.8.8.0/24")))


def dev(**kw):
    base = {"ip": "192.168.1.50", "ports": {}, "vendor": None, "upnp": {}, "hostname": None, "random_mac": False}
    base.update(kw)
    return base


class TestClassify(unittest.TestCase):
    def test_types(self):
        self.assertEqual(classify.classify(dev(is_gateway=True)), "router")
        self.assertEqual(classify.classify(dev(ports={554: {}})), "camera")
        self.assertEqual(classify.classify(dev(vendor="Hangzhou Hikvision Digital Technology")), "camera")
        self.assertEqual(classify.classify(dev(ports={9100: {}})), "printer")
        self.assertEqual(classify.classify(dev(ports={8008: {}, 8009: {}})), "tv")
        self.assertEqual(classify.classify(dev(ports={62078: {}})), "phone")
        self.assertEqual(classify.classify(dev(random_mac=True)), "phone")
        self.assertEqual(classify.classify(dev(random_mac=True, ports={49152: {}})), "phone")
        self.assertEqual(classify.classify(dev(ports={445: {}, 3389: {}})), "computer")
        self.assertEqual(classify.classify(dev(vendor="Espressif Inc.")), "iot")
        self.assertEqual(classify.classify(dev(vendor="Intel Corporate", ports={80: {}})), "computer")
        self.assertEqual(classify.classify(dev()), "unknown")


def rules(d):
    return {f["rule"]: f["severity"] for f in risks.device_findings(d)}


class TestRisks(unittest.TestCase):
    def test_critical_services(self):
        self.assertEqual(rules(dev(ports={23: {}}))["telnet"], "critical")
        self.assertEqual(rules(dev(ports={5555: {}}))["adb"], "critical")

    def test_plain_login_only_without_https(self):
        self.assertIn("plain-login", rules(dev(ports={80: {"login": True}})))
        self.assertNotIn("plain-login", rules(dev(ports={80: {"login": True}, 443: {}})))

    def test_router_upnp(self):
        self.assertIn("upnp", rules(dev(type="router", upnp={"igd": True})))

    def test_smb_normal_on_computers(self):
        self.assertNotIn("smb", rules(dev(type="computer", ports={445: {}})))
        self.assertIn("smb", rules(dev(type="tv", ports={445: {}})))

    def test_every_finding_is_bilingual(self):
        everything = dev(type="router", upnp={"igd": True}, new=True,
                         ports={p: {"login": True} for p in [21, 23, 80, 445, 554, 1883, 3306, 3389, 5555, 5900, 9100, 34567]})
        for f in risks.device_findings(everything) + risks.internet_findings({"ip": "x", "ports": [23, 8080], "vulns": ["CVE-1"]}):
            for lang in ("ar", "en"):
                self.assertTrue(all(f[lang][k] for k in ("title", "why", "fix")), f["rule"])

    def test_internet(self):
        r = {f["rule"]: f["severity"] for f in risks.internet_findings({"ip": "x", "ports": [80, 3389], "vulns": []})}
        self.assertEqual(r, {"public-risky": "critical", "public-open": "high"})
        self.assertEqual(risks.internet_findings({"ip": "x", "ports": [], "vulns": []}), [])
        self.assertEqual(risks.internet_findings({"error": "no-ip"}), [])

    def test_score(self):
        self.assertEqual(risks.score([]), 100)
        self.assertEqual(risks.score([{"severity": "critical"}, {"severity": "medium"}]), 67)
        self.assertEqual(risks.score([{"severity": "critical"}] * 9), 0)


class TestInventory(unittest.TestCase):
    def test_new_devices(self):
        path = Path(tempfile.mkdtemp()) / "known.json"
        a = dev(ip="192.168.1.2", mac="50:c7:bf:11:22:33")
        self.assertTrue(inventory.update([a], path))          # first scan: baseline only
        self.assertFalse(a["new"])
        b = dev(ip="192.168.1.3", mac="00:1b:a9:44:55:66")
        a2 = dev(ip="192.168.1.20", mac="50:c7:bf:11:22:33")   # same MAC, new address: not new
        self.assertFalse(inventory.update([a2, b], path))
        self.assertFalse(a2["new"])
        self.assertTrue(b["new"])


@unittest.skipUnless(hasattr(os, "geteuid") and os.geteuid() == 0, "needs root to open ports < 1024 on 127.0.0.x")
class TestScanLoopback(unittest.TestCase):
    """Real sockets: a fake 'camera' with Telnet and a web login on 127.0.0.2."""

    def test_port_scan_and_banners(self):
        import socket
        import threading
        from soor import ports

        def serve(port, payload, greet=False):
            s = socket.socket()
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(("127.0.0.2", port))
            s.listen(5)

            def loop():
                for _ in range(4):
                    c, _ = s.accept()
                    if not greet:
                        c.settimeout(1)
                        try:
                            c.recv(1024)
                        except OSError:
                            pass
                    c.sendall(payload)
                    c.close()
            threading.Thread(target=loop, daemon=True).start()
            return s

        socks = [serve(23, b"\xff\xfb\x01(none) login: ", greet=True),
                 serve(80, b"HTTP/1.0 200 OK\r\nServer: App-webs/\r\n\r\n<title>Hikvision</title><input type=password>")]
        found = ports.scan_host("127.0.0.2", [23, 80, 81])
        for s in socks:
            s.close()
        self.assertEqual(sorted(found), [23, 80])
        self.assertIn("login", found[23]["banner"])
        self.assertEqual(found[80]["title"], "Hikvision")
        self.assertTrue(found[80]["login"])


if __name__ == "__main__":
    unittest.main()
