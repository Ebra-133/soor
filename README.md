# Soor · سور 🏠

English · **[العربية](README.ar.md)** · **[📄 Sample report](https://ebra-133.github.io/soor/sample-report.html)**

![Soor report](docs/report-en.png)

**A home network security check that explains every problem in plain Arabic and English, and how to fix it.**

Cameras with Telnet open, smart TVs with Android debugging left on, routers with UPnP and an unencrypted login page,
ports forwarded to the internet years ago and forgotten. Most homes have at least one of these and nobody to look.
Soor scans *your* network from your own computer and writes a report a non-technical family member can follow.

## What it checks

| Check | How | Severity |
|---|---|---|
| Every device on the network, its maker and type | ping + TCP probes, ARP table, IEEE maker list, UPnP/SSDP | – |
| Telnet open | port 23 / 2323 + banner | critical |
| Android debugging (ADB) open | port 5555 | critical |
| XMEye camera protocol | port 34567 | high |
| FTP, VNC, exposed databases (MySQL, PostgreSQL, Redis, MongoDB) | ports | high |
| Security cameras (RTSP, Dahua) | ports + maker | medium |
| Admin login page over plain HTTP | reads the page for a password field | medium |
| UPnP enabled on the router | UPnP description (InternetGatewayDevice) | medium |
| Remote Desktop, unencrypted MQTT | ports | medium |
| File sharing on non-computers, raw printing | ports | low |
| Unknown devices, **new devices since the last scan** | saved device list | info |
| **What the internet sees of your home** | your public IP on Shodan's free InternetDB: open ports and known CVEs | critical / high |

Every finding comes with *why it matters* and *how to fix it*, in both languages. The network gets a health score out of 100.

## Safe by design

- Scans **private networks only** (home and office ranges); public ranges are refused.
- **Passive checks:** it looks at what is open and reads greetings. It never tries passwords or logs in to anything.
- Pure Python standard library: no admin rights, no Npcap/Nmap, works on Windows, macOS and Linux.
- The report is a local HTML file. Only your public IP is sent to Shodan (switch off with `--no-internet`),
  and the IEEE maker list is downloaded once.

Only scan networks you own or have permission to test.

## Download (Windows, no Python needed)

**[⬇ Download Soor.exe](https://github.com/Ebra-133/soor/releases/latest/download/Soor.exe)**, double-click it and press Enter.
The report opens in your browser and is saved as `soor-report.html` in your Documents folder.

Windows may show *"Windows protected your PC"* because the app is new and not code-signed:
click **More info → Run anyway**. The `.exe` is built from this code by GitHub Actions
(`.github/workflows/release.yml`) on every release, so you can check exactly what is inside.

## Run it from source

```bash
python -m soor                  # full scan, opens the report in your browser
python -m soor --fast           # fewer ports, quicker
python -m soor --no-internet    # skip the public-address check
python -m soor --watch 10       # every 10 minutes, alert when a new device joins the Wi-Fi
python -m soor --cidr 192.168.1.0/24
python -m soor --json > scan.json
python -m unittest -v           # tests
```

Python 3.9 or newer. A /24 home network takes about a minute.

## The report

A single bilingual HTML file: a health score, a map of the network with the router in the middle and every device
coloured by its worst finding, a "what to fix first" list ordered by severity, the device table, and the internet view.

A [sample report](https://ebra-133.github.io/soor/sample-report.html) (anonymised addresses) shows what you get.
Your own `soor-report.html` contains your devices' addresses: keep it private (it is in `.gitignore`).

## Layout

```
soor/
├── netinfo.py     # this computer's address, subnet and router (Windows ipconfig in English or Arabic, Linux, macOS)
├── discover.py    # live hosts (ping + TCP), ARP table, private-MAC detection, reverse DNS
├── vendors.py     # MAC -> maker from the IEEE list (cached)
├── ssdp.py        # UPnP discovery: TVs, routers, media boxes describe themselves
├── ports.py       # port checks + HTTP / Telnet / RTSP banners, login-page detection
├── classify.py    # router, camera, printer, TV, NAS, phone, computer, smart device…
├── risks.py       # rules, severities and bilingual fix-it text
├── internet.py    # Shodan InternetDB lookup of the public IP
├── inventory.py   # remembers devices to spot new ones
├── report.py      # the HTML report
└── cli.py
soor_app.py        # double-click entry point for Soor.exe
```

## Limits

- InternetDB is a snapshot from Shodan's last scan of your address and can be weeks or months old.
- Phones and laptops use private (random) MAC addresses, so their maker shows as unknown; they are identified as phones by that.
- Devices that block every probe and ping (some phones asleep) may not appear in one scan; `--watch` catches them over time.
