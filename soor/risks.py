"""Risk rules: what is dangerous on a home network, why, and how to fix it (Arabic + English)."""

from __future__ import annotations

PENALTY = {"critical": 25, "high": 15, "medium": 8, "low": 3, "info": 0}
ORDER = ["critical", "high", "medium", "low", "info"]


def F(rule: str, severity: str, ar: tuple[str, str, str], en: tuple[str, str, str], **extra) -> dict:
    """A finding: (title, why it matters, how to fix) in each language."""
    return {"rule": rule, "severity": severity, "ar": dict(zip(("title", "why", "fix"), ar)),
            "en": dict(zip(("title", "why", "fix"), en)), **extra}


CAMERA_PORTS = {554, 34567, 37777}
DATABASES = {3306: "MySQL", 5432: "PostgreSQL", 6379: "Redis", 27017: "MongoDB"}


def device_findings(dev: dict) -> list[dict]:
    ports = dev.get("ports", {})
    kind = dev.get("type")
    out: list[dict] = []

    if 23 in ports or 2323 in ports:
        out.append(F("telnet", "critical",
            ("Telnet مفتوح", "Telnet يرسل كلمة المرور بدون تشفير، وهو الباب اللي تستخدمه فيروسات مثل Mirai عشان تسيطر على الكاميرات والراوترات.",
             "ادخل إعدادات الجهاز وطفّي Telnet، وحدّث برنامجه (Firmware). إذا ما فيه خيار، غيّر كلمة المرور الافتراضية فوراً وفكّر تستبدل الجهاز."),
            ("Telnet is open", "Telnet sends passwords unencrypted and is the door botnets like Mirai use to take over cameras and routers.",
             "Turn Telnet off in the device settings and update its firmware. If there is no option, change the default password now and consider replacing the device.")))
    if 5555 in ports:
        out.append(F("adb", "critical",
            ("تصحيح أندرويد (ADB) مفتوح على الشبكة", "أي أحد على الواي فاي يقدر يتحكم بالجهاز بالكامل ويثبّت برامج بدون كلمة مرور.",
             "في إعدادات الجهاز ← خيارات المطور، طفّي USB debugging و Network/Wireless debugging."),
            ("Android debugging (ADB) is open to the network", "Anyone on your Wi-Fi can fully control the device and install apps without a password.",
             "In Settings → Developer options, turn off USB debugging and network/wireless debugging.")))
    if 34567 in ports:
        out.append(F("xmeye", "high",
            ("كاميرا بنظام XMEye", "هذا النوع من الكاميرات معروف بثغرات قديمة وكلمات مرور افتراضية سهلة.",
             "غيّر كلمة المرور، وحدّث البرنامج، وطفّي الوصول السحابي (Cloud/P2P) إذا ما تحتاجه، وحطها على شبكة الضيوف."),
            ("XMEye-based camera", "This camera family is known for old vulnerabilities and weak default passwords.",
             "Change the password, update the firmware, turn off cloud/P2P access if you don't need it, and move it to the guest network.")))
    if 21 in ports:
        out.append(F("ftp", "high",
            ("FTP مفتوح", "FTP ينقل الملفات وكلمات المرور بدون تشفير.",
             "طفّي FTP من إعدادات الجهاز، واستخدم SFTP أو مشاركة ملفات بكلمة مرور قوية بداله."),
            ("FTP is open", "FTP sends files and passwords without encryption.",
             "Turn FTP off in the device settings and use SFTP or password-protected file sharing instead.")))
    if 5900 in ports:
        out.append(F("vnc", "high",
            ("التحكم عن بعد (VNC) مفتوح", "يسمح يشوف أحد الشاشة ويتحكم فيها. لو كلمة المرور ضعيفة يصير الجهاز مكشوف.",
             "إذا ما تستخدمه طفّه. وإذا تحتاجه، حط كلمة مرور قوية ولا تفتحه على الإنترنت."),
            ("Remote screen (VNC) is open", "It lets someone view and control the screen; with a weak password the machine is exposed.",
             "Turn it off if unused. If you need it, set a strong password and never expose it to the internet.")))
    for port, name in DATABASES.items():
        if port in ports:
            out.append(F("database", "high",
                (f"قاعدة بيانات {name} مفتوحة على الشبكة", "قواعد البيانات المكشوفة من أشهر أسباب تسريب البيانات.",
                 "خلّ قاعدة البيانات تسمع على localhost بس (127.0.0.1)، وحط لها كلمة مرور."),
                (f"{name} database open to the network", "Exposed databases are one of the most common causes of data leaks.",
                 "Bind it to localhost (127.0.0.1) only and require a password.")))
    if ports.keys() & {554, 37777} and 34567 not in ports:
        out.append(F("camera", "medium",
            ("كاميرا مراقبة", "الكاميرات من أكثر الأجهزة اللي تنخترق، غالباً بسبب كلمة المرور الافتراضية والبرامج القديمة.",
             "غيّر كلمة المرور الافتراضية، وحدّث البرنامج، ولا تفتح لها منفذ في الراوتر (Port Forwarding)، ويفضّل تحطها على شبكة الضيوف."),
            ("Security camera", "Cameras are among the most hacked devices, usually because of default passwords and old firmware.",
             "Change the default password, update the firmware, never port-forward it on the router, and ideally move it to the guest network.")))
    if 1883 in ports:
        out.append(F("mqtt", "medium",
            ("MQTT بدون تشفير", "أجهزة البيت الذكي تتبادل أوامرها بدون تشفير، فممكن أحد يتجسس عليها أو يرسل أوامر.",
             "فعّل كلمة المرور و TLS في إعدادات MQTT، أو خلّه على localhost بس."),
            ("Unencrypted MQTT", "Smart-home messages travel unencrypted, so they can be read or spoofed.",
             "Require a password and TLS in the MQTT settings, or keep it on localhost.")))
    if 3389 in ports:
        out.append(F("rdp", "medium",
            ("سطح المكتب البعيد (RDP) مفعّل", "RDP هدف مفضل لهجمات تخمين كلمات المرور وبرامج الفدية.",
             "إذا ما تستخدمه طفّه. وإذا تحتاجه، فعّل NLA وكلمة مرور قوية، ولا تفتحه على الإنترنت أبداً."),
            ("Remote Desktop (RDP) is on", "RDP is a favourite target for password guessing and ransomware.",
             "Turn it off if unused; otherwise enable NLA, use a strong password and never expose it to the internet.")))
    login_http = [p for p, i in ports.items() if i.get("login") and p not in (443, 8443, 5001)]
    has_https = bool(ports.keys() & {443, 8443, 5001})
    if login_http and not has_https:
        out.append(F("plain-login", "medium",
            ("صفحة الدخول بدون تشفير", "صفحة إدارة الجهاز تطلب كلمة المرور على HTTP، فأي أحد على نفس الواي فاي ممكن يلتقطها.",
             "إذا الجهاز يدعم HTTPS فعّله من إعداداته. وغيّر كلمة المرور الافتراضية، ولا تدخل عليه من شبكة عامة."),
            ("Login page without encryption", "The device's admin page asks for a password over plain HTTP, so anyone on the same Wi-Fi could capture it.",
             "Enable HTTPS in its settings if supported, change the default password, and only manage it from your home network."),
            port=login_http[0]))
    if kind == "router" and (dev.get("upnp") or {}).get("igd"):
        out.append(F("upnp", "medium",
            ("UPnP مفعّل في الراوتر", "UPnP يخلي أي جهاز في البيت يفتح لنفسه منفذ على الإنترنت بدون ما تدري، وهذا اللي تستغله البرامج الخبيثة.",
             "ادخل إعدادات الراوتر وطفّي UPnP. إذا بطّل شي يشتغل (مثل بعض الألعاب)، افتح له منفذ يدوي بداله."),
            ("UPnP is on in the router", "UPnP lets any device at home open a port to the internet without you knowing, which malware abuses.",
             "Turn UPnP off in the router settings. If something stops working (some games), forward that one port manually.")))
    if 445 in ports and kind not in ("computer", "nas", "this"):
        out.append(F("smb", "low",
            ("مشاركة ملفات مفعّلة", "الجهاز يشارك ملفات على الشبكة (SMB).",
             "تأكد إن المشاركة تطلب كلمة مرور، وطفّها إذا ما تحتاجها."),
            ("File sharing is on", "The device shares files on the network (SMB).",
             "Make sure shares require a password, and turn sharing off if you don't need it.")))
    if 9100 in ports:
        out.append(F("raw-print", "low",
            ("الطابعة تقبل طباعة بدون تحقق", "أي جهاز على الشبكة يقدر يطبع أو يرسل أوامر للطابعة.",
             "حدّث برنامج الطابعة، وطفّي الخدمات اللي ما تستخدمها (مثل Raw 9100 و FTP) من صفحة إعداداتها."),
            ("Printer accepts unauthenticated jobs", "Any device on the network can print or send commands to the printer.",
             "Update its firmware and turn off unused services (raw 9100, FTP) in its settings page.")))
    if kind == "unknown" and not dev.get("vendor") and not dev.get("hostname") and not dev.get("random_mac"):
        out.append(F("unknown", "info",
            ("جهاز ما قدرنا نعرفه", "ما عرفنا نوعه ولا الشركة المصنعة.",
             "تأكد إنه جهاز تعرفه. إذا ما تعرفه، غيّر كلمة مرور الواي فاي وشيّك على قائمة الأجهزة في الراوتر."),
            ("Device we couldn't identify", "We couldn't tell its type or maker.",
             "Make sure you recognise it. If not, change your Wi-Fi password and check the router's device list.")))
    if dev.get("new"):
        out.append(F("new", "info",
            ("جهاز جديد", "هذا الجهاز ما كان موجود في آخر فحص.",
             "إذا ما تعرفه، غيّر كلمة مرور الواي فاي."),
            ("New device", "This device wasn't on the network at the last scan.",
             "If you don't recognise it, change your Wi-Fi password.")))
    return out


RISKY_PUBLIC = {23: "Telnet", 2323: "Telnet", 21: "FTP", 445: "SMB", 3389: "Remote Desktop", 5900: "VNC",
                554: "RTSP camera", 34567: "XMEye camera", 37777: "Dahua camera", 5555: "ADB",
                3306: "MySQL", 6379: "Redis", 27017: "MongoDB", 1883: "MQTT"}


def internet_findings(exposure: dict | None) -> list[dict]:
    """Findings about what the internet can see on the home's public address."""
    if not exposure or exposure.get("error"):
        return []
    out = []
    ports = exposure.get("ports", [])
    vulns = exposure.get("vulns", [])
    risky = [p for p in ports if p in RISKY_PUBLIC]
    others = [p for p in ports if p not in RISKY_PUBLIC]
    if risky:
        names = ", ".join(f"{p} ({RISKY_PUBLIC[p]})" for p in risky)
        out.append(F("public-risky", "critical",
            ("خدمات خطيرة مكشوفة على الإنترنت", f"أي أحد في العالم يقدر يوصل لهذي المنافذ في بيتك: {names}.",
             "ادخل الراوتر ← Port Forwarding / Virtual Server واحذف هالقواعد، وطفّي UPnP. وإذا تحتاج توصل للبيت من برّا، استخدم VPN."),
            ("Dangerous services exposed to the internet", f"Anyone in the world can reach these ports at your home: {names}.",
             "In the router, delete these Port Forwarding / Virtual Server rules and turn off UPnP. Use a VPN if you need remote access."),
            ports=risky))
    if others:
        names = ", ".join(str(p) for p in others)
        out.append(F("public-open", "high",
            ("منافذ مفتوحة على الإنترنت", f"Shodan شاف هالمنافذ مفتوحة على عنوانك العام: {names}. غالباً صفحة إدارة الراوتر أو جهاز فاتح منفذ.",
             "طفّي الإدارة عن بعد (Remote Management) في الراوتر، واحذف أي Port Forwarding ما تحتاجه."),
            ("Ports open to the internet", f"Shodan saw these ports open on your public address: {names}. Often the router's admin page or a forwarded device.",
             "Turn off Remote Management in the router and delete any port forwarding you don't need."),
            ports=others))
    if vulns:
        shown = ", ".join(vulns[:6]) + ("…" if len(vulns) > 6 else "")
        out.append(F("public-vulns", "critical",
            ("ثغرات معروفة في جهاز مكشوف", f"Shodan يتوقع إن الجهاز المكشوف فيه ثغرات معروفة: {shown}.",
             "حدّث برنامج الراوتر أو الجهاز المكشوف فوراً، وسكّر المنافذ المفتوحة. إذا الراوتر قديم وما عاد يتحدث، استبدله."),
            ("Known vulnerabilities on an exposed device", f"Shodan reports likely known vulnerabilities: {shown}.",
             "Update the router or exposed device firmware now and close the open ports. Replace the router if it no longer gets updates."),
            vulns=vulns))
    return out


def score(findings: list[dict]) -> int:
    return max(0, 100 - sum(PENALTY[f["severity"]] for f in findings))
