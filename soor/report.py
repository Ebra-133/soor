"""Write the scan result as one self-contained, bilingual HTML report."""

from __future__ import annotations

import json
from pathlib import Path

from .classify import TYPES

TEMPLATE = r"""<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Soor home network report</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=Space+Grotesk:wght@500;600;700&family=Inter:wght@400;600&family=IBM+Plex+Sans+Arabic:wght@400;600;700&display=swap" rel="stylesheet">
<style>
/* VOICE work: a home inspection report, calm and exact
   IDEA an engineer's datasheet for the house network: the plan of the home with every device stamped by risk
   PICTURE a radial map, router in the middle, devices around it coloured by their worst finding, the internet above
   COLOUR cobalt title strip, white sheet, black ink, pale cobalt zones; risk red, orange, amber, grey
   TYPE Space Grotesk for figures and titles, Inter / IBM Plex Sans Arabic for text
   LAYOUT strip; score column beside the map on a laptop; on a phone strip, score, map, fixes, devices */
:root{color-scheme:light dark;--bg:light-dark(#ffffff,#0a0d18);--ink:light-dark(#0b0d12,#e8ecf8);--mute:light-dark(#4f5566,#a3abc2);--zone:light-dark(#eef2ff,#121933);--line:light-dark(#d5dbef,#26304f);--cob:#1240e0;--crit:#d7263d;--high:#f46a1f;--med:#e9a400;--low:#7d8597;--ok:#1a9e6a}
:root[data-theme=light]{color-scheme:light}:root[data-theme=dark]{color-scheme:dark}
*{box-sizing:border-box;min-width:0}
html,body{margin:0}
body{background:var(--bg);color:var(--ink);font:16px/1.55 Inter,"IBM Plex Sans Arabic",system-ui,sans-serif;overflow-x:clip}
[dir=rtl] body{font-family:"IBM Plex Sans Arabic",Inter,system-ui,sans-serif}
.strip{background:var(--cob);color:#fff;padding:18px max(4vw,16px);display:flex;flex-wrap:wrap;gap:8px 24px;align-items:center}
.strip h1{font:700 clamp(26px,4vw,38px)/1.05 "Space Grotesk","IBM Plex Sans Arabic",sans-serif;margin:0;flex:1 1 320px;letter-spacing:-.02em}
.strip .meta{font-size:14px;opacity:.9}
#lang{font:600 15px Inter,"IBM Plex Sans Arabic",sans-serif;min-height:40px;padding:0 16px;border-radius:8px;border:1px solid rgba(255,255,255,.6);background:transparent;color:#fff;cursor:pointer}
#lang:focus-visible{outline:2px solid #fff;outline-offset:2px}
.wrap{max-width:1240px;margin:0 auto;padding:0 max(4vw,16px)}
.first{display:grid;grid-template-columns:minmax(0,320px) minmax(0,1fr);gap:24px;padding:24px 0}
.score{background:var(--zone);border:1px solid var(--line);border-radius:10px;padding:20px}
.big{font:700 clamp(56px,9vw,84px)/1 "Space Grotesk",sans-serif;font-variant-numeric:tabular-nums}
.big small{font-size:.3em;color:var(--mute);font-weight:500}
.big .lbl{font:600 15px Inter,"IBM Plex Sans Arabic",sans-serif;color:var(--mute);margin-top:6px}
.verdict{font-weight:700;font-size:19px;margin:6px 0 14px}
.counts{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:8px}
.counts div{background:var(--bg);border:1px solid var(--line);border-radius:8px;padding:8px 10px}
.counts b{display:block;font:700 26px "Space Grotesk",sans-serif}
.counts span{font-size:13px;color:var(--mute)}
.facts{margin:14px 0 0;display:grid;gap:4px;font-size:14px;color:var(--mute)}
.facts b{color:var(--ink);font-weight:600;unicode-bidi:isolate}
.mapbox{border:1px solid var(--line);border-radius:10px;background:var(--zone);position:relative;min-height:430px}
.mapbox svg{position:absolute;inset:0;width:100%;height:100%;direction:ltr}
svg text{font:600 13px Inter,"IBM Plex Sans Arabic",sans-serif;fill:var(--ink);paint-order:stroke;stroke:var(--zone);stroke-width:4px}
.legend{position:absolute;inset-inline-start:12px;bottom:10px;display:flex;flex-wrap:wrap;gap:4px 12px;font-size:13px;color:var(--mute)}
.legend i{display:inline-block;width:10px;height:10px;border-radius:50%;margin-inline-end:5px;vertical-align:-1px}
h2{font:700 clamp(24px,3vw,32px)/1.1 "Space Grotesk","IBM Plex Sans Arabic",sans-serif;margin:8px 0 14px;letter-spacing:-.01em}
section{padding:22px 0;border-top:1px solid var(--line)}
.fix{list-style:none;margin:0;padding:0;display:grid;gap:10px}
.fix li{display:grid;grid-template-columns:auto minmax(0,1fr);gap:4px 14px;border:1px solid var(--line);border-radius:10px;padding:14px 16px}
.sev{font:700 12px Inter,"IBM Plex Sans Arabic",sans-serif;color:#fff;border-radius:6px;padding:3px 8px;align-self:start;white-space:nowrap}
.fix h3{margin:0;font-size:17px}
.fix .who{font-size:14px;color:var(--mute);unicode-bidi:plaintext}
.fix p{margin:4px 0 0}
.fix .how{background:var(--zone);border-radius:8px;padding:8px 10px;margin-top:8px}
.fix .how b{color:var(--cob)}
.ok{border:1px solid var(--line);border-radius:10px;padding:16px;color:var(--mute)}
.scroll{overflow-x:auto}
table{width:100%;border-collapse:collapse;font-size:15px}
th{text-align:start;font-size:13px;color:var(--mute);font-weight:600;border-bottom:2px solid var(--ink);padding:8px}
td{border-bottom:1px solid var(--line);padding:9px 8px;vertical-align:top}
td code{font:13px ui-monospace,Consolas,monospace;unicode-bidi:isolate;white-space:nowrap}
.dot{display:inline-block;width:10px;height:10px;border-radius:50%;margin-inline-end:6px}
.tag{display:inline-block;font-size:12px;border:1px solid var(--line);border-radius:5px;padding:0 6px;margin:1px 2px;white-space:nowrap}
.new{background:var(--cob);color:#fff;border-color:var(--cob)}
.types{display:flex;flex-wrap:wrap;gap:6px;margin-top:12px}
.types span{display:inline-flex;align-items:center;gap:6px;background:var(--bg);border:1px solid var(--line);border-radius:999px;padding:3px 10px 3px 6px;font-size:13px}
.ic{width:20px;height:20px;flex:none;fill:none;stroke:currentColor;stroke-width:1.8;stroke-linecap:round;stroke-linejoin:round}
.good{display:flex;gap:14px;align-items:center;border:1px solid var(--line);border-inline-start:6px solid var(--ok);border-radius:10px;padding:16px;background:var(--zone)}
.good b{font-size:17px}
.tips{list-style:none;margin:0;padding:0;display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,330px),1fr));gap:10px}
.tips label{display:grid;grid-template-columns:auto minmax(0,1fr);gap:4px 12px;border:1px solid var(--line);border-radius:10px;padding:14px;cursor:pointer;height:100%}
.tips input{width:20px;height:20px;margin:2px 0 0;accent-color:var(--ok)}
.tips b{font-size:16px}
.tips span{grid-column:2;font-size:14px;color:var(--mute)}
.tips label:has(input:checked){background:var(--zone)}
.tips label:has(input:checked) b{text-decoration:line-through;color:var(--mute)}
.prog{font-size:14px;color:var(--mute);margin:-6px 0 12px}
.cards{display:grid;grid-template-columns:repeat(auto-fill,minmax(min(100%,270px),1fr));gap:10px}
.card{border:1px solid var(--line);border-radius:10px;padding:14px;display:grid;gap:6px;align-content:start;border-top:4px solid var(--c)}
.card .hd{display:flex;gap:10px;align-items:center}
.card .ico{width:38px;height:38px;border-radius:9px;display:grid;place-items:center;background:var(--zone);color:var(--cob);flex:none}
.card .ico .ic{width:24px;height:24px}
.card h3{margin:0;font-size:16px;line-height:1.25}
.card .sub{font-size:13px;color:var(--mute);overflow-wrap:anywhere;unicode-bidi:plaintext}
.card .addr{font:13px ui-monospace,Consolas,monospace;color:var(--mute);display:grid;justify-items:start}
.card .st{font-size:13px;font-weight:600;color:var(--c)}
.card details{font-size:13px;color:var(--mute)}
.card summary{cursor:pointer;color:var(--cob);font-weight:600}
.card details ul{margin:6px 0 0;padding-inline-start:18px}
footer{padding:20px 0 40px;color:var(--mute);font-size:14px;border-top:1px solid var(--line)}
@media(max-width:820px){.first{grid-template-columns:minmax(0,1fr)}.mapbox{min-height:380px}}
@media(max-width:600px){table{font-size:13px}.stack thead{display:none}.stack tr{display:grid;padding-block:10px;border-bottom:1px solid var(--line)}.stack td{display:flex;justify-content:space-between;gap:12px;border:0;padding:3px 0}.stack td::before{content:attr(data-l);color:var(--mute);font-size:12px}}
</style>
</head>
<body>
<header class="strip">
  <h1 data-t="title"></h1>
  <span class="meta" id="meta"></span>
  <button id="lang"></button>
</header>
<svg width="0" height="0" style="position:absolute" aria-hidden="true">
  <symbol id="i-router" viewBox="0 0 24 24"><rect x="3" y="12" width="18" height="7" rx="2"/><path d="M7 12 5 5M17 12l2-7M7 15.5h.01M10.5 15.5h.01"/></symbol>
  <symbol id="i-camera" viewBox="0 0 24 24"><circle cx="12" cy="10" r="6"/><circle cx="12" cy="10" r="2.2"/><path d="M12 16v4M8 20h8"/></symbol>
  <symbol id="i-printer" viewBox="0 0 24 24"><path d="M7 8V3h10v5"/><rect x="3" y="8" width="18" height="8" rx="2"/><rect x="7" y="13" width="10" height="8"/></symbol>
  <symbol id="i-tv" viewBox="0 0 24 24"><rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8M12 16v4"/></symbol>
  <symbol id="i-nas" viewBox="0 0 24 24"><rect x="5" y="3" width="14" height="18" rx="2"/><path d="M8 8h8M8 12h8M12 17h.01"/></symbol>
  <symbol id="i-phone" viewBox="0 0 24 24"><rect x="7" y="2" width="10" height="20" rx="2.5"/><path d="M11 18h2"/></symbol>
  <symbol id="i-computer" viewBox="0 0 24 24"><rect x="4" y="4" width="16" height="11" rx="1.5"/><path d="M2 19h20"/></symbol>
  <symbol id="i-this" viewBox="0 0 24 24"><rect x="4" y="4" width="16" height="11" rx="1.5"/><path d="M2 19h20M9.5 9.5l2 2 3.5-3.5"/></symbol>
  <symbol id="i-iot" viewBox="0 0 24 24"><path d="M9 17h6M10 21h4M12 3a6 6 0 0 0-3.5 10.9c.4.3.5.8.5 1.1v2h6v-2c0-.4.2-.8.5-1.1A6 6 0 0 0 12 3z"/></symbol>
  <symbol id="i-speaker" viewBox="0 0 24 24"><rect x="6" y="3" width="12" height="18" rx="3"/><circle cx="12" cy="14" r="3"/><path d="M12 7h.01"/></symbol>
  <symbol id="i-unknown" viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M9.5 9.5a2.5 2.5 0 1 1 3.5 2.3c-.6.3-1 .8-1 1.5V14M12 17h.01"/></symbol>
  <symbol id="i-globe" viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c2.5 2.7 2.5 15.3 0 18M12 3c-2.5 2.7-2.5 15.3 0 18"/></symbol>
</svg>
<div class="wrap">
  <div class="first">
    <div class="score">
      <div class="big" id="score"></div>
      <div class="verdict" id="verdict"></div>
      <div class="counts" id="counts"></div>
      <div class="types" id="types"></div>
      <div class="facts" id="facts"></div>
    </div>
    <div class="mapbox"><svg id="map" role="img"></svg><div class="legend" id="legend"></div></div>
  </div>
  <section><h2 data-t="fixTitle"></h2><div id="fixes"></div></section>
  <section><h2 data-t="tipTitle"></h2><p class="prog" id="prog"></p><ul class="tips" id="tips"></ul></section>
  <section><h2 data-t="devTitle"></h2><div class="cards" id="devs"></div></section>
  <section><h2 data-t="netTitle"></h2><div id="net"></div></section>
  <footer><p data-t="foot1"></p><p data-t="foot2"></p></footer>
</div>
<script type="application/json" id="data">__DATA__</script>
<script>
{
const D = JSON.parse(document.getElementById("data").textContent);
const TYPES = __TYPES__;
const SEV = {critical: "var(--crit)", high: "var(--high)", medium: "var(--med)", low: "var(--low)", info: "var(--low)", none: "var(--ok)"};
const RANK = {critical: 0, high: 1, medium: 2, low: 3, info: 4, none: 5};
const T = {
 ar: {dir: "rtl", other: "English", title: "سور: تقرير أمان شبكة البيت", fixTitle: "وش تصلح أول", devTitle: "الأجهزة المتصلة", netTitle: "وش يشوف الإنترنت من بيتك",
  sev: {critical: "حرج", high: "عالي", medium: "متوسط", low: "منخفض", info: "معلومة"},
  verdict: s => s >= 85 ? "شبكتك بحالة ممتازة" : s >= 65 ? "شبكتك جيدة، بس فيها أشياء تحتاج تصليح" : s >= 40 ? "شبكتك تحتاج انتباه" : "شبكتك في خطر، ابدأ بالتصليحات تحت",
  scoreOf: "صحة الشبكة", devices: n => `${n} جهاز متصل`, net: "الشبكة", gw: "الراوتر", me: "جهازك", took: s => `الفحص أخذ ${s} ثانية`,
  how: "الحل:", none: "ما لقينا مشاكل تحتاج تصليح. ممتاز 👍", unknownName: "بدون اسم",
  cols: ["", "الجهاز", "العنوان", "الخدمات المفتوحة", "الحالة"], fine: "سليم", newTag: "جديد",
  pub: ip => `عنوانك العام: ${ip}`, pubNone: "Shodan ما شاف أي منفذ مفتوح على عنوانك العام. ممتاز.", pubOff: "فحص الإنترنت كان مطفي.", pubErr: "ما قدرنا نوصل لخدمة Shodan.",
  pubPorts: "منافذ شافها Shodan مفتوحة:", pubNote: "بيانات Shodan لقطة من آخر مرة فحص فيها عنوانك، وممكن تكون قديمة.",
  first: "هذا أول فحص: حفظنا قائمة أجهزتك، والفحص الجاي ينبهك لو دخل جهاز جديد.", internet: "الإنترنت",
  tipTitle: "نصايح تقوي شبكتك", tipsDone: (a, b) => `سويت ${a} من ${b}. علّم على اللي خلصته، وينحفظ في هالمتصفح.`,
  details: "التفاصيل", noServices: "ما فيه خدمات مفتوحة", maker: "الشركة", goodTitle: "ما لقينا مشاكل تحتاج تصليح",
  goodText: "شبكتك نظيفة من المشاكل اللي نفحصها. شوف النصايح تحت عشان تخليها أقوى.",
  tips: {
   pass: ["غيّر كلمة مرور صفحة الراوتر", "مو كلمة الواي فاي، كلمة الدخول على إعدادات الراوتر. كثير راوترات تجي بكلمة مثل admin."],
   fw: ["حدّث برنامج الراوتر (Firmware)", "من صفحة إعدادات الراوتر، أو اطلب من مزود الإنترنت إذا الراوتر منهم."],
   wifi: ["استخدم تشفير WPA2 أو WPA3 مع كلمة واي فاي طويلة", "12 حرف على الأقل، ولا تكون رقم جوالك أو اسم العائلة."],
   wps: ["طفّي WPS", "زر الاتصال السريع في الراوتر سهل ينكسر، وما تحتاجه."],
   guest: ["حط الأجهزة الذكية على شبكة الضيوف", n => `عندك ${n} من الأجهزة الذكية. نادراً تجيها تحديثات أمنية، وعلى شبكة الضيوف ما توصل لجوالاتك وكمبيوترك.`],
   cams: ["لا تفتح منافذ للكاميرات في الراوتر", "استخدم تطبيق الكاميرا الرسمي أو VPN بدل Port Forwarding."],
   newd: ["تأكد من الأجهزة الجديدة", "شيّك عليها في قائمة الأجهزة المتصلة في صفحة الراوتر. إذا ما تعرفها، غيّر كلمة الواي فاي."],
   net: ["شغّل فحص الإنترنت", "بدون --no-internet، عشان تعرف وش يشوف العالم من بيتك."]
  },
  foot1: "سور يفحص شبكتك بدون ما يحاول يدخل أي جهاز أو يجرب كلمات مرور. افحص بس الشبكات اللي تملكها أو عندك إذن تفحصها.",
  foot2: "التقرير محفوظ على جهازك، وما انرسل لأي مكان."},
 en: {dir: "ltr", other: "العربية", title: "Soor: home network security report", fixTitle: "What to fix first", devTitle: "Connected devices", netTitle: "What the internet sees of your home",
  sev: {critical: "Critical", high: "High", medium: "Medium", low: "Low", info: "Info"},
  verdict: s => s >= 85 ? "Your network is in great shape" : s >= 65 ? "Good, with a few things to fix" : s >= 40 ? "Your network needs attention" : "Your network is at risk: start with the fixes below",
  scoreOf: "Network health", devices: n => `${n} devices connected`, net: "Network", gw: "Router", me: "This computer", took: s => `Scan took ${s} s`,
  how: "Fix:", none: "No problems that need fixing. Nice work 👍", unknownName: "no name",
  cols: ["", "Device", "Address", "Open services", "Status"], fine: "OK", newTag: "new",
  pub: ip => `Your public address: ${ip}`, pubNone: "Shodan saw no open ports on your public address. Good.", pubOff: "The internet check was turned off.", pubErr: "Could not reach Shodan.",
  pubPorts: "Ports Shodan saw open:", pubNote: "Shodan's data is a snapshot from its last scan of your address and may be out of date.",
  first: "First scan: your device list was saved, so the next scan will flag any new device.", internet: "Internet",
  tipTitle: "Make your network stronger", tipsDone: (a, b) => `${a} of ${b} done. Tick what you've finished; it's saved in this browser.`,
  details: "Details", noServices: "No open services", maker: "Maker", goodTitle: "No problems that need fixing",
  goodText: "Your network is clean of everything we check. The tips below make it stronger.",
  tips: {
   pass: ["Change the router's admin password", "Not the Wi-Fi password: the one for the router's settings page. Many ship with something like admin."],
   fw: ["Update the router's firmware", "From the router's settings page, or ask your internet provider if the router is theirs."],
   wifi: ["Use WPA2 or WPA3 with a long Wi-Fi password", "At least 12 characters, and not your phone number or family name."],
   wps: ["Turn off WPS", "The quick-connect button is easy to break and you don't need it."],
   guest: ["Put smart devices on the guest network", n => `You have ${n} smart devices. They rarely get security updates; on the guest network they can't reach your phones and computers.`],
   cams: ["Never port-forward cameras", "Use the camera's official app or a VPN instead of port forwarding."],
   newd: ["Check the new devices", "Find them in the router's connected-devices list. If you don't recognise one, change the Wi-Fi password."],
   net: ["Run the internet check", "Without --no-internet, to see what the world sees of your home."]
  },
  foot1: "Soor never tries to log in to a device or guess passwords. Only scan networks you own or have permission to scan.",
  foot2: "This report is saved on your computer and was not sent anywhere."}
};
const SHORT = {ar: {router: "الراوتر", camera: "كاميرا", printer: "طابعة", tv: "تلفزيون", nas: "تخزين", phone: "جوال", computer: "كمبيوتر",
  iot: "جهاز ذكي", speaker: "سماعة", this: "جهازك", unknown: "مجهول"},
  en: {router: "Router", camera: "Camera", printer: "Printer", tv: "TV", nas: "NAS", phone: "Phone", computer: "Computer",
  iot: "Smart device", speaker: "Speaker", this: "You", unknown: "Unknown"}};
let lang = "ar";
try { lang = localStorage.getItem("soor-lang") || ((navigator.language || "").startsWith("ar") ? "ar" : "en"); } catch (e) {}
const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const worst = d => d.findings.reduce((w, f) => RANK[f.severity] < RANK[w] ? f.severity : w, "none");
const icon = (t, cls = "ic") => `<svg class="${cls}"><use href="#i-${t}"/></svg>`;
const name = (d, L) => d.upnp && d.upnp.friendlyName || d.hostname || d.vendor || L.unknownName;
const typeName = (d, L) => TYPES[d.type][lang === "ar" ? 0 : 1];

function drawMap(L) {
  const s = document.getElementById("map");
  const W = s.clientWidth, H = s.clientHeight;
  const cx = W / 2, cy = H * 0.50, devs = D.devices.filter(d => !d.is_gateway);
  const router = D.devices.find(d => d.is_gateway);
  const narrow = W < 560;
  const rx = Math.max(60, W / 2 - (narrow ? 48 : 130)), ry = Math.min(H * 0.36, H - cy - 74);
  const label = (txt, x, y, below) => {            // centred label kept inside the box
    const w = [...txt].length * 7.4;
    const lx = Math.min(Math.max(x, 8 + w / 2), W - 8 - w / 2);
    return `<text x="${lx}" y="${below ? y + 28 : y - 18}" text-anchor="middle">${esc(txt)}</text>`;
  };
  const pubSev = D.internet_findings.reduce((w, f) => RANK[f.severity] < RANK[w] ? f.severity : w, "none");
  let out = `<line x1="${cx}" y1="${cy}" x2="${cx}" y2="34" stroke="var(--line)" stroke-width="2" stroke-dasharray="4 5"/>
    <circle cx="${cx}" cy="26" r="15" fill="var(--bg)" stroke="${SEV[pubSev]}" stroke-width="3"/>
    <use href="#i-globe" x="${cx - 10}" y="16" width="20" height="20" fill="none" stroke="${SEV[pubSev]}" stroke-width="1.8"/>
    <text x="${cx + 24}" y="31" text-anchor="start">${esc(L.internet)}</text>`;
  devs.forEach((d, i) => {
    // spread devices on an ellipse around the router, leaving the top free for the internet line
    const t = (35 + 290 * (devs.length === 1 ? 0.5 : i / (devs.length - 1))) * Math.PI / 180;
    const x = cx + rx * Math.sin(t), y = cy - ry * Math.cos(t);
    const c = SEV[worst(d)];
    out += `<line x1="${cx}" y1="${cy}" x2="${x}" y2="${y}" stroke="var(--line)" stroke-width="2"/>
      ${d.new ? `<circle cx="${x}" cy="${y}" r="21" fill="none" stroke="var(--cob)" stroke-width="2" stroke-dasharray="4 3"/>` : ""}
      <circle cx="${x}" cy="${y}" r="16" fill="${c}" stroke="var(--zone)" stroke-width="3"/>
      <use href="#i-${d.type}" x="${x - 10}" y="${y - 10}" width="20" height="20" fill="none" stroke="#fff" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"/>`;
    if (devs.length <= 14 || W >= 700) {
      const lbl = SHORT[lang][d.type] + " · " + d.ip.split(".").pop();
      if (narrow) out += label(lbl, x, y + 4, y >= cy - 10);
      else {
        const left = x < cx - 6, right = x > cx + 6, w = [...lbl].length * 7.6;
        const fits = left ? x - 24 - w > 8 : right ? x + 24 + w < W - 8 : true;
        if (fits) out += `<text x="${x + (left ? -24 : right ? 24 : 0)}" y="${y + (left || right ? 5 : y > cy ? 34 : -24)}" text-anchor="${left ? "end" : right ? "start" : "middle"}">${esc(lbl)}</text>`;
        else out += label(lbl, x, y + 8, true);     // too long for the side: put it under the device, inside the box
      }
    }
  });
  const rc = SEV[router ? worst(router) : "none"];
  out += `<circle cx="${cx}" cy="${cy}" r="27" fill="var(--bg)" stroke="${rc}" stroke-width="3.5"/>
    <use href="#i-router" x="${cx - 16}" y="${cy - 17}" width="32" height="32" fill="none" stroke="${rc}" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>
    <text x="${cx}" y="${cy + 46}" text-anchor="middle">${esc(L.gw)}</text>`;
  s.innerHTML = out;
  s.setAttribute("aria-label", L.devices(D.devices.length));
}

function render() {
  const L = T[lang];
  document.documentElement.lang = lang; document.documentElement.dir = L.dir;
  document.querySelectorAll("[data-t]").forEach(e => e.textContent = L[e.dataset.t]);
  document.getElementById("lang").textContent = L.other;
  document.getElementById("meta").textContent = `${D.time} · ${D.network}`;
  const sc = D.score, col = sc >= 85 ? "var(--ok)" : sc >= 65 ? "var(--med)" : sc >= 40 ? "var(--high)" : "var(--crit)";
  document.getElementById("score").innerHTML = `<span style="color:${col}">${sc}</span><small>/100</small><div class="lbl">${esc(L.scoreOf)}</div>`;
  document.getElementById("verdict").textContent = L.verdict(sc);
  document.getElementById("counts").innerHTML = ["critical", "high", "medium", "low"].map(k =>
    `<div><b style="color:${SEV[k]}">${D.counts[k]}</b><span>${esc(L.sev[k])}</span></div>`).join("");
  document.getElementById("facts").innerHTML = [
    `${esc(L.devices(D.devices.length))}`, `${esc(L.net)}: <b dir="ltr">${esc(D.network)}</b>`,
    D.gateway ? `${esc(L.gw)}: <b dir="ltr">${esc(D.gateway)}</b>` : "", `${esc(L.me)}: <b dir="ltr">${esc(D.this_ip)}</b>`,
    esc(L.took(D.seconds)), D.first_scan ? esc(L.first) : ""].filter(Boolean).map(x => `<span>${x}</span>`).join("");
  document.getElementById("legend").innerHTML = ["critical", "high", "medium", "none"].map(k =>
    `<span><i style="background:${SEV[k]}"></i>${esc(k === "none" ? L.fine : L.sev[k])}</span>`).join("");

  const all = [...D.internet_findings.map(f => ({f, who: L.internet})),
               ...D.devices.flatMap(d => d.findings.map(f => ({f, who: `${typeName(d, L)} · ${name(d, L)} · ${d.ip}`})))]
    .filter(x => x.f.severity !== "info" || x.f.rule === "new" || x.f.rule === "unknown")
    .sort((a, b) => RANK[a.f.severity] - RANK[b.f.severity]);
  const real = all.filter(x => x.f.severity !== "info");
  document.getElementById("fixes").innerHTML = !real.length && !all.length ? `<div class="good">${icon("this", "ic")}<div><b>${esc(L.goodTitle)}</b><br>${esc(L.goodText)}</div></div>` : all.length ? `<ol class="fix">${all.map(({f, who}) => {
    const t = f[lang];
    return `<li><span class="sev" style="background:${SEV[f.severity]}">${esc(L.sev[f.severity])}</span>
      <div><h3>${esc(t.title)}</h3><div class="who">${esc(who)}</div><p>${esc(t.why)}</p>
      <div class="how"><b>${esc(L.how)}</b> ${esc(t.fix)}</div></div></li>`; }).join("")}</ol>` : `<div class="ok">${esc(L.none)}</div>`;

  const order = ["router", "this", "computer", "phone", "camera", "tv", "printer", "nas", "speaker", "iot", "unknown"];
  const rows = [...D.devices].sort((a, b) => RANK[worst(a)] - RANK[worst(b)] || order.indexOf(a.type) - order.indexOf(b.type));
  document.getElementById("devs").innerHTML = rows.map(d => {
    const w = worst(d), svc = Object.entries(d.ports);
    const extra = svc.map(([p, i]) => `<li dir="ltr">${esc(p)} ${esc(i.service)}${i.title ? " · " + esc(i.title) : ""}${i.server ? " · " + esc(i.server) : ""}${i.banner ? " · " + esc(i.banner) : ""}</li>`).join("")
      + d.findings.map(f => `<li>${esc(f[lang].title)}</li>`).join("");
    return `<article class="card" style="--c:${SEV[w]}">
      <div class="hd"><div class="ico">${icon(d.type)}</div><div><h3>${esc(typeName(d, L))}${d.new ? ` <span class="tag new">${esc(L.newTag)}</span>` : ""}</h3>
      <div class="sub">${esc(name(d, L))}</div></div></div>
      <div class="addr"><span dir="ltr">${esc(d.ip)}</span>${d.mac ? `<span dir="ltr">${esc(d.mac)}</span>` : ""}</div>
      <div>${svc.length ? svc.map(([p, i]) => `<span class="tag" dir="ltr">${esc(p)} ${esc(i.service)}</span>`).join("") : `<span class="sub">${esc(L.noServices)}</span>`}</div>
      <div class="st">${esc(w === "none" ? L.fine : L.sev[w])}</div>
      ${extra ? `<details><summary>${esc(L.details)}</summary><ul>${d.vendor ? `<li>${esc(L.maker)}: ${esc(d.vendor)}</li>` : ""}${extra}</ul></details>` : ""}
    </article>`; }).join("");

  // type chips
  const byType = {};
  D.devices.forEach(d => byType[d.type] = (byType[d.type] || 0) + 1);
  document.getElementById("types").innerHTML = order.filter(t => byType[t]).map(t =>
    `<span>${icon(t)} ${byType[t]} ${esc(TYPES[t][lang === "ar" ? 0 : 1])}</span>`).join("");

  // tips, ticked state remembered in this browser
  const smart = D.devices.filter(d => ["iot", "camera", "tv", "speaker"].includes(d.type)).length;
  const tipKeys = ["pass", "fw", "wifi", "wps"];
  if (smart) tipKeys.splice(1, 0, "guest");
  if (D.devices.some(d => d.type === "camera")) tipKeys.push("cams");
  if (D.devices.some(d => d.new)) tipKeys.unshift("newd");
  if (!D.internet) tipKeys.push("net");
  let done = {};
  try { done = JSON.parse(localStorage.getItem("soor-tips") || "{}"); } catch (e) {}
  const tipsEl = document.getElementById("tips");
  tipsEl.innerHTML = tipKeys.map(k => {
    const [t, body] = L.tips[k];
    return `<li><label><input type="checkbox" data-k="${k}" ${done[k] ? "checked" : ""}><b>${esc(t)}</b><span>${esc(typeof body === "function" ? body(smart) : body)}</span></label></li>`;
  }).join("");
  const prog = () => { document.getElementById("prog").textContent = L.tipsDone(tipKeys.filter(k => done[k]).length, tipKeys.length); };
  tipsEl.querySelectorAll("input").forEach(i => i.addEventListener("change", () => {
    done[i.dataset.k] = i.checked;
    try { localStorage.setItem("soor-tips", JSON.stringify(done)); } catch (e) {}
    prog();
  }));
  prog();

  const I = D.internet;
  document.getElementById("net").innerHTML = !I ? `<div class="ok">${esc(L.pubOff)}</div>` : I.error ? `<div class="ok">${esc(L.pubErr)}</div>` :
    `<div class="ok"><p style="margin:0 0 6px"><b>${esc(L.pub(I.ip))}</b></p>
     <p style="margin:0">${I.ports.length ? `${esc(L.pubPorts)} ${I.ports.map(p => `<span class="tag" dir="ltr">${esc(p)}</span>`).join("")}` : esc(L.pubNone)}</p>
     <p style="margin:8px 0 0;font-size:14px">${esc(L.pubNote)}</p></div>`;
  drawMap(L);
}
document.getElementById("lang").addEventListener("click", () => {
  lang = lang === "ar" ? "en" : "ar";
  try { localStorage.setItem("soor-lang", lang); } catch (e) {}
  render();
});
const ro = new ResizeObserver(() => drawMap(T[lang]));
ro.observe(document.getElementById("map"));
render();
}
</script>
</body>
</html>
"""


def write(result: dict, path: str | Path) -> Path:
    path = Path(path)
    data = json.dumps(result, ensure_ascii=False, default=str).replace("</", "<\\/")
    types = json.dumps({k: list(v) for k, v in TYPES.items()}, ensure_ascii=False)
    path.write_text(TEMPLATE.replace("__DATA__", data).replace("__TYPES__", types), encoding="utf-8")
    return path
