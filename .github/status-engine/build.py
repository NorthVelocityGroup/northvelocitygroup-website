#!/usr/bin/env python3
"""North Velocity Group status engine.

Reads each connected vendor's public status feed and writes plain HTML pages
into /status: one overview page and one detail page per connected service.

Runs on a schedule from .github/workflows/status.yml. Uses only the Python
standard library, so there is nothing to install.

Page content changes only when a status or an incident changes, so the
scheduled job commits (and the site republishes) only when something real
happens.

Local test with saved feed files instead of live ones:
    python3 .github/status-engine/build.py --sample path/to/folder
where the folder holds one <slug>.json file per connected service.
"""

import argparse
import html
import json
import os
import sys
import re
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

ENGINE_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.abspath(os.path.join(ENGINE_DIR, "..", ".."))
OUT_DIR = os.path.join(REPO_ROOT, "status")
STATE_FILE = os.path.join(OUT_DIR, "state.json")
EASTERN = ZoneInfo("America/New_York")

# How each feed indicator is shown. "unknown" means the feed could not be read.
STATUS = {
    "ok": {"label": "Operational", "headline": "is operating normally", "css": "ok"},
    "maintenance": {"label": "Maintenance", "headline": "is under scheduled maintenance", "css": "warn"},
    "degraded": {"label": "Degraded", "headline": "has degraded service", "css": "warn"},
    "outage": {"label": "Outage", "headline": "has an outage", "css": "bad"},
    "unknown": {"label": "Status unavailable", "headline": "status could not be checked", "css": "soon"},
}
INDICATOR_MAP = {"none": "ok", "minor": "degraded", "major": "outage",
                 "critical": "outage", "maintenance": "maintenance"}

e = html.escape


def owns(name):
    """Possessive form: Atlassian's, Palo Alto Networks'."""
    return name + ("'" if name.endswith("s") else "'s")


# ---------------------------------------------------------------- data

HEADERS = {"User-Agent": "NorthVelocityGroup-StatusEngine/1.0 (+https://northvelocitygroup.com/status/)",
           "Accept": "application/json, application/xml, text/xml, */*"}


def get_bytes(url):
    req = urllib.request.Request(url, headers=HEADERS)
    with urllib.request.urlopen(req, timeout=20) as resp:
        return resp.read()


def as_text(raw):
    """Decode a feed. AWS sometimes serves UTF-16, everyone else UTF-8."""
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return raw.decode("utf-16")
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return raw.decode("utf-16")


def plain(text, limit=500):
    """Strip HTML and trim a vendor message for display."""
    text = re.sub(r"<[^>]+>", " ", html.unescape(text or ""))
    text = re.sub(r"\s+", " ", text).strip()
    if len(text) > limit:
        text = text[: limit - 3].rsplit(" ", 1)[0] + "..."
    return text


def fetch_summary(service, sample_dir):
    """Statuspage style feed: summary.json, or status.json where that is all a vendor offers."""
    if sample_dir:
        with open(os.path.join(sample_dir, service["slug"] + ".json"), encoding="utf-8") as f:
            return json.load(f)
    base = service["feed"].rstrip("/") + "/api/v2/"
    for name in ("summary.json", "status.json"):
        try:
            return json.loads(as_text(get_bytes(base + name)))
        except urllib.error.HTTPError as err:
            if err.code != 404 or name == "status.json":
                raise


def fetch_raw(service, sample_dir):
    if sample_dir:
        with open(os.path.join(sample_dir, service["slug"] + ".raw"), "rb") as f:
            return f.read()
    return get_bytes(service["feed"])


def read_status(summary):
    """Turn a summary into (status key, open incidents)."""
    if not summary or "status" not in summary:
        return "unknown", []
    key = INDICATOR_MAP.get(summary["status"].get("indicator"), "unknown")
    incidents = []
    for inc in summary.get("incidents") or []:
        if inc.get("status") in ("resolved", "postmortem"):
            continue
        updates = inc.get("incident_updates") or []
        latest = updates[0] if updates else {}
        body = (latest.get("body") or "").strip()
        if len(body) > 500:
            body = body[:497].rsplit(" ", 1)[0] + "..."
        incidents.append({
            "name": inc.get("name") or "Incident",
            "stage": (latest.get("status") or inc.get("status") or "").replace("_", " "),
            "body": body,
            "link": inc.get("shortlink") or "",
        })
    return key, incidents


# ---- one reader per feed format; each returns (status key, open incidents)

def read_aws(raw, service):
    events = json.loads(as_text(raw) or "[]")
    incidents, disrupted, degraded = [], set(), False
    for ev in events:
        level = str(ev.get("status", "0"))
        if level == "0":
            continue
        log = ev.get("event_log") or []
        last = log[-1] if log else {}
        if level == "3":
            disrupted.add(ev.get("region_name") or ev.get("service"))
        if level in ("2", "3"):
            degraded = True
        incidents.append({
            "name": f"{ev.get('service_name', 'AWS')} ({ev.get('region_name', 'global')}): {ev.get('summary', 'Service event')}",
            "stage": plain(last.get("summary") or "", 80),
            "body": plain(last.get("message") or ""),
            "link": service["official"],
        })
    if len(disrupted) >= 3:
        return "outage", incidents
    return ("degraded" if degraded else "ok"), incidents


def read_google(raw, service):
    base = service["official"].split("?")[0].rstrip("/") + "/"
    incidents, key = [], "ok"
    for inc in json.loads(as_text(raw)):
        if inc.get("end"):
            continue
        sev = (inc.get("severity") or "").lower()
        key = "outage" if sev == "high" else ("degraded" if key != "outage" else key)
        mru = inc.get("most_recent_update") or {}
        incidents.append({
            "name": inc.get("external_desc") or "Incident",
            "stage": (mru.get("status") or "").replace("_", " ").lower(),
            "body": plain(mru.get("text") or ""),
            "link": base + inc["uri"] if inc.get("uri") else service["official"],
        })
    return key, incidents


def read_rss(raw, service):
    """Azure (RSS): every item in the feed is an active, widespread issue."""
    root = ET.fromstring(as_text(raw))
    incidents = [{
        "name": plain(item.findtext("title") or "Azure incident", 200),
        "stage": "",
        "body": plain(item.findtext("description") or ""),
        "link": item.findtext("link") or service["official"],
    } for item in root.iter("item")]
    return ("degraded" if incidents else "ok"), incidents


def read_m365(raw, service):
    post = json.loads(as_text(raw))
    if (post.get("Status") or "").lower() in ("available", "operational", ""):
        return "ok", []
    return "degraded", [{"name": plain(post.get("Title") or "Microsoft 365 service issue", 200),
                         "stage": plain(post.get("Status"), 60), "body": plain(post.get("Message")),
                         "link": service["official"]}]


def read_okta(raw, service):
    """Okta (Atom): entries not marked Resolved and updated in the last week are open."""
    ns = {"a": "http://www.w3.org/2005/Atom"}
    root = ET.fromstring(as_text(raw))
    cutoff = datetime.now(timezone.utc) - timedelta(days=7)
    incidents = []
    for entry in root.findall("a:entry", ns):
        title = entry.findtext("a:title", "", ns)
        updated = entry.findtext("a:updated", "", ns)
        try:
            when = datetime.fromisoformat(updated.replace("Z", "+00:00"))
        except ValueError:
            continue
        if title.lower().startswith("resolved") or when < cutoff:
            continue
        link = entry.find("a:link", ns)
        incidents.append({"name": title, "stage": "",
                          "body": plain(entry.findtext("a:content", "", ns) or entry.findtext("a:summary", "", ns)),
                          "link": link.get("href") if link is not None else service["official"]})
    return ("degraded" if incidents else "ok"), incidents


def read_salesforce(raw, service):
    incidents, key = [], "ok"
    for inc in json.loads(as_text(raw)):
        key = "outage" if inc.get("affectsAll") else ("degraded" if key != "outage" else key)
        events = sorted(inc.get("IncidentEvents") or [], key=lambda ev: ev.get("createdAt") or "")
        where = inc.get("instanceKeys") or inc.get("serviceKeys") or []
        scope = ", ".join(where[:6]) + (" and others" if len(where) > 6 else "")
        incidents.append({
            "name": f"Incident affecting {scope}" if scope else "Salesforce incident",
            "stage": "",
            "body": plain(events[-1].get("message") if events else ""),
            "link": f"https://status.salesforce.com/incidents/{inc['id']}" if inc.get("id") else service["official"],
        })
    return key, incidents


def read_slack(raw, service):
    data = json.loads(as_text(raw))
    incidents, key = [], "ok"
    for inc in data.get("active_incidents") or []:
        kind = (inc.get("type") or "").lower()
        if kind == "outage":
            key = "outage"
        elif kind == "incident" and key != "outage":
            key = "degraded"
        notes = inc.get("notes") or []
        incidents.append({"name": inc.get("title") or "Slack incident", "stage": kind,
                          "body": plain(notes[-1].get("body") if notes else ""),
                          "link": inc.get("url") or service["official"]})
    return key, incidents


READERS = {"aws": read_aws, "google": read_google, "rss": read_rss, "m365": read_m365,
           "okta": read_okta, "salesforce": read_salesforce, "slack": read_slack}


def check_service(service, sample_dir):
    """Return (status key, incidents). Any failure is shown as unknown, never as a guess."""
    reader = service.get("reader", "statuspage")
    try:
        if reader == "statuspage":
            return read_status(fetch_summary(service, sample_dir))
        return READERS[reader](fetch_raw(service, sample_dir), service)
    except Exception as exc:  # one bad feed must never break the whole run
        print(f"warning: could not read {service['name']}: {exc}", file=sys.stderr)
        return "unknown", []


def load_state():
    try:
        with open(STATE_FILE, encoding="utf-8") as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return {}


def eastern(iso):
    dt = datetime.fromisoformat(iso).astimezone(EASTERN)
    return dt.strftime("%b %-d, %Y · %-I:%M %p ET")


# ---------------------------------------------------------------- page parts

GA = """<script async src="https://www.googletagmanager.com/gtag/js?id=G-ERXW3HYGB2"></script>
<script>
  window.dataLayer = window.dataLayer || [];
  function gtag(){dataLayer.push(arguments);}
  gtag('js', new Date());
  gtag('config', 'G-ERXW3HYGB2');
</script>"""

HEADER = """<header class="site-nav">
  <div class="wrap">
    <a href="/" class="brand">
      <svg viewBox="0 0 100 100" fill="none">
        <circle cx="50" cy="50" r="30" stroke="#B08D57" stroke-width="1.6"/>
        <path d="M50 6 L54 30 L50 34 L46 30 Z" fill="#B08D57"/>
        <path d="M50 94 L54 75 L50 71 L46 75 Z" fill="#B08D57"/>
        <path d="M6 50 L30 46 L34 50 L30 54 Z" fill="#B08D57"/>
        <path d="M94 50 L70 46 L66 50 L70 54 Z" fill="#B08D57"/>
        <text x="50" y="49" text-anchor="middle" font-family="Playfair Display, serif" font-size="22" fill="#F5F1EA">N</text>
        <line x1="40" y1="57" x2="60" y2="57" stroke="#B08D57" stroke-width="1"/>
        <text x="50" y="67" text-anchor="middle" font-family="Playfair Display, serif" font-size="11" letter-spacing="1.5" fill="#B08D57">VG</text>
      </svg>
      <span class="brand-word">NORTH VELOCITY GROUP</span>
    </a>
    <nav class="nav-links" id="navLinks">
      <a href="/">Home</a>
      <a href="/what-we-do.html">What We Do</a>
      <a href="/industries.html">Industries</a>
      <a href="/insights.html">Insights</a>
      <a href="/status/" class="nav-current">Status</a>
      <a href="/about.html">About</a>
      <a href="/contact.html">Contact</a>
    </nav>
    <button class="nav-toggle" id="navToggle" aria-label="Toggle menu" aria-expanded="false">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6"><path d="M3 6h18M3 18h18M3 12h18"/></svg>
    </button>
  </div>
</header>"""

FOOTER = """<footer class="site-footer">
  <div class="wrap">
    <div class="footer-top">
      <div class="footer-brand">
        <span class="brand-word">NORTH VELOCITY GROUP</span>
        <p class="footer-tag">Align. Modernize. Transform.</p>
      </div>
      <div class="footer-col">
        <h5>Company</h5>
        <ul><li><a href="/about.html">About Us</a></li><li><a href="/about.html#approach">Our Approach</a></li></ul>
      </div>
      <div class="footer-col">
        <h5>What We Do</h5>
        <ul><li><a href="/what-we-do.html">Executive Advisory</a></li><li><a href="/what-we-do.html">Strategy &amp; Projects</a></li><li><a href="/what-we-do.html">Transformation</a></li><li><a href="/what-we-do.html">Governance &amp; Risk</a></li></ul>
      </div>
      <div class="footer-col">
        <h5>Resources</h5>
        <ul><li><a href="/insights.html">Insights</a></li><li><a href="/status/">Enterprise Tech Status</a></li></ul>
      </div>
      <div class="footer-col">
        <h5>Connect</h5>
        <ul><li><a href="/contact.html">Schedule a Consultation</a></li><li><a href="https://www.linkedin.com/company/north-velocity-group" target="_blank" rel="noopener">LinkedIn</a></li></ul>
      </div>
    </div>
    <div class="hairline"></div>
    <div class="footer-bottom">
      <span>&copy; 2025 North Velocity Group. All rights reserved.</span>
      <span><a href="/privacy-policy.html">Privacy Policy</a> &nbsp;·&nbsp; <a href="/terms-of-use.html">Terms of Use</a></span>
    </div>
  </div>
</footer>"""

NAV_SCRIPT = """<script>
  const toggle = document.getElementById('navToggle');
  const links = document.getElementById('navLinks');
  toggle.addEventListener('click', () => {
    const open = links.classList.toggle('open');
    toggle.setAttribute('aria-expanded', open);
  });
</script>"""

# Status colors live here as variables, alongside the site's own variables.
STYLE = """<style>
:root{ --ok:#6FCF97; --warn:#E8B04B; --bad:#F2785C; --soon:#9AA4B1; }
.nav-current{ color:var(--gold-light) !important; }
.st-main{ max-width:1120px; margin:0 auto; padding:150px 24px 96px; }
.st-main a.st-link, .st-crumb a{ color:var(--gold-light); }
.st-main a.st-link:hover, .st-crumb a:hover{ color:var(--stone); }
@media (max-width:780px){ .st-main{ padding-top:120px; } }
.st-crumb{ font-family:var(--font-mono); font-size:12px; letter-spacing:.08em; margin:0 0 20px; }
.st-h1{ font-size:clamp(34px,5vw,52px); line-height:1.15; }
.st-h1 em{ color:var(--gold-light); }
.st-sub{ font-size:18px; margin:14px 0 0; max-width:720px; }
.st-label{ font-family:var(--font-mono); font-size:12px; letter-spacing:.1em; text-transform:uppercase; color:var(--gold); margin:0 0 14px; font-weight:500; }
.st-summary{ display:flex; flex-wrap:wrap; gap:12px 28px; align-items:center; margin-top:28px; font-family:var(--font-mono); font-size:13px; }
.st-summary span{ display:flex; align-items:center; gap:8px; }
.st-summary .st-plain{ color:var(--stone); }
.mark{ width:10px; height:10px; flex-shrink:0; display:inline-block; }
.mark.ok{ border-radius:50%; background:var(--ok); }
.mark.warn{ border-radius:2px; background:var(--warn); }
.mark.bad{ transform:rotate(45deg); background:var(--bad); }
.mark.soon{ border-radius:50%; border:1.5px solid var(--soon); box-sizing:border-box; }
.txt-ok{ color:var(--ok); } .txt-warn{ color:var(--warn); } .txt-bad{ color:var(--bad); } .txt-soon{ color:var(--soon); }
.st-issues{ display:grid; grid-template-columns:repeat(auto-fit,minmax(300px,1fr)); gap:16px; }
.st-issue{ display:flex; justify-content:space-between; align-items:center; gap:16px; background:var(--navy-raised); border:1px solid var(--line); border-radius:6px; padding:22px 24px; color:var(--stone); }
.st-issue strong{ display:block; font-family:var(--font-display); font-weight:500; font-size:22px; }
.st-issue:hover{ border-color:var(--gold); }
.st-group{ margin-top:32px; }
.st-group h2{ font-size:22px; margin:0 0 12px; }
.st-tiles{ display:grid; grid-template-columns:repeat(auto-fill,minmax(240px,1fr)); gap:10px; }
.st-tile{ display:flex; justify-content:space-between; align-items:center; gap:12px; background:var(--navy-raised); border:1px solid var(--line-soft); border-radius:6px; padding:14px 18px; color:var(--stone); }
.st-tile:hover{ border-color:var(--gold); }
.st-tile.is-soon{ background:transparent; color:var(--silver); }
.st-tile.is-warn{ border-color:rgba(232,176,75,.45); } .st-tile.is-bad{ border-color:rgba(242,120,92,.45); }
.st-state{ display:flex; align-items:center; gap:8px; font-size:13px; white-space:nowrap; }
.st-card{ margin-top:32px; background:var(--navy-raised); border:1px solid var(--line); border-radius:6px; padding:32px; display:flex; flex-wrap:wrap; gap:24px 32px; align-items:center; justify-content:space-between; }
.st-card h2{ font-size:30px; line-height:1.2; margin:4px 0 0; }
.st-card .big{ width:22px; height:22px; }
.st-card dl{ margin:0; display:grid; grid-template-columns:auto auto; gap:6px 20px; font-size:14px; }
.st-card dd{ margin:0; color:var(--stone); }
.st-box{ border:1px solid var(--line-soft); border-radius:6px; padding:24px; }
.st-incident{ border-color:var(--line); margin-top:16px; }
.st-incident h3{ font-family:var(--font-body); font-size:17px; font-weight:600; }
.st-plain-english{ background:rgba(176,141,87,.08); border:1px solid var(--line); border-radius:6px; padding:28px 32px; }
.st-notice{ background:var(--navy-raised); border:1px solid var(--line-soft); border-radius:6px; padding:24px; font-family:var(--font-mono); font-size:14px; line-height:1.7; color:var(--stone); }
.st-cols{ margin-top:48px; display:flex; flex-wrap:wrap; gap:40px; }
.st-body{ flex:999 1 560px; min-width:0; display:flex; flex-direction:column; gap:44px; }
.st-body h2{ font-size:26px; margin:0 0 12px; }
.st-aside{ flex:1 1 260px; display:flex; flex-direction:column; gap:24px; }
.st-aside ul{ list-style:none; margin:0; padding:0; display:flex; flex-direction:column; gap:12px; font-size:15px; }
.st-aside li{ display:flex; justify-content:space-between; gap:12px; }
.st-faq h3{ font-family:var(--font-body); font-size:17px; font-weight:600; margin:0; }
.st-faq p{ margin:4px 0 20px; }
.st-disclosure{ margin:56px 0 0; font-size:13px; font-style:italic; border-top:1px solid var(--line-soft); padding-top:20px; }
</style>"""


def page(title, description, canonical, body, launched):
    robots = "" if launched else '\n<meta name="robots" content="noindex">'
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>{e(title)}</title>
<meta name="description" content="{e(description)}">
<link rel="canonical" href="{e(canonical)}">{robots}
<link rel="stylesheet" href="/styles.css">
{GA}
{STYLE}
</head>
<body>
{HEADER}
<main class="st-main">
{body}
</main>
{FOOTER}
{NAV_SCRIPT}
</body>
</html>
"""


def state_html(key):
    s = STATUS[key]
    return f'<span class="st-state txt-{s["css"]}"><span class="mark {s["css"]}" aria-hidden="true"></span>{s["label"]}</span>'


# ---------------------------------------------------------------- pages

def build_overview(cfg, services, results, state):
    settings = cfg["settings"]
    connected = [s for s in services if s.get("feed")]
    counts = {"ok": 0, "warn": 0, "bad": 0, "soon": 0}
    for s in connected:
        counts[STATUS[results[s["slug"]]["key"]]["css"]] += 1
    counts["soon"] += len(services) - len(connected)

    summary = (
        f'<div class="st-summary">'
        f'<span class="st-plain"><span class="mark ok" aria-hidden="true"></span>{counts["ok"]} operating normally</span>'
        f'<span class="st-plain"><span class="mark warn" aria-hidden="true"></span>{counts["warn"]} degraded or in maintenance</span>'
        f'<span class="st-plain"><span class="mark bad" aria-hidden="true"></span>{counts["bad"]} outage</span>'
        f'<span class="st-plain"><span class="mark soon" aria-hidden="true"></span>{counts["soon"]} not yet monitored</span>'
        f'<span>Checked every {settings["check_interval_minutes"]} minutes</span>'
        f'</div>')

    issues = [s for s in connected if results[s["slug"]]["key"] in ("degraded", "outage", "maintenance")]
    issues.sort(key=lambda s: 0 if results[s["slug"]]["key"] == "outage" else 1)
    if issues:
        cards = "".join(
            f'<a class="st-issue" href="/status/{s["slug"]}.html"><span><strong>{e(s["name"])}</strong>'
            f'<span class="txt-{STATUS[results[s["slug"]]["key"]]["css"]}">{STATUS[results[s["slug"]]["key"]]["label"]} · confirmed by {e(s["vendor"])}</span></span>'
            f'<span aria-hidden="true">&#8594;</span></a>' for s in issues)
        issues_html = f'<section style="margin-top:36px" aria-label="Current issues"><h2 class="st-label">Current issues</h2><div class="st-issues">{cards}</div></section>'
    else:
        issues_html = '<section style="margin-top:36px" aria-label="Current issues"><h2 class="st-label">Current issues</h2><div class="st-box">No vendor confirmed issues among monitored services right now.</div></section>'

    groups = []
    for cat in cfg["categories"]:
        tiles = []
        for s in [x for x in services if x["category"] == cat]:
            if s.get("feed"):
                key = results[s["slug"]]["key"]
                css = STATUS[key]["css"]
                tiles.append(f'<a class="st-tile is-{css}" href="/status/{s["slug"]}.html">{e(s["name"])}{state_html(key)}</a>')
            else:
                tiles.append(f'<a class="st-tile is-soon" href="{e(s["official"])}" target="_blank" rel="noopener" '
                             f'title="Opens the vendor\'s own status page">{e(s["name"])}'
                             f'<span class="st-state txt-soon"><span class="mark soon" aria-hidden="true"></span>Vendor page</span></a>')
        groups.append(f'<section class="st-group"><h2>{e(cat)}</h2><div class="st-tiles">{"".join(tiles)}</div></section>')

    body = f"""<h1 class="st-h1">Enterprise tech <em>status</em></h1>
<p class="st-sub">Live status of the platforms businesses run on. Select a service for details.</p>
{summary}
{issues_html}
<div style="margin-top:48px">{"".join(groups)}</div>
<p class="st-disclosure">Statuses come from each vendor's public status feed. Services marked "Vendor page" are not yet monitored here and link to the vendor's own status page. North Velocity Group is independent and not affiliated with these vendors.</p>"""

    return page("Enterprise Tech Status: Is It Down? | North Velocity Group",
                "Live status of AWS, Microsoft, Atlassian, Salesforce, SAP and other enterprise platforms, with plain English impact for business leaders.",
                settings["site_url"] + "/status/", body, settings["launched"])


def build_detail(cfg, service, services, results, state):
    settings = cfg["settings"]
    slug, name, vendor = service["slug"], service["name"], service["vendor"]
    res = results[slug]
    key = res["key"]
    s = STATUS[key]
    since = state.get(slug, {}).get("since")
    since_html = f'<dt>Status since</dt><dd>{e(eastern(since))}</dd>' if since else ""

    if key == "unknown":
        headline = f"We could not reach {e(owns(vendor))} status feed"
        sub = "Check the vendor page directly while we retry."
    else:
        headline = f"{e(name)} {s['headline']}"
        sub = ""

    incidents = "".join(
        f'<div class="st-box st-incident"><p class="st-label">Current incident · {e(i["stage"])}</p>'
        f'<h3>{e(i["name"])}</h3>'
        + (f'<p style="margin:8px 0 0">{e(i["body"])}</p>' if i["body"] else "")
        + (f'<p style="margin:10px 0 0;font-size:14px"><a class="st-link" href="{e(i["link"])}" target="_blank" rel="noopener">Read the full update from {e(vendor)}</a></p>' if i["link"] else "")
        + '</div>' for i in res["incidents"])

    note_html = f'<p style="margin:12px 0 0;font-size:14px">{e(service["note"])}</p>' if service.get("note") else ""

    related = [x for x in services if x.get("feed") and x["category"] == service["category"] and x["slug"] != slug]
    related_html = ""
    if related:
        items = "".join(f'<li><a href="/status/{x["slug"]}.html">{e(x["name"])}</a>{state_html(results[x["slug"]]["key"])}</li>' for x in related)
        related_html = f'<div class="st-box"><p class="st-label">Related services</p><ul>{items}</ul></div>'

    if key == "ok":
        faq_now = f"As of our last check, {e(vendor)} reports {e(name)} is operating normally. We check every {settings['check_interval_minutes']} minutes."
    elif key == "unknown":
        faq_now = f"We could not reach {e(owns(vendor))} status feed on our last check. Use the vendor page linked above."
    else:
        faq_now = f"{e(vendor)} reports that {e(name)} {s['headline']}. See the incident details above."

    crumb_vendor = "" if vendor == name else f"{e(vendor)} &nbsp;/&nbsp; "
    body = f"""<p class="st-crumb"><a href="/status/">&#8592; All services</a> &nbsp;/&nbsp; {crumb_vendor}{e(name)}</p>
<h1 class="st-h1">Is {e(name)} down? <em>Live status</em></h1>
<p class="st-sub">{e(name)} status from {e(owns(vendor))} official feed, explained for business leaders.</p>

<section class="st-card" aria-label="Current status">
  <div style="display:flex;gap:20px;align-items:center;flex:1 1 420px">
    <span class="mark {s['css']} big" aria-hidden="true"></span>
    <div>
      <p class="st-label txt-{s['css']}" style="margin:0">{'Confirmed by vendor' if key != 'unknown' else 'Feed unavailable'}</p>
      <h2>{headline}</h2>
      {f'<p style="margin:6px 0 0">{sub}</p>' if sub else ''}
    </div>
  </div>
  <dl>
    {since_html}
    <dt>Source</dt><dd><a class="st-link" href="{e(service['official'])}" target="_blank" rel="noopener">{e(vendor)} status page</a></dd>
    <dt>Checked</dt><dd>Every {settings['check_interval_minutes']} minutes</dd>
  </dl>
</section>
{note_html}
{incidents}

<div class="st-cols">
  <div class="st-body">
    <section class="st-plain-english">
      <p class="st-label">In Plain English</p>
      <h2>What a {e(name)} outage means for a business</h2>
      <p style="margin:0">{e(service['impact'])}</p>
    </section>
    <section>
      <h2>What to tell your team during an outage</h2>
      <div class="st-notice">{e(name)} is down (confirmed by {e(vendor)}). Please hold work that depends on it and use [YOUR BACKUP PLAN] until it is restored. Next update by [TIME].</div>
    </section>
    <section class="st-faq">
      <h2>Common questions</h2>
      <h3>Is {e(name)} down right now?</h3>
      <p>{faq_now}</p>
      <h3>Is this {e(owns(vendor))} official page?</h3>
      <p>No. North Velocity Group is independent and reads {e(owns(vendor))} public status feed. Always confirm with the vendor before acting.</p>
      <h3>Why might {e(name)} fail for me when the status is green?</h3>
      <p>Vendors confirm incidents after investigating, so problems can appear before they are posted. Your sign in provider, network or browser can also be the cause.</p>
    </section>
  </div>
  <aside class="st-aside">
    {related_html}
    <a class="btn btn-solid" href="/contact.html" style="text-align:center">Talk to us about outage readiness</a>
  </aside>
</div>

<p class="st-disclosure">North Velocity Group is not affiliated with {e(vendor)}. {e(name)} is a trademark of its owner.</p>"""

    title = f"Is {name} Down? Live Status and Outages | North Velocity Group"
    desc = f"Live {name} status from {vendor}'s official feed, current incidents, and what an outage means for your business."
    return page(title, desc, f"{settings['site_url']}/status/{slug}.html", body, settings["launched"])


# ---------------------------------------------------------------- main

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--sample", help="folder of saved <slug>.json feeds to use instead of live feeds")
    args = parser.parse_args()

    with open(os.path.join(ENGINE_DIR, "services.json"), encoding="utf-8") as f:
        cfg = json.load(f)
    services = cfg["services"]

    now = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
    old_state = load_state()
    new_state, results = {}, {}

    for s in services:
        if not s.get("feed"):
            continue
        key, incidents = check_service(s, args.sample)
        results[s["slug"]] = {"key": key, "incidents": incidents}
        prev = old_state.get(s["slug"], {})
        since = prev.get("since") if prev.get("status") == key else now
        new_state[s["slug"]] = {"status": key, "since": since}

    os.makedirs(OUT_DIR, exist_ok=True)

    def write(name, text):
        with open(os.path.join(OUT_DIR, name), "w", encoding="utf-8") as f:
            f.write(text)

    write("index.html", build_overview(cfg, services, results, new_state))
    for s in services:
        if s.get("feed"):
            write(s["slug"] + ".html", build_detail(cfg, s, services, results, new_state))
    write("state.json", json.dumps(new_state, indent=2, sort_keys=True) + "\n")

    summary = ", ".join(f"{k}={v['status']}" for k, v in sorted(new_state.items()))
    print(f"Wrote {len(results) + 1} pages. {summary}")


if __name__ == "__main__":
    main()
