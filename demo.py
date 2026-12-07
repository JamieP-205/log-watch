"""Demo mode: made-up traffic across the six sites, so the dashboard can be shown without real data.

Every IP is from the ranges kept for documentation (192.0.2.0/24, 198.51.100.0/24
and 203.0.113.0/24) and every network name is invented, so screenshots are safe to share.

backfill() fills the last 24 hours: samples/access.log replayed, everyday traffic
for each site, and a handful of planted incidents. trickle() then keeps adding a
request every few seconds so the screens move.
"""

import os
import random
from datetime import datetime, timedelta, timezone

import store
from log_parser import read_log
from sites import SITES

BROWSER = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"
PHONE = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1"
GOOGLEBOT = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
BINGBOT = "Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)"
UPTIME = "Mozilla/5.0+(compatible; UptimeRobot/2.0; http://www.uptimerobot.com/)"
PLAYERS = ["VLC/3.0.20 LibVLC/3.0.20", "RadioGarden/4.0", "Lavf/60.16.100", BROWSER, PHONE]

COUNTRIES = ["GB", "GB", "GB", "IE", "IE", "US", "US", "DE", "FR", "NL", "ES", "CA", "AU"]
NETWORKS = ["Example Broadband", "Sample Mobile", "Demo Fibre", "Test Cable Co", "Placeholder Telecom"]
HOSTS = {"jamie-parr": "site.example.test", "ringpull-site": "shop.example.test",
         "ringpull-deposit": "app.example.test", "coast-stream": "stream.example.test",
         "coast-history": "history.example.test", "coast-metadata": "now.example.test"}

# Everyday traffic: (worker, requests per hour at the busiest time, paths, user agents)
EVERYDAY = [
    ("jamie-parr", 14, ["/", "/", "/projects", "/uploads/cv.pdf", "/about", "/favicon.ico"], [BROWSER, PHONE]),
    ("ringpull-site", 10, ["/", "/pricing", "/docs", "/install"], [BROWSER, PHONE]),
    ("ringpull-deposit", 12, ["/api/deposit", "/health", "/webhooks/orders"], ["Shopify-Captain-Hook"]),
    ("coast-stream", 22, ["/stream"], PLAYERS),
    ("coast-history", 10, ["/history.json"], [BROWSER, PHONE]),
    ("coast-metadata", 60, ["/now-playing"], [BROWSER, PHONE]),
]
PROBES = ["/.env", "/wp-login.php", "/xmlrpc.php", "/.git/config", "/phpmyadmin/", "/wp-admin/setup-config.php",
          "/.aws/credentials", "/config.php", "/actuator/env", "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php"]


def doc_ip(rng):
    """A random documentation IP."""
    return f"{rng.choice(['192.0.2', '198.51.100', '203.0.113'])}.{rng.randint(1, 254)}"


def make(worker, time, ip, path, status=200, method="GET", agent=BROWSER, country="GB", network="", bot=""):
    """Build one request in the same shape cloudflare.event_to_entry gives back."""
    return {"ip": ip, "time": time, "method": method, "path": path, "status": status, "agent": agent,
            "site": worker, "host": HOSTS[worker], "country": country, "asn": 64500,
            "as_org": network or "Example Broadband", "bot_category": bot}


def busy(hour):
    """How busy the sites are at an hour of the day, from 0.15 at night to 1 in the evening."""
    curve = [0.2, 0.15, 0.15, 0.15, 0.15, 0.2, 0.3, 0.45, 0.6, 0.65, 0.7, 0.7,
             0.75, 0.75, 0.7, 0.7, 0.75, 0.8, 0.9, 1.0, 1.0, 0.9, 0.6, 0.35]
    return curve[hour]


def everyday_traffic(rng, start, end):
    """Ordinary visitors, players, pollers, crawlers, monitors and the odd bot probe."""
    entries = []
    regulars = [(doc_ip(rng), rng.choice(COUNTRIES), rng.choice(NETWORKS)) for number in range(40)]
    minute = start
    while minute < end:
        local_hour = minute.hour
        for worker, per_hour, paths, agents in EVERYDAY:
            chance = per_hour * busy(local_hour) / 60
            while chance > 0:
                if rng.random() < chance:
                    ip, country, network = rng.choice(regulars)
                    when = minute + timedelta(seconds=rng.randint(0, 59))
                    status = 206 if worker == "coast-stream" and rng.random() < 0.2 else 200
                    method = "POST" if path_is_post(worker) else "GET"
                    entries.append(make(worker, when, ip, rng.choice(paths), status, method,
                                        rng.choice(agents), country, network))
                chance = chance - 1
        if minute.minute % 5 == 0:
            for worker in ["jamie-parr", "ringpull-site"]:
                entries.append(make(worker, minute, "198.51.100.10", "/", 200, "HEAD", UPTIME, "US", "Demo Monitoring"))
        if rng.random() < 0.08:
            entries.append(make(rng.choice(["jamie-parr", "ringpull-site"]), minute, "198.51.100.66",
                                rng.choice(["/", "/projects", "/docs", "/sitemap.xml"]), 200, agent=GOOGLEBOT,
                                country="US", network="Example Search", bot="Search Engine Crawler"))
        if rng.random() < 0.04:
            entries.append(make("jamie-parr", minute, "203.0.113.150", "/", 200, agent=BINGBOT,
                                country="US", network="Example Search", bot="Search Engine Crawler"))
        if rng.random() < 0.10:
            worker = rng.choice(["jamie-parr", "ringpull-site", "coast-history", "ringpull-deposit"])
            entries.append(make(worker, minute, doc_ip(rng), rng.choice(PROBES), rng.choice([404, 404, 404, 405]),
                                agent=rng.choice(["Mozilla/5.0 zgrab/0.x", "python-requests/2.32", "Go-http-client/1.1", BROWSER]),
                                country=rng.choice(["US", "NL", "SG", "DE", "BR"]), network="Example Cloud Hosting"))
        minute = minute + timedelta(minutes=1)
    return entries


def path_is_post(worker):
    return worker == "ringpull-deposit"


def planted(now):
    """The incidents the demo is built to show, at fixed times before now."""
    entries = []

    # A probe that got a real answer, about 50 minutes ago, still needing attention
    start = now - timedelta(minutes=52)
    for number, path in enumerate(["/.env", "/.git/HEAD", "/.git/config", "/backup.sql"]):
        status = 200 if path == "/.git/config" else 404
        entries.append(make("jamie-parr", start + timedelta(seconds=number * 7), "198.51.100.200", path, status,
                            agent="python-requests/2.32", country="NL", network="Sample Hosting BV"))

    # sqlmap against the Shopify app in the last few minutes, crashing it twice
    start = now - timedelta(minutes=7)
    for number in range(26):
        status = 500 if number in [9, 17] else 400
        path = f"/api/orders?id=1%27%20UNION%20SELECT%20NULL--{number}"
        entries.append(make("ringpull-deposit", start + timedelta(seconds=number * 12), "203.0.113.45", path, status,
                            agent="sqlmap/1.8.11#stable (https://sqlmap.org)", country="US", network="Demo Cloud"))

    # Five minutes of server errors on the Shopify app two hours ago (resolved since)
    start = now - timedelta(hours=2, minutes=10)
    for second in range(0, 360, 20):
        entries.append(make("ringpull-deposit", start + timedelta(seconds=second), "203.0.113.20", "/api/deposit",
                            503, "POST", "Shopify-Captain-Hook", "US", "Example Commerce"))

    # A link shared somewhere seven hours ago: a burst of ordinary visitors
    start = now - timedelta(hours=7)
    for number in range(140):
        entries.append(make("jamie-parr", start + timedelta(seconds=number * 2), f"203.0.113.{30 + number % 90}",
                            "/projects", 200, agent=PHONE, country="GB", network="Sample Mobile"))

    # First listeners from two new countries
    for hours, country in [(3, "IS"), (1.5, "NZ")]:
        entries.append(make("coast-stream", now - timedelta(hours=hours), "192.0.2.240", "/stream", 200,
                            agent="VLC/3.0.20 LibVLC/3.0.20", country=country, network="Placeholder Telecom"))

    # Someone poking at the history API with PROPFIND
    for number in range(3):
        entries.append(make("coast-history", now - timedelta(hours=9, seconds=-number * 4), "203.0.113.77",
                            "/history.json", 405, "PROPFIND", "Mozilla/5.0", "FR", "Example Cloud Hosting"))

    # A cross-site scripting attempt on the shop site
    entries.append(make("ringpull-site", now - timedelta(hours=4), "198.51.100.91",
                        "/search?q=%3Cscript%3Ealert(1)%3C/script%3E", 404, agent=BROWSER, country="DE",
                        network="Demo Cloud"))
    return entries


ATTACKER_SITES = {"192.0.2.66": "ringpull-deposit", "203.0.113.99": "ringpull-site", "192.0.2.150": "jamie-parr",
                  "192.0.2.77": "jamie-parr", "198.51.100.200": "ringpull-site"}

# Older incidents the demo shows as already dealt with, so every state appears
DEALT_WITH = {"192.0.2.66": "resolved", "192.0.2.150": "acknowledged"}


def sample_log(now):
    """samples/access.log, moved so its six hours end 10 hours ago.

    Ordinary visitors go to the two websites; each planted attacker goes to the site in ATTACKER_SITES.
    """
    entries, skipped = read_log(os.path.join("samples", "access.log"))
    if len(entries) == 0:
        return []
    shift = (now - timedelta(hours=10)) - entries[-1]["time"]
    workers = [site["worker"] for site in SITES]
    moved = []
    for entry in entries:
        number = int(entry["ip"].split(".")[-1])
        worker = ATTACKER_SITES.get(entry["ip"], workers[number % 2])
        moved.append(make(worker, entry["time"] + shift, entry["ip"], entry["path"], entry["status"],
                          entry["method"], entry["agent"], "GB", "Example Broadband"))
    return moved


def backfill(handle_entry, engine):
    """Feed 24 hours of demo traffic through the monitor, oldest first."""
    rng = random.Random(7)
    now = datetime.now(timezone.utc).replace(second=0, microsecond=0)
    start = now - timedelta(hours=24)
    # Pretend log-watch has watched for four days, so new countries count
    for site in SITES:
        engine["watch_start"][site["worker"]] = now - timedelta(days=4)
        engine["countries"][site["worker"]] = set(COUNTRIES)
    entries = everyday_traffic(rng, start, now) + planted(now) + sample_log(now)
    entries.sort(key=lambda entry: entry["time"])
    for entry in entries:
        handle_entry(entry)
    for incident in list(engine["open"].values()) + list(engine["closed"].values()):
        if incident["ip"] in DEALT_WITH:
            incident["state"] = DEALT_WITH[incident["ip"]]
            store.save_incident(incident)


def trickle(put, stop):
    """Keep adding everyday requests every few seconds until stop is set."""
    rng = random.Random()
    while not stop.wait(rng.uniform(1.5, 4)):
        now = datetime.now(timezone.utc)
        batch = everyday_traffic(rng, now.replace(second=0, microsecond=0), now + timedelta(seconds=1))
        if len(batch) > 0:
            entry = rng.choice(batch)
            entry["time"] = now
            put(entry)
