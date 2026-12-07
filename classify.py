"""Label every request: what kind of traffic is it, and is it expected?

classify_request gives back a dictionary like
    {"kind": "probe", "note": "Asked for /.env"}

The kinds, from harmless to worrying:
    expected        known good traffic: you, verified crawlers, uptime monitors,
                    radio players, now-playing pollers, anything on your expected list
    normal          an ordinary visitor
    error           an ordinary request the site answered with a 5xx error
    login-fail      a failed login
    unusual-method  a method the site does not use, such as PUT or PROPFIND
    probe           a path only bots ask for, such as /.env or /wp-login.php
    injection       a path with SQL injection, path traversal or script patterns in it
    scanner         the user agent names an attack or scanning tool

incidents.py decides how serious each one is from the kind, the status code
and what else the same visitor has done.
"""

from urllib.parse import unquote

import detectors

# Extra probe patterns on top of detectors.PROBE_PATHS. None of the six sites
# run PHP, ASP or Java, so any request for one of those files is a bot guessing.
PROBE_ENDINGS = [".php", ".asp", ".aspx", ".jsp", ".cgi", ".sql", ".bak", ".ini", ".yml", ".yaml"]
PROBE_ANYWHERE = ["/.env", "/.git/", "/.svn/", "/.aws/", "/.ssh/", "/.ds_store", "/.htaccess", "/.htpasswd",
                  "/wp-includes", "/wp-content", "/phpunit", "/owa/", "/autodiscover", "/hnap1",
                  "/manager/html", "/solr/", "/telescope", "/_profiler", "/debug/default", "/.vscode", "/.idea"]

# Bits of text that only appear in attacks. Checked after the path is URL-decoded,
# so %2e%2e%2f is caught as ../ too.
INJECTION_PATTERNS = [
    "../", "..\\", "/etc/passwd", "win.ini", "boot.ini",            # path traversal
    "union select", "union all select", "' or '1'='1", "\" or \"1\"=\"1", " or 1=1",
    "sleep(", "benchmark(", "information_schema", "xp_cmdshell", "' --", "'--",  # SQL injection
    "<script", "javascript:", "onerror=", "onload=",                 # cross-site scripting
    "${jndi:", "${env:",                                             # Log4Shell
    ";wget ", ";curl ", "|sh", "`id`", "$(id)", "cmd.exe", "/bin/sh", "/bin/bash",  # command injection
    "php://", "data://", "file://", "base64_decode", "eval(",        # file inclusion and code
]

LONG_PATH = 1024            # paths longer than this many characters are flagged
MAX_ESCAPES = 40            # so are paths with more than this many %xx escapes

# Methods each kind of site expects. Anything else is unusual.
NORMAL_METHODS = ["GET", "HEAD", "POST", "OPTIONS"]
APP_METHODS = NORMAL_METHODS + ["PUT", "PATCH", "DELETE"]

# User agents of uptime monitors and health checks. These are expected.
MONITOR_AGENTS = ["uptimerobot", "betteruptime", "better stack", "pingdom", "statuscake", "site24x7",
                  "freshping", "uptime-kuma", "cloudflare-healthchecks", "netlify", "hetrixtools",
                  "updown.io", "checkly", "googlestackdrivermonitoring"]

# Crawlers people often pretend to be. If one of these is in the user agent but
# Cloudflare has not verified the bot, the note says it only claims to be one.
CLAIMED_BOTS = {"googlebot": "Googlebot", "bingbot": "Bingbot", "applebot": "Applebot",
                "duckduckbot": "DuckDuckBot", "yandexbot": "YandexBot", "baiduspider": "Baiduspider",
                "gptbot": "GPTBot", "facebookexternalhit": "Facebook link preview",
                "twitterbot": "X link preview", "linkedinbot": "LinkedIn link preview"}


def decoded(path):
    """Return the path in lower case with %xx escapes undone twice, which catches double encoding."""
    return unquote(unquote(path)).lower()


def probe_reason(path):
    """Return why a path counts as a probe, or an empty string if it does not."""
    clean = detectors.clean_path(path)
    if detectors.is_probe_path(path):
        return "Asked for " + clean
    for part in PROBE_ANYWHERE:
        if part in clean:
            return "Asked for " + clean
    for ending in PROBE_ENDINGS:
        if clean.endswith(ending):
            return "Asked for " + clean
    return ""


def injection_reason(path):
    """Return what looks like an attack in a path, or an empty string if nothing does."""
    if len(path) > LONG_PATH:
        return f"Very long path ({len(path)} characters)"
    if path.count("%") > MAX_ESCAPES:
        return f"Heavily encoded path ({path.count('%')} escapes)"
    text = decoded(path)
    for pattern in INJECTION_PATTERNS:
        if pattern in text:
            return f"Path contains {pattern.strip()}"
    return ""


def is_unusual_method(method, site_kind):
    """True if the method is not one this kind of site uses."""
    allowed = APP_METHODS if site_kind == "app" else NORMAL_METHODS
    return method.upper() not in allowed


def claimed_bot(agent):
    """Return the crawler a user agent claims to be, or an empty string."""
    agent = agent.lower()
    for word, name in CLAIMED_BOTS.items():
        if word in agent:
            return name
    return ""


def matches_rule(entry, rule):
    """True if an entry matches one rule from the expected list.

    A rule has a "kind" (ip, prefix, agent or path), a "value" and an optional "site".
    """
    if rule.get("site", "") not in ["", entry.get("site", "")]:
        return False
    value = rule["value"]
    if rule["kind"] == "ip":
        return entry["ip"] == value
    if rule["kind"] == "prefix":
        return entry["ip"].startswith(value)
    if rule["kind"] == "agent":
        return value.lower() in entry.get("agent", "").lower()
    if rule["kind"] == "path":
        return entry["path"].lower().startswith(value.lower())
    return False


def site_expects(entry, site):
    """Return the label if this request is normal traffic for the site (a radio player, a poller), else ""."""
    expected = site.get("expected")
    if expected is None:
        return ""
    if entry["method"] not in ["GET", "HEAD"] or entry["status"] >= 400:
        return ""
    path = detectors.clean_path(entry["path"])
    for start in expected["paths"]:
        if path.startswith(start):
            return expected["label"]
    return ""


def classify_request(entry, site, my_ips=(), rules=()):
    """Return {"kind": ..., "note": ...} for one request.

    site is the entry's settings from sites.py, my_ips the public IPs this
    computer has had, and rules the expected list from Settings.
    Attack patterns are checked before the expected list for a site, so a probe
    on the radio stream is still a probe, but your own IPs and your own rules win
    over everything because you said so.
    """
    if entry["ip"] in my_ips:
        return {"kind": "expected", "note": "You (this computer's network)"}
    for rule in rules:
        if matches_rule(entry, rule):
            return {"kind": "expected", "note": rule.get("label") or "On your expected list"}

    tool = detectors.scanner_name(entry.get("agent", ""))
    if tool != "":
        return {"kind": "scanner", "note": "User agent names " + tool}

    reason = injection_reason(entry["path"])
    if reason != "":
        return {"kind": "injection", "note": reason}

    reason = probe_reason(entry["path"])
    if reason != "":
        return {"kind": "probe", "note": reason}

    if is_unusual_method(entry["method"], site.get("kind", "website")):
        return {"kind": "unusual-method", "note": entry["method"] + " is not a method this site uses"}

    if detectors.is_failed_login(entry):
        return {"kind": "login-fail", "note": "Failed login"}

    # Cloudflare checks crawlers itself and fills in verifiedBotCategory when one is real
    category = entry.get("bot_category", "")
    if category != "":
        name = claimed_bot(entry.get("agent", "")) or "Crawler"
        return {"kind": "expected", "note": f"{name}, verified by Cloudflare ({category})"}

    agent = entry.get("agent", "").lower()
    for monitor in MONITOR_AGENTS:
        if monitor in agent:
            return {"kind": "expected", "note": "Uptime monitor or health check"}

    label = site_expects(entry, site)
    if label != "":
        return {"kind": "expected", "note": label}

    if entry["status"] >= 500:
        return {"kind": "error", "note": f"The site answered {entry['status']}"}

    name = claimed_bot(entry.get("agent", ""))
    if name != "":
        return {"kind": "normal", "note": f"Claims to be {name} (not verified)"}
    return {"kind": "normal", "note": ""}
