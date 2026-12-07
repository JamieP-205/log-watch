"""The four checks that look for suspicious behaviour in the log entries."""

# Default limits. log_watch.py lets you change them from the command line.
LOGIN_LIMIT = 5            # this many failed logins ...
LOGIN_WINDOW = 300         # ... inside this many seconds (5 minutes) is flagged
NOT_FOUND_LIMIT = 10       # this many 404s ...
NOT_FOUND_WINDOW = 60      # ... inside this many seconds is flagged

# Pages people log in through
LOGIN_PATHS = [
    "/login",
    "/signin",
    "/admin/login",
    "/user/login",
    "/account/login",
    "/wp-login.php",
]

# Paths that nobody visits by accident. Bots ask for them hoping to find
# an old WordPress install, a leaked password file or an admin panel.
PROBE_PATHS = [
    "/wp-admin",
    "/wp-login.php",
    "/xmlrpc.php",
    "/.env",
    "/.git",
    "/.aws",
    "/phpmyadmin",
    "/pma",
    "/admin.php",
    "/config.php",
    "/server-status",
    "/cgi-bin",
    "/vendor/phpunit",
    "/actuator",
    "/boaform",
]

# Words that appear in the user agent of well known attack and scanning tools
SCANNER_AGENTS = [
    "sqlmap",
    "nikto",
    "nmap",
    "masscan",
    "zgrab",
    "gobuster",
    "dirbuster",
    "feroxbuster",
    "wpscan",
    "nuclei",
    "wfuzz",
    "hydra",
    "acunetix",
]

# How many example paths to show for one IP
MAX_EXAMPLES = 5


def clean_path(path):
    """Return the path in lower case without anything after a ?"""
    return path.split("?")[0].lower()


def is_failed_login(entry):
    """True if this request looks like a login that did not work."""
    path = clean_path(entry["path"])
    # 401 means "you sent login details and they were wrong" on any page
    if entry["status"] == 401:
        return True
    if path in LOGIN_PATHS:
        # Most sites send you on to another page (302) when a login works
        if entry["method"] == "POST" and entry["status"] != 302:
            return True
        if entry["status"] == 403:
            return True
    return False


def busiest_window(times, window_seconds):
    """Return the most events inside any one window of time, and when that window started."""
    best_count = 0
    best_start = None
    recent = []
    for time in times:
        recent.append(time)
        # Drop times from the front of the list once they are too old.
        # The list works like a queue: first in, first out.
        while (time - recent[0]).total_seconds() > window_seconds:
            recent.pop(0)
        if len(recent) > best_count:
            best_count = len(recent)
            best_start = recent[0]
    return best_count, best_start


def add_time(times_by_ip, ip, time):
    """Add one time to the list kept for that IP, making the list if it is the first."""
    if ip not in times_by_ip:
        times_by_ip[ip] = []
    times_by_ip[ip].append(time)


def check_bursts(times_by_ip, limit, window_seconds, rule, what):
    """Turn each IP whose busiest window reaches the limit into a finding."""
    findings = []
    for ip, times in times_by_ip.items():
        times.sort()
        count, start = busiest_window(times, window_seconds)
        if count >= limit:
            findings.append({
                "rule": rule,
                "ip": ip,
                "count": count,
                "first_seen": start,
                "detail": f"{count} {what} within {window_seconds} seconds",
            })
    return findings


def find_brute_force(entries, limit=LOGIN_LIMIT, window_seconds=LOGIN_WINDOW):
    """Flag IPs with too many failed logins close together."""
    times_by_ip = {}
    for entry in entries:
        if is_failed_login(entry):
            add_time(times_by_ip, entry["ip"], entry["time"])
    return check_bursts(times_by_ip, limit, window_seconds, "Brute force login", "failed logins")


def find_not_found_bursts(entries, limit=NOT_FOUND_LIMIT, window_seconds=NOT_FOUND_WINDOW):
    """Flag IPs that hit lots of missing pages in a short time, which is what scanning looks like."""
    times_by_ip = {}
    for entry in entries:
        if entry["status"] == 404:
            add_time(times_by_ip, entry["ip"], entry["time"])
    return check_bursts(times_by_ip, limit, window_seconds, "404 burst (scanning)", "missing pages")


def is_probe_path(path):
    """True if the path starts with one of the well known probe paths."""
    path = clean_path(path)
    for probe in PROBE_PATHS:
        if path.startswith(probe):
            return True
    return False


def find_probe_paths(entries):
    """Flag IPs that asked for paths only bots and attackers ask for."""
    hits = {}
    for entry in entries:
        if is_probe_path(entry["path"]):
            ip = entry["ip"]
            if ip not in hits:
                hits[ip] = {"count": 0, "first_seen": entry["time"], "paths": []}
            hits[ip]["count"] = hits[ip]["count"] + 1
            path = entry["path"]
            if path not in hits[ip]["paths"] and len(hits[ip]["paths"]) < MAX_EXAMPLES:
                hits[ip]["paths"].append(path)

    findings = []
    for ip, hit in hits.items():
        findings.append({
            "rule": "Probe paths",
            "ip": ip,
            "count": hit["count"],
            "first_seen": hit["first_seen"],
            "detail": "Asked for " + ", ".join(hit["paths"]),
        })
    return findings


def scanner_name(agent):
    """Return the scanner word found in a user agent, or an empty string if there is none."""
    agent = agent.lower()
    for name in SCANNER_AGENTS:
        if name in agent:
            return name
    return ""


def find_scanner_agents(entries):
    """Flag IPs whose user agent names a known attack or scanning tool."""
    hits = {}
    for entry in entries:
        name = scanner_name(entry["agent"])
        if name != "":
            ip = entry["ip"]
            if ip not in hits:
                hits[ip] = {"count": 0, "first_seen": entry["time"], "name": name}
            hits[ip]["count"] = hits[ip]["count"] + 1

    findings = []
    for ip, hit in hits.items():
        findings.append({
            "rule": "Scanner user agent",
            "ip": ip,
            "count": hit["count"],
            "first_seen": hit["first_seen"],
            "detail": "User agent names " + hit["name"],
        })
    return findings


def run_all_checks(entries, login_limit=LOGIN_LIMIT, login_window=LOGIN_WINDOW,
                   not_found_limit=NOT_FOUND_LIMIT, not_found_window=NOT_FOUND_WINDOW):
    """Run every check and return all the findings in one list."""
    findings = []
    findings = findings + find_brute_force(entries, login_limit, login_window)
    findings = findings + find_not_found_bursts(entries, not_found_limit, not_found_window)
    findings = findings + find_probe_paths(entries)
    findings = findings + find_scanner_agents(entries)
    return findings
