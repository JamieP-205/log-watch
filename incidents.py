"""Group what log-watch finds into incidents and decide how serious each one is.

One incident is one visitor (IP) doing something on one site, or one thing
happening to a whole site (errors, a spike, no traffic). Requests from the same
visitor keep landing on the same incident while they keep coming within
QUIET_MINUTES of each other, so a scan of 300 paths is one incident, not 300 rows.

Every incident has a tier:
    act     Act now         something may be exposed, broken or under real attack
    look    Worth a look    unusual, probably fine, worth a glance
    noise   Background noise routine bot traffic your site already turned away
Expected traffic never becomes an incident at all.

And a state, which you change from the dashboard:
    open, acknowledged, snoozed (until it gets worse), ignored, resolved
An incident goes quiet after QUIET_MINUTES with no activity. Quiet Worth a look
and Background noise incidents resolve themselves, and so do site problems once
the site is working again. An Act now incident from a visitor stays open until
you deal with it, so nothing serious disappears while you are away.
If the same visitor comes back within REOPEN_HOURS of a resolved incident, it
reopens and is marked as returned.

Everything here works on the request's own time, not the clock, so the tests
and demo mode can feed in requests from any time and get the same answer.
"""

from collections import deque
from datetime import timedelta

import classify
import detectors

TIER_LEVEL = {"expected": 0, "noise": 1, "look": 2, "act": 3}
TIER_NAMES = {"act": "Act now", "look": "Worth a look", "noise": "Background noise", "expected": "Expected"}

# Which family each category belongs to, shown as a tag on the incident
FAMILY = {
    "exposed": "Probe", "probe": "Probe",
    "brute-force": "Brute force",
    "scanner": "Scanner",
    "injection": "Injection",
    "404-burst": "Abuse", "unusual-method": "Abuse", "spike": "Abuse",
    "errors": "Availability", "down": "Availability", "quiet": "Availability", "unwatched": "Availability",
    "new-country": "New source",
}

QUIET_MINUTES = 30          # an incident stays open while activity continues within this
REOPEN_HOURS = 24           # coming back within this reopens the old incident
ERROR_WINDOW = 300          # 5xx spike: at least ERROR_LIMIT server errors in 5 minutes ...
ERROR_LIMIT = 5
ERROR_SHARE = 0.2           # ... making up at least a fifth of the site's requests
DOWN_RUN = 5                # site down: the last 5 requests all failed ...
DOWN_SPAN = 60              # ... over at least a minute
SPIKE_WINDOW = 5            # traffic spike: requests in the last 5 minutes ...
SPIKE_MIN = 60              # ... at least 60 of them ...
SPIKE_TIMES = 4             # ... and at least 4 times the usual 5 minutes
SPIKE_HISTORY = 60          # minutes of history needed before spikes are judged
COUNTRY_LEARN_HOURS = 72    # new countries only count after watching a site this long
CONFIRM_COUNT = 3           # an Act now incident needs this many flagged requests before it notifies
MAX_PATHS = 8               # example paths kept per incident


def new_state():
    """Return the dictionary the incident engine keeps in memory."""
    return {
        "open": {},         # fingerprint -> incident, for incidents still active
        "closed": {},       # fingerprint -> incident, resolved in the last REOPEN_HOURS
        "fails": {},        # (site, ip) -> times of failed logins
        "missing": {},      # (site, ip) -> times of 404s
        "recent": {},       # site -> the last few (time, status) pairs
        "minutes": {},      # site -> {minute: requests that were not expected}
        "countries": {},    # site -> set of country codes seen
        "watch_start": {},  # site -> when log-watch first saw it
        "last_request": {}, # site -> time of the newest request
    }


def higher(tier_a, tier_b):
    """Return whichever tier is more serious."""
    return tier_a if TIER_LEVEL[tier_a] >= TIER_LEVEL[tier_b] else tier_b


# ---------- what one request says about its sender ----------

def count_in_window(times_by_key, key, time, window_seconds):
    """Add a time to the queue for key, drop times older than the window, and return how many are left."""
    if key not in times_by_key:
        times_by_key[key] = deque()
    times = times_by_key[key]
    times.append(time)
    while (time - times[0]).total_seconds() > window_seconds:
        times.popleft()
    return len(times)


def visitor_of(entry):
    """Return what identifies the sender: their IP, or a stand-in when a proxy hides it."""
    return entry.get("visitor") or entry["ip"]


def source_signals(entry, label, site, state):
    """Return a list of (category, tier) this request adds to its sender's incident."""
    kind = label["kind"]
    status = entry["status"]
    key = (entry.get("site", ""), visitor_of(entry))
    signals = []

    if kind == "probe":
        if 200 <= status < 300:
            signals.append(("exposed", "act"))
        elif status >= 500:
            signals.append(("probe", "look"))
        else:
            signals.append(("probe", "noise"))
    elif kind == "injection":
        signals.append(("injection", "act" if status >= 500 else "look"))
    elif kind == "scanner":
        # A scanning tool that was turned away (3xx or 4xx) is routine. One that got a real
        # answer or broke something is act now on an app and worth a look on a website.
        # A long scan still shows up as worth a look through the 404 burst check.
        if 300 <= status < 500:
            signals.append(("scanner", "noise"))
        else:
            signals.append(("scanner", "act" if site.get("kind") == "app" else "look"))
        # A scanner sending injection patterns that made the site fail is the more important fact
        if status >= 500 and classify.injection_reason(entry["path"]) != "":
            signals.append(("injection", "act"))
    elif kind == "unusual-method":
        signals.append(("unusual-method", "look" if status < 400 else "noise"))

    if kind != "expected" and detectors.is_failed_login(entry):
        fails = count_in_window(state["fails"], key, entry["time"], detectors.LOGIN_WINDOW)
        if fails >= detectors.LOGIN_LIMIT:
            signals.append(("brute-force", "act"))

    if kind != "expected" and status == 404:
        missing = count_in_window(state["missing"], key, entry["time"], detectors.NOT_FOUND_WINDOW)
        if missing >= detectors.NOT_FOUND_LIMIT:
            signals.append(("404-burst", "look"))
    return signals


# ---------- what the site as a whole is doing ----------

def minute_of(time):
    """Return the whole minute a time falls in, as a number, for the per-minute counts."""
    return int(time.timestamp() // 60)


def site_signals(entry, label, site, state):
    """Update the site's running counts and return a list of (category, tier, group) for the site."""
    worker = entry.get("site", "")
    time = entry["time"]
    signals = []
    state["last_request"][worker] = time
    if worker not in state["watch_start"]:
        state["watch_start"][worker] = time

    # Server errors: a spike, or every recent request failing
    recent = state["recent"].setdefault(worker, deque(maxlen=50))
    recent.append((time, entry["status"]))
    in_window = [status for (when, status) in recent if (time - when).total_seconds() <= ERROR_WINDOW]
    errors = len([status for status in in_window if status >= 500])
    last_run = list(recent)[-DOWN_RUN:]
    if (len(last_run) == DOWN_RUN and all(status >= 500 for (when, status) in last_run)
            and (last_run[-1][0] - last_run[0][0]).total_seconds() >= DOWN_SPAN):
        signals.append(("down", "act", "availability"))
    elif errors >= ERROR_LIMIT and errors >= ERROR_SHARE * len(in_window):
        signals.append(("errors", "act", "availability"))

    # Traffic spike, counting only requests that were not expected
    minutes = state["minutes"].setdefault(worker, {})
    if label["kind"] != "expected":
        now_minute = minute_of(time)
        minutes[now_minute] = minutes.get(now_minute, 0) + 1
        recent_total = sum(minutes.get(now_minute - back, 0) for back in range(SPIKE_WINDOW))
        history = [count for (minute, count) in minutes.items() if minute <= now_minute - SPIKE_WINDOW]
        watched = (time - state["watch_start"][worker]).total_seconds() / 60
        if watched >= SPIKE_HISTORY and recent_total >= SPIKE_MIN:
            span = max(min(watched, 24 * 60) - SPIKE_WINDOW, 1)    # only 24 hours of minutes are kept
            usual = sum(history) / span * SPIKE_WINDOW
            if recent_total >= SPIKE_TIMES * max(usual, 1):
                signals.append(("spike", "look", "spike"))

    # First visit from a new country, after the learning period
    country = entry.get("country", "")
    if country not in ["", "XX", "T1"]:
        seen = state["countries"].setdefault(worker, set())
        if country not in seen:
            seen.add(country)
            learned = (time - state["watch_start"][worker]).total_seconds() / 3600
            if learned >= COUNTRY_LEARN_HOURS:
                signals.append(("new-country", "noise", "new-country"))
    return signals


# ---------- making and updating incidents ----------

def new_incident(fingerprint, scope, entry):
    """Return a fresh incident for this fingerprint, started by this request."""
    return {
        "id": None,
        "fingerprint": fingerprint,
        "scope": scope,                     # "source" (one visitor) or "site" (the whole site)
        "site": entry.get("site", ""),
        "host": entry.get("host", ""),
        "ip": entry["ip"] if scope == "source" else "",
        "via": entry.get("via", "") if scope == "source" else "",     # proxy hiding the real IP
        "tier": "noise",
        "signals": {},                      # category -> tier
        "first_seen": entry["time"],
        "last_seen": entry["time"],
        "count": 0,                         # requests in this incident
        "flagged": 0,                       # requests that were not normal
        "statuses": {},                     # status code -> how many
        "paths": [],                        # example paths
        "exposed": [],                      # probe paths that got a 2xx answer
        "notes": [],                        # short reasons, such as "User agent names sqlmap"
        "methods": [],
        "agent": entry.get("agent", "") if scope == "source" else "",
        "country": entry.get("country", "") if scope == "source" else "",
        "as_org": entry.get("as_org", "") if scope == "source" else "",
        "state": "open",
        "notified": "",                     # the tier last notified, so each level notifies once
        "snooze_tier": "",
        "returned": False,
    }


def short_path(path):
    """The path without its query, cut short if it is very long, for showing as an example."""
    path = path.split("?")[0]
    return path if len(path) <= 120 else path[:120] + "..."


def add_example(items, value, limit=MAX_PATHS):
    """Add value to a list of examples unless it is already there or the list is full."""
    if value != "" and value not in items and len(items) < limit:
        items.append(value)


def find_or_open(state, fingerprint, scope, entry):
    """Return the active incident for this fingerprint, reopening a recently closed one or making a new one."""
    if fingerprint in state["open"]:
        active = state["open"][fingerprint]
        if entry["time"] - active["last_seen"] <= timedelta(minutes=QUIET_MINUTES):
            return active
        # It went quiet before this request, even if tick has not run since, so close it first
        del state["open"][fingerprint]
        if resolves_itself(active):
            active["state"] = "resolved"
        state["closed"][fingerprint] = active
    old = state["closed"].pop(fingerprint, None)
    if old is not None and (entry["time"] - old["last_seen"]) <= timedelta(hours=REOPEN_HOURS):
        if old["state"] == "resolved":
            old["state"] = "open"
            old["returned"] = True
            old["notified"] = ""
        state["open"][fingerprint] = old
        return old
    incident = new_incident(fingerprint, scope, entry)
    state["open"][fingerprint] = incident
    return incident


def apply_signal(incident, category, tier):
    """Record one signal and raise the incident's tier if it is more serious.

    A snoozed incident wakes up again if it gets worse than when it was snoozed.
    """
    incident["signals"][category] = higher(incident["signals"].get(category, "noise"), tier)
    incident["tier"] = higher(incident["tier"], tier)
    if incident["state"] == "snoozed" and TIER_LEVEL[incident["tier"]] > TIER_LEVEL[incident["snooze_tier"]]:
        incident["state"] = "open"


def record_request(incident, entry, label, flagged):
    """Count one request against an incident."""
    incident["last_seen"] = max(incident["last_seen"], entry["time"])
    incident["count"] = incident["count"] + 1
    if flagged:
        incident["flagged"] = incident["flagged"] + 1
    code = str(entry["status"])
    incident["statuses"][code] = incident["statuses"].get(code, 0) + 1
    if flagged or incident["scope"] == "site":
        add_example(incident["paths"], short_path(entry["path"]))
    add_example(incident["methods"], entry["method"], 5)
    if label["note"] != "" and label["kind"] != "normal":
        add_example(incident["notes"], label["note"], 5)


def process(entry, label, site, state):
    """Feed one request through the engine and return the incidents it changed.

    entry is the request, label what classify_request said about it, and site
    its settings from sites.py.
    """
    changed = []
    worker = entry.get("site", "")

    # The visitor's own incident
    fingerprint = f"source|{worker}|{visitor_of(entry)}"
    signals = source_signals(entry, label, site, state)
    if len(signals) > 0 or fingerprint in state["open"]:
        incident = find_or_open(state, fingerprint, "source", entry)
        record_request(incident, entry, label, len(signals) > 0)
        for category, tier in signals:
            apply_signal(incident, category, tier)
            if category == "exposed":
                add_example(incident["exposed"], short_path(entry["path"]))
        changed.append(incident)

    # The site's own incidents
    for category, tier, group in site_signals(entry, label, site, state):
        incident = find_or_open(state, f"site|{worker}|{group}", "site", entry)
        record_request(incident, entry, label, True)
        apply_signal(incident, category, tier)
        if category == "new-country":
            add_example(incident["notes"], entry.get("country", ""), 20)
        if incident not in changed:
            changed.append(incident)
    return changed


def site_quiet(state, worker, minutes, now):
    """Open or update a 'no traffic' incident for a site that should always be busy. Returns it, or None."""
    last = state["last_request"].get(worker)
    if last is None or (now - last) < timedelta(minutes=minutes):
        return None
    entry = {"ip": "", "time": now, "site": worker, "host": "", "path": "", "method": "", "status": 0}
    incident = find_or_open(state, f"site|{worker}|availability", "site", entry)
    incident["last_seen"] = now
    apply_signal(incident, "quiet", "act")
    incident["quiet_minutes"] = int((now - last).total_seconds() // 60)
    return incident


def site_unwatched(state, worker, minutes, now):
    """Open or update a 'not being watched' incident for a site whose connection has been down. Returns it."""
    entry = {"ip": "", "time": now, "site": worker, "host": "", "path": "", "method": "", "status": 0}
    incident = find_or_open(state, f"site|{worker}|unwatched", "site", entry)
    incident["last_seen"] = now
    apply_signal(incident, "unwatched", "act")
    incident["unwatched_minutes"] = minutes
    return incident


def site_watched_again(state, worker):
    """Resolve the 'not being watched' incident once the site is connected. Returns it, or None."""
    fingerprint = f"site|{worker}|unwatched"
    incident = state["open"].pop(fingerprint, None)
    if incident is None:
        return None
    if resolves_itself(incident):
        incident["state"] = "resolved"
    state["closed"][fingerprint] = incident
    return incident


def resolves_itself(incident):
    """True if a quiet incident should be marked resolved without you doing anything."""
    if incident["state"] in ["ignored", "resolved"]:
        return False
    return incident["tier"] != "act" or incident["scope"] == "site"


def tick(state, now, quiet_sites=None):
    """Run the time-based checks and return the incidents they changed.

    Called every few seconds with the current time. It resolves incidents
    that have gone quiet, forgets old ones, and checks sites that should
    always be busy. quiet_sites is {worker: minutes} for sites being watched right now.
    """
    changed = []
    for fingerprint, incident in list(state["open"].items()):
        if now - incident["last_seen"] > timedelta(minutes=QUIET_MINUTES):
            del state["open"][fingerprint]
            if resolves_itself(incident):
                incident["state"] = "resolved"
            state["closed"][fingerprint] = incident
            changed.append(incident)
    for fingerprint, incident in list(state["closed"].items()):
        if now - incident["last_seen"] > timedelta(hours=REOPEN_HOURS):
            del state["closed"][fingerprint]

    # Forget per-visitor login and 404 times that are too old to matter, so memory stays flat
    longest = max(detectors.LOGIN_WINDOW, detectors.NOT_FOUND_WINDOW)
    for times_by_key in [state["fails"], state["missing"]]:
        for key in list(times_by_key):
            if (now - times_by_key[key][-1]).total_seconds() > longest:
                del times_by_key[key]
    oldest_minute = minute_of(now) - 24 * 60
    for minutes in state["minutes"].values():
        for minute in [m for m in minutes if m < oldest_minute]:
            del minutes[minute]

    for worker, minutes in (quiet_sites or {}).items():
        incident = site_quiet(state, worker, minutes, now)
        if incident is not None:
            changed.append(incident)
    return changed


def is_confirmed(incident):
    """True once an Act now incident is real enough to notify about.

    This is the 'pending then firing' idea from alerting tools: a single odd
    request waits for more before it interrupts you, but an exposed path,
    a brute force run or failing site are already sure enough.
    """
    for category in ["exposed", "brute-force", "down", "errors", "quiet", "unwatched"]:
        if category in incident["signals"]:
            return True
    return incident["flagged"] >= CONFIRM_COUNT


def should_notify(incident):
    """True if this incident should send a notification now (and only once per level)."""
    return (incident["tier"] == "act" and incident["state"] == "open"
            and incident["notified"] != "act" and is_confirmed(incident))


def set_state(incident, new_state_name):
    """Change an incident's state from the dashboard. Snoozing remembers the tier it was snoozed at."""
    incident["state"] = new_state_name
    if new_state_name == "snoozed":
        incident["snooze_tier"] = incident["tier"]


def restore(state, incidents, now):
    """Put incidents saved before a restart back into memory, so they carry on where they left off."""
    for incident in incidents:
        age = now - incident["last_seen"]
        if age <= timedelta(minutes=QUIET_MINUTES) and incident["state"] != "resolved":
            state["open"][incident["fingerprint"]] = incident
        elif age <= timedelta(hours=REOPEN_HOURS):
            state["closed"][incident["fingerprint"]] = incident
