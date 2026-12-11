"""The always-on part of log-watch.

It joins the other modules together:
    sources (cloudflare.py or demo.py) -> classify.py -> incidents.py -> store.py -> notify.py

Three kinds of background thread do the work:
    one per Worker      keeps that Worker's tail connected and puts requests on a queue
    the processor       takes requests off the queue one at a time and handles them
    the ticker          every TICK_SECONDS: resolves quiet incidents, sends notifications,
                        notices sleep or a new network and reconnects, and tidies the database

Only the processor and the ticker change incidents, and both hold the lock while
they do, as does the dashboard when you press Acknowledge or Ignore.
"""

import json
import os
import queue
import threading
import time
import urllib.request
from datetime import datetime, timedelta, timezone

import classify
import cloudflare
import explain
import incidents
import notify
import store
from sites import SITES, find_site

TICK_SECONDS = 10
SLEEP_GAP = 60              # if a tick comes this many seconds late, the computer was asleep
IP_CHECK_MINUTES = 10       # how often to ask "what is my public IP?"
PRUNE_HOURS = 6
UNWATCHED_MINUTES = 10      # a site not connected for this long becomes an Act now incident
MY_IP_URL = "https://1.1.1.1/cdn-cgi/trace"     # Cloudflare's page that says which IP you came from
KEEP_MY_IPS = 5             # remember this many of your recent public IPs as "you"

lock = threading.Lock()
state = {}


def reset(demo=False):
    """Start with an empty monitor. Called once at start, and by the tests."""
    state.clear()
    state.update({
        "demo": demo,
        "engine": incidents.new_state(),
        "notifier": notify.new_state(),
        "health": {},
        "queue": queue.Queue(),
        "stop": threading.Event(),          # ends everything
        "sources_stop": None,               # ends the current set of tails (pause)
        "restarts": 0,                      # goes up when every tail should reconnect
        "my_ips": [],
        "rules": [],
        "settings": dict(store.DEFAULT_SETTINGS),
        "started": datetime.now(timezone.utc),
        "handled": 0,
        "sent": [],                         # the last few notifications, newest first
        "toast_setting": "Not checked yet",
        "last_tick": time.time(),
        "last_ip_check": 0.0,
        "last_prune": 0.0,
    })
    for site in SITES:
        state["health"][site["worker"]] = {"state": "stopped", "reason": "", "since": None,
                                           "requests": 0, "last": None}


def set_health(worker, new_state, reason):
    """Record how a source is doing: connecting, connected, reconnecting, failed, paused or stopped."""
    with lock:
        health = state["health"].setdefault(worker, {"requests": 0, "last": None})
        if health.get("state") != new_state or health.get("reason") != reason:
            health["state"] = new_state
            health["reason"] = reason
            health["since"] = datetime.now(timezone.utc)
        # Retries flip between connecting and failed, so remember when the trouble began
        if new_state in ["failed", "reconnecting"]:
            health.setdefault("down_since", datetime.now(timezone.utc))
        elif new_state != "connecting":
            health.pop("down_since", None)


# ---------- handling one request ----------

def handle_entry(entry):
    """Label one request, update its incidents, save it, and queue a notification if it needs one."""
    worker = entry.get("site", "")
    site = find_site(worker)
    label = classify.classify_request(entry, site, state["my_ips"], state["rules"])
    with lock:
        changed = incidents.process(entry, label, site, state["engine"])
        for incident in changed:
            store.save_incident(incident)
        source = state["engine"]["open"].get(f"source|{worker}|{entry['ip']}")
        store.add_request(entry, label, source["id"] if source is not None else None)
        for incident in changed:
            if incidents.should_notify(incident):
                incident["notified"] = "act"
                store.save_incident(incident)
                notify.queue_incident(state["notifier"], incident, explain.headline(incident))
        health = state["health"].setdefault(worker, {"state": "connected", "reason": "", "since": None})
        health["requests"] = health.get("requests", 0) + 1
        health["last"] = entry["time"]
        state["handled"] = state["handled"] + 1
    return label


def process_queue():
    """The processor thread: handle requests one at a time until told to stop."""
    while not state["stop"].is_set():
        try:
            entry = state["queue"].get(timeout=1)
        except queue.Empty:
            continue
        try:
            handle_entry(entry)
        except Exception as error:      # one bad request must never stop the monitor
            print(f"Could not handle a request: {error}", flush=True)


# ---------- sources ----------

def load_accounts():
    """Read accounts.json, which says how to log in to the second Cloudflare account. It is gitignored."""
    if not os.path.exists("accounts.json"):
        return {}
    with open("accounts.json", "r", encoding="utf-8") as file:
        return json.load(file)


def account_settings():
    """Return {worker: {"config": wrangler config folder, "id": account id}} for every site."""
    accounts = load_accounts()
    result = {}
    for site in SITES:
        if site["account"] == "main":
            result[site["worker"]] = {"config": "", "id": ""}
        else:
            settings = accounts.get(site["account"], {})
            result[site["worker"]] = {"config": os.path.expandvars(settings.get("wrangler_config", "")),
                                      "id": settings.get("account_id", "")}
    return result


def start_sources():
    """Start watching every site (or the demo traffic)."""
    stop = threading.Event()
    state["sources_stop"] = stop
    if state["demo"]:
        import demo
        for site in SITES:
            set_health(site["worker"], "connected", "Demo traffic")
        threading.Thread(target=demo.trickle, args=(state["queue"].put, stop), daemon=True).start()
        return
    try:
        accounts = account_settings()
    except ValueError as error:
        for site in SITES:
            set_health(site["worker"], "failed", f"accounts.json could not be read: {error}")
        return
    workers = [site["worker"] for site in SITES]
    cloudflare.start_tails(workers, accounts, state["queue"].put, set_health, stop, lambda: state["restarts"])


def stop_sources():
    if state.get("sources_stop") is not None:
        state["sources_stop"].set()
        state["sources_stop"] = None


def set_paused(paused):
    """Pause or resume watching. Pausing closes every tail, so it costs nothing while paused."""
    store.set_setting("paused", paused)
    state["settings"]["paused"] = paused
    if paused:
        stop_sources()
        for site in SITES:
            set_health(site["worker"], "paused", "Paused from the dashboard")
    elif state.get("sources_stop") is None:
        start_sources()


def reconnect_all(reason):
    """Ask every tail to reconnect, after sleep or a network change."""
    state["restarts"] = state["restarts"] + 1
    print(f"Reconnecting every source: {reason}", flush=True)


# ---------- the ticker ----------

def check_unwatched(now):
    """Raise an incident for each site that has stayed disconnected, and close it once it is back."""
    down = {}
    for worker, health in list(state["health"].items()):
        since = health.get("down_since")
        if since is not None and (now - since).total_seconds() >= UNWATCHED_MINUTES * 60:
            down[worker] = int((now - since).total_seconds() // 60)
    # With no internet every site is down and there is nothing useful to say
    if len(down) > 0 and not state["demo"] and my_public_ip() == "":
        down = {}
    with lock:
        changed = [incidents.site_unwatched(state["engine"], worker, minutes, now)
                   for worker, minutes in down.items()]
        for worker, health in state["health"].items():
            if health.get("state") == "connected":
                back = incidents.site_watched_again(state["engine"], worker)
                if back is not None:
                    changed.append(back)
        for incident in changed:
            store.save_incident(incident)
            if incidents.should_notify(incident):
                incident["notified"] = "act"
                store.save_incident(incident)
                notify.queue_incident(state["notifier"], incident, explain.headline(incident))

def my_public_ip():
    """Ask Cloudflare which IP this computer's traffic comes from. Returns "" if offline."""
    try:
        with urllib.request.urlopen(MY_IP_URL, timeout=10) as response:
            for line in response.read().decode("utf-8").splitlines():
                if line.startswith("ip="):
                    return line[3:].strip()
    except OSError:
        pass
    return ""


def remember_my_ip(ip):
    """Put an IP at the front of the list of yours, keeping the last few."""
    if ip == "" or (len(state["my_ips"]) > 0 and state["my_ips"][0] == ip):
        return
    state["my_ips"] = ([ip] + [old for old in state["my_ips"] if old != ip])[:KEEP_MY_IPS]
    store.set_setting("my_ips", state["my_ips"])


def deliver(message, tier="act"):
    """Show a notification (or only record it in demo mode) and remember it for the Settings page."""
    method = "demo (not shown)" if state["demo"] else notify.show_message(message, tier)
    state["sent"].insert(0, {"time": datetime.now(timezone.utc), "title": message["title"],
                             "body": message["body"], "method": method})
    del state["sent"][20:]
    return method


def tick_once():
    """One run of the time-based jobs."""
    now_wall = time.time()
    asleep = now_wall - state["last_tick"] > SLEEP_GAP
    state["last_tick"] = now_wall
    if asleep and not state["demo"]:
        reconnect_all("the computer was asleep")
        for health in list(state["health"].values()):
            health.pop("down_since", None)      # time spent asleep does not count

    if not state["demo"] and now_wall - state["last_ip_check"] > IP_CHECK_MINUTES * 60:
        state["last_ip_check"] = now_wall
        ip = my_public_ip()
        if ip != "" and len(state["my_ips"]) > 0 and state["my_ips"][0] != ip:
            reconnect_all("the network changed")
        remember_my_ip(ip)

    now = datetime.now(timezone.utc)
    check_unwatched(now)
    quiet = {}
    for site in SITES:
        if site.get("quiet_minutes") and state["health"].get(site["worker"], {}).get("state") == "connected":
            quiet[site["worker"]] = site["quiet_minutes"]
    with lock:
        for incident in incidents.tick(state["engine"], now, quiet):
            store.save_incident(incident)
            if incidents.should_notify(incident):
                incident["notified"] = "act"
                store.save_incident(incident)
                notify.queue_incident(state["notifier"], incident, explain.headline(incident))
        messages = notify.plan_messages(state["notifier"], notify.now_local(), state["settings"])
    for message in messages:
        deliver(message)

    if now_wall - state["last_prune"] > PRUNE_HOURS * 3600:
        state["last_prune"] = now_wall
        store.prune(int(state["settings"].get("retention_days", 30)))


def ticker():
    while not state["stop"].wait(TICK_SECONDS):
        try:
            tick_once()
        except Exception as error:
            print(f"Tick failed: {error}", flush=True)


# ---------- starting and stopping ----------

def load_saved():
    """Load settings, the expected list, your IPs and recent incidents from the database."""
    state["settings"] = store.get_settings()
    state["rules"] = store.list_rules()
    state["my_ips"] = state["settings"].get("my_ips", [])
    now = datetime.now(timezone.utc)
    saved = store.list_incidents(since=now - timedelta(hours=incidents.REOPEN_HOURS), limit=5000)
    incidents.restore(state["engine"], saved, now)
    for worker, (first, countries) in store.site_history().items():
        state["engine"]["watch_start"][worker] = first
        state["engine"]["countries"][worker] = countries


def check_toasts():
    """Find out once whether Windows lets log-watch show toasts, for the Settings page."""
    if os.name != "nt":
        state["toast_setting"] = "Not Windows"
        return
    outcome = notify.toast_setting()
    state["toast_setting"] = outcome


def start(db_path, demo=False):
    """Open the database and start every background thread."""
    store.open_db(db_path)
    reset(demo)
    load_saved()
    if demo:
        import demo as demo_module
        demo_module.backfill(handle_entry, state["engine"])
        tick_once()     # settle the made-up day before the first page is shown
    threading.Thread(target=process_queue, name="processor", daemon=True).start()
    threading.Thread(target=ticker, name="ticker", daemon=True).start()
    threading.Thread(target=check_toasts, name="toast-check", daemon=True).start()
    if state["settings"].get("paused"):
        for site in SITES:
            set_health(site["worker"], "paused", "Paused from the dashboard")
    else:
        start_sources()


def shutdown():
    state["stop"].set()
    stop_sources()
    # Give the tails a moment to tell Cloudflare they are finished
    time.sleep(1)
    store.close_db()


# ---------- changes from the dashboard ----------

def change_incident(incident_id, action):
    """Acknowledge, resolve, ignore, snooze or reopen an incident. Returns the incident or None."""
    states = {"acknowledge": "acknowledged", "resolve": "resolved", "ignore": "ignored",
              "snooze": "snoozed", "reopen": "open"}
    if action not in states:
        return None
    with lock:
        incident = None
        for active in list(state["engine"]["open"].values()) + list(state["engine"]["closed"].values()):
            if active["id"] == incident_id:
                incident = active
        if incident is None:
            incident = store.get_incident(incident_id)
        if incident is None:
            return None
        incidents.set_state(incident, states[action])
        store.save_incident(incident)
        return incident


def reload_rules():
    with lock:
        state["rules"] = store.list_rules()


def save_setting(key, value):
    store.set_setting(key, value)
    state["settings"][key] = value
