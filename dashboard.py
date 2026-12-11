"""log-watch: an always-on security monitor for your own websites, with a local dashboard.

Run it from the project folder:
    python dashboard.py              start watching every site, dashboard on http://127.0.0.1:8766
    python dashboard.py --open       also open the dashboard in your browser
    python dashboard.py --demo       made-up traffic instead of the real sites (safe for screenshots)

To start it when you log in to Windows, run  python startup.py install  once (see the README).
It only listens on 127.0.0.1, so nothing else on the network can reach it.
"""

import argparse
import logging
import os
import socket
import tempfile
import threading
import time
import webbrowser
from datetime import datetime, timedelta, timezone

from flask import Flask, abort, jsonify, redirect, render_template, request, send_file, url_for

import detectors
import explain
import incidents
import monitor
import store
from log_parser import read_log
from report import RULES, count_by_rule, count_unique_ips, format_time
from sites import SITES, site_name

PORT = 8766                     # NetWatch uses 8765
SAVE_FOLDER = "output"          # gitignored, because it holds real traffic
SAMPLES_FOLDER = "samples"
BUCKET_MINUTES = 15             # the Overview chart has one bar per 15 minutes, 96 in a day

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 50 * 1024 * 1024    # biggest log file you can upload, 50 MB
app.config["SAVE_FOLDER"] = SAVE_FOLDER
last_check = {}     # the findings from the last log check, for the CSV download

KIND_NAMES = {
    "expected": "Expected", "normal": "Visitor", "error": "Server error", "login-fail": "Failed login",
    "unusual-method": "Unusual method", "probe": "Probe", "injection": "Injection", "scanner": "Scanner",
}
STATE_NAMES = {"open": "Open", "acknowledged": "Acknowledged", "snoozed": "Snoozed until worse",
               "ignored": "Ignored", "resolved": "Resolved"}
HEALTH_NAMES = {"connected": "Connected", "connecting": "Connecting", "reconnecting": "Reconnecting",
                "failed": "Not connected", "paused": "Paused", "stopped": "Stopped"}


@app.before_request
def only_local():
    """Turn away requests that name a different host. This stops a web page using
    a trick called DNS rebinding to talk to the dashboard through your browser."""
    host = request.host.split(":")[0]
    if host not in ["127.0.0.1", "localhost"]:
        abort(403)


def needs_json():
    """Changes only come as JSON. A form on another website can't send JSON here
    without the browser asking first, so it can't change anything behind your back."""
    if not request.is_json:
        abort(415)
    return request.get_json(silent=True) or {}


# ---------- helpers the templates use ----------

def local(time):
    """Turn a UTC time into this computer's local time (demo times stay as they are)."""
    if time is None:
        return None
    return time.astimezone()


@app.template_filter("clock")
def clock(time):
    return local(time).strftime("%H:%M") if time else ""


@app.template_filter("when")
def when(time):
    """A full local date and time, such as 7 Dec 21:04:13."""
    if time is None:
        return ""
    time = local(time)
    return f"{time.day} {time.strftime('%b %H:%M:%S')}"


@app.template_filter("ago")
def ago(time):
    """How long ago, in words: just now, 4 min ago, 3 h ago, 2 days ago."""
    if time is None:
        return "never"
    seconds = (datetime.now(timezone.utc) - time).total_seconds()
    if seconds < 60:
        return "just now"
    if seconds < 3600:
        return f"{int(seconds // 60)} min ago"
    if seconds < 86400:
        return f"{int(seconds // 3600)} h ago"
    days = int(seconds // 86400)
    return f"{days} day ago" if days == 1 else f"{days} days ago"


@app.context_processor
def page_helpers():
    return {"site_name": site_name, "KIND_NAMES": KIND_NAMES, "STATE_NAMES": STATE_NAMES,
            "TIER_NAMES": incidents.TIER_NAMES, "HEALTH_NAMES": HEALTH_NAMES, "SITES": SITES,
            "demo": monitor.state.get("demo", False), "paused": monitor.state.get("settings", {}).get("paused", False),
            "attention": attention_count()}


def attention_count():
    """How many Act now incidents are still open, for the badge in the navigation."""
    if store.engine is None:
        return 0
    return len(store.list_incidents(tiers=["act"], states=["open"], limit=100))


def with_text(incident_list):
    """Add the plain-English text to each incident for the templates."""
    for incident in incident_list:
        incident["text"] = explain.describe(incident)
        incident["active"] = datetime.now(timezone.utc) - incident["last_seen"] < timedelta(minutes=incidents.QUIET_MINUTES)
    return incident_list


# ---------- Overview ----------

def ribbon(since, now):
    """Build the 24-hour chart rows: one row per site, one bar per BUCKET_MINUTES.

    Heights are worked out here so the template only draws rectangles.
    Each site has its own scale, because the radio pollers would flatten everything else.
    """
    counts = store.timeline(since, BUCKET_MINUTES)
    first_bucket = int(since.timestamp() // (BUCKET_MINUTES * 60)) + 1
    total_buckets = int(24 * 60 / BUCKET_MINUTES)
    marks = store.list_incidents(tiers=["act", "look"], since=since, limit=300)
    rows = []
    for site in SITES:
        buckets = counts.get(site["worker"], {})
        peak = max([sum(c.values()) for c in buckets.values()] + [1])
        bars = []
        for index in range(total_buckets):
            number = first_bucket + index
            values = buckets.get(number, {"expected": 0, "normal": 0, "flagged": 0, "errors": 0})
            start = datetime.fromtimestamp(number * BUCKET_MINUTES * 60, tz=timezone.utc)
            bars.append({"x": index, "counts": values, "total": sum(values.values()),
                         "scale": 100 / peak, "label": f"{clock(start)}"})
        pins = []
        for incident in marks:
            if incident["site"] == site["worker"] and incident["first_seen"] >= since:
                index = int((incident["first_seen"].timestamp() // (BUCKET_MINUTES * 60)) - first_bucket)
                pins.append({"x": max(0, min(index, total_buckets - 1)), "tier": incident["tier"],
                             "id": incident["id"], "title": explain.headline(incident)})
        rows.append({"site": site, "bars": bars, "peak": peak, "pins": pins,
                     "total": sum(bar["total"] for bar in bars)})
    hours = []
    for back in range(24, -1, -6):
        hours.append({"x": (24 - back) * 60 / BUCKET_MINUTES, "label": clock(now - timedelta(hours=back))})
    return rows, hours, total_buckets


def overview_data():
    now = datetime.now(timezone.utc)
    since = now - timedelta(hours=24)
    open_act = with_text(store.list_incidents(tiers=["act"], states=["open"], limit=50))
    ranked = with_text(store.list_incidents(tiers=["act", "look"], states=["open", "acknowledged", "snoozed"],
                                            limit=8))
    counts = store.count_incidents(since)
    tier_counts = {tier: sum(n for (t, s), n in counts.items() if t == tier and s != "ignored")
                   for tier in ["act", "look", "noise"]}
    health = []
    broken = 0
    for site in SITES:
        info = dict(monitor.state.get("health", {}).get(site["worker"], {}))
        info["site"] = site
        if info.get("state") in ["failed", "reconnecting"]:
            broken = broken + 1
        health.append(info)
    totals = store.totals(since)
    rows, hours, buckets = ribbon(since, now)
    sources = store.top_sources(since)
    for source in sources:
        source["known"] = store.first_seen_ip(source["ip"])
    return {
        "open_act": open_act, "ranked": ranked, "tier_counts": tier_counts, "health": health, "broken": broken,
        "totals": totals, "rows": rows, "hours": hours, "buckets": buckets, "sources": sources,
        "requests": sum(t["requests"] for t in totals.values()),
        "flagged": sum(t["flagged"] for t in totals.values()),
        "errors": sum(t["errors"] for t in totals.values()),
        "noise": tier_counts["noise"],
    }


@app.route("/")
def overview_page():
    return render_template("overview.html", page="overview", **overview_data())


# ---------- Incidents ----------

VIEWS = {
    "attention": {"name": "Needs you", "tiers": ["act", "look"], "states": ["open"]},
    "act": {"name": "Act now", "tiers": ["act"], "states": []},
    "look": {"name": "Worth a look", "tiers": ["look"], "states": []},
    "noise": {"name": "Background noise", "tiers": ["noise"], "states": []},
    "closed": {"name": "Resolved and ignored", "tiers": [], "states": ["resolved", "ignored"]},
}


@app.route("/incidents")
def incidents_page():
    view = request.args.get("view") or ("act" if request.args.get("tier") == "act" else "attention")
    if view not in VIEWS:
        view = "attention"
    site = request.args.get("site", "")
    chosen = VIEWS[view]
    found = with_text(store.list_incidents(tiers=chosen["tiers"], states=chosen["states"], site=site, limit=300))
    counts = {}
    for name, settings in VIEWS.items():
        counts[name] = len(store.list_incidents(tiers=settings["tiers"], states=settings["states"], site=site,
                                                limit=1000))
    return render_template("incidents.html", page="incidents", view=view, views=VIEWS, found=found,
                           counts=counts, site=site)


@app.route("/incidents/<int:incident_id>")
def incident_page(incident_id):
    incident = store.get_incident(incident_id)
    if incident is None:
        abort(404)
    with_text([incident])
    rows, total = store.search_requests(incident_id=incident_id, per_page=200)
    first = store.first_seen_ip(incident["ip"]) if incident["ip"] else None
    seen_before = first is not None and first < incident["first_seen"] - timedelta(minutes=1)
    is_expected = any(rule["kind"] == "ip" and rule["value"] == incident["ip"] for rule in monitor.state.get("rules", []))
    return render_template("incident.html", page="incidents", incident=incident, rows=rows, total=total,
                           first=first, seen_before=seen_before, is_expected=is_expected)


# ---------- Sites ----------

@app.route("/sites")
def sites_page():
    now = datetime.now(timezone.utc)
    since = now - timedelta(hours=24)
    totals = store.totals(since)
    rows, hours, buckets = ribbon(since, now)
    open_counts = {}
    for incident in store.list_incidents(states=["open", "acknowledged", "snoozed"], limit=1000):
        key = (incident["site"], incident["tier"])
        open_counts[key] = open_counts.get(key, 0) + 1
    cards = []
    for row in rows:
        worker = row["site"]["worker"]
        cards.append({"site": row["site"], "row": row, "totals": totals.get(worker, {}),
                      "health": monitor.state.get("health", {}).get(worker, {}),
                      "act": open_counts.get((worker, "act"), 0), "look": open_counts.get((worker, "look"), 0)})
    return render_template("sites.html", page="sites", cards=cards, buckets=buckets)


# ---------- Requests ----------

@app.route("/requests")
def requests_page():
    filters = {name: request.args.get(name, "").strip() for name in ["q", "site", "kind", "status", "ip"]}
    try:
        page_number = max(1, int(request.args.get("page", "1")))
    except ValueError:
        page_number = 1
    rows, total = store.search_requests(filters["q"], filters["site"], filters["kind"], filters["status"],
                                        filters["ip"], page=page_number)
    pages = max(1, (total + 99) // 100)
    return render_template("requests.html", page="requests", rows=rows, total=total, filters=filters,
                           page_number=page_number, pages=pages,
                           retention=monitor.state.get("settings", {}).get("retention_days", 30))


# ---------- Settings ----------

@app.route("/settings")
def settings_page():
    import startup
    return render_template("settings.html", page="settings", settings=monitor.state["settings"],
                           rules=store.list_rules(), my_ips=monitor.state.get("my_ips", []),
                           sent=monitor.state.get("sent", []), toast=monitor.state.get("toast_setting", ""),
                           startup_installed=startup.is_installed(), db_path=os.path.abspath(app.config["DB_PATH"])
                           if "DB_PATH" in app.config else "")


# ---------- changes, all JSON ----------

@app.route("/api/incidents/<int:incident_id>/<action>", methods=["POST"])
def api_incident(incident_id, action):
    needs_json()
    incident = monitor.change_incident(incident_id, action)
    if incident is None:
        return jsonify({"error": "No such incident or action"}), 404
    return jsonify({"ok": True, "state": incident["state"]})


@app.route("/api/expected", methods=["POST"])
def api_add_expected():
    data = needs_json()
    kind = data.get("kind", "")
    value = str(data.get("value", "")).strip()
    if kind not in ["ip", "prefix", "agent", "path"] or value == "" or len(value) > 300:
        return jsonify({"error": "Choose what to match and type a value."}), 400
    store.add_rule(kind, value, str(data.get("label", "")).strip()[:100] or "Marked as expected",
                   str(data.get("site", "")))
    monitor.reload_rules()
    return jsonify({"ok": True})


@app.route("/api/expected/<int:rule_id>/delete", methods=["POST"])
def api_delete_expected(rule_id):
    needs_json()
    store.delete_rule(rule_id)
    monitor.reload_rules()
    return jsonify({"ok": True})


@app.route("/api/settings", methods=["POST"])
def api_settings():
    data = needs_json()
    for key in ["quiet_start", "quiet_end"]:
        if key in data:
            value = str(data[key])
            if len(value) != 5 or value[2] != ":" or not (value[:2] + value[3:]).isdigit():
                return jsonify({"error": "Use 24-hour times like 23:00."}), 400
            monitor.save_setting(key, value)
    if "notifications" in data:
        monitor.save_setting("notifications", bool(data["notifications"]))
    if "retention_days" in data:
        try:
            days = int(data["retention_days"])
        except (TypeError, ValueError):
            days = 0
        if not 1 <= days <= 365:
            return jsonify({"error": "Keep between 1 and 365 days."}), 400
        monitor.save_setting("retention_days", days)
    return jsonify({"ok": True})


@app.route("/api/pause", methods=["POST"])
def api_pause():
    data = needs_json()
    monitor.set_paused(bool(data.get("paused", True)))
    return jsonify({"ok": True, "paused": monitor.state["settings"]["paused"]})


@app.route("/api/test-notification", methods=["POST"])
def api_test_notification():
    needs_json()
    message = {"title": "Test notification from log-watch",
               "body": "If you can read this, notifications reach you. Click to open Settings.",
               "url": f"http://127.0.0.1:{PORT}/settings"}
    method = monitor.state.get("demo") and "demo (not shown)"
    if not method:
        method = monitor.deliver(message)
    return jsonify({"ok": True, "method": method})


@app.route("/api/status")
def api_status():
    """A small summary, polled by the page to update the navigation badge and health."""
    return jsonify({
        "attention": attention_count(),
        "handled": monitor.state.get("handled", 0),
        "tick_age": int(time.time() - monitor.state.get("last_tick", time.time())),   # watchdog.py reads this
        "paused": monitor.state.get("settings", {}).get("paused", False),
        "health": {worker: {"state": info.get("state"), "reason": info.get("reason", "")}
                   for worker, info in monitor.state.get("health", {}).items()},
    })


# ---------- check a log file (the original batch mode) ----------

@app.route("/check", methods=["GET", "POST"])
def check_page():
    samples = sorted(name for name in os.listdir(SAMPLES_FOLDER) if name.endswith(".log"))
    if request.method == "GET":
        return render_template("check.html", page="settings", samples=samples, result=None, error="")

    upload = request.files.get("log_file")
    if upload is not None and upload.filename != "":
        # Save the upload to a temporary file so read_log can open it like any other log
        log_name = os.path.basename(upload.filename)
        handle, temp_path = tempfile.mkstemp(suffix=".log")
        os.close(handle)
        upload.save(temp_path)
        try:
            entries, skipped = read_log(temp_path)
        finally:
            os.remove(temp_path)
    else:
        log_name = request.form.get("sample", "")
        if log_name not in samples:
            return render_template("check.html", page="settings", samples=samples, result=None,
                                   error="Choose a sample log or a file of your own."), 400
        entries, skipped = read_log(os.path.join(SAMPLES_FOLDER, log_name))

    if len(entries) == 0:
        return render_template("check.html", page="settings", samples=samples, result=None,
                               error=f"No log lines could be read from {log_name}. "
                                     "It needs to be in the Apache or nginx combined or common format."), 400

    findings = detectors.run_all_checks(entries)
    last_check["name"] = log_name
    last_check["findings"] = findings
    counts = count_by_rule(findings)
    result = {
        "name": log_name,
        "lines": len(entries),
        "skipped": skipped,
        "ips": count_unique_ips(entries),
        "counts": [(rule, counts[rule]) for rule in RULES],
        "findings": [{"rule": f["rule"], "ip": f["ip"], "count": f["count"],
                      "first_seen": format_time(f["first_seen"]), "detail": f["detail"]} for f in findings],
    }
    return render_template("check.html", page="settings", samples=samples, result=result, error="")


@app.route("/check.csv")
def check_csv():
    """Download the findings from the last check as a CSV file."""
    if "findings" not in last_check:
        return redirect(url_for("check_page"))
    from report import write_csv
    os.makedirs(app.config["SAVE_FOLDER"], exist_ok=True)
    csv_path = os.path.abspath(os.path.join(app.config["SAVE_FOLDER"], "last-check.csv"))
    write_csv(csv_path, last_check["findings"])
    download = os.path.splitext(last_check["name"])[0] + "-findings.csv"
    return send_file(csv_path, as_attachment=True, download_name=download, mimetype="text/csv")


# ---------- starting it ----------

def already_running(port):
    """Return True if something is already answering on this port."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as test:
        return test.connect_ex(("127.0.0.1", port)) == 0


def main():
    parser = argparse.ArgumentParser(description="Watch your websites and open the log-watch dashboard.")
    parser.add_argument("--port", type=int, default=PORT, help=f"port to use (default {PORT})")
    parser.add_argument("--open", action="store_true", help="open the dashboard in your browser")
    parser.add_argument("--demo", action="store_true",
                        help="made-up traffic instead of the real sites, safe for screenshots")
    options = parser.parse_args()

    # Work from the project folder, so a shortcut started from anywhere finds samples/ and output/
    os.chdir(os.path.dirname(os.path.abspath(__file__)))
    address = f"http://127.0.0.1:{options.port}"

    if already_running(options.port):
        # Starting it twice just opens the one that is already running
        if options.open:
            webbrowser.open(address)
        return

    folder = os.path.join(SAVE_FOLDER, "demo") if options.demo else SAVE_FOLDER
    os.makedirs(folder, exist_ok=True)
    db_path = os.path.join(folder, "monitor.db")
    if options.demo:
        for suffix in ["", "-wal", "-shm"]:
            if os.path.exists(db_path + suffix):
                os.remove(db_path + suffix)     # a fresh made-up day every time
    app.config["SAVE_FOLDER"] = folder
    app.config["DB_PATH"] = db_path
    monitor.start(db_path, demo=options.demo)
    logging.getLogger("werkzeug").setLevel(logging.ERROR)     # no line for every page request

    if options.open:
        threading.Timer(1.0, webbrowser.open, args=(address,)).start()
    print(f"log-watch on {address} (press Ctrl+C to stop)", flush=True)
    try:
        app.run(host="127.0.0.1", port=options.port, threaded=True)
    finally:
        monitor.shutdown()


if __name__ == "__main__":
    main()
