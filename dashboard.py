"""log-watch dashboard: a small local web page for live mode and the log check.

Run it from the project folder:
    python dashboard.py            then open http://127.0.0.1:8766
    python dashboard.py --open     also opens the browser for you
    python dashboard.py --demo     replays samples/access.log instead of the real sites

It only listens on 127.0.0.1, so nothing else on the network can reach it.
"""

import argparse
import json
import os
import socket
import tempfile
import threading
import time
import webbrowser

from flask import Flask, abort, jsonify, redirect, render_template, request, send_file, url_for

import cloudflare
import detectors
import live
from log_parser import format_line, read_log
from report import RULES, count_by_rule, count_unique_ips, format_time

PORT = 8766                     # NetWatch uses 8765
SAVE_FOLDER = "output"          # gitignored, because live mode saves real traffic here
SAMPLES_FOLDER = "samples"
MAX_ALERTS = 200                # how many alerts the Live page keeps
MAX_RECENT = 15                 # how many recent requests the Live page shows
DEMO_DELAY = 0.05               # seconds between requests in demo mode

# The Workers that can be watched. "name" is what the page shows.
# "account" picks the wrangler login: "main" is the normal one, anything
# else is looked up in accounts.json (see the README).
SITES = [
    {"worker": "jamie-parr", "name": "jamieparr.dev", "account": "main"},
    {"worker": "ringpull-site", "name": "ringpull.app", "account": "coast"},
    {"worker": "ringpull-deposit", "name": "Ringpull Shopify app", "account": "main"},
    {"worker": "coast-stream", "name": "Coast radio stream", "account": "coast"},
    {"worker": "coast-history", "name": "Coast song history", "account": "coast"},
    {"worker": "coast-metadata", "name": "Coast now playing", "account": "coast"},
]

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 50 * 1024 * 1024    # biggest log file you can upload, 50 MB
app.config["DEMO"] = False
app.config["SAVE_FOLDER"] = SAVE_FOLDER

# Everything the Live page shows. The watching threads write to it and the
# page reads it, so the lock stops them doing both at the same moment.
lock = threading.Lock()
watcher = {}
last_check = {}     # the findings from the last log check, for the CSV download


def reset_watcher(workers):
    """Start a fresh, empty watcher for these Workers."""
    watcher.clear()
    watcher["running"] = len(workers) > 0
    watcher["workers"] = workers
    watcher["started"] = time.strftime("%H:%M:%S") if workers else ""
    watcher["state"] = live.new_state()
    watcher["counts"] = {}
    for worker in workers:
        watcher["counts"][worker] = 0
    watcher["alerts"] = []          # newest first
    watcher["recent"] = []          # newest first
    watcher["processes"] = []       # the wrangler processes, so Stop can end them
    watcher["stop"] = threading.Event()
    watcher["threads_left"] = 0
    watcher["message"] = ""
    # Each start gets a new number, so a thread left over from the last run
    # can't change this one when it finishes
    watcher["run"] = watcher.get("run", 0) + 1


reset_watcher([])


def site_name(worker):
    """Return the friendly name for a Worker, or the Worker name if it isn't in SITES."""
    for site in SITES:
        if site["worker"] == worker:
            return site["name"]
    return worker


def load_accounts():
    """Read accounts.json, which holds the second wrangler login. It is gitignored."""
    if not os.path.exists("accounts.json"):
        return {}
    with open("accounts.json", "r", encoding="utf-8") as file:
        return json.load(file)


def show_time(entry_time):
    """Show a request's time on this computer's clock, such as 21:04:13."""
    if entry_time.tzinfo is not None and not app.config["DEMO"]:
        entry_time = entry_time.astimezone()
    return entry_time.strftime("%H:%M:%S")


def handle_entry(entry):
    """Check one request and add it, and any alerts it causes, to the watcher."""
    save_folder = app.config["SAVE_FOLDER"]
    with lock:
        worker = entry.get("site", "")
        watcher["counts"][worker] = watcher["counts"].get(worker, 0) + 1
        watcher["recent"].insert(0, {
            "time": show_time(entry["time"]),
            "site": site_name(worker),
            "method": entry["method"],
            "path": entry["path"],
            "status": entry["status"],
            "ip": entry["ip"],
        })
        del watcher["recent"][MAX_RECENT:]

        new_alerts = live.check_entry(entry, watcher["state"])
        for finding in new_alerts:
            watcher["alerts"].insert(0, {
                "time": show_time(finding["first_seen"]),
                "rule": finding["rule"],
                "ip": finding["ip"],
                "site": site_name(worker),
                "detail": finding["detail"],
            })
        del watcher["alerts"][MAX_ALERTS:]

    # Save a copy, the same as the command line's live mode does
    os.makedirs(save_folder, exist_ok=True)
    with open(os.path.join(save_folder, "requests.log"), "a", encoding="utf-8") as file:
        file.write(format_line(entry) + "\n")
    if len(new_alerts) > 0:
        with open(os.path.join(save_folder, "alerts.txt"), "a", encoding="utf-8") as file:
            for finding in new_alerts:
                file.write(live.format_alert(finding, entry.get("site", "")) + "\n")
        # Only import SQLAlchemy when there is something to save
        from save_db import save_findings
        save_findings(os.path.join(save_folder, "history.db"), "live: " + site_name(worker), new_alerts)


def demo_entries(workers, stop):
    """Replay the sample log as if it were live, sharing its requests out between the chosen sites.

    The sample log is fake and only uses documentation IPs, so this is safe for screenshots.
    """
    entries, skipped = read_log(os.path.join(SAMPLES_FOLDER, "access.log"))
    for entry in entries:
        if stop.is_set():
            return
        # The same IP always lands on the same site, so attacks stay together
        number = int(entry["ip"].split(".")[-1])
        entry["site"] = workers[number % len(workers)]
        yield entry
        time.sleep(DEMO_DELAY)


def run_source(entries, run):
    """Feed every entry from one source into handle_entry until it ends or Stop is pressed."""
    stop = watcher["stop"]
    try:
        for entry in entries:
            if stop.is_set():
                break
            handle_entry(entry)
    except Exception as error:      # show the problem on the page instead of dying quietly
        with lock:
            watcher["message"] = f"Watching stopped with an error: {error}"
    with lock:
        if watcher["run"] == run:
            watcher["threads_left"] = watcher["threads_left"] - 1
            if watcher["threads_left"] <= 0:
                watcher["running"] = False
                if app.config["DEMO"] and watcher["message"] == "":
                    watcher["message"] = "Finished replaying the sample log."
                elif not stop.is_set() and watcher["message"] == "":
                    watcher["message"] = ("Watching stopped on its own. If this was a real site, check "
                                          "wrangler is logged in with npx wrangler login, then start again.")


def make_sources(workers):
    """Return one stream of entries for each wrangler login the chosen Workers need."""
    if app.config["DEMO"]:
        return [demo_entries(workers, watcher["stop"])]

    # Group the Workers by account, because one wrangler login can only see one account
    groups = {}
    for worker in workers:
        account = "main"
        for site in SITES:
            if site["worker"] == worker:
                account = site["account"]
        if account not in groups:
            groups[account] = []
        groups[account].append(worker)

    accounts = load_accounts()
    sources = []
    for account, group in groups.items():
        config_folder = ""
        account_id = ""
        if account != "main":
            settings = accounts.get(account, {})
            config_folder = os.path.expandvars(settings.get("wrangler_config", ""))
            account_id = settings.get("account_id", "")
        sources.append(cloudflare.tail_entries(group, config_folder, account_id, watcher["processes"]))
    return sources


def start_watching(workers):
    """Start a background thread for each source. Returns an error message, or "" if it started."""
    if watcher["running"]:
        return "Already watching. Stop first to change the sites."
    if len(workers) == 0:
        return "Tick at least one site to watch."
    reset_watcher(workers)
    try:
        sources = make_sources(workers)
    except ValueError as error:     # json gives a ValueError when accounts.json is broken
        watcher["running"] = False
        return f"Could not read accounts.json: {error}"
    watcher["threads_left"] = len(sources)
    for entries in sources:
        thread = threading.Thread(target=run_source, args=(entries, watcher["run"]), daemon=True)
        thread.start()
    return ""


def stop_watching():
    """Stop watching and end every wrangler process."""
    watcher["stop"].set()
    cloudflare.stop_processes(watcher["processes"])
    with lock:
        watcher["running"] = False
        watcher["message"] = ""


@app.before_request
def only_local():
    """Turn away requests that name a different host. This stops a web page using
    a trick called DNS rebinding to talk to the dashboard through your browser."""
    host = request.host.split(":")[0]
    if host not in ["127.0.0.1", "localhost"]:
        abort(403)


# ---------- pages ----------

@app.route("/")
def live_page():
    return render_template("live.html", page="live", sites=SITES, demo=app.config["DEMO"])


@app.route("/check", methods=["GET", "POST"])
def check_page():
    samples = sorted(name for name in os.listdir(SAMPLES_FOLDER) if name.endswith(".log"))
    if request.method == "GET":
        return render_template("check.html", page="check", samples=samples, result=None, error="")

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
            return render_template("check.html", page="check", samples=samples, result=None,
                                   error="Choose a sample log or a file of your own."), 400
        entries, skipped = read_log(os.path.join(SAMPLES_FOLDER, log_name))

    if len(entries) == 0:
        return render_template("check.html", page="check", samples=samples, result=None,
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
        "findings": [
            {
                "rule": f["rule"],
                "ip": f["ip"],
                "count": f["count"],
                "first_seen": format_time(f["first_seen"]),
                "detail": f["detail"],
            }
            for f in findings
        ],
    }
    return render_template("check.html", page="check", samples=samples, result=result, error="")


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


@app.route("/history")
def history_page():
    db_path = os.path.join(app.config["SAVE_FOLDER"], "history.db")
    rows = []
    if os.path.exists(db_path):
        from save_db import all_findings
        rows = all_findings(db_path)
    return render_template("history.html", page="history", rows=rows)


# ---------- the JSON the Live page asks for every few seconds ----------

@app.route("/api/state")
def api_state():
    with lock:
        sites = []
        for site in SITES:
            sites.append({
                "worker": site["worker"],
                "name": site["name"],
                "watching": site["worker"] in watcher["workers"],
                "requests": watcher["counts"].get(site["worker"], 0),
            })
        return jsonify({
            "running": watcher["running"],
            "started": watcher["started"],
            "checked": watcher["state"]["seen"],
            "sites": sites,
            "alerts": watcher["alerts"],
            "recent": watcher["recent"],
            "message": watcher["message"],
        })


@app.route("/api/start", methods=["POST"])
def api_start():
    # Only accept JSON. A form on another website can't send JSON here without
    # the browser asking first, so it can't start or stop watching behind your back.
    if not request.is_json:
        abort(415)
    # Only Workers from SITES, so the page can't be used to run wrangler on anything else
    chosen = request.get_json().get("workers", [])
    workers = []
    for site in SITES:
        if site["worker"] in chosen:
            workers.append(site["worker"])
    error = start_watching(workers)
    if error != "":
        with lock:
            watcher["message"] = error
        return jsonify({"error": error}), 400
    return jsonify({"ok": True})


@app.route("/api/stop", methods=["POST"])
def api_stop():
    if not request.is_json:
        abort(415)
    stop_watching()
    return jsonify({"ok": True})


# ---------- starting it ----------

def already_running(port):
    """Return True if something is already answering on this port."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as test:
        return test.connect_ex(("127.0.0.1", port)) == 0


def main():
    parser = argparse.ArgumentParser(description="Open the log-watch dashboard in your browser.")
    parser.add_argument("--port", type=int, default=PORT, help=f"port to use (default {PORT})")
    parser.add_argument("--open", action="store_true", help="open the dashboard in your browser")
    parser.add_argument("--demo", action="store_true",
                        help="replay the sample log instead of watching the real sites")
    options = parser.parse_args()

    # Work from the project folder, so a shortcut started from anywhere finds samples/ and output/
    os.chdir(os.path.dirname(os.path.abspath(__file__)))
    address = f"http://127.0.0.1:{options.port}"

    if already_running(options.port):
        # Double-clicking the shortcut twice just opens the one that is running
        webbrowser.open(address)
        return

    if options.demo:
        app.config["DEMO"] = True
        app.config["SAVE_FOLDER"] = os.path.join(SAVE_FOLDER, "demo")
    if options.open:
        threading.Timer(1.0, webbrowser.open, args=(address,)).start()
    print(f"log-watch dashboard on {address} (press Ctrl+C to stop)")
    try:
        app.run(host="127.0.0.1", port=options.port)
    finally:
        stop_watching()


if __name__ == "__main__":
    main()
