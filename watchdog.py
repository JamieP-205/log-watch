"""Keep log-watch running: start dashboard.py, and restart it if it stops or freezes.

This is what the Startup shortcut runs (see startup.py). Every CHECK_SECONDS it
asks the dashboard for /api/status. No answer, or a ticker that has stopped
ticking, counts as a failure.
"""

import json
import os
import subprocess
import sys
import time
import urllib.request

FOLDER = os.path.dirname(os.path.abspath(__file__))
STATUS_URL = "http://127.0.0.1:8766/api/status"
LOG_FILE = os.path.join(FOLDER, "output", "log-watch.log")
MAX_LOG_BYTES = 1024 * 1024
CHECK_SECONDS = 30
FAILURES_BEFORE_RESTART = 4     # about two minutes, so a slow start or waking from sleep is left alone
STUCK_SECONDS = 180             # the ticker runs every 10 seconds
NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def is_healthy(status):
    """True if the dashboard's status says its background work is still going."""
    return status.get("tick_age", 0) < STUCK_SECONDS


def check():
    try:
        with urllib.request.urlopen(STATUS_URL, timeout=20) as response:
            return is_healthy(json.loads(response.read()))
    except (OSError, ValueError):
        return False


def next_step(healthy, running, failures):
    """Decide what to do now. Returns (action, failures), where action is "wait", "start" or "stop"."""
    if healthy:
        return "wait", 0
    if not running:
        return "start", 0
    if failures + 1 >= FAILURES_BEFORE_RESTART:
        return "stop", 0
    return "wait", failures + 1


def note(text):
    with open(LOG_FILE, "a", encoding="utf-8") as log:
        log.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')} watchdog: {text}\n")


def start_dashboard():
    if os.path.exists(LOG_FILE) and os.path.getsize(LOG_FILE) > MAX_LOG_BYTES:
        os.replace(LOG_FILE, LOG_FILE + ".old")
    note("starting the dashboard")
    with open(LOG_FILE, "a", encoding="utf-8") as log:
        return subprocess.Popen([sys.executable, os.path.join(FOLDER, "dashboard.py")], cwd=FOLDER,
                                stdin=subprocess.DEVNULL, stdout=log, stderr=log, creationflags=NO_WINDOW)


def stop_dashboard(child):
    """End the dashboard and anything it started."""
    note("the dashboard stopped answering, closing it")
    if os.name == "nt":
        subprocess.run(["taskkill", "/T", "/F", "/PID", str(child.pid)], capture_output=True,
                       creationflags=NO_WINDOW)
    else:
        child.kill()
    child.wait(timeout=30)


def main():
    os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)
    child = None
    failures = 0
    while True:
        running = child is not None and child.poll() is None
        action, failures = next_step(check(), running, failures)
        if action == "start":
            child = start_dashboard()
        elif action == "stop":
            stop_dashboard(child)
            child = None
        time.sleep(CHECK_SECONDS)


if __name__ == "__main__":
    main()
