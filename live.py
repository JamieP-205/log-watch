"""Live mode: check each request as it arrives and alert the moment a limit is crossed."""

import os

import detectors

# Only the last hour of requests is kept in memory. The longest window any
# check uses is 5 minutes, so an hour is plenty and stops the list growing forever.
KEEP_SECONDS = 3600


def new_state(login_limit=detectors.LOGIN_LIMIT, login_window=detectors.LOGIN_WINDOW,
              not_found_limit=detectors.NOT_FOUND_LIMIT, not_found_window=detectors.NOT_FOUND_WINDOW):
    """Return the dictionary live mode keeps between requests."""
    return {
        "entries": [],        # recent requests, oldest first
        "shown": [],          # "rule ip" pairs already alerted, so each is only shown once
        "seen": 0,            # how many requests have been checked in total
        "login_limit": login_limit,
        "login_window": login_window,
        "not_found_limit": not_found_limit,
        "not_found_window": not_found_window,
    }


def drop_old_entries(state, newest_time):
    """Remove requests older than KEEP_SECONDS from the front of the list."""
    entries = state["entries"]
    while len(entries) > 0 and (newest_time - entries[0]["time"]).total_seconds() > KEEP_SECONDS:
        entries.pop(0)


def check_entry(entry, state):
    """Add one new request to the state and return any findings that are new because of it.

    This is the whole of live mode's logic. It has no loop and no waiting,
    so the tests can feed it requests one at a time.
    """
    state["entries"].append(entry)
    state["seen"] = state["seen"] + 1
    drop_old_entries(state, entry["time"])

    findings = detectors.run_all_checks(
        state["entries"],
        state["login_limit"],
        state["login_window"],
        state["not_found_limit"],
        state["not_found_window"],
    )

    alerts = []
    for finding in findings:
        key = finding["rule"] + " " + finding["ip"]
        if key not in state["shown"]:
            state["shown"].append(key)
            alerts.append(finding)
    return alerts


def format_alert(finding, site=""):
    """Turn a finding into one line to print, such as ALERT  Probe paths  192.0.2.7  Asked for /.env"""
    time_text = finding["first_seen"].strftime("%H:%M:%S")
    line = f"ALERT {time_text}  {finding['rule']:<22} {finding['ip']:<16} {finding['detail']}"
    if site != "":
        line = line + f"  [{site}]"
    return line


def read_new_lines(log_file):
    """Return the complete lines written to an open file since the last call.

    A line the server is still halfway through writing has no newline yet,
    so it is left for next time instead of being read in two pieces.
    """
    # If the file got smaller, it was emptied or swapped for a new one
    # (log rotation), so start again from the top.
    if os.path.getsize(log_file.name) < log_file.tell():
        log_file.seek(0)

    lines = []
    while True:
        position = log_file.tell()
        line = log_file.readline()
        if line == "":
            break
        if not line.endswith("\n"):
            log_file.seek(position)
            break
        lines.append(line)
    return lines
