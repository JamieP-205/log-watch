"""Read live requests from Cloudflare Workers with wrangler tail.

wrangler tail <worker> --format json prints one JSON event for every request
the Worker handles. Each event is turned into the same dictionary that
log_parser.parse_line gives back, so every check works on it unchanged.
"""

import json
import os
import queue
import shutil
import subprocess
import sys
import threading
from datetime import datetime, timezone
from urllib.parse import urlsplit

# Stops a black console window opening for each wrangler process on Windows
NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def event_to_entry(event):
    """Turn one wrangler tail event into a log entry dictionary, or None if it is not a web request."""
    # Cron triggers and other events have no request in them
    request = event.get("event", {}).get("request")
    if request is None:
        return None

    headers = request.get("headers", {})
    # Cloudflare puts the visitor's real IP in this header
    ip = headers.get("cf-connecting-ip", "")
    if ip == "":
        return None

    # eventTimestamp is milliseconds since 1 January 1970, in UTC
    timestamp = event.get("eventTimestamp")
    if timestamp is None:
        return None
    time = datetime.fromtimestamp(timestamp / 1000, tz=timezone.utc)

    # Keep the path and the query, like a server log does, but not the domain
    url = urlsplit(request.get("url", ""))
    path = url.path
    if path == "":
        path = "/"
    if url.query != "":
        path = path + "?" + url.query

    # With no response, either the visitor hung up first ("canceled") or the
    # Worker crashed and they got a 500 error page. 499 is the code nginx logs
    # for "the client closed the connection".
    response = event.get("event", {}).get("response")
    if response is not None and "status" in response:
        status = response["status"]
    elif event.get("outcome") == "canceled":
        status = 499
    else:
        status = 500

    return {
        "ip": ip,
        "time": time,
        "method": request.get("method", "GET"),
        "path": path,
        "status": status,
        "agent": headers.get("user-agent", ""),
        "site": event.get("scriptName", ""),
    }


def read_events(lines):
    """Turn lines of wrangler tail output back into whole JSON events.

    wrangler prints each event spread over many lines, ending with a } on its
    own at the start of a line, so lines are collected until the event is complete.
    """
    buffer = ""
    for line in lines:
        if buffer == "" and not line.startswith("{"):
            continue    # a message from wrangler, not part of an event
        buffer = buffer + line
        if line.rstrip().endswith("}") and not line.startswith(" "):
            try:
                event = json.loads(buffer)
            except ValueError:
                continue    # not finished yet, keep reading
            buffer = ""
            yield event


def tail_command(worker):
    """Return the command that streams one Worker's requests."""
    npx = shutil.which("npx")
    if npx is None:
        npx = "npx"
    return [npx, "--yes", "wrangler", "tail", worker, "--format", "json"]


def error_output():
    """Where wrangler's own messages go. Normally the terminal, but with pythonw
    (no console window) there is no terminal, so they are thrown away instead."""
    if sys.stderr is None:
        return subprocess.DEVNULL
    return None


def read_worker(process, events):
    """Read one wrangler process's output and put each event on the shared queue."""
    for event in read_events(process.stdout):
        events.put(event)
    events.put(None)    # tells tail_entries this Worker has stopped


def tail_entries(workers, config_folder="", account_id="", processes=None):
    """Start wrangler tail for each Worker and give back each request as a log entry.

    Each Worker gets its own wrangler process and its own thread, and they all
    put events on one queue, so one slow Worker doesn't hold up the others.
    config_folder picks a different wrangler login, for Workers on another account,
    and account_id says which account to use when a login can see more than one.
    processes is an optional list the wrangler processes are added to, so the
    dashboard can stop them from another thread.
    """
    settings = dict(os.environ)
    if config_folder != "":
        settings["XDG_CONFIG_HOME"] = config_folder
    if account_id != "":
        settings["CLOUDFLARE_ACCOUNT_ID"] = account_id

    if processes is None:
        processes = []

    events = queue.Queue()
    for worker in workers:
        process = subprocess.Popen(tail_command(worker), stdout=subprocess.PIPE,
                                   text=True, encoding="utf-8", errors="replace", env=settings,
                                   stdin=subprocess.DEVNULL, stderr=error_output(), creationflags=NO_WINDOW)
        processes.append(process)
        thread = threading.Thread(target=read_worker, args=(process, events), daemon=True)
        thread.start()

    running = len(workers)
    try:
        while running > 0:
            event = events.get()
            if event is None:
                running = running - 1
                continue
            entry = event_to_entry(event)
            if entry is not None:
                yield entry
    finally:
        stop_processes(processes)


def stop_processes(processes):
    """End every wrangler process that is still running.

    On Windows npx is a .cmd file, so wrangler runs as a child of cmd.exe and
    terminate() would only end cmd.exe. taskkill /T ends the whole tree.
    """
    for process in processes:
        if process.poll() is not None:
            continue    # already finished
        if os.name == "nt":
            subprocess.run(["taskkill", "/PID", str(process.pid), "/T", "/F"],
                           capture_output=True, creationflags=NO_WINDOW)
        else:
            process.terminate()
