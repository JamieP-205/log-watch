"""Read live requests from Cloudflare Workers.

How it works (new, not from the course):
1. wrangler, Cloudflare's own command line tool, is asked for the login token
   it already saved when you ran "npx wrangler login". The token stays in memory.
2. Cloudflare's API is asked to start a "tail" for each Worker. It answers with
   a private websocket address that streams one JSON event per request.
3. Each Worker's websocket is read in its own thread. When one drops, expires
   or fails it is started again with a growing wait in between (keep_connected).

This is what "wrangler tail" does inside. Doing it here instead of running six
copies of wrangler saves about 1.5 GB of memory, because each copy of wrangler
is its own Node.js program of around 280 MB.

Each event is turned into the same dictionary that log_parser.parse_line gives
back, plus a few Cloudflare extras (country, network, verified bot), so every
check works on it unchanged.
"""

import glob
import json
import os
import queue
import shutil
import subprocess
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from urllib.parse import urlsplit

API = "https://api.cloudflare.com/client/v4"
NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)     # no black console window per command
TOKEN_MINUTES = 20          # ask wrangler for a fresh token this often
BACKOFF = [5, 10, 30, 60, 120, 300]     # seconds to wait after each failure in a row
FAILED_AFTER = 3            # this many failures in a row shows the source as failed, not reconnecting
CLOUDFLARE_ASN = 13335      # requests one Worker sends to another come from Cloudflare's own network
# Proxy Workers of ours that pass the visitor's real IP on, and the header they put it in
TRUSTED_PROXIES = {"ringpull.app": "x-ringpull-client-ip"}


# ---------- turning events into entries ----------

def event_to_entry(event):
    """Turn one tail event into a log entry dictionary, or None if it is not a web request."""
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
    time_of_request = datetime.fromtimestamp(timestamp / 1000, tz=timezone.utc)

    # Keep the path and the query, like a server log does. The domain is kept separately.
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

    # Cloudflare's own facts about the visitor
    cf = request.get("cf", {})

    # When another Worker fetches this one (a proxy in front of it), Cloudflare swaps the
    # visitor's IP for its own and adds a cf-worker header naming the proxy's zone. Every
    # visitor would then look like one IP, so use the IP our proxy passed on if there is one,
    # and otherwise tell visitors apart by country and user agent.
    via = ""
    visitor = ""
    if headers.get("cf-worker", "") != "" and cf.get("asn") == CLOUDFLARE_ASN:
        via = headers["cf-worker"]
        forwarded = headers.get(TRUSTED_PROXIES.get(via, ""), "").strip()
        if forwarded != "":
            ip = forwarded
            via = ""
        else:
            country = cf.get("country", "") or headers.get("cf-ipcountry", "")
            visitor = f"{via}|{country}|{headers.get('user-agent', '')}"

    return {
        "ip": ip,
        "via": via,                 # the proxy the request came through, if the real IP is hidden
        "visitor": visitor,         # stands in for the IP when it is hidden
        "time": time_of_request,
        "method": request.get("method", "GET"),
        "path": path,
        "status": status,
        "agent": headers.get("user-agent", ""),
        "site": event.get("scriptName", ""),
        "host": url.hostname or "",
        "country": cf.get("country", "") or headers.get("cf-ipcountry", ""),
        "asn": cf.get("asn"),
        "as_org": cf.get("asOrganization", ""),
        "bot_category": cf.get("verifiedBotCategory", ""),
    }


def read_events(lines):
    """Turn saved "wrangler tail --format json" output back into whole JSON events.

    wrangler prints each event spread over many lines, ending with a } on its
    own at the start of a line, so lines are collected until the event is complete.
    The tests use this to read tests/fixtures/tail_events.txt.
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


# ---------- the login token, from wrangler ----------

def wrangler_command():
    """Return the start of a command that runs wrangler.

    Running wrangler's own cli.js with node skips npx, which is quicker. If it
    has never been downloaded, npx fetches it.
    """
    pattern = os.path.join(os.environ.get("LOCALAPPDATA", ""), "npm-cache", "_npx", "*",
                           "node_modules", "wrangler", "wrangler-dist", "cli.js")
    found = glob.glob(pattern)
    node = shutil.which("node")
    if found and node:
        newest = max(found, key=os.path.getmtime)
        return [node, newest]
    return [shutil.which("npx") or "npx", "--yes", "wrangler"]


tokens = {}         # config folder -> (token, when it was fetched)
token_lock = threading.Lock()


def get_token(config_folder=""):
    """Return a Cloudflare login token for this wrangler login, fetching a new one every TOKEN_MINUTES."""
    with token_lock:
        saved = tokens.get(config_folder)
        if saved is not None and time.time() - saved[1] < TOKEN_MINUTES * 60:
            return saved[0]
        settings = dict(os.environ)
        if config_folder != "":
            settings["XDG_CONFIG_HOME"] = config_folder
        result = subprocess.run(wrangler_command() + ["auth", "token", "--json"], capture_output=True,
                                text=True, encoding="utf-8", errors="replace", env=settings,
                                stdin=subprocess.DEVNULL, creationflags=NO_WINDOW, timeout=90)
        start = result.stdout.find("{")
        try:
            token = json.loads(result.stdout[start:])["token"] if start >= 0 else ""
        except (ValueError, KeyError):
            token = ""
        if token == "":
            raise RuntimeError("Not logged in to Cloudflare. Run npx wrangler login, then wait a minute")
        tokens[config_folder] = (token, time.time())
        return token


def forget_token(config_folder=""):
    """Throw away a saved token, so the next call asks wrangler again."""
    with token_lock:
        tokens.pop(config_folder, None)


def call_api(token, method, path, body=None):
    """Call the Cloudflare API and return the "result" part of its answer."""
    data = None if body is None else json.dumps(body).encode("utf-8")
    request = urllib.request.Request(API + path, data=data, method=method, headers={
        "Authorization": "Bearer " + token, "Content-Type": "application/json"})
    with urllib.request.urlopen(request, timeout=20) as response:
        return json.loads(response.read())["result"]


def find_account_id(token, account_id=""):
    """Return the account to use: the one given, or the first one this login can see."""
    if account_id != "":
        return account_id
    accounts = call_api(token, "GET", "/accounts")
    if len(accounts) == 0:
        raise RuntimeError("This Cloudflare login has no accounts")
    return accounts[0]["id"]


# ---------- keeping a source connected ----------

def explain_error(error):
    """Turn an exception into a short reason to show on the dashboard."""
    if isinstance(error, urllib.error.HTTPError):
        if error.code in [401, 403]:
            return f"Cloudflare refused the login ({error.code})"
        if error.code == 404:
            return "Cloudflare could not find this Worker (404)"
        if error.code == 429:
            return "Cloudflare asked us to slow down (429)"
        return f"Cloudflare answered {error.code}"
    if isinstance(error, urllib.error.URLError) or isinstance(error, OSError):
        return "No connection to Cloudflare (offline, or the network changed)"
    if isinstance(error, subprocess.TimeoutExpired):
        return "wrangler took too long to answer"
    text = str(error).strip()
    return text[:160] if text != "" else type(error).__name__


def backoff(failures):
    """Return how many seconds to wait after this many failures in a row."""
    return BACKOFF[min(failures, len(BACKOFF)) - 1]


def keep_connected(name, connect_once, set_health, stop, wait=None):
    """Run connect_once over and over until stop is set, waiting longer after each failure.

    connect_once() runs one session. It returns normally when the session ends
    on purpose (it expired, or the computer woke from sleep) and raises when
    something went wrong. A session that worked for a minute or more resets the
    failure count, so one blip after hours of running retries in 5 seconds.
    wait is stop.wait normally; the tests pass a fake one so nothing really sleeps.
    """
    if wait is None:
        wait = stop.wait
    failures = 0
    while not stop.is_set():
        set_health(name, "connecting", "")
        started = time.monotonic()
        try:
            connect_once()
            if stop.is_set():
                break
            failures = 0
            set_health(name, "reconnecting", "Session renewed")
            continue
        except Exception as error:      # any failure means "try again later", never "give up"
            reason = explain_error(error)
        if stop.is_set():
            break
        if time.monotonic() - started >= 60:
            failures = 0
        failures = failures + 1
        delay = backoff(failures)
        state = "failed" if failures >= FAILED_AFTER else "reconnecting"
        set_health(name, state, f"{reason}. Trying again in {delay} s")
        wait(delay)
    set_health(name, "stopped", "")


def tail_once(worker, account, on_entry, set_health, should_end):
    """Open one tail for one Worker and pass each request to on_entry until should_end() says stop.

    account is {"config": wrangler config folder, "id": account id}, either can be "".
    """
    from websockets.sync.client import connect     # only needed for live sites

    try:
        token = get_token(account.get("config", ""))
        account_id = find_account_id(token, account.get("id", ""))
        tail = call_api(token, "POST", f"/accounts/{account_id}/workers/scripts/{worker}/tails", {})
    except urllib.error.HTTPError as error:
        if error.code in [401, 403]:
            forget_token(account.get("config", ""))
        raise

    # Renew a couple of minutes before Cloudflare ends the tail
    expires = datetime.fromisoformat(tail["expires_at"].replace("Z", "+00:00")).timestamp() - 120
    try:
        with connect(tail["url"], subprotocols=["trace-v1"], open_timeout=20,
                     ping_interval=20, ping_timeout=20, max_size=8 * 1024 * 1024) as websocket:
            websocket.send(json.dumps({"filters": [], "debug": False}))
            set_health(worker, "connected", "")
            while not should_end() and time.time() < expires:
                try:
                    message = websocket.recv(timeout=5)
                except TimeoutError:
                    continue
                entry = event_to_entry(json.loads(message))
                if entry is not None:
                    on_entry(entry)
    finally:
        # Tell Cloudflare we are done with this tail. If it fails, Cloudflare ends it at expires_at anyway.
        try:
            call_api(token, "DELETE", f"/accounts/{account_id}/workers/scripts/{worker}/tails/{tail['id']}")
        except Exception:
            pass


def start_tails(workers, accounts, on_entry, set_health, stop, restart_count):
    """Start one thread per Worker that keeps its tail connected until stop is set.

    accounts is {worker: {"config": ..., "id": ...}}. restart_count is a function
    returning a number that goes up when every tail should reconnect at once
    (after sleep, or when the network changes). Returns the threads.
    """
    threads = []
    for worker in workers:
        def connect_once(worker=worker):
            started_at = restart_count()
            tail_once(worker, accounts.get(worker, {}), on_entry, set_health,
                      lambda: stop.is_set() or restart_count() != started_at)

        thread = threading.Thread(target=keep_connected, args=(worker, connect_once, set_health, stop),
                                  name=f"tail-{worker}", daemon=True)
        thread.start()
        threads.append(thread)
    return threads


def tail_entries(workers, config_folder="", account_id=""):
    """Give back each request from these Workers as a log entry, for the command line's live mode."""
    events = queue.Queue()
    stop = threading.Event()
    accounts = {worker: {"config": config_folder, "id": account_id} for worker in workers}

    def say(worker, state, reason):
        if state != "connecting":
            print(f"[{worker}] {state} {reason}".rstrip(), flush=True)

    start_tails(workers, accounts, events.put, say, stop, lambda: 0)
    try:
        while True:
            yield events.get()
    finally:
        stop.set()
