# log-watch

A small Python tool that reads a web server's access log and flags anything that looks like an attack. It works on the standard Apache and nginx log formats and writes a short report you can read in a minute. It also has a live mode that watches a growing log file, or my own sites on Cloudflare Workers, and alerts the moment something crosses a limit, and a small local web dashboard so none of it needs the terminal.

## Why this exists

My two demo apps on Render have per-visitor rate limiting, which tells visitors apart using the `CF-Connecting-IP` header Cloudflare adds. Rate limiting stops abuse while it's happening. I wanted to understand the other side of it, going back through what actually hit a server and picking out the attacks, and I wanted a cyber project I can explain line by line.

## Run it

You need Python 3.10 or newer.

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python log_watch.py samples/access.log
```

Options:

```powershell
python log_watch.py samples/access.log --report report.md --csv findings.csv
python log_watch.py samples/access.log --login-limit 10 --login-window 120
python log_watch.py samples/access.log --db findings.db
python log_watch.py --help
```

Run the tests with:

```powershell
python -m pytest
```

## What you get

This is the real output from the sample log, copied from my terminal:

```
log-watch summary for samples/access.log
============================================================
Lines read:    1684
Lines skipped: 2
Unique IPs:    79

Findings by check
  Brute force login          1
  404 burst (scanning)       2
  Probe paths                2
  Scanner user agent         2

Findings
  Check                  IP               Count  First seen           Detail
  Brute force login      192.0.2.66          24  2026-11-23 09:12:00  24 failed logins within 300 seconds
  404 burst (scanning)   203.0.113.99        43  2026-11-23 10:30:00  43 missing pages within 60 seconds
  404 burst (scanning)   192.0.2.77          21  2026-11-23 12:20:00  21 missing pages within 60 seconds
  Probe paths            198.51.100.200      12  2026-11-23 08:40:00  Asked for /wp-login.php, /wp-admin/, /.env, /phpmyadmin/, /.git/config
  Probe paths            192.0.2.77           5  2026-11-23 12:20:00  Asked for /cgi-bin/test.cgi, /admin.php, /server-status, /.env, /cgi-bin/printenv
  Scanner user agent     192.0.2.150          8  2026-11-23 11:45:00  User agent names sqlmap
  Scanner user agent     192.0.2.77          25  2026-11-23 12:20:00  User agent names nikto

IPs caught by more than one check
  192.0.2.77       404 burst (scanning), Probe paths, Scanner user agent

Report written to report.md
```

It also writes a Markdown report ([example](docs/example-report.md)) and, if you ask, a CSV file or a SQLite database of the findings.

## Live mode

Live mode checks each request as it arrives and prints an alert the first time an IP crosses a limit, once per check and IP. Press Ctrl+C to stop it.

Follow a log file that a server is still writing to:

```powershell
python log_watch.py /var/log/nginx/access.log --follow
```

Watch Cloudflare Workers live. This runs `wrangler tail` for each Worker, so wrangler has to be logged in to the account the Workers are on:

```powershell
python log_watch.py --cloudflare jamie-parr
python log_watch.py --cloudflare coast-stream coast-history --wrangler-config "$env:APPDATA\xdg.config-coast" --account-id <account id>
```

`--wrangler-config` points at a second wrangler login, for Workers on another account, and `--account-id` says which account to use. Each request is turned into the same dictionary a log line becomes (the visitor's IP comes from the `CF-Connecting-IP` header), so all four checks work on it unchanged.

Live mode saves to `output/`, which is gitignored because it's real traffic: `alerts.txt`, and for Cloudflare a `requests.log` in the normal combined format, so you can run the full report on it afterwards with `python log_watch.py output/requests.log`.

Replaying the sample log into a file while live mode follows it gives:

```
Watching live.log (press Ctrl+C to stop)
ALERT 08:40:00  Probe paths            198.51.100.200   Asked for /wp-login.php
ALERT 09:12:00  Brute force login      192.0.2.66       5 failed logins within 300 seconds
ALERT 10:30:00  404 burst (scanning)   203.0.113.99     10 missing pages within 60 seconds
ALERT 11:45:00  Scanner user agent     192.0.2.150      User agent names sqlmap
ALERT 12:20:00  Scanner user agent     192.0.2.77       User agent names nikto
ALERT 12:20:00  Probe paths            192.0.2.77       Asked for /cgi-bin/test.cgi
ALERT 12:20:00  404 burst (scanning)   192.0.2.77       10 missing pages within 60 seconds
```

The counts are the limits (5, 10), not the totals: live mode tells you the moment someone crosses the line, and the normal report tells you the whole story afterwards.

One thing I had to change on my own site: a Worker with static assets serves pages without running the Worker's code, so `wrangler tail` never saw requests for `/.env` and the like. Setting `runWorkerFirst: true` sends every request through the Worker, which then hands pages to the assets as before.

### What it found on my own sites

I ran it for about 45 minutes on the evening of 7 December 2026 against six Workers: this portfolio, three of Coast Internet Radio's (the stream, the song history and now playing), and Ringpull's two. It checked 373 requests, nearly all of them radio listeners and Coast's own once-a-minute song recorder, and raised two alerts. Both were bots looking for WordPress on sites that don't run it:

- 19 minutes in, a POST to `/xmlrpc.php` on jamieparr.dev, with a user agent claiming to be Jetpack. `xmlrpc.php` is WordPress's remote login endpoint and a favourite for password guessing. The site answered 405.
- 25 minutes in, a request for `/wp-admin/install.php?step=1` on ringpull.app. That's a bot looking for a WordPress site that was never finished being set up, so it can take it over. It got a 404. The IP it came from belongs to Cloudflare itself, so the request most likely came through someone else's Worker: a reminder that the IP in a log isn't always the person behind it.

No brute force, no 404 bursts and no named scanner tools in that window. On small sites the background noise is mostly one-off probes, so the probe path check is the one that earns its keep. The real requests stay on my laptop; none of them are in this repo.

## Dashboard

![The log-watch dashboard replaying the sample log](docs/dashboard.png)

The dashboard is a small Flask app that runs on your own computer and only listens on `127.0.0.1`. It has three pages:

- **Live**: tick the sites to watch and press Start watching. It shows requests per site, alerts newest first (time, check, IP, site and detail) and the latest requests. The page asks the app for new numbers every 2.5 seconds with a plain `fetch`, and Stop ends every `wrangler tail` process.
- **Check a log**: run the four checks over a sample log or a file of your own and get the same summary as the command line, plus a CSV download.
- **History**: every alert the Live page has raised, saved to SQLite with `save_db.py`.

Start it with:

```powershell
python dashboard.py --open
```

or double-click `start-dashboard.ps1` (right-click, Run with PowerShell). It uses port 8766. `python dashboard.py --demo` replays the fake sample log instead of watching real sites, which is how the screenshot above was made.

Workers on a second Cloudflare account need that account's wrangler login. Put it in an `accounts.json` beside `dashboard.py` (it's gitignored):

```json
{
  "coast": {
    "wrangler_config": "%APPDATA%\\xdg.config-coast",
    "account_id": "<account id>"
  }
}
```

The list of sites, and which account each is on, is `SITES` at the top of `dashboard.py`.

## What it checks

| Check | What sets it off | Default limit |
|---|---|---|
| Brute force login | Failed logins from one IP close together. A failed login is a 401, or a POST to a login page that doesn't redirect | 5 inside 5 minutes |
| 404 burst | Lots of "not found" from one IP in a short time, which is what a tool guessing folder names looks like | 10 inside 60 seconds |
| Probe paths | Asking for paths like `/.env`, `/wp-admin`, `/phpmyadmin` or `/.git` that only bots ask for | any |
| Scanner user agent | A user agent naming a known tool such as sqlmap, Nikto or nmap | any |

The limits are constants at the top of `detectors.py` and can be changed from the command line.

## The sample logs

Everything in `samples/` is fake. It was generated, and every IP is from the ranges reserved for documentation (192.0.2.x, 198.51.100.x and 203.0.113.x), so there's no real visitor data in this repo.

- `access.log`: about 1,700 lines of normal browsing with five planted attacks (a brute force, a fast directory scan, a slow probe crawl, sqlmap and Nikto), one user who typed their password wrong twice and then got in (shouldn't be flagged), and two junk lines.
- `common.log`: the shorter common log format, with one brute force.
- `clean.log`: normal traffic only. It should come back with nothing.

## What it can't do

- It only catches attackers who are fast enough or obvious enough. Someone guessing one password every ten minutes, or spreading guesses across a botnet, gets under the limits.
- The user agent is whatever the client says it is, so any tool can pretend to be Chrome.
- "A POST to a login page that doesn't redirect is a failure" fits most sites but not all. A site that answers good logins with 200 would need that rule changed.
- If the server sits behind Cloudflare or a load balancer, the IP in the log might be the proxy's, not the visitor's. The server has to log the real one (for example from `CF-Connecting-IP`) for any of this to mean anything.
- It reads the line by splitting on quotes, so a user agent with an escaped quote inside it would be read wrong.
- It alerts but doesn't block anything. Blocking would mean a Cloudflare WAF rule or a firewall change, and a false positive would lock out a real visitor.
- Live mode keeps its alert-once list and the last hour of requests in memory, so restarting it forgets what it has already seen.
- `wrangler tail` only sees requests that reach a Worker. Pages served straight from static assets, or blocked earlier by Cloudflare's own firewall, never show up. On a busy Worker it also drops into sampling and skips some requests.
- The dashboard has no login. It only listens on `127.0.0.1`, so other machines can't reach it, but anyone using this computer can.
- `wrangler tail` is for watching, not keeping. Proper log storage on Cloudflare (Logpush) needs a paid plan, so live mode saves its own copy instead.

## What I'd add next

- Read Render and gunicorn logs directly. Render's log API needs an API key, so that's a separate step.
- Spot the same failed logins coming from lots of IPs at once.
- Send live alerts somewhere I'd actually see them, like an email or a phone notification, instead of only the dashboard or the terminal.
- Keep running counts per IP in live mode instead of re-checking the last hour on every request, so it scales to a busy site.
- Show a chart of requests over time on the Live page.
- Check flagged IPs against a public blocklist.

## Files

| File | What's in it |
|---|---|
| `log_watch.py` | The command line tool you run, including the live mode loop |
| `log_parser.py` | Turns each log line into a dictionary |
| `detectors.py` | The four checks |
| `live.py` | Live mode: checks one new request at a time and remembers what it has already alerted |
| `cloudflare.py` | Runs `wrangler tail` and turns each Cloudflare Worker request into a log entry |
| `report.py` | The console summary, Markdown report and CSV |
| `save_db.py` | Optional: saves findings to SQLite with SQLAlchemy, and reads them back for the History page |
| `dashboard.py` | The local web dashboard (Flask): Live, Check a log and History |
| `templates/`, `static/` | The dashboard's pages, stylesheet and the small script that refreshes the Live page |
| `start-dashboard.ps1` | Starts the dashboard without the terminal and opens it in your browser |
| `tests/` | 74 pytest tests, including the dashboard's pages and start and stop with wrangler swapped for a fake, and a hand-made `wrangler tail` sample that only uses documentation IPs |
