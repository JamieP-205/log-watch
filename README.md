# log-watch

A Python tool that watches my websites for attacks and tells me when something actually needs me. It started as an access log checker for the standard Apache and nginx formats, and that part still works from the command line. It now also runs all the time in the background as a small monitor: it reads every request to my six Cloudflare Workers as it happens, groups what it finds into incidents, sorts them by how much they matter, and pops up a notification only for the ones worth stopping for.

![The log-watch Overview in demo mode](docs/dashboard.png)

*The Overview in demo mode. Every IP and network in it is made up.*

## Why this exists

My two demo apps on Render have per-visitor rate limiting, which tells visitors apart using the `CF-Connecting-IP` header Cloudflare adds. Rate limiting stops abuse while it's happening. I wanted to understand the other side of it, going back through what actually hit a server and picking out the attacks, and I wanted a cyber project I can explain line by line.

The first version of the monitor made me pick which sites to watch and press Start, then showed a stream of alerts with no sense of which ones mattered. Almost all of them were bots asking for WordPress on sites that don't run it. This version watches everything, all the time, and does the sorting for me.

## The monitor

### Always on

The monitor is `dashboard.py`. It starts at login, watches all six sites, and serves its pages on `http://127.0.0.1:8766`, which only this computer can reach.

```powershell
python startup.py install     # start log-watch when you log in
python startup.py status
python startup.py remove      # stop it starting at login
```

`install` puts a shortcut in your Windows Startup folder that runs `.venv\Scripts\pythonw.exe watchdog.py` (pythonw has no console window). The watchdog starts the dashboard and restarts it if it stops or freezes, and the dashboard's messages go to `output/log-watch.log`. It needs no admin rights. To stop it now, use Pause in the top bar, or end the `pythonw.exe` running `watchdog.py` and then the one running `dashboard.py` in Task Manager. `start-dashboard.ps1` starts it by hand and opens the page.

How it keeps going:

- **Every site, no picking.** The list is `SITES` in `sites.py`.
- **Its own Cloudflare connection.** For each Worker it asks Cloudflare's API for a tail and reads the requests over a WebSocket, using wrangler's saved login. It doesn't run `wrangler tail`, which needed six Node processes and well over a gigabyte of memory. The monitor uses under 100 MB.
- **Reconnects on its own.** If a connection drops it waits 5, 10, 30, 60, 120 and then 300 seconds between tries. Each site shows Connected, Reconnecting or Not connected, with the reason, on the Overview.
- **Sleep and network changes.** If the laptop was asleep, or its public IP changes (a different Wi-Fi), every connection is restarted.
- **Keeps everything.** Every request is saved to `output/monitor.db` (SQLite, gitignored), for 30 days by default. You can change that in Settings.

Workers on a second Cloudflare account need that account's wrangler login. Put it in an `accounts.json` beside `dashboard.py` (it's gitignored):

```json
{
  "coast": {
    "wrangler_config": "%USERPROFILE%\\.cloudflare-coast",
    "account_id": "<account id>"
  }
}
```

### How it sorts what it finds

Every request gets a label first (`classify.py`):

| Label | Means |
|---|---|
| Expected | You, your uptime monitors, crawlers Cloudflare has verified (Googlebot, Bingbot), radio players on the stream, and anything on your expected list |
| Normal | An ordinary visitor |
| Probe | A path only bots ask for, like `/.env`, `/.git/config` or `/wp-login.php` |
| Injection | SQL injection, path traversal or script tags in the path, checked after decoding it twice, or a very long or heavily encoded path |
| Scanner | A user agent naming a tool such as sqlmap, Nikto or zgrab |
| Unusual method | Something like PROPFIND, or DELETE on a site that never uses it |
| Failed login, Server error | What they say |

Then requests are grouped into **incidents** (`incidents.py`). One incident is one visitor on one site, or one thing happening to a whole site. A scan of 300 paths is one incident, not 300 alerts. Each incident is in one of four tiers:

| Tier | What puts it there | Notifies you? |
|---|---|---|
| **Act now** | A probe that got a real answer (a 200 for `/.git/config`), password guessing, an attack-looking request that made a site fail, a site down or throwing server errors | Yes |
| **Worth a look** | An injection attempt that was refused, a fast 404 scan, a traffic spike, an unusual method that worked | No, it waits on the Incidents page |
| **Background noise** | Routine bot probes and scanners your site already turned away | No |
| **Expected** | Traffic you expect. It never becomes an incident | No |

Every incident page answers three questions in plain English: what happened, is this a problem, and what to do. It also has the example paths, status codes, network and country, a link to its requests, and buttons to acknowledge, snooze, resolve, ignore, or mark the visitor as expected.

Some rules that keep it calm:

- **Wait for a second request.** One odd request waits for three before it can notify you, unless it is already certain, like an exposed file or a failing site.
- **Act now stays put.** It stays open until you deal with it, so nothing serious disappears overnight. Everything else resolves itself after 30 quiet minutes.
- **Came back.** If the same visitor returns within a day, the old incident reopens and says so, instead of starting a new one.
- **Snooze means until it gets worse.** A snoozed incident wakes up only if it moves up a tier.
- **Fake crawlers.** A request claiming to be Googlebot that Cloudflare didn't verify is labelled as a claim, not trusted.

### Notifications

Only Act now incidents notify, and only once each. There is at most one notification every 10 minutes and six an hour; anything that arrives in between goes out together as one summary. Nothing is shown during quiet hours (23:00 to 08:00 by default), and one summary arrives when they end. Clicking a notification opens the incident.

log-watch tries a normal Windows toast first. On my laptop Windows notifications are switched off for every app by a group policy, so it falls back to its own small popup in the bottom right corner (`popup.py`, plain tkinter). Settings shows which one is in use and has a Send a test notification button.

### The screens

- **Overview:** one column, read top to bottom. First the answer (all clear, or how many things need you) with the day's totals. Then the incidents that need you, worst first. Then one table row per site: whether it is connected, when it last had a request, a 24 hour chart (visitors, expected traffic, flagged requests and server errors in 15 minute bars, with a marker for each incident) and its totals. Last, who is visiting, most flagged first.
- **Incidents:** Needs you, Act now, Worth a look, Background noise, and Resolved and ignored, filterable by site.
- **Sites:** each site's day, what is expected there, and its open incidents.
- **Requests:** every saved request, searchable by text, site, label, status and IP.
- **Settings:** quiet hours, notifications, retention, the expected list, start at login, and the original log checker.

It is black by default, with a light theme too. Colour only means something: red for Act now and server errors, amber for Worth a look, green for healthy or expected traffic. It works with the keyboard, and fits a narrow window. The pages refresh themselves every 15 seconds unless you are in the middle of something.

### Demo mode

```powershell
python dashboard.py --demo --open
```

Demo mode fills a separate database with a made-up day across all six sites: everyday visitors, radio listeners, crawlers and monitors, and a handful of planted incidents (an exposed `.git/config`, sqlmap crashing the Shopify app, a burst of server errors, a shared link, new countries). Every IP is from the documentation ranges and every network name is invented, which is how the screenshot above was made.

## The command line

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

This is the real output from the sample log:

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

It also writes a Markdown report ([example](docs/example-report.md)) and, if you ask, a CSV file or a SQLite database of the findings. The same check is on the monitor's Settings page as Check a log file.

### Live mode in the terminal

```powershell
python log_watch.py /var/log/nginx/access.log --follow
python log_watch.py --cloudflare jamie-parr
python log_watch.py --cloudflare coast-stream coast-history --wrangler-config "$env:USERPROFILE\.cloudflare-coast" --account-id <account id>
```

This prints an alert the first time an IP crosses a limit, once per check and IP, and saves to `output/` (gitignored, because it's real traffic). The monitor has replaced it for everyday use.

One thing I had to change on my own site: a Worker with static assets serves pages without running the Worker's code, so the tail never saw requests for `/.env` and the like. Setting `runWorkerFirst: true` sends every request through the Worker, which then hands pages to the assets as before.

### What the checker found on my own sites

I ran live mode for about 45 minutes on the evening of 7 December 2026 against the six Workers. It checked 373 requests, nearly all of them radio listeners and Coast's own once-a-minute song recorder, and raised two alerts. Both were bots looking for WordPress on sites that don't run it: a POST to `/xmlrpc.php` on jamieparr.dev (answered 405) and a request for `/wp-admin/install.php?step=1` on ringpull.app (answered 404). That second one came from a Cloudflare IP, so it most likely came through someone else's Worker: a reminder that the IP in a log isn't always the person behind it. Both of those are Background noise in the monitor. The real requests stay on my laptop; none of them are in this repo.

## What the original checks look for

| Check | What sets it off | Default limit |
|---|---|---|
| Brute force login | Failed logins from one IP close together. A failed login is a 401, or a POST to a login page that doesn't redirect | 5 inside 5 minutes |
| 404 burst | Lots of "not found" from one IP in a short time, which is what a tool guessing folder names looks like | 10 inside 60 seconds |
| Probe paths | Asking for paths like `/.env`, `/wp-admin`, `/phpmyadmin` or `/.git` that only bots ask for | any |
| Scanner user agent | A user agent naming a known tool such as sqlmap, Nikto or nmap | any |

The limits are constants at the top of `detectors.py` and can be changed from the command line. The monitor uses the same limits for password guessing and 404 scans.

## The sample logs

Everything in `samples/` is fake. It was generated, and every IP is from the ranges reserved for documentation (192.0.2.x, 198.51.100.x and 203.0.113.x), so there's no real visitor data in this repo.

- `access.log`: about 1,700 lines of normal browsing with five planted attacks (a brute force, a fast directory scan, a slow probe crawl, sqlmap and Nikto), one user who typed their password wrong twice and then got in (shouldn't be flagged), and two junk lines.
- `common.log`: the shorter common log format, with one brute force.
- `clean.log`: normal traffic only. It should come back with nothing.

## What it can't do

- It alerts but doesn't block anything. Blocking would mean a Cloudflare WAF rule, and a false positive would lock out a real visitor.
- It only sees requests that reach a Worker. Pages served straight from static assets, or blocked earlier by Cloudflare's own firewall, never show up. On a busy Worker Cloudflare samples the tail and skips some requests.
- It only runs while the laptop is on. Anything that happens while it is off or asleep is missed, not caught up later, because the tail is live only. Proper log storage on Cloudflare (Logpush) needs a paid plan.
- Slow attackers get under the limits: one password guess every ten minutes, or guesses spread across a botnet.
- The user agent is whatever the client says it is. Only Cloudflare's verified bot check can be trusted.
- "New country" and "traffic spike" need history to mean anything, so they stay quiet for the first hour and three days of watching a site.
- The dashboard has no login. It only listens on `127.0.0.1`, so other machines can't reach it, and changes only come as JSON, which a page on another website can't send without the browser asking first. Anyone using this computer can still open it.
- Some sites, like the radio stream and the now playing feed, are always busy. The monitor can flag one going silent (`quiet_minutes` in `sites.py`), but that is switched off until I know how quiet they get at night.

## What I'd add next

- Read Render and gunicorn logs too, for the two apps that aren't on Workers.
- Spot the same failed logins coming from lots of IPs at once.
- Check flagged IPs against a public blocklist.
- Send Act now notifications to my phone as well.
- Turn on the "site gone quiet" check once I have a week of normal traffic to set the limits from.

## How I use AI on this project

I use Claude Code to help plan, build, test and review log-watch. I decide what the monitor should do and review and test the results.

## Files

| File | What's in it |
|---|---|
| `dashboard.py` | The monitor's web pages (Flask) and how it starts |
| `monitor.py` | Keeps the monitor running: the connections, the request queue, the timer for quiet incidents, sleep and network checks |
| `cloudflare.py` | Connects to Cloudflare's tail for each Worker and turns each request into a log entry |
| `classify.py` | Labels each request |
| `incidents.py` | Groups requests into incidents and decides their tier |
| `explain.py` | Writes the "what happened, is this a problem, what to do" text |
| `notify.py`, `popup.py` | Decides when to notify and shows the toast or the popup |
| `store.py` | Saves requests, incidents and settings to SQLite with SQLAlchemy |
| `sites.py` | The six sites and what is expected on each |
| `watchdog.py` | Keeps the dashboard running: restarts it if it stops or freezes |
| `startup.py` | Adds or removes the Startup folder shortcut |
| `demo.py` | The made-up day for demo mode |
| `log_watch.py` | The command line tool, including live mode in the terminal |
| `log_parser.py`, `detectors.py`, `live.py`, `report.py`, `save_db.py` | The original log checker: reading lines, the four checks, live mode, the report and the optional database |
| `templates/`, `static/` | The pages, stylesheet and the small script that handles buttons and refreshes |
| `tests/` | 155 pytest tests, covering the labels, incidents and tiers, the expected list, every check, reconnecting with a fake connection, retention, the notification limits and the pages. They only use documentation IPs |
