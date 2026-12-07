# log-watch

A small Python tool that reads a web server's access log and flags anything that looks like an attack. It works on the standard Apache and nginx log formats and writes a short report you can read in a minute.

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
- It reads a finished log file. It doesn't watch a live one or block anything.

## What I'd add next

- Read Render and gunicorn logs directly.
- Spot the same failed logins coming from lots of IPs at once.
- A small Flask page to browse the saved findings.
- Check flagged IPs against a public blocklist.
- Watch a live log and alert, more like fail2ban.

## Files

| File | What's in it |
|---|---|
| `log_watch.py` | The command line tool you run |
| `log_parser.py` | Turns each log line into a dictionary |
| `detectors.py` | The four checks |
| `report.py` | The console summary, Markdown report and CSV |
| `save_db.py` | Optional: saves findings to SQLite with SQLAlchemy |
| `tests/` | 35 pytest tests |
