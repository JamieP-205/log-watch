"""log-watch: read a web server access log and flag suspicious behaviour.

Run it from the project folder, for example:
    python log_watch.py samples/access.log
    python log_watch.py samples/access.log --report report.md --csv findings.csv

Or watch live:
    python log_watch.py /var/log/nginx/access.log --follow
    python log_watch.py --cloudflare jamie-parr
"""

import argparse
import os
import time

import detectors
import live
from log_parser import format_line, parse_line, read_log
from report import build_summary, write_markdown, write_csv


def get_options():
    """Read the options typed after python log_watch.py."""
    parser = argparse.ArgumentParser(description="Flag suspicious behaviour in a web server access log.")
    parser.add_argument("log_file", nargs="?", default="", help="the access log to read")
    parser.add_argument("--follow", action="store_true",
                        help="keep watching the log file and alert as new lines are written")
    parser.add_argument("--cloudflare", nargs="+", default=[], metavar="WORKER",
                        help="watch these Cloudflare Workers live through Cloudflare's tail")
    parser.add_argument("--wrangler-config", default="",
                        help="folder holding a different wrangler login, for Workers on another account")
    parser.add_argument("--account-id", default="",
                        help="the Cloudflare account the Workers are on, if wrangler picks the wrong one")
    parser.add_argument("--save", default="output",
                        help="folder live mode saves its alerts and requests to (default output)")
    parser.add_argument("--report", default="report.md", help="where to write the Markdown report (default report.md)")
    parser.add_argument("--csv", default="", help="also write the findings to this CSV file")
    parser.add_argument("--db", default="", help="also save the findings to this SQLite database")
    parser.add_argument("--login-limit", type=int, default=detectors.LOGIN_LIMIT,
                        help=f"failed logins that count as brute force (default {detectors.LOGIN_LIMIT})")
    parser.add_argument("--login-window", type=int, default=detectors.LOGIN_WINDOW,
                        help=f"seconds those failed logins must fall within (default {detectors.LOGIN_WINDOW})")
    parser.add_argument("--404-limit", dest="not_found_limit", type=int, default=detectors.NOT_FOUND_LIMIT,
                        help=f"404s that count as scanning (default {detectors.NOT_FOUND_LIMIT})")
    parser.add_argument("--404-window", dest="not_found_window", type=int, default=detectors.NOT_FOUND_WINDOW,
                        help=f"seconds those 404s must fall within (default {detectors.NOT_FOUND_WINDOW})")
    return parser.parse_args()


def follow_file(file_path):
    """Give back each new entry written to a log file, waiting for more when there is none.

    It starts at the end of the file, so only requests from now on are checked.
    """
    log_file = open(file_path, "r", encoding="utf-8", errors="replace")
    log_file.seek(0, 2)   # 2 means "from the end"
    try:
        while True:
            lines = live.read_new_lines(log_file)
            if len(lines) == 0:
                time.sleep(1)   # nothing new yet, wait a second
            for line in lines:
                entry = parse_line(line)
                if entry is not None:
                    yield entry
    finally:
        log_file.close()


def watch(entries, options):
    """Check each entry as it arrives, print alerts, and save both to the --save folder."""
    os.makedirs(options.save, exist_ok=True)
    alerts_path = os.path.join(options.save, "alerts.txt")
    requests_path = os.path.join(options.save, "requests.log")

    state = live.new_state(options.login_limit, options.login_window,
                           options.not_found_limit, options.not_found_window)
    alert_count = 0
    try:
        for entry in entries:
            if options.cloudflare:
                # Save Cloudflare requests as a normal log, so they can be checked again later
                with open(requests_path, "a", encoding="utf-8") as file:
                    file.write(format_line(entry) + "\n")
            for finding in live.check_entry(entry, state):
                alert_count = alert_count + 1
                line = live.format_alert(finding, entry.get("site", ""))
                print(line, flush=True)
                with open(alerts_path, "a", encoding="utf-8") as file:
                    file.write(line + "\n")
    except KeyboardInterrupt:
        pass
    print()
    print(f"Stopped. Checked {state['seen']} requests and raised {alert_count} alerts.")


def main():
    """Read the log, run the checks, print the summary and write the reports."""
    options = get_options()

    if options.cloudflare:
        # Imported here so the batch mode doesn't need anything Cloudflare related
        import cloudflare
        print("Watching " + ", ".join(options.cloudflare) + " (press Ctrl+C to stop)", flush=True)
        watch(cloudflare.tail_entries(options.cloudflare, options.wrangler_config, options.account_id), options)
        return

    if options.log_file == "":
        print("Give a log file to read, or --cloudflare and the Worker names. See --help.")
        return

    if options.follow:
        if not os.path.exists(options.log_file):
            print(f"Could not find {options.log_file}. Check the path and try again.")
            return
        print(f"Watching {options.log_file} (press Ctrl+C to stop)", flush=True)
        watch(follow_file(options.log_file), options)
        return

    try:
        entries, skipped = read_log(options.log_file)
    except FileNotFoundError:
        print(f"Could not find {options.log_file}. Check the path and try again.")
        return

    findings = detectors.run_all_checks(
        entries,
        options.login_limit,
        options.login_window,
        options.not_found_limit,
        options.not_found_window,
    )

    print(build_summary(options.log_file, entries, skipped, findings))
    print()

    write_markdown(options.report, options.log_file, entries, skipped, findings)
    print(f"Report written to {options.report}")

    if options.csv != "":
        write_csv(options.csv, findings)
        print(f"CSV written to {options.csv}")

    if options.db != "":
        # Only import SQLAlchemy when it is needed, so the main tool runs without it
        from save_db import save_findings
        saved = save_findings(options.db, options.log_file, findings)
        print(f"{saved} findings saved to {options.db}")


if __name__ == "__main__":
    main()
