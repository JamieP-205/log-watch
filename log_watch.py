"""log-watch: read a web server access log and flag suspicious behaviour.

Run it from the project folder, for example:
    python log_watch.py samples/access.log
    python log_watch.py samples/access.log --report report.md --csv findings.csv
"""

import argparse

import detectors
from log_parser import read_log
from report import build_summary, write_markdown, write_csv


def get_options():
    """Read the options typed after python log_watch.py."""
    parser = argparse.ArgumentParser(description="Flag suspicious behaviour in a web server access log.")
    parser.add_argument("log_file", help="the access log to read")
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


def main():
    """Read the log, run the checks, print the summary and write the reports."""
    options = get_options()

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
