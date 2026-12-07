"""Tests for report.py and save_db.py"""

import csv
from datetime import datetime, timezone

from report import build_summary, count_by_rule, format_time, rules_by_ip, write_csv, write_markdown
from save_db import findings_for_ip, save_findings

TIME = datetime(2026, 11, 23, 9, 12, 0, tzinfo=timezone.utc)

FINDINGS = [
    {"rule": "Brute force login", "ip": "192.0.2.66", "count": 24, "first_seen": TIME,
     "detail": "24 failed logins within 300 seconds"},
    {"rule": "Probe paths", "ip": "192.0.2.77", "count": 5, "first_seen": TIME,
     "detail": "Asked for /.env, /admin.php"},
    {"rule": "Scanner user agent", "ip": "192.0.2.77", "count": 25, "first_seen": TIME,
     "detail": "User agent names nikto"},
]
ENTRIES = [
    {"ip": "192.0.2.66"},
    {"ip": "192.0.2.77"},
    {"ip": "192.0.2.77"},
]


def test_format_time():
    assert format_time(TIME) == "2026-11-23 09:12:00"
    assert format_time(None) == ""


def test_count_by_rule_includes_rules_with_nothing():
    counts = count_by_rule(FINDINGS)
    assert counts["Brute force login"] == 1
    assert counts["404 burst (scanning)"] == 0


def test_rules_by_ip():
    ips = rules_by_ip(FINDINGS)
    assert ips["192.0.2.77"] == ["Probe paths", "Scanner user agent"]
    assert ips["192.0.2.66"] == ["Brute force login"]


def test_summary_mentions_each_finding():
    summary = build_summary("test.log", ENTRIES, 0, FINDINGS)
    assert "Unique IPs:    2" in summary
    assert "192.0.2.66" in summary
    assert "IPs caught by more than one check" in summary


def test_summary_with_nothing_found():
    summary = build_summary("test.log", ENTRIES, 0, [])
    assert "Nothing suspicious found." in summary


def test_markdown_report(tmp_path):
    report_path = tmp_path / "report.md"
    write_markdown(report_path, "test.log", ENTRIES, 1, FINDINGS)
    text = report_path.read_text(encoding="utf-8")
    assert text.startswith("# log-watch report: test.log")
    assert "| Brute force login | 192.0.2.66 | 24 |" in text


def test_csv_keeps_commas_inside_one_cell(tmp_path):
    csv_path = tmp_path / "findings.csv"
    write_csv(csv_path, FINDINGS)
    with open(csv_path, newline="", encoding="utf-8") as file:
        rows = list(csv.reader(file))
    assert rows[0] == ["rule", "ip", "count", "first_seen", "detail"]
    assert len(rows) == 4
    # The detail has a comma in it but is still one column
    assert rows[2][4] == "Asked for /.env, /admin.php"


def test_findings_are_saved_to_sqlite(tmp_path):
    db_path = tmp_path / "findings.db"
    saved = save_findings(db_path, "test.log", FINDINGS)
    assert saved == 3
    rows = findings_for_ip(db_path, "192.0.2.77")
    assert len(rows) == 2
    assert rows[0]["rule"] == "Probe paths"
    assert rows[1]["count"] == 25
