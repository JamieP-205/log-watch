"""Tests for cloudflare.py, using a hand-made copy of wrangler tail output (tests/fixtures/tail_events.txt).

Every IP in the fixture is from the documentation ranges, so there is no real visitor data here.
"""

from datetime import datetime, timezone

from cloudflare import event_to_entry, read_events, tail_command
from detectors import run_all_checks

FIXTURE = "tests/fixtures/tail_events.txt"


def load_events():
    """Read every event from the fixture file the same way live mode reads wrangler's output."""
    with open(FIXTURE, "r", encoding="utf-8") as file:
        return list(read_events(file))


def test_read_events_joins_lines_back_into_whole_events():
    events = load_events()
    # Five events. The "Successfully created tail" message at the top is not one of them.
    assert len(events) == 5
    assert events[0]["scriptName"] == "example-site"


def test_read_events_handles_one_event_per_line():
    lines = ['{"eventTimestamp": 1, "event": {}}\n', '{"eventTimestamp": 2, "event": {}}\n']
    events = list(read_events(lines))
    assert len(events) == 2
    assert events[1]["eventTimestamp"] == 2


def test_event_becomes_the_same_dictionary_as_a_log_line():
    entry = event_to_entry(load_events()[0])
    assert entry["ip"] == "198.51.100.23"
    assert entry["time"] == datetime(2026, 12, 7, 8, 0, 1, tzinfo=timezone.utc)
    assert entry["method"] == "GET"
    assert entry["path"] == "/"
    assert entry["status"] == 200
    assert entry["agent"].startswith("Mozilla/5.0")
    assert entry["site"] == "example-site"


def test_probe_request_keeps_its_404_and_user_agent():
    entry = event_to_entry(load_events()[1])
    assert entry["ip"] == "203.0.113.50"
    assert entry["path"] == "/.env"
    assert entry["status"] == 404
    assert "zgrab" in entry["agent"]


def test_query_string_is_kept_and_domain_is_dropped():
    entry = event_to_entry(load_events()[2])
    assert entry["path"] == "/search?q=log+watch"


def test_crashed_request_counts_as_500():
    entry = event_to_entry(load_events()[3])
    assert entry["method"] == "POST"
    assert entry["status"] == 500


def test_visitor_who_hung_up_counts_as_499():
    event = load_events()[3]
    event["outcome"] = "canceled"
    assert event_to_entry(event)["status"] == 499


def test_cron_event_is_not_a_request():
    assert event_to_entry(load_events()[4]) is None


def test_event_without_visitor_ip_is_skipped():
    event = load_events()[0]
    del event["event"]["request"]["headers"]["cf-connecting-ip"]
    assert event_to_entry(event) is None


def test_checks_work_on_cloudflare_entries():
    entries = []
    for event in load_events():
        entry = event_to_entry(event)
        if entry is not None:
            entries.append(entry)
    findings = run_all_checks(entries)
    rules = []
    for finding in findings:
        assert finding["ip"] == "203.0.113.50"
        rules.append(finding["rule"])
    assert rules == ["Probe paths", "Scanner user agent"]


def test_tail_command_asks_wrangler_for_json():
    command = tail_command("example-site")
    assert command[-4:] == ["tail", "example-site", "--format", "json"]
