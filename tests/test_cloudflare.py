"""Tests for cloudflare.py, using a hand-made copy of wrangler tail output (tests/fixtures/tail_events.txt).

Every IP in the fixture is from the documentation ranges, so there is no real visitor data here.
Nothing here talks to Cloudflare: the reconnect tests use a fake source.
"""

import threading
import urllib.error
from datetime import datetime, timezone

import cloudflare
from cloudflare import backoff, event_to_entry, explain_error, keep_connected, read_events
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


def test_cloudflare_extras_are_kept():
    entry = event_to_entry(load_events()[0])
    assert entry["host"] == "site.example.test"
    assert entry["country"] == "XX"
    assert entry["bot_category"] == ""


def test_verified_bot_category_comes_through():
    event = load_events()[0]
    event["event"]["request"]["cf"]["verifiedBotCategory"] = "Search Engine Crawler"
    event["event"]["request"]["cf"]["asOrganization"] = "Example Search"
    entry = event_to_entry(event)
    assert entry["bot_category"] == "Search Engine Crawler"
    assert entry["as_org"] == "Example Search"


# ---------- reconnecting ----------

class FakeSource:
    """Stands in for one Worker's tail. Each call to run() uses up the next planned outcome:
    an exception to raise, or "ok" to end normally, and stop is set when the plan runs out."""

    def __init__(self, plan, stop):
        self.plan = list(plan)
        self.stop = stop
        self.calls = 0

    def run(self):
        self.calls = self.calls + 1
        outcome = self.plan.pop(0)
        if len(self.plan) == 0:
            self.stop.set()
        if outcome != "ok":
            raise outcome


def run_fake(plan):
    """Run keep_connected over a fake source and return (source, health changes, waits)."""
    stop = threading.Event()
    source = FakeSource(plan, stop)
    health = []
    waits = []
    keep_connected("example-site", source.run, lambda name, state, reason: health.append((state, reason)),
                   stop, wait=waits.append)
    return source, health, waits


def test_dropped_connection_is_retried_with_growing_waits():
    source, health, waits = run_fake([OSError("network gone"), OSError("still gone"), OSError("again"), "ok"])
    assert source.calls == 4
    assert waits == [5, 10, 30]
    states = [state for state, reason in health]
    assert states.count("reconnecting") >= 2
    assert "failed" in states            # the third failure in a row shows as failed
    assert states[-1] == "stopped"


def test_failure_reason_is_shown_in_plain_words():
    source, health, waits = run_fake([OSError("offline"), "ok"])
    reasons = [reason for state, reason in health if state == "reconnecting"]
    assert "No connection to Cloudflare" in reasons[0]
    assert "Trying again in 5 s" in reasons[0]


def test_session_that_ends_normally_reconnects_straight_away():
    source, health, waits = run_fake(["ok", "ok", "ok"])
    assert source.calls == 3
    assert waits == []


def test_a_good_session_resets_the_failure_count():
    source, health, waits = run_fake([OSError("a"), "ok", OSError("b"), "ok"])
    assert waits == [5, 5]


def test_backoff_stops_growing_at_five_minutes():
    assert backoff(1) == 5
    assert backoff(100) == 300


def test_login_errors_are_explained():
    error = urllib.error.HTTPError("https://api.cloudflare.com", 401, "Unauthorized", {}, None)
    assert "refused the login" in explain_error(error)
    assert "Not logged in" in explain_error(RuntimeError("Not logged in to Cloudflare"))


def test_start_tails_uses_each_workers_own_account(monkeypatch):
    seen = []

    def fake_tail_once(worker, account, on_entry, set_health, should_end):
        seen.append((worker, account["config"]))
        stop.set()

    monkeypatch.setattr(cloudflare, "tail_once", fake_tail_once)
    stop = threading.Event()
    threads = cloudflare.start_tails(["site-a"], {"site-a": {"config": "folder-b", "id": ""}},
                                     lambda entry: None, lambda *args: None, stop, lambda: 0)
    for thread in threads:
        thread.join(2)
    assert seen == [("site-a", "folder-b")]


def proxied_event(ip="2001:db8::103", worker="example.org", extra=None, asn=13335):
    """A request that reached the Worker through another Worker, so Cloudflare's IP replaced the visitor's."""
    event = load_events()[0]
    request = event["event"]["request"]
    request["headers"] = dict(request["headers"], **{"cf-connecting-ip": ip, "cf-worker": worker}, **(extra or {}))
    request["cf"] = dict(request.get("cf", {}), asn=asn, country="GB")
    return event


def test_proxied_request_gets_a_visitor_key_instead_of_the_proxy_ip():
    entry = event_to_entry(proxied_event())
    assert entry["via"] == "example.org"
    assert entry["visitor"].startswith("example.org|GB|Mozilla/5.0")


def test_ip_passed_on_by_a_trusted_proxy_is_used(monkeypatch):
    monkeypatch.setitem(cloudflare.TRUSTED_PROXIES, "example.org", "x-client-ip")
    entry = event_to_entry(proxied_event(extra={"x-client-ip": "198.51.100.77"}))
    assert entry["ip"] == "198.51.100.77"
    assert entry["via"] == "" and entry["visitor"] == ""


def test_forwarded_ip_is_ignored_unless_the_request_came_from_cloudflare(monkeypatch):
    # Someone calling the Worker directly could send both headers themselves
    monkeypatch.setitem(cloudflare.TRUSTED_PROXIES, "example.org", "x-client-ip")
    event = proxied_event(ip="203.0.113.9", extra={"x-client-ip": "198.51.100.77"}, asn=64500)
    entry = event_to_entry(event)
    assert entry["ip"] == "203.0.113.9"
    assert entry["via"] == ""
