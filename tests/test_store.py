"""Tests for store.py: saving, searching, the chart counts and retention."""

from datetime import timedelta

import incidents
import store
from helpers import START, make_entry

NORMAL = {"kind": "normal", "note": ""}
PROBE = {"kind": "probe", "note": "Asked for /.env"}


def setup_function(function):
    store.open_db(":memory:")


def teardown_function(function):
    store.close_db()


def test_requests_are_saved_and_searchable():
    store.add_request(make_entry(path="/projects"), NORMAL)
    store.add_request(make_entry(ip="203.0.113.7", path="/.env", status=404, seconds=1), PROBE)
    rows, total = store.search_requests()
    assert total == 2
    assert rows[0]["path"] == "/.env"            # newest first
    assert store.search_requests(text=".env")[1] == 1
    assert store.search_requests(kind="probe")[1] == 1
    assert store.search_requests(status="4xx")[1] == 1
    assert store.search_requests(ip="203.0.113.7")[0][0]["kind"] == "probe"


def test_timeline_splits_into_the_four_chart_parts():
    store.add_request(make_entry(), NORMAL)
    store.add_request(make_entry(status=500), {"kind": "error", "note": ""})
    store.add_request(make_entry(), {"kind": "expected", "note": "You"})
    store.add_request(make_entry(path="/.env", status=404), PROBE)
    counts = store.timeline(START - timedelta(hours=1))["example-site"]
    bucket = list(counts.values())[0]
    assert bucket == {"expected": 1, "normal": 1, "flagged": 1, "errors": 1}


def test_top_sources_put_flagged_first_and_leave_out_expected():
    for second in range(5):
        store.add_request(make_entry(ip="198.51.100.1", seconds=second), NORMAL)
    store.add_request(make_entry(ip="203.0.113.7", path="/.env"), PROBE)
    store.add_request(make_entry(ip="192.0.2.1"), {"kind": "expected", "note": "You"})
    sources = store.top_sources(START - timedelta(hours=1))
    assert [source["ip"] for source in sources] == ["203.0.113.7", "198.51.100.1"]


def test_incident_round_trip():
    incident = incidents.new_incident("source|example-site|203.0.113.7", "source", make_entry(ip="203.0.113.7"))
    incident["signals"] = {"probe": "noise"}
    store.save_incident(incident)
    assert incident["id"] is not None
    incident["state"] = "acknowledged"
    store.save_incident(incident)
    loaded = store.get_incident(incident["id"])
    assert loaded["state"] == "acknowledged"
    assert loaded["signals"] == {"probe": "noise"}
    assert loaded["first_seen"] == START


def test_incidents_are_listed_most_serious_first():
    for tier, ip in [("noise", "192.0.2.1"), ("act", "192.0.2.2"), ("look", "192.0.2.3")]:
        incident = incidents.new_incident(f"source|s|{ip}", "source", make_entry(ip=ip))
        incident["tier"] = tier
        store.save_incident(incident)
    assert [found["tier"] for found in store.list_incidents()] == ["act", "look", "noise"]


def test_retention_deletes_only_old_requests():
    store.add_request(make_entry(), NORMAL)
    store.add_request(make_entry(seconds=40 * 86400), NORMAL)
    gone = store.prune(30, now=START + timedelta(days=41))
    assert gone == 1
    assert store.search_requests()[1] == 1


def test_settings_have_defaults_and_can_change():
    assert store.get_settings()["retention_days"] == 30
    store.set_setting("quiet_start", "22:00")
    assert store.get_settings()["quiet_start"] == "22:00"


def test_expected_rules():
    store.add_rule("ip", "203.0.113.5", "My phone")
    rules = store.list_rules()
    assert rules[0]["value"] == "203.0.113.5"
    store.delete_rule(rules[0]["id"])
    assert store.list_rules() == []
