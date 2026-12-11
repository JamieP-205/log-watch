"""Tests for monitor.py: the whole path from a request to a notification, without showing anything."""

from datetime import timedelta

import monitor
import store
from helpers import make_entry


def setup_function(function):
    store.open_db(":memory:")
    monitor.reset()


def teardown_function(function):
    store.close_db()


def test_ordinary_noise_never_queues_a_notification():
    for second in range(60):
        monitor.handle_entry(make_entry(ip=f"203.0.113.{second + 1}", seconds=second, path="/.env", status=404,
                                        site="jamie-parr"))
        monitor.handle_entry(make_entry(ip="198.51.100.1", seconds=second, site="jamie-parr"))
    assert monitor.state["notifier"]["waiting"] == []
    assert store.search_requests()[1] == 120


def test_exposed_probe_queues_exactly_one_notification():
    for second in range(3):
        monitor.handle_entry(make_entry(ip="203.0.113.7", seconds=second, path="/.git/config", status=200,
                                        site="jamie-parr"))
    waiting = monitor.state["notifier"]["waiting"]
    assert len(waiting) == 1
    assert "/.git/config" in waiting[0]["title"]


def test_requests_link_to_their_incident():
    monitor.handle_entry(make_entry(ip="203.0.113.7", path="/.env", status=404, site="jamie-parr"))
    rows, total = store.search_requests()
    assert rows[0]["incident_id"] is not None


def quiet_ticker(monkeypatch, ip):
    """Stop tick_once going online or pruning during a test."""
    monkeypatch.setattr(monitor, "my_public_ip", lambda: ip)
    monitor.state["last_prune"] = 10 ** 12


def test_sleep_is_noticed_and_every_source_reconnects(monkeypatch):
    quiet_ticker(monkeypatch, "")
    monitor.state["last_ip_check"] = 10 ** 12
    monitor.state["last_tick"] = monitor.time.time() - 600     # ten minutes since the last tick
    monitor.tick_once()
    assert monitor.state["restarts"] == 1


def test_network_change_reconnects_and_remembers_your_ip(monkeypatch):
    quiet_ticker(monkeypatch, "198.51.100.77")
    monitor.state["my_ips"] = ["198.51.100.70"]
    monitor.tick_once()
    assert monitor.state["restarts"] == 1
    assert monitor.state["my_ips"][0] == "198.51.100.77"
    label = monitor.handle_entry(make_entry(ip="198.51.100.77", path="/.env", site="jamie-parr"))
    assert label["kind"] == "expected"


def test_queued_notification_is_delivered_by_the_ticker(monkeypatch):
    quiet_ticker(monkeypatch, "")
    shown = []
    monkeypatch.setattr(monitor.notify, "show_message", lambda message, tier="act": shown.append(message) or "test")
    monkeypatch.setattr(monitor.notify, "in_quiet_hours", lambda now, start, end: False)
    for second in range(3):
        monitor.handle_entry(make_entry(ip="203.0.113.7", seconds=second, path="/.git/config", status=200,
                                        site="jamie-parr"))
    monitor.tick_once()
    assert len(shown) == 1
    assert monitor.state["sent"][0]["method"] == "test"


def test_health_is_tracked_per_source():
    monitor.set_health("jamie-parr", "reconnecting", "No connection to Cloudflare. Trying again in 5 s")
    assert monitor.state["health"]["jamie-parr"]["state"] == "reconnecting"
    monitor.handle_entry(make_entry(site="jamie-parr"))
    assert monitor.state["health"]["jamie-parr"]["requests"] == 1


def test_a_site_that_stays_disconnected_raises_one_alert_and_then_clears():
    monitor.state["demo"] = True        # no real network call for "am I online?"
    monitor.set_health("jamie-parr", "failed", "Not logged in")
    monitor.set_health("jamie-parr", "connecting", "")      # a retry does not restart the clock
    began = monitor.state["health"]["jamie-parr"]["down_since"]
    monitor.check_unwatched(began + timedelta(minutes=5))
    assert monitor.state["notifier"]["waiting"] == []
    monitor.check_unwatched(began + timedelta(minutes=11))
    monitor.check_unwatched(began + timedelta(minutes=12))
    assert len(monitor.state["notifier"]["waiting"]) == 1
    assert len(store.list_incidents(tiers=["act"], states=["open"])) == 1
    monitor.set_health("jamie-parr", "connected", "")
    monitor.check_unwatched(began + timedelta(minutes=13))
    assert store.list_incidents(tiers=["act"], states=["open"]) == []
