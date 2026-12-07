"""Tests for detectors.py"""

from datetime import datetime, timedelta, timezone

from detectors import (
    busiest_window,
    find_brute_force,
    find_not_found_bursts,
    find_probe_paths,
    find_scanner_agents,
    is_failed_login,
    is_probe_path,
    scanner_name,
)

START = datetime(2026, 11, 23, 9, 0, 0, tzinfo=timezone.utc)


def make_entry(ip, seconds, method="GET", path="/", status=200, agent="Mozilla/5.0"):
    """Build a log entry by hand, the same shape parse_line gives back."""
    return {
        "ip": ip,
        "time": START + timedelta(seconds=seconds),
        "method": method,
        "path": path,
        "status": status,
        "agent": agent,
    }


# ---------- busiest_window ----------

def test_busiest_window_counts_events_close_together():
    times = [START, START + timedelta(seconds=10), START + timedelta(seconds=20)]
    count, start = busiest_window(times, 60)
    assert count == 3
    assert start == START


def test_busiest_window_drops_old_events():
    # Two events, then a long gap, then three close together
    times = [
        START,
        START + timedelta(seconds=5),
        START + timedelta(seconds=500),
        START + timedelta(seconds=505),
        START + timedelta(seconds=510),
    ]
    count, start = busiest_window(times, 60)
    assert count == 3
    assert start == START + timedelta(seconds=500)


def test_busiest_window_with_no_times():
    count, start = busiest_window([], 60)
    assert count == 0
    assert start is None


# ---------- brute force ----------

def test_failed_login_rules():
    assert is_failed_login(make_entry("192.0.2.1", 0, "POST", "/login", 401))
    assert is_failed_login(make_entry("192.0.2.1", 0, "POST", "/login", 200))
    assert is_failed_login(make_entry("192.0.2.1", 0, "GET", "/admin/login", 403))
    assert is_failed_login(make_entry("192.0.2.1", 0, "GET", "/account", 401))
    # A redirect after a POST means the login worked
    assert not is_failed_login(make_entry("192.0.2.1", 0, "POST", "/login", 302))
    # Just opening the login page is fine
    assert not is_failed_login(make_entry("192.0.2.1", 0, "GET", "/login", 200))


def test_brute_force_is_flagged():
    entries = []
    for i in range(6):
        entries.append(make_entry("192.0.2.66", i * 10, "POST", "/login", 401))
    findings = find_brute_force(entries, limit=5, window_seconds=300)
    assert len(findings) == 1
    assert findings[0]["ip"] == "192.0.2.66"
    assert findings[0]["count"] == 6


def test_brute_force_below_the_limit_is_not_flagged():
    entries = []
    for i in range(4):
        entries.append(make_entry("192.0.2.66", i * 10, "POST", "/login", 401))
    assert find_brute_force(entries, limit=5, window_seconds=300) == []


def test_slow_failed_logins_are_not_flagged():
    # Six failures, but ten minutes apart, so never five inside five minutes
    entries = []
    for i in range(6):
        entries.append(make_entry("192.0.2.66", i * 600, "POST", "/login", 401))
    assert find_brute_force(entries, limit=5, window_seconds=300) == []


def test_brute_force_keeps_ips_apart():
    # Three failures each from two IPs is six in total, but neither IP reaches five
    entries = []
    for i in range(3):
        entries.append(make_entry("192.0.2.1", i, "POST", "/login", 401))
        entries.append(make_entry("192.0.2.2", i, "POST", "/login", 401))
    assert find_brute_force(entries, limit=5, window_seconds=300) == []


# ---------- 404 bursts ----------

def test_404_burst_is_flagged():
    entries = []
    for i in range(12):
        entries.append(make_entry("203.0.113.99", i, path=f"/dir{i}/", status=404))
    findings = find_not_found_bursts(entries, limit=10, window_seconds=60)
    assert len(findings) == 1
    assert findings[0]["count"] == 12


def test_a_few_404s_are_normal():
    entries = []
    for i in range(3):
        entries.append(make_entry("198.51.100.5", i, path="/old-page", status=404))
    assert find_not_found_bursts(entries, limit=10, window_seconds=60) == []


# ---------- probe paths ----------

def test_probe_path_matching():
    assert is_probe_path("/.env")
    assert is_probe_path("/wp-admin/setup-config.php")
    assert is_probe_path("/phpMyAdmin/")
    assert is_probe_path("/.git/config?x=1")
    assert not is_probe_path("/blog/environment-notes")
    assert not is_probe_path("/")


def test_probe_paths_are_grouped_by_ip():
    entries = [
        make_entry("198.51.100.200", 0, path="/.env", status=404),
        make_entry("198.51.100.200", 600, path="/wp-admin/", status=404),
        make_entry("198.51.100.8", 30, path="/about"),
    ]
    findings = find_probe_paths(entries)
    assert len(findings) == 1
    assert findings[0]["ip"] == "198.51.100.200"
    assert findings[0]["count"] == 2
    assert "/.env" in findings[0]["detail"]


# ---------- scanner user agents ----------

def test_scanner_name():
    assert scanner_name("sqlmap/1.8.4#stable (https://sqlmap.org)") == "sqlmap"
    assert scanner_name("Mozilla/5.00 (Nikto/2.5.0) (Evasions:None)") == "nikto"
    assert scanner_name("Mozilla/5.0 (Windows NT 10.0; Win64; x64)") == ""
    assert scanner_name("") == ""


def test_scanner_agents_are_flagged():
    entries = [
        make_entry("192.0.2.150", 0, agent="sqlmap/1.8.4#stable"),
        make_entry("192.0.2.150", 1, agent="sqlmap/1.8.4#stable"),
        make_entry("198.51.100.8", 2),
    ]
    findings = find_scanner_agents(entries)
    assert len(findings) == 1
    assert findings[0]["count"] == 2
    assert "sqlmap" in findings[0]["detail"]
