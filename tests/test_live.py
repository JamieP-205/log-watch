"""Tests for live.py and the save format in log_parser.py"""

from datetime import datetime, timedelta, timezone

from live import check_entry, format_alert, new_state, read_new_lines, KEEP_SECONDS
from log_parser import format_line, parse_line

START = datetime(2026, 12, 7, 9, 0, 0, tzinfo=timezone.utc)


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


# ---------- check_entry ----------

def test_normal_request_raises_no_alert():
    state = new_state()
    assert check_entry(make_entry("198.51.100.1", 0), state) == []
    assert state["seen"] == 1


def test_probe_alerts_on_the_first_request():
    state = new_state()
    alerts = check_entry(make_entry("203.0.113.5", 0, path="/.env", status=404), state)
    assert len(alerts) == 1
    assert alerts[0]["rule"] == "Probe paths"
    assert alerts[0]["ip"] == "203.0.113.5"


def test_same_rule_and_ip_only_alerts_once():
    state = new_state()
    check_entry(make_entry("203.0.113.5", 0, path="/.env", status=404), state)
    alerts = check_entry(make_entry("203.0.113.5", 1, path="/.git/config", status=404), state)
    assert alerts == []


def test_brute_force_alerts_when_the_limit_is_crossed_not_before():
    state = new_state(login_limit=5, login_window=300)
    for second in range(4):
        alerts = check_entry(make_entry("192.0.2.9", second, method="POST", path="/login", status=401), state)
        assert alerts == []
    alerts = check_entry(make_entry("192.0.2.9", 4, method="POST", path="/login", status=401), state)
    assert len(alerts) == 1
    assert alerts[0]["rule"] == "Brute force login"
    assert alerts[0]["count"] == 5


def test_404_burst_uses_the_limits_given():
    state = new_state(not_found_limit=3, not_found_window=60)
    alerts = []
    for second in range(3):
        alerts = check_entry(make_entry("192.0.2.20", second, path=f"/page{second}", status=404), state)
    assert len(alerts) == 1
    assert alerts[0]["rule"] == "404 burst (scanning)"


def test_old_requests_are_dropped_from_memory():
    state = new_state()
    check_entry(make_entry("198.51.100.1", 0), state)
    check_entry(make_entry("198.51.100.2", KEEP_SECONDS + 10), state)
    assert len(state["entries"]) == 1
    assert state["seen"] == 2


def test_format_alert_shows_rule_ip_and_site():
    state = new_state()
    finding = check_entry(make_entry("203.0.113.5", 0, path="/.env", status=404), state)[0]
    line = format_alert(finding, "example-site")
    assert line.startswith("ALERT 09:00:00")
    assert "Probe paths" in line
    assert "203.0.113.5" in line
    assert line.endswith("[example-site]")


# ---------- read_new_lines (the follow helper) ----------

def test_read_new_lines_only_returns_new_complete_lines(tmp_path):
    log_path = tmp_path / "access.log"
    log_path.write_text("old line\n", encoding="utf-8")
    with open(log_path, "r", encoding="utf-8") as log_file:
        log_file.seek(0, 2)
        assert read_new_lines(log_file) == []

        with open(log_path, "a", encoding="utf-8") as writer:
            writer.write("first\nsecond half")
        # "second half" has no newline yet, so it is held back
        assert read_new_lines(log_file) == ["first\n"]

        with open(log_path, "a", encoding="utf-8") as writer:
            writer.write(" done\n")
        assert read_new_lines(log_file) == ["second half done\n"]


def test_read_new_lines_starts_again_after_the_log_is_emptied(tmp_path):
    log_path = tmp_path / "access.log"
    log_path.write_text("a long first line that makes the file big\n", encoding="utf-8")
    with open(log_path, "r", encoding="utf-8") as log_file:
        log_file.seek(0, 2)
        log_path.write_text("new\n", encoding="utf-8")
        assert read_new_lines(log_file) == ["new\n"]


# ---------- format_line ----------

def test_format_line_reads_back_the_same():
    entry = make_entry("192.0.2.44", 0, method="POST", path="/login?next=/", status=401, agent='curl/8.0 "test"')
    back = parse_line(format_line(entry))
    assert back["ip"] == "192.0.2.44"
    assert back["time"] == entry["time"]
    assert back["method"] == "POST"
    assert back["path"] == "/login?next=/"
    assert back["status"] == 401
    assert back["agent"] == "curl/8.0 'test'"
