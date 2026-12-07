"""Tests for log_parser.py"""

from log_parser import parse_line, parse_time, read_log

COMBINED_LINE = (
    '192.0.2.10 - - [23/Nov/2026:09:12:00 +0000] "POST /login HTTP/1.1" 401 61 '
    '"-" "python-requests/2.32.3"'
)
COMMON_LINE = '198.51.100.7 - - [23/Nov/2026:08:03:03 +0000] "GET /about HTTP/1.1" 200 4574'


def test_combined_line_is_read():
    entry = parse_line(COMBINED_LINE)
    assert entry["ip"] == "192.0.2.10"
    assert entry["method"] == "POST"
    assert entry["path"] == "/login"
    assert entry["status"] == 401
    assert entry["agent"] == "python-requests/2.32.3"


def test_time_is_turned_into_a_datetime():
    entry = parse_line(COMBINED_LINE)
    assert entry["time"].hour == 9
    assert entry["time"].minute == 12
    assert entry["time"].day == 23


def test_common_line_has_no_agent():
    entry = parse_line(COMMON_LINE)
    assert entry["ip"] == "198.51.100.7"
    assert entry["status"] == 200
    assert entry["agent"] == ""


def test_blank_line_gives_none():
    assert parse_line("") is None
    assert parse_line("   \n") is None


def test_junk_request_gives_none():
    # A TLS handshake sent to the plain HTTP port is logged like this
    line = '192.0.2.200 - - [23/Nov/2026:13:03:00 +0000] "\\x16\\x03\\x01" 400 157 "-" "-"'
    assert parse_line(line) is None


def test_bad_status_gives_none():
    line = '192.0.2.1 - - [23/Nov/2026:13:03:00 +0000] "GET / HTTP/1.1" abc 157'
    assert parse_line(line) is None


def test_bad_time_gives_none():
    assert parse_time("not a time") is None
    line = '192.0.2.1 - - [yesterday] "GET / HTTP/1.1" 200 157'
    assert parse_line(line) is None


def test_read_log_counts_skipped_lines(tmp_path):
    log_file = tmp_path / "test.log"
    log_file.write_text(COMBINED_LINE + "\n" + "rubbish line\n" + "\n" + COMMON_LINE + "\n")
    entries, skipped = read_log(log_file)
    assert len(entries) == 2
    assert skipped == 1
