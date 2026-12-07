"""End to end tests: run every check on the sample logs and make sure the planted attacks are found."""

from detectors import run_all_checks
from log_parser import read_log


def flagged(findings, rule):
    """Return the list of IPs that one rule flagged."""
    ips = []
    for finding in findings:
        if finding["rule"] == rule:
            ips.append(finding["ip"])
    return ips


def test_access_log_finds_every_planted_attack():
    entries, skipped = read_log("samples/access.log")
    findings = run_all_checks(entries)
    assert skipped == 2
    assert flagged(findings, "Brute force login") == ["192.0.2.66"]
    assert flagged(findings, "404 burst (scanning)") == ["203.0.113.99", "192.0.2.77"]
    assert flagged(findings, "Probe paths") == ["198.51.100.200", "192.0.2.77"]
    assert flagged(findings, "Scanner user agent") == ["192.0.2.150", "192.0.2.77"]


def test_user_who_mistyped_their_password_is_not_flagged():
    entries, skipped = read_log("samples/access.log")
    findings = run_all_checks(entries)
    for finding in findings:
        assert finding["ip"] != "198.51.100.41"


def test_common_format_log_finds_brute_force():
    entries, skipped = read_log("samples/common.log")
    findings = run_all_checks(entries)
    assert flagged(findings, "Brute force login") == ["192.0.2.44"]
    assert len(findings) == 1


def test_clean_log_has_no_findings():
    entries, skipped = read_log("samples/clean.log")
    assert run_all_checks(entries) == []


def test_tighter_limits_change_the_result():
    # With a limit of 30 failed logins, the 24 in the sample are no longer enough
    entries, skipped = read_log("samples/access.log")
    findings = run_all_checks(entries, login_limit=30)
    assert flagged(findings, "Brute force login") == []
