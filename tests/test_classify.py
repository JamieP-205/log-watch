"""Tests for classify.py: what each request is labelled."""

from classify import classify_request, injection_reason, matches_rule, probe_reason
from helpers import APP, STREAM, WEBSITE, make_entry


def kind_of(entry, site=WEBSITE, my_ips=(), rules=()):
    return classify_request(entry, site, my_ips, rules)["kind"]


def test_ordinary_visit_is_normal():
    assert kind_of(make_entry()) == "normal"


def test_probe_paths_are_probes():
    assert kind_of(make_entry(path="/.env", status=404)) == "probe"
    assert kind_of(make_entry(path="/blog/wp-login.php", status=404)) == "probe"
    assert kind_of(make_entry(path="/.git/config")) == "probe"
    assert probe_reason("/projects") == ""


def test_injection_patterns_are_caught_even_when_encoded():
    assert kind_of(make_entry(path="/search?q=1%27%20UNION%20SELECT%20password")) == "injection"
    assert kind_of(make_entry(path="/static/..%2f..%2fetc/passwd")) == "injection"
    assert kind_of(make_entry(path="/x?q=%253Cscript%253E")) == "injection"      # encoded twice
    assert injection_reason("/a" * 600) != ""
    assert injection_reason("/projects?page=2") == ""


def test_scanner_user_agent_wins_over_the_path():
    assert kind_of(make_entry(agent="sqlmap/1.8", path="/.env")) == "scanner"


def test_unusual_methods_depend_on_the_kind_of_site():
    assert kind_of(make_entry(method="PROPFIND", status=405)) == "unusual-method"
    assert kind_of(make_entry(method="DELETE")) == "unusual-method"
    assert kind_of(make_entry(method="DELETE"), site=APP) == "normal"


def test_failed_login():
    assert kind_of(make_entry(method="POST", path="/login", status=401)) == "login-fail"


def test_cloudflare_verified_bot_is_expected():
    label = classify_request(make_entry(agent="Googlebot/2.1", bot_category="Search Engine Crawler"), WEBSITE)
    assert label["kind"] == "expected"
    assert "verified by Cloudflare" in label["note"]


def test_bot_that_only_claims_to_be_google_is_not_trusted():
    label = classify_request(make_entry(agent="Mozilla/5.0 (compatible; Googlebot/2.1)"), WEBSITE)
    assert label == {"kind": "normal", "note": "Claims to be Googlebot (not verified)"}


def test_uptime_monitor_is_expected():
    assert kind_of(make_entry(agent="Mozilla/5.0+(compatible; UptimeRobot/2.0)")) == "expected"


def test_radio_players_are_expected_but_probes_on_the_stream_are_not():
    assert kind_of(make_entry(path="/stream", agent="VLC/3.0"), site=STREAM) == "expected"
    assert kind_of(make_entry(path="/.env", status=404), site=STREAM) == "probe"
    assert kind_of(make_entry(path="/stream", status=500), site=STREAM) == "error"


def test_your_own_ip_is_expected_even_when_probing():
    assert kind_of(make_entry(ip="203.0.113.5", path="/.env"), my_ips=["203.0.113.5"]) == "expected"


def test_expected_list_rules():
    rules = [{"kind": "agent", "value": "MyMonitor", "label": "My monitor", "site": ""}]
    label = classify_request(make_entry(agent="MyMonitor/1.0"), WEBSITE, (), rules)
    assert label == {"kind": "expected", "note": "My monitor"}
    assert matches_rule(make_entry(ip="192.0.2.44"), {"kind": "prefix", "value": "192.0.2."})
    assert not matches_rule(make_entry(), {"kind": "path", "value": "/admin", "site": "example-site"})
    assert not matches_rule(make_entry(path="/admin"), {"kind": "path", "value": "/admin", "site": "other"})


def test_server_error_on_a_normal_request():
    assert kind_of(make_entry(status=502)) == "error"
