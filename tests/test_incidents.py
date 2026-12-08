"""Tests for incidents.py and explain.py: tiers, grouping, lifecycle and the site checks."""

from datetime import timedelta

import incidents
from classify import classify_request
from explain import describe
from helpers import APP, START, WEBSITE, make_entry


def feed(state, entry, site=WEBSITE):
    """Classify and process one request, returning the incidents it changed."""
    return incidents.process(entry, classify_request(entry, site), site, state)


def only(state):
    """The one active incident."""
    assert len(state["open"]) == 1
    return list(state["open"].values())[0]


# ---------- tiers ----------

def test_normal_traffic_makes_no_incident():
    state = incidents.new_state()
    for second in range(20):
        feed(state, make_entry(seconds=second))
    assert state["open"] == {}


def test_probe_turned_away_is_background_noise():
    state = incidents.new_state()
    feed(state, make_entry(ip="203.0.113.7", path="/.env", status=404))
    incident = only(state)
    assert incident["tier"] == "noise"
    assert not incidents.should_notify(incident)
    assert describe(incident)["problem"].startswith("No")


def test_probe_that_got_a_200_is_act_now_and_notifies_at_once():
    state = incidents.new_state()
    feed(state, make_entry(ip="203.0.113.7", path="/.git/config", status=200))
    incident = only(state)
    assert incident["tier"] == "act"
    assert incident["exposed"] == ["/.git/config"]
    assert incidents.should_notify(incident)
    assert "/.git/config" in describe(incident)["title"]


def test_brute_force_is_act_now():
    state = incidents.new_state()
    for second in range(5):
        feed(state, make_entry(ip="192.0.2.9", seconds=second, method="POST", path="/login", status=401))
    incident = only(state)
    assert incident["tier"] == "act"
    assert "brute-force" in incident["signals"]


def test_404_burst_is_worth_a_look():
    state = incidents.new_state()
    for second in range(10):
        feed(state, make_entry(ip="192.0.2.20", seconds=second, path=f"/page{second}", status=404))
    assert only(state)["tier"] == "look"


def test_scanner_turned_away_is_noise_but_breaking_an_app_is_act_now():
    state = incidents.new_state()
    feed(state, make_entry(ip="192.0.2.30", agent="Nikto/2.5", status=404))
    assert only(state)["tier"] == "noise"

    state = incidents.new_state()
    for second in range(3):
        feed(state, make_entry(ip="192.0.2.31", seconds=second, agent="sqlmap/1.8", site="example-app",
                               path="/api?id=1%27%20UNION%20SELECT%201--", status=500), site=APP)
    incident = only(state)
    assert incident["tier"] == "act"
    assert "injection" in incident["signals"]


def test_injection_that_was_refused_is_worth_a_look():
    state = incidents.new_state()
    feed(state, make_entry(ip="198.51.100.9", path="/search?q=%3Cscript%3E", status=404))
    assert only(state)["tier"] == "look"


def test_unusual_method_refused_is_noise_accepted_is_worth_a_look():
    state = incidents.new_state()
    feed(state, make_entry(ip="198.51.100.10", method="PROPFIND", status=405))
    assert only(state)["tier"] == "noise"
    feed(state, make_entry(ip="198.51.100.10", seconds=5, method="PUT", status=200))
    assert only(state)["tier"] == "look"


# ---------- grouping ----------

def test_one_visitor_on_one_site_is_one_incident():
    state = incidents.new_state()
    for second in range(30):
        feed(state, make_entry(ip="203.0.113.99", seconds=second, path=f"/.env{second}", status=404))
    incident = only(state)
    assert incident["count"] == 30
    assert len(incident["paths"]) == incidents.MAX_PATHS


def test_same_visitor_on_two_sites_is_two_incidents():
    state = incidents.new_state()
    feed(state, make_entry(ip="203.0.113.99", path="/.env", status=404))
    feed(state, make_entry(ip="203.0.113.99", path="/.env", status=404, site="other-site"))
    assert len(state["open"]) == 2


def test_later_requests_from_the_same_visitor_join_the_incident():
    state = incidents.new_state()
    feed(state, make_entry(ip="203.0.113.99", path="/.env", status=404))
    feed(state, make_entry(ip="203.0.113.99", seconds=60, path="/", status=200))
    assert only(state)["count"] == 2


# ---------- lifecycle ----------

def test_quiet_noise_resolves_itself_and_comes_back_as_returned():
    state = incidents.new_state()
    feed(state, make_entry(ip="203.0.113.7", path="/.env", status=404))
    changed = incidents.tick(state, START + timedelta(minutes=31))
    assert changed[0]["state"] == "resolved"
    assert state["open"] == {}
    feed(state, make_entry(ip="203.0.113.7", seconds=3600, path="/.env", status=404))
    incident = only(state)
    assert incident["returned"] is True
    assert incident["state"] == "open"


def test_act_now_from_a_visitor_stays_open_until_you_deal_with_it():
    state = incidents.new_state()
    feed(state, make_entry(ip="203.0.113.7", path="/.git/config", status=200))
    incidents.tick(state, START + timedelta(hours=2))
    assert list(state["closed"].values())[0]["state"] == "open"


def test_a_long_gap_closes_the_old_incident_even_without_tick():
    state = incidents.new_state()
    feed(state, make_entry(ip="203.0.113.7", path="/.env", status=404))
    feed(state, make_entry(ip="203.0.113.7", seconds=7200, path="/.env", status=404))
    assert only(state)["returned"] is True


def test_snoozed_incident_wakes_up_only_when_it_gets_worse():
    state = incidents.new_state()
    feed(state, make_entry(ip="203.0.113.7", path="/.env", status=404))
    incident = only(state)
    incidents.set_state(incident, "snoozed")
    feed(state, make_entry(ip="203.0.113.7", seconds=5, path="/wp-login.php", status=404))
    assert incident["state"] == "snoozed"
    feed(state, make_entry(ip="203.0.113.7", seconds=10, path="/.git/config", status=200))
    assert incident["state"] == "open"
    assert incidents.should_notify(incident)


def test_acknowledged_and_ignored_incidents_never_notify():
    state = incidents.new_state()
    feed(state, make_entry(ip="203.0.113.7", path="/.git/config", status=200))
    incident = only(state)
    for name in ["acknowledged", "ignored"]:
        incidents.set_state(incident, name)
        assert not incidents.should_notify(incident)


def test_ignored_incident_stays_ignored_when_it_comes_back():
    state = incidents.new_state()
    feed(state, make_entry(ip="203.0.113.7", path="/.env", status=404))
    incidents.set_state(only(state), "ignored")
    incidents.tick(state, START + timedelta(minutes=40))
    feed(state, make_entry(ip="203.0.113.7", seconds=3600, path="/.env", status=404))
    assert only(state)["state"] == "ignored"


def test_one_odd_request_waits_before_notifying():
    incident = incidents.new_incident("x", "source", make_entry())
    incident["tier"] = "act"
    incident["signals"] = {"scanner": "act"}
    incident["flagged"] = 1
    assert not incidents.should_notify(incident)
    incident["flagged"] = incidents.CONFIRM_COUNT
    assert incidents.should_notify(incident)
    incident["notified"] = "act"
    assert not incidents.should_notify(incident)        # only once


# ---------- site checks ----------

def test_error_spike_on_a_site():
    state = incidents.new_state()
    for second in range(0, 100, 10):
        feed(state, make_entry(ip=f"198.51.100.{second + 1}", seconds=second, status=200))
    for second in range(100, 160, 12):
        feed(state, make_entry(ip=f"198.51.100.{second + 1}", seconds=second, status=502))
    site = state["open"]["site|example-site|availability"]
    assert site["tier"] == "act"
    assert "errors" in site["signals"]
    assert describe(site)["problem"].startswith("Yes")


def test_site_down_when_every_recent_request_fails():
    state = incidents.new_state()
    for second in range(0, 100, 20):
        feed(state, make_entry(ip=f"198.51.100.{second + 1}", seconds=second, status=503))
    assert "down" in state["open"]["site|example-site|availability"]["signals"]


def test_site_problem_resolves_itself_when_quiet():
    state = incidents.new_state()
    for second in range(0, 100, 20):
        feed(state, make_entry(ip=f"198.51.100.{second + 1}", seconds=second, status=503))
    incidents.tick(state, START + timedelta(hours=1))
    assert state["closed"]["site|example-site|availability"]["state"] == "resolved"


def test_traffic_spike_after_an_hour_of_history():
    state = incidents.new_state()
    for minute in range(70):
        feed(state, make_entry(ip="198.51.100.1", seconds=minute * 60))
    for number in range(80):
        feed(state, make_entry(ip=f"203.0.113.{number + 1}", seconds=70 * 60 + number))
    assert state["open"]["site|example-site|spike"]["tier"] == "look"


def test_no_spike_without_enough_history():
    state = incidents.new_state()
    for number in range(100):
        feed(state, make_entry(ip=f"203.0.113.{number + 1}", seconds=number))
    assert "site|example-site|spike" not in state["open"]


def test_new_country_counts_only_after_learning():
    state = incidents.new_state()
    feed(state, make_entry(country="GB"))
    feed(state, make_entry(country="FR", seconds=60))
    assert "site|example-site|new-country" not in state["open"]
    feed(state, make_entry(country="IS", seconds=80 * 3600))
    incident = state["open"]["site|example-site|new-country"]
    assert incident["notes"] == ["IS"]
    assert not incidents.should_notify(incident)


def test_busy_site_going_quiet_is_act_now():
    state = incidents.new_state()
    feed(state, make_entry())
    assert incidents.tick(state, START + timedelta(minutes=10), {"example-site": 30}) == []
    changed = incidents.tick(state, START + timedelta(minutes=45), {"example-site": 30})
    assert changed[0]["tier"] == "act"
    assert "quiet" in changed[0]["signals"]


def test_tick_forgets_old_per_visitor_times():
    state = incidents.new_state()
    feed(state, make_entry(status=404))
    incidents.tick(state, START + timedelta(hours=1))
    assert state["missing"] == {}


def test_restore_after_a_restart():
    state = incidents.new_state()
    feed(state, make_entry(ip="203.0.113.7", path="/.env", status=404))
    saved = list(state["open"].values())
    fresh = incidents.new_state()
    incidents.restore(fresh, saved, START + timedelta(minutes=5))
    assert len(fresh["open"]) == 1
    fresh = incidents.new_state()
    incidents.restore(fresh, saved, START + timedelta(hours=3))
    assert len(fresh["closed"]) == 1


def test_visitors_behind_a_proxy_get_separate_incidents():
    state = incidents.new_state()
    first = make_entry(ip="2001:db8::103", path="/.env", status=404, agent="BotA")
    second = make_entry(ip="2001:db8::103", path="/wp-login.php", status=404, agent="BotB")
    for entry, agent in [(first, "BotA"), (second, "BotB")]:
        entry["via"] = "example.org"
        entry["visitor"] = f"example.org|GB|{agent}"
        feed(state, entry)
    assert len(state["open"]) == 2
    text = describe(list(state["open"].values())[0])
    assert "real IP hidden" in text["what"]
