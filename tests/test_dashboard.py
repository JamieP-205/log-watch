"""Tests for dashboard.py, using Flask's test client.

Nothing connects to Cloudflare here and nothing is shown on screen: the database
is in memory, requests are fed in with made-up documentation IPs, and
notifications are swapped for a list.
"""

import io

import pytest

import dashboard
import monitor
import store
from helpers import make_entry


@pytest.fixture
def client(tmp_path):
    """A test client with an empty in-memory database."""
    store.open_db(":memory:")
    monitor.reset()
    dashboard.app.config["TESTING"] = True
    dashboard.app.config["SAVE_FOLDER"] = str(tmp_path)
    dashboard.last_check.clear()
    with dashboard.app.test_client() as test_client:
        yield test_client
    store.close_db()


def exposed_probe():
    """Feed in a probe that got a real answer and return its incident id."""
    for second in range(3):
        monitor.handle_entry(make_entry(ip="203.0.113.7", seconds=second, path="/.git/config", status=200,
                                        site="jamie-parr"))
    return monitor.state["engine"]["open"]["source|jamie-parr|203.0.113.7"]["id"]


# ---------- pages ----------

@pytest.mark.parametrize("path", ["/", "/incidents", "/incidents?view=noise", "/sites", "/requests",
                                  "/settings", "/check"])
def test_every_page_loads_when_empty(client, path):
    assert client.get(path).status_code == 200


def test_overview_says_all_quiet_when_nothing_needs_you(client):
    page = client.get("/").data.decode("utf-8")
    assert "All quiet" in page and "All 6 sites are up" in page


def test_overview_and_incident_page_show_an_act_now_incident(client):
    incident_id = exposed_probe()
    page = client.get("/").data.decode("utf-8")
    assert "1 thing needs you" in page
    page = client.get(f"/incidents/{incident_id}").data.decode("utf-8")
    assert "/.git/config" in page
    assert "203.0.113.7" in page


def test_missing_incident_is_404(client):
    assert client.get("/incidents/999").status_code == 404


def test_requests_can_be_searched(client):
    monitor.handle_entry(make_entry(ip="203.0.113.7", path="/.env", status=404, site="jamie-parr"))
    monitor.handle_entry(make_entry(ip="198.51.100.1", path="/projects", site="jamie-parr"))
    page = client.get("/requests?q=.env").data.decode("utf-8")
    assert "203.0.113.7" in page
    assert "198.51.100.1" not in page


def test_other_host_names_are_turned_away(client):
    response = client.get("/", headers={"Host": "evil.example:8766"})
    assert response.status_code == 403


def test_status_reports_attention_and_health(client):
    exposed_probe()
    status = client.get("/api/status").get_json()
    assert status["attention"] >= 1
    assert len(status["health"]) == len(dashboard.SITES)


# ---------- changes ----------

def test_changes_must_be_json(client):
    incident_id = exposed_probe()
    assert client.post(f"/api/incidents/{incident_id}/acknowledge").status_code == 415
    assert client.post("/api/settings", data={"quiet_start": "22:00"}).status_code == 415


def test_acknowledge_and_reopen_an_incident(client):
    incident_id = exposed_probe()
    response = client.post(f"/api/incidents/{incident_id}/acknowledge", json={})
    assert response.get_json()["state"] == "acknowledged"
    assert store.get_incident(incident_id)["state"] == "acknowledged"
    assert client.post(f"/api/incidents/{incident_id}/reopen", json={}).get_json()["state"] == "open"


def test_unknown_action_is_refused(client):
    incident_id = exposed_probe()
    assert client.post(f"/api/incidents/{incident_id}/delete", json={}).status_code == 404


def test_marking_an_ip_as_expected_stops_it_being_flagged(client):
    response = client.post("/api/expected", json={"kind": "ip", "value": "203.0.113.50", "label": "My phone"})
    assert response.status_code == 200
    label = monitor.handle_entry(make_entry(ip="203.0.113.50", path="/.env", status=404, site="jamie-parr"))
    assert label == {"kind": "expected", "note": "My phone"}
    rule_id = store.list_rules()[0]["id"]
    client.post(f"/api/expected/{rule_id}/delete", json={})
    assert monitor.state["rules"] == []


def test_expected_rule_needs_a_value(client):
    assert client.post("/api/expected", json={"kind": "ip", "value": ""}).status_code == 400
    assert client.post("/api/expected", json={"kind": "everything", "value": "x"}).status_code == 400


def test_settings_are_checked_and_saved(client):
    assert client.post("/api/settings", json={"quiet_start": "late"}).status_code == 400
    assert client.post("/api/settings", json={"retention_days": 0}).status_code == 400
    response = client.post("/api/settings", json={"quiet_start": "22:30", "retention_days": 14,
                                                  "notifications": False})
    assert response.status_code == 200
    settings = store.get_settings()
    assert settings["quiet_start"] == "22:30"
    assert settings["retention_days"] == 14
    assert settings["notifications"] is False


def test_pause_and_resume(client, monkeypatch):
    started = []
    monkeypatch.setattr(monitor, "start_sources", lambda: started.append(True))
    assert client.post("/api/pause", json={"paused": True}).get_json()["paused"] is True
    assert monitor.state["health"]["jamie-parr"]["state"] == "paused"
    assert client.post("/api/pause", json={"paused": False}).get_json()["paused"] is False
    assert started == [True]


def test_test_notification_is_delivered(client, monkeypatch):
    shown = []
    monkeypatch.setattr(monitor.notify, "show_message", lambda message, tier="act": shown.append(message) or "popup")
    response = client.post("/api/test-notification", json={})
    assert response.get_json()["method"] == "popup"
    assert shown[0]["title"] == "Test notification from log-watch"
    assert "Test notification from log-watch" in client.get("/settings").data.decode("utf-8")


# ---------- check a log file ----------

def test_checking_a_sample_shows_the_summary(client):
    response = client.post("/check", data={"sample": "access.log"})
    page = response.data.decode("utf-8")
    assert response.status_code == 200
    assert "1684" in page                 # lines read, the same as the command line
    assert "192.0.2.66" in page           # the brute force from the sample
    assert "Download CSV" in page


def test_clean_sample_finds_nothing(client):
    page = client.post("/check", data={"sample": "clean.log"}).data.decode("utf-8")
    assert "Nothing suspicious found" in page


def test_uploaded_file_is_checked(client):
    line = '203.0.113.9 - - [07/Dec/2026:10:00:00 +0000] "GET /.env HTTP/1.1" 404 0 "-" "curl/8.0"\n'
    data = {"log_file": (io.BytesIO(line.encode("utf-8")), "mine.log")}
    page = client.post("/check", data=data).data.decode("utf-8")
    assert "mine.log" in page
    assert "203.0.113.9" in page


def test_file_with_no_log_lines_gives_a_clear_error(client):
    data = {"log_file": (io.BytesIO(b"this is not a log\n"), "notes.txt")}
    response = client.post("/check", data=data)
    assert response.status_code == 400
    assert b"No log lines could be read" in response.data


def test_unknown_sample_is_refused(client):
    response = client.post("/check", data={"sample": "../log_watch.py"})
    assert response.status_code == 400


def test_csv_download_has_the_findings(client):
    client.post("/check", data={"sample": "access.log"})
    response = client.get("/check.csv")
    assert response.status_code == 200
    text = response.data.decode("utf-8")
    assert text.startswith("rule,ip,count,first_seen,detail")
    assert "192.0.2.66" in text
    response.close()
