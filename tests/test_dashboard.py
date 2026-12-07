"""Tests for dashboard.py, using Flask's test client.

wrangler is never really run here: subprocess.Popen is swapped for a fake
process that prints the hand-made tail fixture, so only documentation IPs are used.
"""

import io
import threading
import time

import pytest

import cloudflare
import dashboard

FIXTURE = "tests/fixtures/tail_events.txt"


@pytest.fixture
def client(tmp_path):
    """A test client that saves to a temporary folder instead of output/."""
    dashboard.app.config["TESTING"] = True
    dashboard.app.config["DEMO"] = False
    dashboard.app.config["SAVE_FOLDER"] = str(tmp_path)
    dashboard.reset_watcher([])
    dashboard.last_check.clear()
    with dashboard.app.test_client() as test_client:
        yield test_client
    dashboard.stop_watching()


class FakeProcess:
    """Stands in for a wrangler tail process. It prints the fixture, then waits until it is stopped."""

    def __init__(self, command, **settings):
        self.command = command
        self.pid = 1234
        self.stopped = threading.Event()
        self.stdout = self.lines()

    def lines(self):
        with open(FIXTURE, "r", encoding="utf-8") as file:
            for line in file:
                yield line
        self.stopped.wait(5)    # like wrangler, keep going until stopped

    def poll(self):
        return 0 if self.stopped.is_set() else None

    def terminate(self):
        self.stopped.set()


def wait_for(test, seconds=3):
    """Wait until test() is True, for up to a few seconds."""
    end = time.time() + seconds
    while time.time() < end:
        if test():
            return True
        time.sleep(0.02)
    return False


# ---------- pages load ----------

def test_live_page_loads(client):
    response = client.get("/")
    assert response.status_code == 200
    assert b"jamieparr.dev" in response.data
    assert b"Start watching" in response.data


def test_check_page_lists_the_samples(client):
    response = client.get("/check")
    assert response.status_code == 200
    assert b"access.log" in response.data
    assert b"clean.log" in response.data


def test_history_page_explains_when_empty(client):
    response = client.get("/history")
    assert response.status_code == 200
    assert b"No saved alerts yet" in response.data


def test_other_host_names_are_turned_away(client):
    response = client.get("/", headers={"Host": "evil.example:8766"})
    assert response.status_code == 403


# ---------- the JSON state ----------

def test_state_starts_empty(client):
    state = client.get("/api/state").get_json()
    assert state["running"] is False
    assert state["checked"] == 0
    assert state["alerts"] == []
    assert state["recent"] == []
    assert len(state["sites"]) == len(dashboard.SITES)
    assert state["sites"][0]["name"] == "jamieparr.dev"


# ---------- check a log ----------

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


# ---------- start and stop ----------

def test_start_needs_json(client):
    response = client.post("/api/start", data={"workers": "jamie-parr"})
    assert response.status_code == 415


def test_start_with_no_sites_explains_why(client):
    response = client.post("/api/start", json={"workers": []})
    assert response.status_code == 400
    assert "Tick at least one site" in response.get_json()["error"]


def test_start_and_stop_with_wrangler_mocked(client, monkeypatch):
    started = []

    def fake_popen(command, **settings):
        process = FakeProcess(command, **settings)
        started.append(process)
        return process

    def fake_stop(processes):
        for process in processes:
            process.terminate()

    monkeypatch.setattr(cloudflare.subprocess, "Popen", fake_popen)
    monkeypatch.setattr(cloudflare, "stop_processes", fake_stop)

    response = client.post("/api/start", json={"workers": ["jamie-parr", "not-a-site"]})
    assert response.get_json() == {"ok": True}

    # Only the real site is started, and the fixture's requests reach the page.
    # wrangler is started by the background thread, so wait for it.
    assert wait_for(lambda: len(started) == 1)
    assert "jamie-parr" in started[0].command
    assert wait_for(lambda: client.get("/api/state").get_json()["checked"] == 4)
    state = client.get("/api/state").get_json()
    assert state["running"] is True
    assert len(state["recent"]) == 4
    rules = [alert["rule"] for alert in state["alerts"]]
    assert "Probe paths" in rules

    # Starting twice is refused
    assert client.post("/api/start", json={"workers": ["jamie-parr"]}).status_code == 400

    client.post("/api/stop", json={})
    assert started[0].stopped.is_set()
    state = client.get("/api/state").get_json()
    assert state["running"] is False
    assert state["message"] == ""

    # The alert was saved for the History page
    page = client.get("/history").data.decode("utf-8")
    assert "Probe paths" in page


def test_demo_mode_replays_the_sample_log(client, monkeypatch):
    monkeypatch.setattr(dashboard, "DEMO_DELAY", 0)
    dashboard.app.config["DEMO"] = True
    client.post("/api/start", json={"workers": ["jamie-parr", "coast-stream"]})
    assert wait_for(lambda: len(client.get("/api/state").get_json()["alerts"]) > 0, seconds=10)
    client.post("/api/stop", json={})
    state = client.get("/api/state").get_json()
    assert state["running"] is False
    for entry in state["recent"]:
        assert entry["site"] in ["jamieparr.dev", "Coast radio stream"]


# ---------- stopping wrangler ----------

def test_stop_processes_ends_the_whole_tree_on_windows(monkeypatch):
    calls = []
    monkeypatch.setattr(cloudflare.os, "name", "nt")
    monkeypatch.setattr(cloudflare.subprocess, "run", lambda command, **settings: calls.append(command))
    process = FakeProcess(["npx"])
    cloudflare.stop_processes([process])
    assert calls == [["taskkill", "/PID", "1234", "/T", "/F"]]


def test_stop_processes_skips_finished_ones(monkeypatch):
    calls = []
    monkeypatch.setattr(cloudflare.subprocess, "run", lambda command, **settings: calls.append(command))
    process = FakeProcess(["npx"])
    process.terminate()
    cloudflare.stop_processes([process])
    assert calls == []


def test_broken_accounts_file_gives_a_clear_error(client, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "accounts.json").write_text("{ not json", encoding="utf-8")
    response = client.post("/api/start", json={"workers": ["coast-stream"]})
    assert response.status_code == 400
    assert "accounts.json" in response.get_json()["error"]
    assert client.get("/api/state").get_json()["running"] is False
