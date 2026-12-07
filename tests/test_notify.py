"""Tests for notify.py: quiet hours, the rate limit and grouping. Nothing is shown on screen."""

from datetime import datetime, timedelta

import notify

DAY = {"notifications": True, "quiet_start": "23:00", "quiet_end": "08:00"}
NOON = datetime(2026, 12, 7, 12, 0)


def waiting(state, number):
    notify.queue_incident(state, {"id": number, "site": "example-site"}, f"Problem {number}")


def test_quiet_hours_run_past_midnight():
    assert notify.in_quiet_hours(datetime(2026, 12, 7, 23, 30), "23:00", "08:00")
    assert notify.in_quiet_hours(datetime(2026, 12, 8, 3, 0), "23:00", "08:00")
    assert not notify.in_quiet_hours(datetime(2026, 12, 8, 8, 0), "23:00", "08:00")
    assert notify.in_quiet_hours(datetime(2026, 12, 7, 13, 0), "12:00", "14:00")
    assert not notify.in_quiet_hours(NOON, "09:00", "09:00")


def test_one_incident_sends_one_message_that_links_to_it():
    state = notify.new_state()
    waiting(state, 7)
    messages = notify.plan_messages(state, NOON, DAY)
    assert len(messages) == 1
    assert messages[0]["title"] == "Problem 7"
    assert messages[0]["url"].endswith("/incidents/7")
    assert notify.plan_messages(state, NOON, DAY) == []


def test_same_incident_is_only_queued_once():
    state = notify.new_state()
    waiting(state, 7)
    waiting(state, 7)
    assert len(state["waiting"]) == 1


def test_second_message_waits_ten_minutes_then_groups():
    state = notify.new_state()
    waiting(state, 1)
    notify.plan_messages(state, NOON, DAY)
    waiting(state, 2)
    waiting(state, 3)
    assert notify.plan_messages(state, NOON + timedelta(minutes=5), DAY) == []
    messages = notify.plan_messages(state, NOON + timedelta(minutes=11), DAY)
    assert messages[0]["title"] == "2 things need your attention"
    assert messages[0]["body"] == "Problem 2; Problem 3"
    assert messages[0]["url"].endswith("/incidents?view=act")


def test_never_more_than_six_an_hour():
    state = notify.new_state()
    sent = 0
    for minute in range(60):
        waiting(state, minute)
        sent = sent + len(notify.plan_messages(state, NOON + timedelta(minutes=minute), DAY))
    assert sent <= notify.MAX_PER_HOUR


def test_quiet_hours_hold_everything_then_send_one_summary():
    state = notify.new_state()
    for number in range(4):
        waiting(state, number)
        assert notify.plan_messages(state, datetime(2026, 12, 8, 2, number), DAY) == []
    messages = notify.plan_messages(state, datetime(2026, 12, 8, 8, 1), DAY)
    assert len(messages) == 1
    assert messages[0]["title"] == "4 things need your attention"
    assert messages[0]["body"].endswith("and 1 more")


def test_switched_off_drops_them():
    state = notify.new_state()
    waiting(state, 1)
    assert notify.plan_messages(state, NOON, dict(DAY, notifications=False)) == []
    assert state["waiting"] == []


def test_toast_text_is_escaped():
    xml = notify.toast_xml({"title": "<b>&", "body": '"x"', "url": "http://127.0.0.1:8766/incidents/1"})
    assert "&lt;b&gt;&amp;" in xml
    assert "http://127.0.0.1:8766/incidents/1" in xml


def test_falls_back_to_the_popup_when_toasts_are_off(monkeypatch):
    shown = []
    monkeypatch.setattr(notify, "try_toast", lambda message: False)
    monkeypatch.setattr(notify, "show_popup", lambda message, tier="act": shown.append(message["title"]))
    assert notify.show_message({"title": "Hi", "body": "", "url": ""}) == "popup"
    assert shown == ["Hi"]
