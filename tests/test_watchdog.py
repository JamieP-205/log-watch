"""Tests for watchdog.py: when it starts, leaves alone or restarts the dashboard."""

import watchdog


def test_starts_the_dashboard_when_nothing_answers():
    assert watchdog.next_step(False, False, 0) == ("start", 0)


def test_restarts_only_after_several_failures():
    failures = 0
    actions = []
    for attempt in range(watchdog.FAILURES_BEFORE_RESTART):
        action, failures = watchdog.next_step(False, True, failures)
        actions.append(action)
    assert actions == ["wait"] * (watchdog.FAILURES_BEFORE_RESTART - 1) + ["stop"]


def test_a_stuck_ticker_is_unhealthy():
    assert watchdog.is_healthy({"tick_age": 5})
    assert not watchdog.is_healthy({"tick_age": watchdog.STUCK_SECONDS})
