"""Tell you when something needs you, without spamming.

The rules (plan_messages):
- Only Act now incidents are sent here at all (incidents.should_notify decides).
- At most one notification every MIN_GAP_MINUTES. Anything that arrives in
  between waits, and if several are waiting they go out as one summary.
- At most MAX_PER_HOUR in any hour.
- During quiet hours nothing is shown. When quiet hours end, one summary
  covers everything that happened overnight.

How it is shown (show_message):
- A Windows toast if Windows allows this app to show them.
- If Windows has notifications turned off (on this laptop a group policy turns
  them off for every app), log-watch's own small popup instead (popup.py).
Clicking either opens the incident in the dashboard.
"""

import os
import subprocess
import sys
from datetime import datetime, timedelta

NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
MIN_GAP_MINUTES = 10
MAX_PER_HOUR = 6
APP_ID = "JamieParr.LogWatch"       # the name Windows files the toasts under
BASE_URL = "http://127.0.0.1:8766"


def new_state():
    """Return what the notifier remembers between calls."""
    return {"waiting": [], "sent": []}      # sent is the times of recent notifications


def parse_clock(text):
    """Turn "23:00" into minutes after midnight."""
    hours, minutes = text.split(":")
    return int(hours) * 60 + int(minutes)


def in_quiet_hours(now, start, end):
    """True if the local time now falls between start and end, such as "23:00" and "08:00".

    The quiet period can run past midnight, which is the usual case.
    """
    if start == end:
        return False
    minute = now.hour * 60 + now.minute
    start_minute = parse_clock(start)
    end_minute = parse_clock(end)
    if start_minute < end_minute:
        return start_minute <= minute < end_minute
    return minute >= start_minute or minute < end_minute


def queue_incident(state, incident, title):
    """Add an incident to the waiting list (once)."""
    for waiting in state["waiting"]:
        if waiting["id"] == incident["id"]:
            return
    state["waiting"].append({"id": incident["id"], "title": title, "site": incident["site"]})


def plan_messages(state, now, settings):
    """Decide what to show right now. Returns a list of 0 or 1 messages and updates state.

    now is local time. settings has "notifications", "quiet_start" and "quiet_end".
    A message is {"title", "body", "url"}.
    """
    if len(state["waiting"]) == 0:
        return []
    if not settings.get("notifications", True):
        state["waiting"] = []       # switched off: drop them, the dashboard still lists everything
        return []
    if in_quiet_hours(now, settings.get("quiet_start", "23:00"), settings.get("quiet_end", "08:00")):
        return []
    state["sent"] = [sent for sent in state["sent"] if now - sent < timedelta(hours=1)]
    if len(state["sent"]) >= MAX_PER_HOUR:
        return []
    if len(state["sent"]) > 0 and now - state["sent"][-1] < timedelta(minutes=MIN_GAP_MINUTES):
        return []

    waiting = state["waiting"]
    state["waiting"] = []
    state["sent"].append(now)
    if len(waiting) == 1:
        item = waiting[0]
        return [{"title": item["title"], "body": "Act now. Click to see what happened and what to do.",
                 "url": f"{BASE_URL}/incidents/{item['id']}"}]
    titles = [item["title"] for item in waiting]
    body = "; ".join(titles[:3])
    if len(titles) > 3:
        body = body + f"; and {len(titles) - 3} more"
    return [{"title": f"{len(waiting)} things need your attention", "body": body,
             "url": f"{BASE_URL}/incidents?view=act"}]


# ---------- showing a message ----------

TOAST_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$key = 'HKCU:\Software\Classes\AppUserModelId\{app}'
if (-not (Test-Path $key)) {{ New-Item -Path $key -Force | Out-Null }}
Set-ItemProperty -Path $key -Name DisplayName -Value 'log-watch'
[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null
[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null
$notifier = [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('{app}')
if (-not $env:LOGWATCH_TOAST -or $notifier.Setting -ne 'Enabled') {{ Write-Output $notifier.Setting; exit 0 }}
$xml = New-Object Windows.Data.Xml.Dom.XmlDocument
$xml.LoadXml($env:LOGWATCH_TOAST)
$notifier.Show((New-Object Windows.UI.Notifications.ToastNotification $xml))
Write-Output 'Shown'
"""


def escape_xml(text):
    return (text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            .replace('"', "&quot;").replace("'", "&apos;"))


def toast_xml(message):
    """Build the toast. activationType="protocol" makes a click open the URL in the browser."""
    return (f'<toast activationType="protocol" launch="{escape_xml(message["url"])}">'
            f'<visual><binding template="ToastGeneric"><text>{escape_xml(message["title"])}</text>'
            f'<text>{escape_xml(message["body"])}</text></binding></visual></toast>')


def run_toast_script(toast):
    """Run the toast script. With toast "" it only reports whether Windows allows toasts."""
    settings = dict(os.environ)
    settings["LOGWATCH_TOAST"] = toast
    try:
        result = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                                 "-Command", TOAST_SCRIPT.format(app=APP_ID)],
                                capture_output=True, text=True, env=settings, timeout=30,
                                stdin=subprocess.DEVNULL, creationflags=NO_WINDOW)
    except (OSError, subprocess.TimeoutExpired) as error:
        return f"PowerShell failed: {error}"
    return (result.stdout.strip() or result.stderr.strip() or "No answer")[:200]


def toast_setting():
    """Return what Windows says about toasts for log-watch: Enabled, DisabledForUser, DisabledByGroupPolicy..."""
    return run_toast_script("")


def try_toast(message):
    """Try to show a Windows toast. Returns "Shown", or the reason Windows gave for not showing it.

    The message goes in through an environment variable, never pasted into the
    script, so text from a request can't change what the script does.
    """
    return run_toast_script(toast_xml(message))


def show_popup(message, tier="act"):
    """Show log-watch's own popup in a separate process, so the dashboard never waits for it."""
    folder = os.path.dirname(os.path.abspath(__file__))
    python = sys.executable
    # pythonw has no console window; use it if this is a normal python.exe
    windowless = os.path.join(os.path.dirname(python), "pythonw.exe")
    if os.path.exists(windowless):
        python = windowless
    subprocess.Popen([python, os.path.join(folder, "popup.py"), message["title"], message["body"],
                      message["url"], tier], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                     stderr=subprocess.DEVNULL, creationflags=NO_WINDOW)


def show_message(message, tier="act"):
    """Show a message as a toast if Windows allows it, otherwise as the popup. Returns how it was shown."""
    if os.name == "nt":
        outcome = try_toast(message)
        if outcome == "Shown":
            return "toast"
    show_popup(message, tier)
    return "popup"


def now_local():
    return datetime.now()
