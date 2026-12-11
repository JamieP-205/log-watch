r"""Start log-watch when you log in to Windows, without needing admin rights.

    python startup.py install     add a shortcut to your Startup folder
    python startup.py remove      take it away again
    python startup.py status      say whether it is there

Windows runs everything in the Startup folder
(%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup) when you log in.
The shortcut runs watchdog.py with pythonw, which is Python with no console
window, so log-watch runs quietly in the background. watchdog.py starts
dashboard.py and restarts it if it stops or freezes. You can also turn it off
in Task Manager, Startup apps. (New, not from the course.)
"""

import os
import subprocess
import sys

FOLDER = os.path.dirname(os.path.abspath(__file__))
SHORTCUT = os.path.join(os.environ.get("APPDATA", ""), "Microsoft", "Windows", "Start Menu", "Programs",
                        "Startup", "log-watch.lnk")


def pythonw():
    """The project's own pythonw.exe, or the one next to this Python."""
    inside = os.path.join(FOLDER, ".venv", "Scripts", "pythonw.exe")
    if os.path.exists(inside):
        return inside
    return os.path.join(os.path.dirname(sys.executable), "pythonw.exe")


def is_installed():
    return os.path.exists(SHORTCUT)


def install():
    """Make the shortcut with PowerShell, which can create .lnk files without any extra packages."""
    script = (
        "$shell = New-Object -ComObject WScript.Shell; "
        "$link = $shell.CreateShortcut($env:LW_SHORTCUT); "
        "$link.TargetPath = $env:LW_TARGET; "
        "$link.Arguments = 'watchdog.py'; "
        "$link.WorkingDirectory = $env:LW_FOLDER; "
        "$link.Description = 'log-watch: watches your websites in the background'; "
        "$link.Save()"
    )
    settings = dict(os.environ, LW_SHORTCUT=SHORTCUT, LW_TARGET=pythonw(), LW_FOLDER=FOLDER)
    subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script], env=settings, check=True)


def remove():
    if is_installed():
        os.remove(SHORTCUT)


def main():
    action = sys.argv[1] if len(sys.argv) > 1 else "status"
    if action == "install":
        install()
        print(f"Added {SHORTCUT}. log-watch will start when you log in.")
    elif action == "remove":
        remove()
        print("Removed. log-watch will no longer start when you log in.")
    else:
        print("Installed" if is_installed() else "Not installed", "-", SHORTCUT)


if __name__ == "__main__":
    main()
