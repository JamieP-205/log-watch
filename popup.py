"""log-watch's own notification popup, for when Windows toasts are switched off.

notify.py runs this as its own small program:
    pythonw popup.py "title" "body" "url" act

It slides a small panel into the bottom-right corner above the taskbar,
stays for 12 seconds (longer while the mouse is over it), and opens the
URL in your browser when clicked. tkinter comes with Python, so nothing
extra is installed. (New, not from the course.)
"""

import ctypes
import sys
import tkinter
import webbrowser

COLOURS = {"act": "#ff5c49", "look": "#f2b33d", "noise": "#7d8a96"}
BACKGROUND = "#14181d"
TEXT = "#eef2f5"
MUTED = "#98a4b0"
WIDTH = 380
STAY_MS = 12000


def work_area():
    """Return the screen area not covered by the taskbar, as (left, top, right, bottom)."""
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(2)      # sharp text on high-DPI screens
    except (AttributeError, OSError):
        pass

    class Rect(ctypes.Structure):
        _fields_ = [("left", ctypes.c_long), ("top", ctypes.c_long),
                    ("right", ctypes.c_long), ("bottom", ctypes.c_long)]
    rect = Rect()
    try:
        ctypes.windll.user32.SystemParametersInfoW(0x30, 0, ctypes.byref(rect), 0)    # SPI_GETWORKAREA
        return rect.left, rect.top, rect.right, rect.bottom
    except (AttributeError, OSError):
        return None


def main():
    title, body, url = sys.argv[1], sys.argv[2], sys.argv[3]
    tier = sys.argv[4] if len(sys.argv) > 4 else "act"
    area = work_area()

    window = tkinter.Tk()
    window.overrideredirect(True)           # no title bar or taskbar button
    window.attributes("-topmost", True)
    window.configure(bg=BACKGROUND)
    scale = window.winfo_fpixels("1i") / 96
    width = int(WIDTH * scale)

    def open_and_close(event=None):
        webbrowser.open(url)
        window.destroy()

    frame = tkinter.Frame(window, bg=BACKGROUND, highlightthickness=1, highlightbackground="#2a3139")
    frame.pack(fill="both", expand=True)
    stripe = tkinter.Frame(frame, bg=COLOURS.get(tier, COLOURS["act"]), width=int(5 * scale))
    stripe.pack(side="left", fill="y")
    inner = tkinter.Frame(frame, bg=BACKGROUND, padx=int(14 * scale), pady=int(12 * scale))
    inner.pack(side="left", fill="both", expand=True)

    top = tkinter.Frame(inner, bg=BACKGROUND)
    top.pack(fill="x")
    tkinter.Label(top, text="log-watch", bg=BACKGROUND, fg=MUTED, font=("Bahnschrift", 9)).pack(side="left")
    if tier == "act":
        tkinter.Label(top, text="Act now", bg=BACKGROUND, fg=COLOURS["act"],
                      font=("Bahnschrift SemiBold", 9)).pack(side="left", padx=(8, 0))
    close = tkinter.Label(top, text="✕", bg=BACKGROUND, fg=MUTED, font=("Segoe UI", 10), cursor="hand2")
    close.pack(side="right")
    close.bind("<Button-1>", lambda event: window.destroy())

    tkinter.Label(inner, text=title, bg=BACKGROUND, fg=TEXT, font=("Bahnschrift SemiBold", 12),
                  wraplength=width - int(60 * scale), justify="left", anchor="w").pack(fill="x", pady=(4, 2))
    tkinter.Label(inner, text=body, bg=BACKGROUND, fg=MUTED, font=("Segoe UI", 9),
                  wraplength=width - int(60 * scale), justify="left", anchor="w").pack(fill="x")
    tkinter.Label(inner, text="Open in log-watch", bg=BACKGROUND, fg=TEXT, font=("Segoe UI Semibold", 9),
                  cursor="hand2").pack(anchor="w", pady=(8, 0))

    for widget in [frame, inner, top] + list(inner.winfo_children()):
        if widget is not close:
            widget.bind("<Button-1>", open_and_close)

    window.update_idletasks()
    height = window.winfo_reqheight()
    if area is not None:
        x = area[2] - width - int(16 * scale)
        y = area[3] - height - int(16 * scale)
    else:
        x = window.winfo_screenwidth() - width - 16
        y = window.winfo_screenheight() - height - 64
    window.geometry(f"{width}x{height}+{x}+{y}")

    # Fade in, stay, and fade out unless the mouse is over it
    hovering = {"now": False}
    window.bind("<Enter>", lambda event: hovering.update(now=True))
    window.bind("<Leave>", lambda event: hovering.update(now=False))

    def fade(alpha, step):
        alpha = alpha + step
        if alpha >= 0.97:
            window.attributes("-alpha", 0.97)
            window.after(STAY_MS, leave)
            return
        if alpha <= 0:
            window.destroy()
            return
        window.attributes("-alpha", alpha)
        window.after(16, fade, alpha, step)

    def leave():
        if hovering["now"]:
            window.after(2000, leave)
        else:
            fade(0.97, -0.08)

    window.attributes("-alpha", 0.0)
    window.after(10, fade, 0.0, 0.08)
    window.mainloop()


if __name__ == "__main__":
    main()
