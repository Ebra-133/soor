"""
Double-click entry point for the Windows app (Soor.exe, built by PyInstaller).

Explains what will happen, asks before scanning, runs a full scan, opens the
report, and keeps the window open so the person can read the summary.
"""

import os
import sys

from soor import __version__
from soor.cli import main

# English only: the Windows console cannot show Arabic right-to-left, so the
# Arabic text lives in the HTML report, where the browser renders it properly.
INTRO = f"""
  Soor {__version__} - home network security check

  This will check the devices on your Wi-Fi / home network and open a report
  in your browser (Arabic and English). It only looks at what is open;
  it never tries passwords. Only scan a network you own or are allowed to test.
"""


def pause(msg):
    try:
        input(msg)
    except (EOFError, KeyboardInterrupt):
        pass


if __name__ == "__main__":
    for stream in (sys.stdout, sys.stderr):  # never crash on Arabic text when output is redirected
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass
    if os.name == "nt":
        os.system("")                      # turn on colours in the Windows console
    print(INTRO)
    pause("  Press Enter to start (or close this window to cancel)... ")
    code = 0
    try:
        # Save the report next to the user's documents rather than inside a temp folder.
        out = os.path.join(os.path.expanduser("~"), "Documents" if os.path.isdir(os.path.join(os.path.expanduser("~"), "Documents")) else "", "soor-report.html")
        code = main(["--out", out] + sys.argv[1:])
    except SystemExit as e:
        code = e.code if isinstance(e.code, int) else 1
        if e.code not in (0, None) and not isinstance(e.code, int):
            print(f"\n  {e.code}")
    except Exception as e:                  # show the error instead of closing the window
        print(f"\n  Something went wrong: {e!r}")
        code = 1
    pause("\n  Done. Press Enter to close... ")
    sys.exit(code)
