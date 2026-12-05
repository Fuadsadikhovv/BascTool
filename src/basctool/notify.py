"""Optional desktop notifications (Linux notify-send). Never blocks or fails the run."""

from __future__ import annotations

import shutil
import subprocess

from .console import warn

_state = {"enabled": False, "path": None}


def enable() -> None:
    path = shutil.which("notify-send")
    if not path:
        warn("'notify-send' not found in PATH - desktop notifications disabled "
             "(install libnotify-bin)")
        return
    _state.update(enabled=True, path=path)


def send(title: str, message: str, urgent: bool = False) -> None:
    if not _state["enabled"]:
        return
    args = [_state["path"], "-a", "basctool", "-u", "critical" if urgent else "normal", title, message]
    try:
        subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except OSError:
        pass
