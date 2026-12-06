"""External tool detection and subprocess helpers."""

from __future__ import annotations

import asyncio
import shutil
from collections.abc import Callable
from dataclasses import dataclass

from .console import warn

_seen_missing: set[str] = set()


def which(name: str, purpose: str = "") -> str | None:
    """Return the path to an external tool, warning once if it is missing."""
    path = shutil.which(name)
    if path is None and name not in _seen_missing:
        _seen_missing.add(name)
        msg = f"'{name}' not found in PATH"
        warn(f"{msg} - {purpose}" if purpose else msg)
    return path


@dataclass
class CmdResult:
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False


async def run_cmd(args: list[str], timeout: float | None = None,
                  heartbeat: Callable[[float], None] | None = None, every: float = 60.0) -> CmdResult:
    """Run a command without a shell; kill it on timeout.

    `heartbeat(elapsed_seconds)` is called every `every` seconds while the command runs, so
    long scans show they are still alive instead of looking stuck.
    """
    proc = await asyncio.create_subprocess_exec(
        *args,
        stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    loop = asyncio.get_running_loop()
    started = loop.time()
    comm = asyncio.ensure_future(proc.communicate())
    try:
        while True:
            left = None if timeout is None else timeout - (loop.time() - started)
            if left is not None and left <= 0:
                raise asyncio.TimeoutError
            wait = every if heartbeat else left
            if left is not None and wait is not None:
                wait = min(wait, left)
            done, _ = await asyncio.wait({comm}, timeout=wait)
            if done:
                out, err = comm.result()
                break
            if heartbeat and (left is None or loop.time() - started < timeout):
                heartbeat(loop.time() - started)
    except asyncio.TimeoutError:
        proc.kill()
        out, err = await comm
        return CmdResult(-1, out.decode(errors="replace"), err.decode(errors="replace"), True)
    except BaseException:
        if proc.returncode is None:
            proc.kill()
        raise
    return CmdResult(proc.returncode or 0, out.decode(errors="replace"), err.decode(errors="replace"))
