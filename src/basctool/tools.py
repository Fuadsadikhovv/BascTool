"""External tool detection and subprocess helpers."""

from __future__ import annotations

import asyncio
import shutil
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


async def run_cmd(args: list[str], timeout: float | None = None) -> CmdResult:
    """Run a command without a shell; kill it on timeout."""
    proc = await asyncio.create_subprocess_exec(
        *args,
        stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        out, err = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        proc.kill()
        out, err = await proc.communicate()
        return CmdResult(-1, out.decode(errors="replace"), err.decode(errors="replace"), True)
    return CmdResult(proc.returncode or 0, out.decode(errors="replace"), err.decode(errors="replace"))
