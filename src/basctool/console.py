"""Shared rich console and small output helpers.

By default the console stays quiet: one line per stage plus transient progress bars, and a
results-only summary at the end. With verbose on, per-host details and notes print live.
"""

from __future__ import annotations

from contextlib import contextmanager

from rich.console import Console
from rich.markup import escape
from rich.progress import BarColumn, MofNCompleteColumn, Progress, SpinnerColumn, TextColumn, TimeElapsedColumn
from rich.text import Text

console = Console(highlight=False)
_warnings: list[str] = []
_state = {"verbose": False}


def set_verbose(value: bool) -> None:
    _state["verbose"] = value


def is_verbose() -> bool:
    return _state["verbose"]


def warn(msg: str) -> None:
    """A note for the report; printed live only in verbose mode."""
    if msg not in _warnings:
        _warnings.append(msg)
    if _state["verbose"]:
        console.print(f"[yellow]\\[!][/yellow] {escape(msg)}")


def alert(msg: str) -> None:
    """Always printed (things the operator must see now)."""
    console.print(f"[bold yellow]\\[!][/bold yellow] {escape(msg)}")


def info(msg: str) -> None:
    if _state["verbose"]:
        console.print(f"[cyan]\\[*][/cyan] {msg}")


def good(msg: str) -> None:
    if _state["verbose"]:
        console.print(f"[green]\\[+][/green] {msg}")


def detail(*renderables) -> None:
    """Per-item tables/lines shown only in verbose mode."""
    if _state["verbose"]:
        console.print(*renderables)


def collected_warnings() -> list[str]:
    return list(_warnings)


def stage_header(name: str) -> None:
    if _state["verbose"]:
        console.rule(f"[bold magenta]{name}")


class _MofN(MofNCompleteColumn):
    def render(self, task):
        return super().render(task) if task.total is not None else Text("")


class _Bar(BarColumn):
    def render(self, task):
        return super().render(task) if task.total is not None else Text("")


def _new_progress() -> Progress:
    return Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"), _Bar(),
                    _MofN(), TimeElapsedColumn(), console=console, transient=True)


class _Shared:
    """Adds rows to the stage's live display instead of opening a second one."""

    def __init__(self, prog: Progress):
        self.prog = prog
        self.tasks: list = []

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        for t in self.tasks:
            self.prog.remove_task(t)

    def add_task(self, description: str, **kw):
        task = self.prog.add_task(f"  {description}", **kw)
        self.tasks.append(task)
        return task

    def advance(self, task, advance: float = 1) -> None:
        self.prog.advance(task, advance)


@contextmanager
def stage_progress(label: str):
    """One live display per stage: a spinner line plus any per-step bars."""
    if _state["verbose"]:
        yield
        return
    prog = _new_progress()
    prog.add_task(label, total=None)
    _state["progress"] = prog
    try:
        with prog:
            yield
    finally:
        _state.pop("progress", None)


def progress():
    shared = _state.get("progress")
    return _Shared(shared) if shared is not None else _new_progress()
