"""Shared rich console and small output helpers."""

from __future__ import annotations

from rich.console import Console
from rich.progress import BarColumn, MofNCompleteColumn, Progress, SpinnerColumn, TextColumn, TimeElapsedColumn

console = Console(highlight=False)
_warnings: list[str] = []


def warn(msg: str) -> None:
    _warnings.append(msg)
    console.print(f"[yellow]\\[!][/yellow] {msg}")


def info(msg: str) -> None:
    console.print(f"[cyan]\\[*][/cyan] {msg}")


def good(msg: str) -> None:
    console.print(f"[green]\\[+][/green] {msg}")


def collected_warnings() -> list[str]:
    return list(_warnings)


def stage_header(name: str) -> None:
    console.rule(f"[bold magenta]{name}")


def progress() -> Progress:
    return Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        MofNCompleteColumn(),
        TimeElapsedColumn(),
        console=console,
        transient=True,
    )
