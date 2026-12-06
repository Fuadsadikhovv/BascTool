"""Command-line interface."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Annotated, Optional

import typer

from . import __version__
from .config import load_config
from .console import console, set_verbose
from .runner import ScopeViolation, run
from .scope import Scope, ScopeError
from .stages import STAGES
from .target import TargetError, parse_target

app = typer.Typer(add_completion=False, no_args_is_help=True,
                  help="Scope-safe recon for authorized engagements.")


def _version(value: bool) -> None:
    if value:
        console.print(f"basctool {__version__}")
        raise typer.Exit()


def parse_stages(value: str) -> list[str]:
    stages = [s.strip().lower() for s in value.split(",") if s.strip()]
    if "all" in stages:
        return list(STAGES)
    bad = [s for s in stages if s not in STAGES]
    if bad or not stages:
        raise typer.BadParameter(f"unknown stage(s): {', '.join(bad) or '(none)'}; choose from {', '.join(STAGES)}")
    return [s for s in STAGES if s in stages]


@app.command()
def main(
    target: Annotated[str, typer.Argument(help="Domain, URL or IP to assess.")],
    scope: Annotated[Path, typer.Option("--scope", "-s", help="Scope file (domains / IPs / CIDRs).",
                                        exists=True, dir_okay=False, readable=True)],
    stages: Annotated[str, typer.Option(help="Comma-separated: info,ports,subs,files (or 'all').")] = "all",
    brute: Annotated[bool, typer.Option("--brute", help="Enable DNS and directory brute force.")] = False,
    wordlist: Annotated[Optional[Path], typer.Option(help="Wordlist for subdomain brute force "
                        "(also used for dir brute force when 'subs' is not run).", exists=True, dir_okay=False)] = None,
    files_wordlist: Annotated[Optional[Path], typer.Option(help="Wordlist for directory/file brute force.",
                              exists=True, dir_okay=False)] = None,
    resume: Annotated[bool, typer.Option("--resume", help="Resume the latest unfinished run for this target.")] = False,
    run_dir: Annotated[Optional[Path], typer.Option(help="Specific results directory to resume.")] = None,
    config: Annotated[Optional[Path], typer.Option("--config", "-c", help="YAML config (default: ./config.yaml).")] = None,
    rate: Annotated[Optional[float], typer.Option(help="Max HTTP requests per second.")] = None,
    dns_rate: Annotated[Optional[float], typer.Option(help="Max DNS queries per second.")] = None,
    concurrency: Annotated[Optional[int], typer.Option(help="Max concurrent requests.")] = None,
    scan_concurrency: Annotated[Optional[int], typer.Option(help="Max concurrent host port scans.")] = None,
    timeout: Annotated[Optional[float], typer.Option(help="Per-request timeout in seconds.")] = None,
    profile: Annotated[Optional[str], typer.Option("--profile", "-p", help="Speed/noise: quiet, normal "
                       "(default) or aggressive.")] = None,
    ports: Annotated[Optional[str], typer.Option(help="Ports: top1000 (default: nmap top 1000 + 1-1024 + common "
                     "high ports), topN (e.g. top100), full, or a spec like 1-1024,8080.")] = None,
    quick: Annotated[bool, typer.Option("--quick", "-q", help="Fast scan: only the 100 most popular ports, "
                     "short nmap timeouts. Use when a firewall makes nmap crawl.")] = False,
    waf_budget: Annotated[Optional[float], typer.Option("--waf-budget", help="Seconds a host may keep "
                          "throttling us (WAF challenges / 429) before it is treated as blocked and "
                          "skipped (default 180, 0 = wait forever).")] = None,
    all_ports: Annotated[bool, typer.Option("--all-ports", help="Scan all 65535 TCP ports (same as --ports full).")] = False,
    all_assets: Annotated[bool, typer.Option("--all-assets", help="Scan EVERY host under your scope domains, "
                          "including CDN/cloud/third-party hosted ones and IPs outside listed ranges. "
                          "Exclusions (!) still apply.")] = False,
    verbose: Annotated[bool, typer.Option("--verbose", "-v", help="Print per-host details and notes live.")] = False,
    on_block: Annotated[Optional[str], typer.Option("--on-block", help="When a firewall/WAF blocks a host: "
                        "pause-host (default: stop contacting that host), continue (only warn), "
                        "stop (end the run, resume later).")] = None,
    notify: Annotated[bool, typer.Option("--notify", help="Desktop notification (notify-send) on blocks "
                      "and when the run ends.")] = False,
    pn: Annotated[bool, typer.Option("--pn", help="Pass -Pn to nmap (skip host discovery).")] = False,
    allow_cdn_http: Annotated[bool, typer.Option("--allow-cdn-http", help="Allow HTTP probing of in-scope "
                              "names fronted by CDNs (never port scans).")] = False,
    output_dir: Annotated[Optional[Path], typer.Option(help="Base output directory (default: results).")] = None,
    version: Annotated[bool, typer.Option("--version", callback=_version, is_eager=True)] = False,
) -> None:
    """Run recon stages against TARGET, strictly limited to the scope file."""
    try:
        t = parse_target(target)
        sc = Scope.from_file(scope)
        cfg = load_config(config)
    except (TargetError, ScopeError, FileNotFoundError) as exc:
        console.print(f"[red]error:[/red] {exc}")
        raise typer.Exit(2)

    if profile:
        try:
            cfg.apply_profile(profile.lower())
        except ValueError as exc:
            console.print(f"[red]error:[/red] {exc}")
            raise typer.Exit(2)
    for name, value in (("rate", rate), ("dns_rate", dns_rate), ("concurrency", concurrency),
                        ("scan_concurrency", scan_concurrency), ("timeout", timeout), ("ports", ports)):
        if value is not None:
            setattr(cfg, name, value)
    if output_dir:
        cfg.output_dir = str(output_dir)
    if pn:
        cfg.nmap.pn = True
    if allow_cdn_http:
        cfg.allow_cdn_http = True
    if quick:
        cfg.ports = ports or "top100"
        cfg.nmap.host_timeout = "10m"
        cfg.nmap.version_timeout = "3m"
        cfg.nmap.max_retries = min(cfg.nmap.max_retries, 2)
        if waf_budget is None:
            cfg.throttle_budget = min(cfg.throttle_budget or 90.0, 90.0)
    if waf_budget is not None:
        if waf_budget < 0:
            console.print("[red]error:[/red] --waf-budget must be 0 or more")
            raise typer.Exit(2)
        cfg.throttle_budget = waf_budget
    if all_ports:
        cfg.ports = "full"
    if all_assets:
        cfg.all_assets = True
    if on_block:
        if on_block not in ("pause-host", "continue", "stop"):
            console.print("[red]error:[/red] --on-block must be pause-host, continue or stop")
            raise typer.Exit(2)
        cfg.on_block = on_block
    if notify:
        cfg.notify = True
    cfg.verbose = verbose or cfg.verbose
    set_verbose(cfg.verbose)
    if files_wordlist:
        cfg.wordlist_files = str(files_wordlist)
    try:
        cfg.port_list()
    except ValueError as exc:
        console.print(f"[red]error:[/red] {exc}")
        raise typer.Exit(2)

    try:
        asyncio.run(run(cfg, sc, t, parse_stages(stages), brute, str(wordlist) if wordlist else None,
                        resume or run_dir is not None, run_dir))
    except ScopeViolation as exc:
        console.print(f"[bold red]SCOPE:[/bold red] {exc}")
        raise typer.Exit(3)
    except KeyboardInterrupt:
        console.print("[yellow]interrupted[/yellow]")
        raise typer.Exit(130)


if __name__ == "__main__":
    app()
