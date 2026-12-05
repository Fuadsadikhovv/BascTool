"""Chains the stages, checkpoints state after each one and supports --resume."""

from __future__ import annotations

import asyncio
import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path

from . import __version__, notify
from .config import Config
from .console import alert, collected_warnings, console, info, is_verbose, stage_header, stage_progress, warn
from .context import Context
from .intel import DNSClient
from .models import BlockEvent, RunResult, Target
from .net import Net
from .report import json_report, markdown, summary
from .scope import Scope
from .stages import STAGES
from .target import safe_name

STATE = "state.json"
STAGE_TITLES = {"info": "Basic info", "ports": "Port scan", "subs": "Subdomains",
                "files": "Exposed files", "vulns": "CVE lookup"}


def stage_brief(r: RunResult, stage: str) -> str:
    if stage == "info" and r.info:
        d = r.info.dns
        n = sum(map(len, (d.a, d.aaaa, d.cname, d.mx, d.ns, d.txt)))
        web = sum(1 for fp in r.info.http if fp.status is not None)
        return f"{n} DNS records, {web} web endpoint(s)"
    if stage == "ports":
        n = sum(len(h.ports) for h in r.hosts.values())
        return f"{n} open port(s) on {len(r.hosts)} host(s)"
    if stage == "subs" and r.subs:
        ins = [s for s in r.subs.subdomains if s.in_scope]
        return f"{len(ins)} in scope, {sum(bool(s.live_urls) for s in ins)} live"
    if stage == "files":
        hi = sum(1 for hf in r.files for f in hf.findings if f.severity in ("high", "medium"))
        js = sum(len(hf.js_findings) for hf in r.files)
        return (f"{sum(len(hf.findings) for hf in r.files)} finding(s), {hi} high/medium"
                + (f", {js} JS item(s)" if js else ""))
    if stage == "vulns":
        n = sum(len(v.cves) for v in r.vulns)
        kev = sum(1 for v in r.vulns for c in v.cves if c.kev)
        return f"{n} possible CVE(s)" + (f", {kev} actively exploited" if kev else "")
    return ""


class ScopeViolation(RuntimeError):
    pass


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def new_run_dir(cfg: Config, target: Target) -> Path:
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    d = Path(cfg.output_dir) / f"{safe_name(target)}_{stamp}"
    d.mkdir(parents=True, exist_ok=False)
    return d


def find_resumable(cfg: Config, target: Target) -> Path | None:
    base = Path(cfg.output_dir)
    if not base.is_dir():
        return None
    cands = sorted((p for p in base.glob(f"{safe_name(target)}_*") if (p / STATE).is_file()), reverse=True)
    for p in cands:
        try:
            data = json.loads((p / STATE).read_text())
        except (OSError, json.JSONDecodeError):
            continue
        if not data.get("finished"):
            return p
    return cands[0] if cands else None


def write_state(run_dir: Path, result: RunResult) -> None:
    tmp = run_dir / (STATE + ".tmp")
    tmp.write_text(json.dumps(result.to_dict(), indent=2, default=str))
    os.replace(tmp, run_dir / STATE)


def check_target_scope(scope: Scope, target: Target) -> None:
    ok = scope.ip_in_scope(target.host) if target.kind == "ip" else scope.host_in_scope(target.host)
    if not ok:
        raise ScopeViolation(f"target {target.host} is NOT in the scope file - refusing to run")


async def run(cfg: Config, scope: Scope, target: Target, stages: list[str], brute: bool,
              wordlist: str | None, resume: bool, run_dir: Path | None = None) -> Path:
    check_target_scope(scope, target)  # before any network traffic

    result: RunResult | None = None
    if resume:
        run_dir = run_dir or find_resumable(cfg, target)
        if run_dir and (run_dir / STATE).is_file():
            result = RunResult.from_dict(json.loads((run_dir / STATE).read_text()))
            if result.target.host != target.host:
                raise SystemExit(f"{run_dir} belongs to {result.target.host}, not {target.host}")
            info(f"Resuming {run_dir} (done: {', '.join(result.stages_done) or 'nothing'})")
            result.finished = None
        else:
            alert("nothing to resume for this target; starting a new run")
    if result is None or run_dir is None:
        run_dir = new_run_dir(cfg, target)
        result = RunResult(target=target, started=now(), tool_version=__version__)
    result.stages_requested = stages

    net = Net(cfg)

    def on_block_event(ev: BlockEvent) -> None:
        result.blocks.append(ev)
        icon = {"throttled": "🐢 THROTTLED", "blocked": "⛔ BLOCKED", "suspected": "❓ POSSIBLE BLOCK"}[ev.state]
        alert(f"{icon} {ev.host} [{ev.stage}]: {ev.reason} → {ev.action}")
        notify.send(f"basctool: {ev.state} - {ev.host}", f"{ev.reason}\n{ev.action}", urgent=ev.state == "blocked")
        write_state(run_dir, result)

    net.monitor.on_event = on_block_event
    if cfg.notify:
        notify.enable()
    ctx = Context(cfg=cfg, scope=scope, net=net, dns=DNSClient(cfg), result=result,
                  brute=brute, wordlist=wordlist, stages=stages,
                  checkpoint=lambda: write_state(run_dir, result))
    mode = "all-assets" if cfg.all_assets else "scope-strict"
    console.print(f"[bold magenta]basctool {__version__}[/bold magenta]  [bold]{target.host}[/bold]  "
                  f"[dim]stages={','.join(stages)} brute={'on' if brute else 'off'} mode={mode} "
                  f"ports={len(cfg.port_list())} nmap=-{cfg.nmap.timing} rate={cfg.rate}/s[/dim]")
    if cfg.all_assets:
        alert("all-assets mode: CDN / cloud / third-party hosts under your scope domains WILL be "
              "scanned. Make sure your authorization covers them.")
    todo = [s for s in STAGES if s in stages]
    try:
        for i, stage in enumerate(todo, 1):
            label = f"[{i}/{len(todo)}] {STAGE_TITLES[stage]}"
            if stage in result.stages_done:
                console.print(f"[dim]{label} - already done (resumed)[/dim]")
                continue
            stage_header(f"Stage: {stage}")
            net.monitor.stage = stage
            started = time.monotonic()
            with stage_progress(label):
                await _run_stage(ctx, stage)
            if net.monitor.stop_requested:
                alert(f"run stopped during '{stage}' because a host blocked us (--on-block stop). "
                      f"Results so far are saved; continue later with --resume.")
                break
            result.stages_done.append(stage)
            ctx.checkpoint()
            console.print(f"[green]✓[/green] {label} [dim]{time.monotonic() - started:.0f}s · "
                          f"{stage_brief(result, stage)}[/dim]")
        else:
            result.finished = now()
    except (KeyboardInterrupt, asyncio.CancelledError):
        alert("interrupted - partial results saved; re-run with --resume to continue")
    finally:
        await net.close()
        result.warnings = sorted(set(result.warnings) | set(collected_warnings()))
        write_state(run_dir, result)
        json_report.write(run_dir / "report.json", result)
        markdown.write(run_dir / "report.md", result)
    console.print()
    summary.render(result, run_dir, console, verbose=is_verbose())
    blocked = sum(1 for b in result.blocks if b.state == "blocked")
    notify.send("basctool finished" if result.finished else "basctool stopped",
                f"{target.host}: " + ", ".join(stage_brief(result, s) for s in result.stages_done if stage_brief(result, s))
                + (f" · {blocked} host(s) blocked us" if blocked else ""), urgent=bool(blocked))
    return run_dir


async def _run_stage(ctx: Context, stage: str) -> None:
    if stage == "info":
        from .stages import info as s

        ctx.result.info = await s.run(ctx)
    elif stage == "ports":
        from .stages import ports as s

        await s.run(ctx)
    elif stage == "subs":
        from .stages import subs as s

        if ctx.result.target.kind == "ip" and not (ctx.scope.domains or ctx.scope.wildcards):
            warn("IP target and no domains in scope - nothing to enumerate")
            return
        ctx.result.subs = await s.run(ctx)
    elif stage == "files":
        from .stages import files as s

        await s.run(ctx)
    elif stage == "vulns":
        from .stages import vulns as s

        await s.run(ctx)
