"""Chains the stages, checkpoints state after each one and supports --resume."""

from __future__ import annotations

import asyncio
import json
import os
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .config import Config
from .console import collected_warnings, console, good, info, stage_header, warn
from .context import Context
from .intel import DNSClient
from .models import RunResult, Target
from .net import Net
from .report import json_report, markdown
from .scope import Scope
from .stages import STAGES
from .target import safe_name

STATE = "state.json"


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
            warn("nothing to resume for this target; starting a new run")
    if result is None or run_dir is None:
        run_dir = new_run_dir(cfg, target)
        result = RunResult(target=target, started=now(), tool_version=__version__)
    result.stages_requested = stages

    net = Net(cfg)
    ctx = Context(cfg=cfg, scope=scope, net=net, dns=DNSClient(cfg), result=result,
                  brute=brute, wordlist=wordlist, stages=stages,
                  checkpoint=lambda: write_state(run_dir, result))
    console.print(f"[bold]basctool {__version__}[/bold] target=[cyan]{target.host}[/cyan] "
                  f"stages={','.join(stages)} brute={brute} rate={cfg.rate}/s "
                  f"concurrency={cfg.concurrency} out={run_dir}")
    try:
        for stage in STAGES:
            if stage not in stages:
                continue
            if stage in result.stages_done:
                info(f"stage '{stage}' already done - skipping")
                continue
            stage_header(f"Stage: {stage}")
            await _run_stage(ctx, stage)
            result.stages_done.append(stage)
            ctx.checkpoint()
        result.finished = now()
    except (KeyboardInterrupt, asyncio.CancelledError):
        warn("interrupted - partial results saved; re-run with --resume to continue")
    finally:
        await net.close()
        result.warnings = sorted(set(result.warnings) | set(collected_warnings()))
        write_state(run_dir, result)
        json_report.write(run_dir / "report.json", result)
        markdown.write(run_dir / "report.md", result)
    good(f"Reports written to {run_dir}/report.json and report.md")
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
