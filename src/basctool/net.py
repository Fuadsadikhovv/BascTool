"""Shared networking primitives: rate limiter, HTTP client factory, bounded gather."""

from __future__ import annotations

import asyncio
import time
from collections.abc import Awaitable, Callable, Iterable
from typing import TypeVar
from urllib.parse import urlsplit

import httpx

from .blocking import BlockMonitor
from .config import Config

T = TypeVar("T")
R = TypeVar("R")


class RateLimiter:
    """Simple async limiter: at most `rate` acquisitions per second (evenly spaced)."""

    def __init__(self, rate: float):
        self.interval = 1.0 / rate if rate and rate > 0 else 0.0
        self._lock = asyncio.Lock()
        self._next = 0.0

    async def acquire(self) -> None:
        if not self.interval:
            return
        async with self._lock:
            now = time.monotonic()
            wait = self._next - now
            if wait > 0:
                await asyncio.sleep(wait)
                now = time.monotonic()
            self._next = max(now, self._next) + self.interval


class Net:
    """Bundles the limiter, a concurrency semaphore and HTTP clients for one run."""

    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.monitor = BlockMonitor(cfg.rate, cfg.on_block, throttle_budget=cfg.throttle_budget)
        self.limiter = RateLimiter(cfg.rate)
        self.sem = asyncio.Semaphore(max(1, cfg.concurrency))
        headers = {"User-Agent": cfg.user_agent, "Accept": "*/*"}
        timeout = httpx.Timeout(cfg.timeout)
        limits = httpx.Limits(max_connections=max(1, cfg.concurrency))
        # Client for target hosts: no redirects, self-signed certs are common in scope.
        self.target = httpx.AsyncClient(
            headers=headers, timeout=timeout, limits=limits, verify=False, follow_redirects=False
        )
        # Client for public intel APIs (crt.sh, Wayback, RDAP ...): normal TLS verification.
        self.api = httpx.AsyncClient(
            headers={"User-Agent": "basctool/0.1"}, timeout=httpx.Timeout(max(cfg.timeout, 30.0)),
            limits=limits, follow_redirects=True,
        )

    async def close(self) -> None:
        await self.target.aclose()
        await self.api.aclose()

    async def request(self, client: httpx.AsyncClient, method: str, url: str, **kw) -> httpx.Response:
        async with self.sem:
            await self.limiter.acquire()
            return await client.request(method, url, **kw)

    async def head_or_peek(self, url: str, peek: int = 0) -> tuple[httpx.Response, bytes]:
        """HEAD a target URL; if `peek` > 0 or HEAD is refused, GET and read at most `peek`
        bytes of the body (never the whole file)."""
        host = urlsplit(url).hostname or ""
        await self.monitor.before(host)
        try:
            async with self.sem:
                await self.limiter.acquire()
                if not peek:
                    resp = await self.target.head(url)
                    self.monitor.observe_response(host, resp.status_code, resp.headers)
                    if resp.status_code not in (405, 501):
                        return resp, b""
                await self.limiter.acquire()
                headers = {"Range": f"bytes=0-{peek - 1}"} if peek else {}
                resp, body = await self._stream(url, headers, peek, text_only=False)
                return resp, body
        except httpx.HTTPError as exc:
            self.monitor.observe_error(host, exc)
            raise

    async def get_capped(self, url: str, max_bytes: int, text_only: bool = True) -> tuple[httpx.Response, bytes]:
        """GET a target URL reading at most `max_bytes` (only for HTML/XML/text when text_only)."""
        host = urlsplit(url).hostname or ""
        await self.monitor.before(host)
        try:
            async with self.sem:
                await self.limiter.acquire()
                return await self._stream(url, {}, max_bytes, text_only)
        except httpx.HTTPError as exc:
            self.monitor.observe_error(host, exc)
            raise

    async def _stream(self, url: str, headers: dict, max_bytes: int, text_only: bool) -> tuple[httpx.Response, bytes]:
        req = self.target.build_request("GET", url, headers=headers)
        resp = await self.target.send(req, stream=True)
        _normalize_partial(resp)
        body = b""
        try:
            ctype = resp.headers.get("content-type", "")
            readable = not text_only or not ctype or any(t in ctype for t in ("html", "xml", "text"))
            # Always read a little of error pages so WAF block pages can be recognised.
            limit = max_bytes if readable else 0
            if resp.status_code >= 400:
                limit = max(limit, 2048)
            if limit:
                async for chunk in resp.aiter_bytes():
                    body += chunk
                    if len(body) >= limit:
                        break
        finally:
            await resp.aclose()
        self.monitor.observe_response(urlsplit(url).hostname or "", resp.status_code, resp.headers, body)
        return resp, body[:max_bytes] if max_bytes else b""


def _normalize_partial(resp: httpx.Response) -> None:
    """Our peeks use Range requests; report a 206 as the 200 the full GET would give and
    restore the full size from Content-Range so findings show the real file size."""
    if resp.status_code != 206:
        return
    resp.status_code = 200
    total = resp.headers.get("content-range", "").rpartition("/")[2]
    if total.isdigit():
        resp.headers["content-length"] = total


async def bounded_gather(
    items: Iterable[T], fn: Callable[[T], Awaitable[R]], limit: int,
    on_done: Callable[[], None] | None = None,
) -> list[R | BaseException]:
    sem = asyncio.Semaphore(max(1, limit))

    async def run(item: T) -> R:
        async with sem:
            try:
                return await fn(item)
            finally:
                if on_done:
                    on_done()

    return await asyncio.gather(*(run(i) for i in items), return_exceptions=True)
