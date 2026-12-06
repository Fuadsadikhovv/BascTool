"""Per-host firewall / WAF / rate-limit detection.

Every request to a target host is reported to the BlockMonitor. It classifies each outcome
(ok, WAF page, 429, dropped connection), slows a host down when it starts throttling or
challenging us, and pauses it when it is clearly blocking, so the scan neither hammers a
host that is blocking us nor silently returns empty results.
"""

from __future__ import annotations

import asyncio
import re
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime

import httpx

from .models import BlockEvent

WINDOW = 20
THROTTLE_HITS = 3  # WAF/429 responses within the window -> throttle
BLOCK_RATIO = 0.8  # share of WAF/429 in a full window (after throttling) -> blocked
BLOCK_STREAK = 8  # consecutive WAF/429 responses after throttling -> blocked
DROP_LIMIT = 10  # consecutive timeouts / resets -> blocked
MAX_DELAY = 10.0
MAX_RETRY_AFTER = 120.0

ON_BLOCK = ("pause-host", "continue", "stop")

# (vendor, regex) matched against "header-name: value" lines and the first body bytes
WAF_SIGNATURES: list[tuple[str, re.Pattern]] = [(v, re.compile(p, re.I | re.S)) for v, p in (
    ("Cloudflare", r"cf-mitigated:\s*challenge|<title>\s*(Attention Required|Just a moment)|cf-chl-|"
                   r"cdn-cgi/challenge-platform"),
    ("Akamai", r"<title>\s*Access Denied</title>.*Reference\s*#|errors\.edgesuite\.net"),
    ("Imperva/Incapsula", r"Incapsula incident ID|_Incapsula_Resource|x-iinfo:.*\n.*Request unsuccessful"),
    ("Sucuri", r"Sucuri WebSite Firewall|x-sucuri-block:"),
    ("AWS WAF", r"<title>\s*403 Forbidden</title>.*Request blocked|x-amzn-waf-action:"),
    ("F5 BIG-IP ASM", r"The requested URL was rejected\. Please consult with your administrator"),
    ("ModSecurity", r"ModSecurity|<title>\s*Not Acceptable!?\s*</title>"),
    ("Wordfence", r"Wordfence|blocked by Wordfence"),
    ("Barracuda", r"barra_counter_session|You have been blocked.*Barracuda"),
    ("FortiWeb", r"FortiWeb|\.fgd_icon"),
    ("DDoS-Guard", r"ddos-guard"),
)]


class HostBlocked(httpx.HTTPError):
    """Raised instead of sending a request to a host that is paused (or when the run stops)."""


def detect_waf(status: int, headers: httpx.Headers | dict, body: bytes = b"") -> str | None:
    if status < 400 and status not in (200, 202):
        return None
    head = "\n".join(f"{k.lower()}: {v}" for k, v in headers.items())
    text = head + "\n" + body[:4096].decode("latin-1", errors="replace")
    for vendor, rx in WAF_SIGNATURES:
        if rx.search(text):
            # a 200 only counts when it is an interstitial challenge page
            if status in (200, 202) and vendor != "Cloudflare":
                continue
            return vendor
    return None


def parse_retry_after(value: str | None, now: float | None = None) -> float | None:
    if not value:
        return None
    value = value.strip()
    if value.isdigit():
        return min(float(value), MAX_RETRY_AFTER)
    try:
        when = parsedate_to_datetime(value)
    except (TypeError, ValueError):
        return None
    now_dt = datetime.now(timezone.utc) if now is None else datetime.fromtimestamp(now, timezone.utc)
    return max(0.0, min((when - now_dt).total_seconds(), MAX_RETRY_AFTER))


@dataclass
class HostState:
    window: deque = field(default_factory=lambda: deque(maxlen=WINDOW))
    state: str = "ok"  # ok | throttled | blocked
    drops: int = 0
    streak: int = 0  # consecutive WAF/429 responses
    seen_ok: bool = False
    delay: float = 0.0
    next_at: float = 0.0
    vendor: str | None = None
    throttled_at: float = 0.0  # monotonic time the host entered "throttled"
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)


class BlockMonitor:
    def __init__(self, base_rate: float, on_block: str = "pause-host",
                 on_event: Callable[[BlockEvent], None] | None = None, throttle_budget: float = 0.0):
        if on_block not in ON_BLOCK:
            raise ValueError(f"on_block must be one of {', '.join(ON_BLOCK)}")
        self.on_block = on_block
        self.base_interval = 1.0 / base_rate if base_rate and base_rate > 0 else 0.2
        self.on_event = on_event or (lambda e: None)
        self.hosts: dict[str, HostState] = {}
        self.stage = ""
        self.stop_requested = False
        self.min_delay = 0.5  # per-host spacing once throttled (s)
        self.max_delay = MAX_DELAY
        # seconds a host may stay throttled before it counts as blocked (0 = forever)
        self.throttle_budget = throttle_budget

    def _h(self, host: str) -> HostState:
        return self.hosts.setdefault(host, HostState())

    def state(self, host: str) -> str:
        return self._h(host).state

    # ---------------------------------------------------------------- before sending
    async def before(self, host: str) -> None:
        """Wait for this host's slot; raise HostBlocked if it may not be contacted."""
        if self.stop_requested:
            raise HostBlocked(f"run stopped after a block ({host} not contacted)")
        h = self._h(host)
        if (h.state == "throttled" and self.throttle_budget
                and time.monotonic() - h.throttled_at > self.throttle_budget):
            self._set(host, h, "blocked", f"still throttled by {h.vendor or 'rate limiting'} after "
                                          f"{self.throttle_budget:.0f}s of slowing down - moving on")
        if h.state == "blocked" and self.on_block != "continue":
            raise HostBlocked(f"{host} paused: blocked ({h.vendor or 'firewall'})")
        if not h.delay and not h.next_at:
            return
        async with h.lock:
            wait = max(h.next_at - time.monotonic(), 0.0)
            if wait:
                await asyncio.sleep(wait)
            h.next_at = time.monotonic() + h.delay

    # ---------------------------------------------------------------- after a response
    def observe_response(self, host: str, status: int, headers: httpx.Headers | dict, body: bytes = b"") -> None:
        h = self._h(host)
        h.drops = 0
        vendor = detect_waf(status, headers, body)
        if status == 429 or (status == 503 and "retry-after" in {k.lower() for k in headers}):
            label = "429"
            ra = parse_retry_after(dict((k.lower(), v) for k, v in headers.items()).get("retry-after"))
            if ra:
                h.next_at = max(h.next_at, time.monotonic() + ra)
        elif vendor:
            label = "waf"
            h.vendor = vendor
        else:
            label = "ok"
            h.seen_ok = True
        h.streak = h.streak + 1 if label in ("waf", "429") else 0
        h.window.append(label)
        self._evaluate(host, h, label)

    def observe_error(self, host: str, exc: BaseException) -> None:
        if isinstance(exc, HostBlocked):
            return
        h = self._h(host)
        if isinstance(exc, (httpx.TimeoutException, httpx.ConnectError, httpx.ReadError,
                            httpx.RemoteProtocolError, httpx.WriteError)):
            h.drops += 1
            h.window.append("drop")
            if h.drops >= DROP_LIMIT and h.state != "blocked":
                why = ("stopped responding (connections dropped/timed out)" if h.seen_ok
                       else "not responding (timeouts / connection refused)")
                self._set(host, h, "blocked", f"{h.drops} consecutive failures: {why}")

    def suspect(self, host: str, reason: str) -> None:
        """Record a likely block that does not change behaviour (e.g. 403 to every path)."""
        self.on_event(BlockEvent(host=host, stage=self.stage, state="suspected", reason=reason,
                                 action="results for this host may be incomplete", time=_now()))

    # ---------------------------------------------------------------- state machine
    def _evaluate(self, host: str, h: HostState, label: str) -> None:
        bad = sum(1 for x in h.window if x in ("waf", "429"))
        if h.state == "ok" and (label == "429" or bad >= THROTTLE_HITS):
            why = "HTTP 429 Too Many Requests" if label == "429" else f"{h.vendor} block/challenge pages"
            self._set(host, h, "throttled", why)
        elif h.state == "throttled":
            if label in ("waf", "429"):
                h.delay = min(max(h.delay * 2, self.base_interval * 2, self.min_delay), self.max_delay)
            if h.streak >= BLOCK_STREAK:
                self._set(host, h, "blocked", f"{h.streak} {h.vendor or 'rate-limit'} block responses in a row "
                                              "even after slowing down")
            elif len(h.window) == WINDOW and bad / WINDOW >= BLOCK_RATIO:
                self._set(host, h, "blocked", f"{bad} of the last {WINDOW} responses blocked "
                                              f"({h.vendor or 'rate limit'}) even after slowing down")

    def _set(self, host: str, h: HostState, state: str, reason: str) -> None:
        h.state = state
        if state == "throttled":
            h.streak = 0
            h.throttled_at = time.monotonic()
            h.delay = min(max(self.base_interval * 2, self.min_delay), self.max_delay)
            action = f"slowed down to ~{1 / h.delay:.1f} req/s for this host"
        elif self.on_block == "continue":
            action = "continuing (--on-block continue)"
        elif self.on_block == "stop":
            self.stop_requested = True
            action = "run stopped (--on-block stop); use --resume later"
        else:
            action = "host paused for the rest of the run"
        self.on_event(BlockEvent(host=host, stage=self.stage, state=state, reason=reason, action=action,
                                 time=_now(), vendor=h.vendor))


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")
