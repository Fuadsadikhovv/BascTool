import httpx
import pytest
import respx

from basctool.blocking import BlockMonitor, HostBlocked, detect_waf, parse_retry_after
from basctool.models import BlockEvent

CF_BODY = b"<!DOCTYPE html><html><head><title>Just a moment...</title></head><body>cf-chl-bypass</body></html>"
AKAMAI_BODY = b"<HTML><HEAD><TITLE>Access Denied</TITLE></HEAD><BODY>Reference&#32;#18.2f3c1002 Reference #18</BODY>"
IMPERVA_BODY = b"<html>Request unsuccessful. Incapsula incident ID: 123-456</html>"


def test_detect_waf():
    assert detect_waf(403, {"server": "cloudflare"}, CF_BODY) == "Cloudflare"
    assert detect_waf(403, {"cf-mitigated": "challenge"}) == "Cloudflare"
    assert detect_waf(403, {}, AKAMAI_BODY) == "Akamai"
    assert detect_waf(403, {}, IMPERVA_BODY) == "Imperva/Incapsula"
    assert detect_waf(406, {}, b"<title>Not Acceptable!</title> ModSecurity") == "ModSecurity"
    assert detect_waf(403, {"server": "nginx"}, b"<h1>403 Forbidden</h1>") is None  # plain 403
    assert detect_waf(200, {}, b"<html>Welcome to ModSecurity docs</html>") is None  # 200 page, not a block
    assert detect_waf(301, {}, CF_BODY) is None


def test_retry_after():
    assert parse_retry_after("30") == 30
    assert parse_retry_after("9999") == 120  # capped
    assert parse_retry_after("Wed, 21 Oct 2015 07:28:00 GMT", now=1445412470.0) == 10
    assert parse_retry_after("garbage") is None and parse_retry_after(None) is None


def _monitor(policy="pause-host"):
    events: list[BlockEvent] = []
    m = BlockMonitor(5.0, policy, events.append)
    m.min_delay = m.max_delay = 0.001
    return m, events


async def test_waf_pages_throttle_then_block():
    m, events = _monitor()
    for _ in range(2):
        m.observe_response("a.example.com", 200, {}, b"ok")
    for _ in range(3):
        m.observe_response("a.example.com", 403, {}, CF_BODY)
    assert m.state("a.example.com") == "throttled"
    assert events[-1].state == "throttled" and "Cloudflare" in events[-1].reason
    assert m.hosts["a.example.com"].delay > 0
    for _ in range(7):
        m.observe_response("a.example.com", 403, {}, CF_BODY)
    assert m.state("a.example.com") == "throttled"
    m.observe_response("a.example.com", 403, {}, CF_BODY)  # 8th in a row after slowing down
    assert m.state("a.example.com") == "blocked" and events[-1].state == "blocked"
    with pytest.raises(HostBlocked):
        await m.before("a.example.com")
    await m.before("b.example.com")  # other hosts unaffected


async def test_429_throttles_and_honours_retry_after():
    m, events = _monitor()
    m.observe_response("h", 429, {"Retry-After": "2"})
    assert m.state("h") == "throttled" and "429" in events[0].reason
    assert m.hosts["h"].next_at > 0


async def test_consecutive_drops_block():
    m, events = _monitor()
    m.observe_response("h", 200, {}, b"")
    for _ in range(10):
        m.observe_error("h", httpx.ConnectTimeout("t"))
    assert m.state("h") == "blocked" and "stopped responding" in events[-1].reason


async def test_policies():
    m, events = _monitor("continue")
    for _ in range(10):
        m.observe_error("h", httpx.ReadTimeout("t"))
    assert m.state("h") == "blocked"
    await m.before("h")  # continue: still allowed
    m, events = _monitor("stop")
    for _ in range(10):
        m.observe_error("h", httpx.ReadTimeout("t"))
    assert m.stop_requested
    with pytest.raises(HostBlocked):
        await m.before("other-host")  # stop: nothing is contacted any more


@respx.mock
async def test_net_integration_pauses_blocked_host(make_ctx):
    ctx = make_ctx()
    events = []
    ctx.net.monitor.on_event = events.append
    ctx.net.monitor.min_delay = ctx.net.monitor.max_delay = 0.001
    route = respx.head(url__startswith="https://example.com/").mock(
        return_value=httpx.Response(403, headers={"cf-mitigated": "challenge"}))
    for i in range(40):
        try:
            await ctx.net.head_or_peek(f"https://example.com/p{i}")
        except HostBlocked:
            pass
    await ctx.net.close()
    assert ctx.net.monitor.state("example.com") == "blocked"
    assert route.call_count < 40  # stopped sending once blocked
    assert [e.state for e in events] == ["throttled", "blocked"]


@respx.mock
async def test_waf_pages_are_not_findings(make_ctx):
    from basctool.stages import files
    ctx = make_ctx()
    respx.head("https://example.com/.env").mock(return_value=httpx.Response(
        403, headers={"cf-mitigated": "challenge"}))
    assert await files.check_url(ctx, "https://example.com/.env", "common-path", []) is None
    await ctx.net.close()


async def test_throttle_budget_turns_long_throttling_into_block():
    import time
    events: list[BlockEvent] = []
    m = BlockMonitor(5.0, "pause-host", events.append, throttle_budget=60)
    m.min_delay = m.max_delay = 0.001
    m.observe_response("h", 429, {})
    assert m.state("h") == "throttled"
    await m.before("h")  # within budget: still allowed
    m.hosts["h"].throttled_at = time.monotonic() - 61
    with pytest.raises(HostBlocked):
        await m.before("h")
    assert m.state("h") == "blocked" and "after 60s" in events[-1].reason
