import asyncio
from pathlib import Path

from basctool.config import Config
from basctool.stages import ports

FIX = Path(__file__).parent / "fixtures"


def test_parse_nmap_xml():
    hosts = ports.parse_nmap_xml((FIX / "nmap_sample.xml").read_text())
    assert [h.ip for h in hosts] == ["192.0.2.10", "2001:db8::5"]
    h = hosts[0]
    assert h.status == "up"
    assert h.hostnames == ["www.example.com", "web1.example.com"]
    assert [p.port for p in h.ports] == [22, 80, 443]  # filtered 8443 is counted, not listed
    assert h.filtered == 1021
    ssh = h.ports[0]
    assert (ssh.service, ssh.product, ssh.version, ssh.extrainfo) == (
        "ssh", "OpenSSH", "8.9p1 Ubuntu 3ubuntu0.6", "Ubuntu Linux; protocol 2.0")
    assert h.ports[2].service == "ssl/http"
    assert hosts[1].status == "down" and hosts[1].ports == []


def test_build_nmap_args(make_ctx):
    ctx = make_ctx("192.0.2.0/24\n", "192.0.2.10")
    ctx.cfg.ports = "1-1024,3306"
    args = ports.build_nmap_args(ctx, "192.0.2.10", root=True)
    assert args[:5] == ["nmap", "-sS", "-sV", "--version-light", "-T3"]
    assert args[args.index("-p") + 1] == "1-1024,3306"
    assert args[args.index("--max-retries") + 1] == "3"
    assert "-oX" in args and args[-1] == "192.0.2.10" and "-Pn" not in args
    assert "-Pn" in ports.build_nmap_args(ctx, "192.0.2.10", root=True, force_pn=True)
    ctx.cfg.nmap.pn = True
    args = ports.build_nmap_args(ctx, "2001:db8::1", root=False)
    assert args[1] == "-sT" and "-Pn" in args and "-6" in args


def test_duration():
    assert ports._duration_seconds("30m") == 1800
    assert ports._duration_seconds("90s") == 90
    assert ports._duration_seconds("2h") == 7200


async def test_connect_scan_local(make_ctx):
    async def handler(reader, writer):
        writer.write(b"SSH-2.0-TestServer\r\n")
        await writer.drain()
        writer.close()

    server = await asyncio.start_server(handler, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    ctx = make_ctx("127.0.0.1\n", "127.0.0.1")
    try:
        hs = await ports.connect_scan(ctx, "127.0.0.1", [port, 1])
    finally:
        server.close()
        await ctx.net.close()
    assert [p.port for p in hs.ports] == [port]
    assert hs.ports[0].extrainfo == "SSH-2.0-TestServer"


async def test_scan_many_dedupes(make_ctx, monkeypatch):
    ctx = make_ctx("192.0.2.0/24\n", "192.0.2.10")
    calls = []

    async def fake_scan(ctx_, ip, names):
        calls.append(ip)
        return ports.HostScan(ip=ip, hostnames=names, scanner="fake")

    monkeypatch.setattr(ports, "scan_ip", fake_scan)
    await ports.scan_many(ctx, {"192.0.2.10": ["a.example.com"]})
    await ports.scan_many(ctx, {"192.0.2.10": ["b.example.com"], "192.0.2.11": ["c.example.com"]})
    assert calls == ["192.0.2.10", "192.0.2.11"]
    assert ctx.result.hosts["192.0.2.10"].hostnames == ["a.example.com", "b.example.com"]
    await ctx.net.close()


def test_parse_nmap_timeout():
    xml = ('<nmaprun><host timedout="true"><status state="up"/><address addr="192.0.2.9" addrtype="ipv4"/>'
           '</host></nmaprun>')
    hs = ports.parse_nmap_xml(xml)[0]
    assert hs.error and "timeout" in hs.error and hs.ports == []


async def test_nmap_retries_with_pn_when_host_down(make_ctx, monkeypatch):
    ctx = make_ctx("192.0.2.0/24\n", "192.0.2.10")
    calls = []

    ctx.cfg.ports = "top100"  # one chunk only
    calls = []

    async def fake_once(ctx_, ip, path, force_pn, ports=None, version=True, **kw):
        calls.append((force_pn, version))
        if not force_pn:
            return ports_mod.HostScan(ip=ip, status="down")
        return ports_mod.HostScan(ip=ip, status="up", ports=[ports_mod.Port(443)])

    ports_mod = ports
    monkeypatch.setattr(ports, "_nmap_once", fake_once)
    hs = await ports.nmap_scan(ctx, "192.0.2.10", "nmap")
    # discovery without -sV, retried with -Pn, then -sV on the open port only
    assert calls == [(False, False), (True, False), (True, True)] and hs.ports[0].port == 443
    await ctx.net.close()


async def test_real_nmap_local(make_ctx):
    import shutil
    import pytest
    if not shutil.which("nmap"):
        pytest.skip("nmap not installed")

    async def handler(reader, writer):
        writer.close()

    server = await asyncio.start_server(handler, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    ctx = make_ctx("127.0.0.1\n", "127.0.0.1")
    ctx.cfg.ports = str(port)
    ctx.cfg.extra_ports = []
    ctx.cfg.nmap.timing = "T4"
    try:
        hs = await ports.nmap_scan(ctx, "127.0.0.1", shutil.which("nmap"))
    finally:
        server.close()
        await ctx.net.close()
    assert [p.port for p in hs.ports] == [port] and hs.scanner.startswith("nmap")


def test_top_n_ports_and_popularity_order():
    cfg = Config()
    cfg.ports = "top100"
    assert len(cfg.port_list()) == 100 and 80 in cfg.port_list()
    cfg.ports = "top1000"
    order = cfg.ports_by_popularity()
    assert order[:3] == [80, 23, 443] and len(order) == len(cfg.port_list())
    cfg.ports = "top0"
    import pytest
    with pytest.raises(ValueError):
        cfg.port_list()


def _fake_nmap(results):
    """results: list of HostScan returned in order; records each call's (ports, version)."""
    calls = []

    async def fake_once(ctx_, ip, path, force_pn, ports=None, version=True, **kw):
        calls.append((list(ports or []), version))
        return results.pop(0)

    return calls, fake_once


async def test_staged_skips_rest_when_everything_filtered(make_ctx, monkeypatch):
    ctx = make_ctx("192.0.2.0/24\n", "192.0.2.10")
    calls, fake = _fake_nmap([ports.HostScan(ip="192.0.2.10", status="up", filtered=100)])
    monkeypatch.setattr(ports, "_nmap_once", fake)
    hs = await ports.nmap_scan(ctx, "192.0.2.10", "nmap")
    assert len(calls) == 1 and len(calls[0][0]) == 100 and calls[0][1] is False
    assert "skipped" in hs.note and hs.error is None
    await ctx.net.close()


async def test_staged_keeps_results_when_later_passes_time_out(make_ctx, monkeypatch):
    ctx = make_ctx("192.0.2.0/24\n", "192.0.2.10")
    calls, fake = _fake_nmap([
        ports.HostScan(ip="192.0.2.10", status="up", ports=[ports.Port(22), ports.Port(443)]),
        ports.HostScan(ip="192.0.2.10", status="unknown", error="nmap timed out"),
        ports.HostScan(ip="192.0.2.10", status="unknown", error="nmap timed out"),
    ])
    monkeypatch.setattr(ports, "_nmap_once", fake)
    hs = await ports.nmap_scan(ctx, "192.0.2.10", "nmap")
    assert [p.port for p in hs.ports] == [22, 443]
    assert calls[2] == ([22, 443], True)  # -sV only on the open ports
    assert "remaining" in hs.error and "without versions" in hs.note
    await ctx.net.close()


async def test_staged_merges_versions(make_ctx, monkeypatch):
    ctx = make_ctx("192.0.2.0/24\n", "192.0.2.10")
    calls, fake = _fake_nmap([
        ports.HostScan(ip="192.0.2.10", status="up", ports=[ports.Port(22)]),
        ports.HostScan(ip="192.0.2.10", status="up", ports=[ports.Port(8443)]),
        ports.HostScan(ip="192.0.2.10", status="up",
                       ports=[ports.Port(22, product="OpenSSH"), ports.Port(8443, product="nginx")]),
    ])
    monkeypatch.setattr(ports, "_nmap_once", fake)
    hs = await ports.nmap_scan(ctx, "192.0.2.10", "nmap")
    assert [(p.port, p.product) for p in hs.ports] == [(22, "OpenSSH"), (8443, "nginx")]
    assert hs.error is None and hs.note is None
    await ctx.net.close()


async def test_run_cmd_heartbeat_and_timeout():
    from basctool.tools import run_cmd
    beats = []
    res = await run_cmd(["sleep", "5"], timeout=0.5, heartbeat=beats.append, every=0.2)
    assert res.timed_out and len(beats) >= 1
    res = await run_cmd(["echo", "hi"], timeout=5, heartbeat=beats.append, every=10)
    assert res.stdout.strip() == "hi" and not res.timed_out
