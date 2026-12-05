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
    assert args[:4] == ["nmap", "-sS", "-sV", "-T3"]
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

    async def fake_once(ctx_, ip, path, force_pn):
        calls.append(force_pn)
        if not force_pn:
            return ports.HostScan(ip=ip, status="down")
        return ports.HostScan(ip=ip, status="up", ports=[ports.Port(443)])

    monkeypatch.setattr(ports, "_nmap_once", fake_once)
    hs = await ports.nmap_scan(ctx, "192.0.2.10", "nmap")
    assert calls == [False, True] and hs.ports[0].port == 443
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
