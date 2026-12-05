import pytest

from basctool.config import Config, expand_ports
from basctool.target import TargetError, parse_target


@pytest.mark.parametrize("raw,host,kind,scheme,port", [
    ("example.com", "example.com", "domain", None, None),
    ("https://WWW.Example.com:8443/login?x=1", "www.example.com", "domain", "https", 8443),
    ("http://user:pw@example.com/", "example.com", "domain", "http", None),
    ("192.0.2.10", "192.0.2.10", "ip", None, None),
    ("http://192.0.2.10:8080", "192.0.2.10", "ip", "http", 8080),
    ("[2001:db8::1]", "2001:db8::1", "ip", None, None),
    ("https://[2001:db8::1]:443/", "2001:db8::1", "ip", "https", 443),
    ("bücher.de", "xn--bcher-kva.de", "domain", None, None),
    ("example.com.", "example.com", "domain", None, None),
])
def test_parse_target(raw, host, kind, scheme, port):
    t = parse_target(raw)
    assert (t.host, t.kind, t.scheme, t.port) == (host, kind, scheme, port)


@pytest.mark.parametrize("raw", ["", "ftp://example.com", "exa mple.com", "http://example.com:99999"])
def test_bad_targets(raw):
    with pytest.raises(TargetError):
        parse_target(raw)


def test_port_spec():
    cfg = Config(ports="1-1024", extra_ports=[22, 3306, 8080])
    assert cfg.port_spec() == "1-1024,3306,8080"
    assert len(cfg.port_list()) == 1026
    with pytest.raises(ValueError):
        expand_ports("0-10")
