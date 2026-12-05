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
    cfg = Config(ports="1-1024,8080", extra_ports=[3306])
    assert cfg.port_spec() == "1-1024,8080"  # explicit spec: extras not added
    assert 3306 in Config(extra_ports=[3306, 65000]).port_list()  # top1000 profile adds extras
    with pytest.raises(ValueError):
        expand_ports("0-10")


def test_port_profiles():
    cfg = Config()
    top = cfg.port_list()
    assert len(top) > 1800 and {80, 443, 1723, 5060, 8080, 27017} <= set(top)
    cfg.ports = "full"
    assert len(cfg.port_list()) == 65535 and cfg.port_spec() == "1-65535"
    from basctool.config import compress_ports
    assert compress_ports([5, 1, 2, 3, 9, 10]) == "1-3,5,9-10"


def test_speed_profiles():
    cfg = Config()
    cfg.apply_profile("aggressive")
    assert cfg.nmap.timing == "T4" and cfg.rate == 20 and cfg.concurrency == 20
    cfg.apply_profile("quiet")
    assert cfg.nmap.timing == "T2" and cfg.rate == 2
    with pytest.raises(ValueError):
        cfg.apply_profile("insane")
