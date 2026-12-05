import pytest

from basctool.scope import Scope, ScopeError

SCOPE = """
# client scope
example.com
*.dev.example.org
=www.other.net
203.0.113.0/28
198.51.100.7
!legacy.example.com
!203.0.113.5
"""


@pytest.fixture
def scope():
    return Scope.parse(SCOPE)


@pytest.mark.parametrize("host,expected", [
    ("example.com", True),
    ("a.b.example.com", True),
    ("EXAMPLE.com.", True),
    ("notexample.com", False),
    ("legacy.example.com", False),
    ("x.legacy.example.com", False),
    ("dev.example.org", False),
    ("api.dev.example.org", True),
    ("www.other.net", True),
    ("mail.other.net", False),
])
def test_host_in_scope(scope, host, expected):
    assert scope.host_in_scope(host) is expected


@pytest.mark.parametrize("ip,expected", [
    ("203.0.113.1", True),
    ("203.0.113.5", False),  # excluded
    ("203.0.113.16", False),
    ("198.51.100.7", True),
    ("8.8.8.8", False),
    ("garbage", False),
])
def test_ip_in_scope(scope, ip, expected):
    assert scope.ip_in_scope(ip) is expected


def test_strict_ip_mode_blocks_outside_ips(scope):
    d = scope.decide("api.example.com", ["203.0.113.2", "8.8.8.8"])
    assert not d.allowed and "outside" in d.reason
    d = scope.decide("api.example.com", ["203.0.113.2"])
    assert d.allowed and d.allowed_ips == ["203.0.113.2"]


def test_domain_only_scope_allows_resolved_ips_but_not_cdn():
    s = Scope.parse("example.com\n")
    assert not s.strict_ips
    assert s.decide("a.example.com", ["192.0.2.1"]).allowed
    d = s.decide("cdn.example.com", ["104.16.1.1"], third_party={"104.16.1.1"})
    assert not d.allowed and "CDN" in d.reason


def test_unresolved_and_ip_targets(scope):
    assert not scope.decide("x.example.com", []).allowed
    assert scope.decide("198.51.100.7", []).allowed
    assert not scope.decide("8.8.8.8", []).allowed


def test_invalid_scope():
    with pytest.raises(ScopeError):
        Scope.parse("# nothing\n")
    with pytest.raises(ScopeError):
        Scope.parse("300.1.1.1/40\n")
    with pytest.raises(ScopeError):
        Scope.parse("bad_host!.com\n")


def test_ignore_ip_ranges_still_honours_exclusions(scope):
    d = scope.decide("api.example.com", ["8.8.8.8"], ignore_ip_ranges=True)
    assert d.allowed
    assert not scope.decide("api.example.com", ["203.0.113.5"], ignore_ip_ranges=True).allowed  # excluded IP
    assert not scope.decide("legacy.example.com", ["8.8.8.8"], ignore_ip_ranges=True).allowed
    assert not scope.decide("evil.com", ["8.8.8.8"], ignore_ip_ranges=True).allowed
