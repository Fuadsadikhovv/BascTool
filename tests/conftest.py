import pytest

from basctool.config import Config
from basctool.context import Context
from basctool.intel import DNSClient
from basctool.models import RunResult
from basctool.net import Net
from basctool.scope import Scope
from basctool.target import parse_target


@pytest.fixture
def make_ctx():
    made = []

    def _make(scope_text="example.com\n", target="example.com", **cfg_kw):
        cfg = Config(rate=0, dns_rate=0, timeout=3, **cfg_kw)
        ctx = Context(cfg=cfg, scope=Scope.parse(scope_text), net=Net(cfg), dns=DNSClient(cfg),
                      result=RunResult(target=parse_target(target), started="now"))
        made.append(ctx)
        return ctx

    yield _make
