"""Run context shared by all stages."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field

from .config import Config
from .intel import DNSClient, Resolution
from .models import RunResult
from .net import Net
from .scope import Decision, Scope
from .target import is_ip


@dataclass
class Context:
    cfg: Config
    scope: Scope
    net: Net
    dns: DNSClient
    result: RunResult
    checkpoint: Callable[[], None] = lambda: None
    brute: bool = False
    wordlist: str | None = None
    stages: list[str] = field(default_factory=list)
    resolutions: dict[str, Resolution] = field(default_factory=dict)

    async def resolve(self, name: str) -> Resolution:
        if name not in self.resolutions:
            if is_ip(name):
                res = Resolution(name=name, ips=[name])
                asn = await self.dns.asn(name)
                from .fingerprints import is_cloudflare_ip, third_party_asn
                if is_cloudflare_ip(name) or third_party_asn(asn.name):
                    res.third_party = {name}
                    res.third_party_reason = f"AS{asn.asn} {asn.name}"
                self.resolutions[name] = res
            else:
                self.resolutions[name] = await self.dns.resolve_full(name)
        return self.resolutions[name]

    async def decide(self, name: str) -> Decision:
        res = await self.resolve(name)
        if self.cfg.all_assets:
            return self.scope.decide(name, res.ips, set(), ignore_ip_ranges=True)
        return self.scope.decide(name, res.ips, res.third_party)

    async def may_http(self, name: str) -> tuple[bool, str]:
        """May we send HTTP requests to this hostname? CDN-fronted names only with
        allow_cdn_http, and never if the name/IPs are otherwise out of scope."""
        d = await self.decide(name)
        if d.allowed:
            return True, d.reason
        if self.cfg.allow_cdn_http and "third-party" in d.reason:
            res = await self.resolve(name)
            relaxed = self.scope.decide(name, res.ips, set())
            if relaxed.allowed:
                return True, "CDN-fronted, allowed by allow_cdn_http"
        return False, d.reason

    async def scannable_ips(self, name: str) -> tuple[list[str], dict[str, str]]:
        """Per-IP decision for port scanning. Returns (allowed IPs, {rejected IP: reason})."""
        res = await self.resolve(name)
        if not is_ip(name) and not self.scope.host_in_scope(name):
            return [], {ip: "hostname not in scope" for ip in res.ips}
        ok: list[str] = []
        rejected: dict[str, str] = {}
        for ip in res.ips:
            if self.scope.ip_excluded(ip):
                rejected[ip] = "excluded in scope file"
            elif is_ip(name) and not self.scope.ip_in_scope(ip):
                rejected[ip] = "IP not in scope ranges"
            elif self.cfg.all_assets:
                ok.append(ip)
            elif self.scope.strict_ips and not self.scope.ip_in_scope(ip):
                rejected[ip] = "IP not in scope ranges"
            elif ip in res.third_party:
                rejected[ip] = f"third-party/CDN ({res.third_party_reason})"
            else:
                ok.append(ip)
        return ok, rejected

    def host_or_ip_in_scope(self, host: str) -> bool:
        return self.scope.ip_in_scope(host) if is_ip(host) else self.scope.host_in_scope(host)

    def mark_out_of_scope(self, item: str) -> None:
        if item not in self.result.out_of_scope:
            self.result.out_of_scope.append(item)
