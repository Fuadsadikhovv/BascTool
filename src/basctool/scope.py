"""Scope file parsing and enforcement.

Scope file format (one entry per line, '#' comments allowed):

    example.com          # example.com and every subdomain
    *.dev.example.com    # subdomains of dev.example.com only (not the apex)
    =www.example.org     # exactly this hostname
    203.0.113.10         # single IP
    198.51.100.0/24      # CIDR
    !legacy.example.com  # exclusion (domain, IP or CIDR); exclusions always win

Rules enforced by `Scope.decide()`:
  * A hostname is in scope only if it matches a domain entry and no exclusion.
  * If the scope file lists any IP/CIDR, it is in "strict IP" mode: every IP a host
    resolves to must also be inside an IP/CIDR entry before it may be touched.
  * IPs flagged as third-party/CDN are never scanned, even if the name is in scope.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from pathlib import Path

from .target import TargetError, is_ip, normalize_hostname

IPNet = ipaddress.IPv4Network | ipaddress.IPv6Network


class ScopeError(ValueError):
    pass


@dataclass
class Decision:
    allowed: bool
    reason: str
    allowed_ips: list[str] = field(default_factory=list)


@dataclass
class Scope:
    domains: set[str] = field(default_factory=set)  # apex + subdomains
    wildcards: set[str] = field(default_factory=set)  # subdomains only
    exact: set[str] = field(default_factory=set)
    networks: list[IPNet] = field(default_factory=list)
    ex_domains: set[str] = field(default_factory=set)
    ex_networks: list[IPNet] = field(default_factory=list)

    # ------------------------------------------------------------------ parsing
    @classmethod
    def from_file(cls, path: str | Path) -> "Scope":
        p = Path(path)
        if not p.is_file():
            raise ScopeError(f"scope file not found: {p}")
        return cls.parse(p.read_text(encoding="utf-8"))

    @classmethod
    def parse(cls, text: str) -> "Scope":
        scope = cls()
        for lineno, line in enumerate(text.splitlines(), 1):
            entry = line.split("#", 1)[0].strip()
            if not entry:
                continue
            try:
                scope._add(entry)
            except (ValueError, TargetError) as exc:
                raise ScopeError(f"line {lineno}: invalid scope entry {entry!r}: {exc}") from exc
        if scope.is_empty():
            raise ScopeError("scope file contains no entries")
        return scope

    def _add(self, entry: str) -> None:
        exclude = entry.startswith("!")
        if exclude:
            entry = entry[1:].strip()
        if "/" in entry or is_ip(entry):
            net = ipaddress.ip_network(entry, strict=False)
            (self.ex_networks if exclude else self.networks).append(net)
            return
        if exclude:
            self.ex_domains.add(normalize_hostname(entry.lstrip("*.").lstrip("=")))
        elif entry.startswith("*."):
            self.wildcards.add(normalize_hostname(entry[2:]))
        elif entry.startswith("="):
            self.exact.add(normalize_hostname(entry[1:]))
        else:
            self.domains.add(normalize_hostname(entry))

    def is_empty(self) -> bool:
        return not (self.domains or self.wildcards or self.exact or self.networks)

    @property
    def strict_ips(self) -> bool:
        return bool(self.networks)

    # ------------------------------------------------------------------ checks
    def host_in_scope(self, host: str) -> bool:
        try:
            host = normalize_hostname(host)
        except TargetError:
            return False
        if any(host == d or host.endswith("." + d) for d in self.ex_domains):
            return False
        if host in self.exact:
            return True
        if any(host == d or host.endswith("." + d) for d in self.domains):
            return True
        return any(host.endswith("." + d) for d in self.wildcards)

    def ip_in_scope(self, ip: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        if any(addr in n for n in self.ex_networks):
            return False
        return any(addr in n for n in self.networks)

    def ip_excluded(self, ip: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return True
        return any(addr in n for n in self.ex_networks)

    def decide(self, name: str, ips: list[str], third_party: set[str] | None = None,
               ignore_ip_ranges: bool = False) -> Decision:
        """Decide whether a host (and which of its IPs) may be actively probed.

        `name` may itself be an IP. `third_party` is the set of IPs known to belong to a
        CDN / third-party provider; those are never returned in `allowed_ips`.
        `ignore_ip_ranges` (all-assets mode) skips the strict IP-range check for names;
        exclusions are always enforced.
        """
        third_party = third_party or set()
        if is_ip(name):
            if not self.ip_in_scope(name):
                return Decision(False, "IP not in scope")
            if name in third_party:
                return Decision(False, "IP belongs to third-party/CDN")
            return Decision(True, "IP in scope", [name])

        if not self.host_in_scope(name):
            return Decision(False, "hostname not in scope")
        if not ips:
            return Decision(False, "does not resolve")

        excluded = [ip for ip in ips if self.ip_excluded(ip)]
        if excluded:
            return Decision(False, f"resolves to excluded IP(s): {', '.join(excluded)}")
        if self.strict_ips and not ignore_ip_ranges:
            outside = [ip for ip in ips if not self.ip_in_scope(ip)]
            if outside:
                return Decision(False, f"resolves outside in-scope ranges: {', '.join(outside)}")
        tp = [ip for ip in ips if ip in third_party]
        if tp:
            return Decision(False, f"resolves to third-party/CDN IP(s): {', '.join(tp)}")
        return Decision(True, "hostname and IPs in scope", list(ips))
