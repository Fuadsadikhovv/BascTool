"""Shared result model. Plain dataclasses so results serialize with asdict()."""

from __future__ import annotations

import dataclasses
import types
import typing
from dataclasses import dataclass, field
from typing import Any


@dataclass
class Target:
    raw: str
    host: str
    kind: str  # "domain" | "ip"
    scheme: str | None = None
    port: int | None = None
    path: str = "/"


@dataclass
class DNSRecords:
    a: list[str] = field(default_factory=list)
    aaaa: list[str] = field(default_factory=list)
    cname: list[str] = field(default_factory=list)
    mx: list[str] = field(default_factory=list)
    ns: list[str] = field(default_factory=list)
    txt: list[str] = field(default_factory=list)
    ptr: dict[str, list[str]] = field(default_factory=dict)  # ip -> names


@dataclass
class WhoisInfo:
    source: str = ""  # "rdap" | "whois"
    query: str = ""
    registrar: str | None = None
    org: str | None = None
    country: str | None = None
    created: str | None = None
    updated: str | None = None
    expires: str | None = None
    asn: str | None = None
    asn_description: str | None = None
    network: str | None = None
    name_servers: list[str] = field(default_factory=list)
    error: str | None = None


@dataclass
class TLSInfo:
    subject: str | None = None
    issuer: str | None = None
    not_before: str | None = None
    not_after: str | None = None
    sans: list[str] = field(default_factory=list)
    version: str | None = None
    error: str | None = None


@dataclass
class HTTPFingerprint:
    url: str
    status: int | None = None
    final_url: str | None = None
    redirects: list[str] = field(default_factory=list)
    title: str | None = None
    server: str | None = None
    powered_by: str | None = None
    headers: dict[str, str] = field(default_factory=dict)
    cookies: list[str] = field(default_factory=list)
    tech: list[str] = field(default_factory=list)
    cdn_waf: list[str] = field(default_factory=list)
    tls: TLSInfo | None = None
    error: str | None = None


@dataclass
class InfoResult:
    dns: DNSRecords = field(default_factory=DNSRecords)
    whois_domain: WhoisInfo | None = None
    whois_ips: list[WhoisInfo] = field(default_factory=list)
    http: list[HTTPFingerprint] = field(default_factory=list)


@dataclass
class Port:
    port: int
    protocol: str = "tcp"
    state: str = "open"
    service: str | None = None
    product: str | None = None
    version: str | None = None
    extrainfo: str | None = None


@dataclass
class HostScan:
    ip: str
    hostnames: list[str] = field(default_factory=list)
    scanner: str = ""  # nmap-syn | nmap-connect | python-connect
    status: str = ""  # up | down | unknown
    ports: list[Port] = field(default_factory=list)
    error: str | None = None
    filtered: int = 0  # ports nmap reported as filtered (firewall)
    note: str | None = None


@dataclass
class Subdomain:
    name: str
    sources: list[str] = field(default_factory=list)
    ips: list[str] = field(default_factory=list)
    cnames: list[str] = field(default_factory=list)
    in_scope: bool = False
    scope_reason: str = ""
    live_urls: list[str] = field(default_factory=list)
    scan_ips: list[str] = field(default_factory=list)  # IPs whose HostScan applies
    hosting: str = ""  # CDN / third-party hint (e.g. "CNAME -> Cloudflare")


@dataclass
class SubsResult:
    wildcard_ips: list[str] = field(default_factory=list)
    subdomains: list[Subdomain] = field(default_factory=list)


@dataclass
class FileFinding:
    url: str
    source: str  # wayback | gau | robots | sitemap | common-path | brute | security.txt
    status: int | None = None
    size: int | None = None
    content_type: str | None = None
    note: str | None = None
    severity: str = "info"  # high | medium | low | info


@dataclass
class HostFiles:
    base_url: str
    robots_disallow: list[str] = field(default_factory=list)
    sitemap_urls: list[str] = field(default_factory=list)
    security_txt: dict[str, list[str]] = field(default_factory=dict)
    archived: list[FileFinding] = field(default_factory=list)
    findings: list[FileFinding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


@dataclass
class BlockEvent:
    host: str
    stage: str
    state: str  # throttled | blocked | suspected
    reason: str
    action: str
    time: str = ""
    vendor: str | None = None


@dataclass
class RunResult:
    target: Target
    started: str
    finished: str | None = None
    tool_version: str = ""
    stages_requested: list[str] = field(default_factory=list)
    stages_done: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    info: InfoResult | None = None
    hosts: dict[str, HostScan] = field(default_factory=dict)  # ip -> scan
    subs: SubsResult | None = None
    files: list[HostFiles] = field(default_factory=list)
    out_of_scope: list[str] = field(default_factory=list)
    blocks: list[BlockEvent] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "RunResult":
        return from_dict(cls, data)


def from_dict(cls: Any, data: Any) -> Any:
    """Rebuild nested dataclasses from plain dicts (used by --resume)."""
    if data is None:
        return None
    if dataclasses.is_dataclass(cls):
        hints = typing.get_type_hints(cls)
        kwargs = {}
        for f in dataclasses.fields(cls):
            if f.name in data:
                kwargs[f.name] = _convert(hints[f.name], data[f.name])
        return cls(**kwargs)
    return data


def _convert(tp: Any, value: Any) -> Any:
    if value is None:
        return None
    origin = typing.get_origin(tp)
    args = typing.get_args(tp)
    if origin in (typing.Union, types.UnionType):
        non_none = [a for a in args if a is not type(None)]
        return _convert(non_none[0], value) if non_none else value
    if origin is list:
        return [_convert(args[0], v) for v in value]
    if origin is dict:
        return {k: _convert(args[1], v) for k, v in value.items()}
    if dataclasses.is_dataclass(tp):
        return from_dict(tp, value)
    return value
