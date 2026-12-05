"""Configuration: defaults <- YAML file <- environment (BASCTOOL_*) <- CLI flags."""

from __future__ import annotations

import os
from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Any

import yaml

DEFAULT_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/124.0 Safari/537.36"
)

COMMON_HIGH_PORTS = [
    1080, 1194, 1433, 1521, 1723, 1883, 2049, 2181, 2375, 2376, 3000, 3128, 3306,
    3389, 4443, 4848, 5000, 5432, 5601, 5672, 5900, 5985, 5986, 6379, 6443, 7001,
    7002, 8000, 8008, 8080, 8081, 8088, 8443, 8888, 9000, 9090, 9092, 9200, 9300,
    9443, 10000, 11211, 15672, 27017, 27018, 50000,
]


@dataclass
class NmapConfig:
    timing: str = "T2"
    pn: bool = False
    max_rate: int | None = 50  # packets/s passed as --max-rate
    host_timeout: str = "30m"
    extra_args: list[str] = field(default_factory=list)


@dataclass
class Config:
    rate: float = 5.0  # HTTP requests per second (global)
    dns_rate: float = 20.0  # DNS queries per second (resolution, brute force)
    concurrency: int = 5  # concurrent requests / tasks
    scan_concurrency: int = 2  # concurrent host port scans
    timeout: float = 10.0  # per-request timeout (s)
    user_agent: str = DEFAULT_UA
    output_dir: str = "results"
    ports: str = "1-1024"
    extra_ports: list[int] = field(default_factory=lambda: list(COMMON_HIGH_PORTS))
    allow_cdn_http: bool = False  # allow HTTP probing of in-scope names fronted by CDNs
    wordlist_subs: str | None = None
    wordlist_files: str | None = None
    max_archived_urls: int = 5000
    check_archived: bool = True  # HEAD archived interesting URLs on the live host
    archived_check_limit: int = 100  # max archived URLs re-checked per host
    nmap: NmapConfig = field(default_factory=NmapConfig)
    api_keys: dict[str, str] = field(default_factory=dict)
    resolvers: list[str] = field(default_factory=list)

    def port_spec(self) -> str:
        extra = sorted({p for p in self.extra_ports if p > _max_port(self.ports)})
        return ",".join([self.ports, *map(str, extra)]) if extra else self.ports

    def port_list(self) -> list[int]:
        return sorted(set(expand_ports(self.port_spec())))


def _max_port(spec: str) -> int:
    try:
        return max(expand_ports(spec))
    except ValueError:
        return 0


def expand_ports(spec: str) -> list[int]:
    out: list[int] = []
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            lo, hi = part.split("-", 1)
            out.extend(range(int(lo), int(hi) + 1))
        else:
            out.append(int(part))
    if any(p < 1 or p > 65535 for p in out):
        raise ValueError(f"invalid port spec: {spec}")
    return out


ENV_KEYS = {
    "securitytrails": "BASCTOOL_SECURITYTRAILS_KEY",
    "virustotal": "BASCTOOL_VIRUSTOTAL_KEY",
}


def load_config(path: str | Path | None = None) -> Config:
    cfg = Config()
    data: dict[str, Any] = {}
    if path:
        p = Path(path)
        if not p.is_file():
            raise FileNotFoundError(f"config file not found: {p}")
        data = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    elif Path("config.yaml").is_file():
        data = yaml.safe_load(Path("config.yaml").read_text(encoding="utf-8")) or {}

    simple = {f.name for f in fields(Config)} - {"nmap", "api_keys"}
    for key, value in data.items():
        if key in simple:
            setattr(cfg, key, value)
    if isinstance(data.get("nmap"), dict):
        for key, value in data["nmap"].items():
            if hasattr(cfg.nmap, key):
                setattr(cfg.nmap, key, value)
    if isinstance(data.get("api_keys"), dict):
        cfg.api_keys.update({k: v for k, v in data["api_keys"].items() if v})

    for name, env in ENV_KEYS.items():
        if os.environ.get(env):
            cfg.api_keys[name] = os.environ[env]
    for name, cast in (("rate", float), ("dns_rate", float), ("concurrency", int), ("timeout", float)):
        env = f"BASCTOOL_{name.upper()}"
        if os.environ.get(env):
            setattr(cfg, name, cast(os.environ[env]))
    return cfg
