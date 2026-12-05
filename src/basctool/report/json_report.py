from __future__ import annotations

import json
from pathlib import Path

from ..models import RunResult


def write(path: Path, result: RunResult) -> None:
    path.write_text(json.dumps(result.to_dict(), indent=2, default=str), encoding="utf-8")
