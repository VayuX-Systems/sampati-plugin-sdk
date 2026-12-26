"""Recorded fixture helpers for contract testing plugins offline."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def load_fixture(path: Path) -> dict[str, Any]:
    """Load a sanitized JSON fixture file."""
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"Fixture {path} must contain a JSON object")
    return data


def save_fixture(path: Path, payload: dict[str, Any]) -> None:
    """Persist a sanitized JSON fixture deterministically."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
