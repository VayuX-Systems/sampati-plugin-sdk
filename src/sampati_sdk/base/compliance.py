"""CompliancePlugin base contract — controls and deterministic checks for one framework."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from sampati_sdk.schemas.control import CheckResult, ControlDefinition
from sampati_sdk.schemas.evidence import EvidenceRecord
from sampati_sdk.schemas.manifest import PluginManifest


@dataclass(frozen=True)
class CheckContext:
    """Context passed to a Python check function inside a compliance plugin."""

    control: ControlDefinition
    evidence_by_type: Mapping[str, list[EvidenceRecord]]
    params: Mapping[str, Any] = field(default_factory=dict)


CheckFunction = Callable[[CheckContext], list[CheckResult]]


def load_controls_yaml(path: Path) -> list[ControlDefinition]:
    """Load and validate one or more ControlDefinition objects from a YAML file."""
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    if raw is None:
        return []
    if isinstance(raw, dict) and "controls" in raw:
        items = raw["controls"]
    elif isinstance(raw, list):
        items = raw
    else:
        raise ValueError(f"Expected YAML list or dict with 'controls' key in {path}")
    if not isinstance(items, list):
        raise ValueError(f"'controls' must be a list in {path}")
    return [ControlDefinition.model_validate(item) for item in items]


class CompliancePlugin(ABC):
    """Abstract base class for all Sampati compliance plugins.

    Rules enforced by contract:
    - Encode exactly one law or framework per plugin package.
    - Deterministic checks decide pass/fail/partial/unknown — never AI.
    - Legal content should include citations and reviewer metadata before release.
    """

    @abstractmethod
    def manifest(self) -> PluginManifest:
        """Return the validated v1 PluginManifest for this compliance plugin."""

    @abstractmethod
    def controls(self) -> list[ControlDefinition]:
        """Return all v1 ControlDefinitions shipped in this framework version."""

    def check_functions(self) -> dict[str, CheckFunction]:
        """Return mapping of check_function name -> deterministic callable."""
        return {}

    def law_corpus(self) -> list[dict[str, str]]:
        """Optional clause-indexed public law/framework excerpts for citation retrieval."""
        return []
