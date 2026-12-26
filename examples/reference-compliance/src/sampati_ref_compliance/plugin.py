"""Tiny CompliancePlugin testing YAML rules, Python checks, and manual controls."""

from __future__ import annotations

from pathlib import Path

import yaml

from sampati_ref_compliance.checks import check_audit_retention
from sampati_sdk import (
    CheckFunction,
    CompliancePlugin,
    ControlDefinition,
    PluginManifest,
    load_controls_yaml,
)

ROOT_DIR = Path(__file__).resolve().parents[2]
PKG_DIR = Path(__file__).resolve().parent
ASSET_DIR = PKG_DIR if (PKG_DIR / "manifest.yaml").exists() else ROOT_DIR


class ReferenceBaselinePlugin(CompliancePlugin):
    """Contract-test compliance plugin (NOT a legal framework)."""

    def manifest(self) -> PluginManifest:
        raw = yaml.safe_load((ASSET_DIR / "manifest.yaml").read_text(encoding="utf-8"))
        return PluginManifest.model_validate(raw)

    def controls(self) -> list[ControlDefinition]:
        return load_controls_yaml(ASSET_DIR / "controls" / "baseline.yaml")

    def check_functions(self) -> dict[str, CheckFunction]:
        return {"check_audit_retention": check_audit_retention}

    def law_corpus(self) -> list[dict[str, str]]:
        return [
            {
                "source": "Sampati Reference Contract",
                "clause": "Clause 1.1",
                "text": (
                    "User accounts accessing organizational systems should enforce "
                    "multi-factor authentication (TOTP or hardware keys)."
                ),
            },
            {
                "source": "Sampati Reference Contract",
                "clause": "Clause 2.1",
                "text": (
                    "Data stores containing organizational records should enable encryption "
                    "at rest and block public anonymous access."
                ),
            },
            {
                "source": "Sampati Reference Contract",
                "clause": "Clause 3.1",
                "text": (
                    "Security audit streams should remain enabled, immutable, and retained "
                    "for at least 180 days to support incident review and audits."
                ),
            },
            {
                "source": "Sampati Reference Contract",
                "clause": "Clause 4.1",
                "text": (
                    "Maintain an approved incident response policy document and review it annually."
                ),
            },
        ]


def create_plugin() -> CompliancePlugin:
    return ReferenceBaselinePlugin()
