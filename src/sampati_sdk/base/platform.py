"""PlatformPlugin base contract — read-only evidence collection from one external system."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from sampati_sdk.schemas.evidence import EvidenceBatch
from sampati_sdk.schemas.manifest import PluginManifest
from sampati_sdk.security import redact_secrets


@dataclass(frozen=True)
class CollectContext:
    """Runtime context handed to a platform plugin on health checks or collection runs."""

    instance_id: str
    org_id: str
    entity_id: str
    config: Mapping[str, Any] = field(default_factory=dict)
    secrets: Mapping[str, str] = field(default_factory=dict)
    cursor: str | None = None
    dry_run: bool = False

    def sanitize(self, payload: Any) -> Any:
        """Redact sensitive keys and literal runtime secrets before returning evidence."""
        return redact_secrets(payload, known_secrets=self.secrets.values())


@dataclass(frozen=True)
class HealthCheckResult:
    """Result returned by PlatformPlugin.health_check."""

    ok: bool
    message: str
    details: dict[str, Any] = field(default_factory=dict)


class PlatformPlugin(ABC):
    """Abstract base class for all Sampati platform plugins.

    Rules enforced by contract:
    - Know nothing about any law or compliance framework.
    - Request least-privilege read-only permissions declared in manifest.
    - Never write secrets into returned evidence records or error messages.
    - Report partial/failed API calls explicitly; never fail silently.
    """

    @abstractmethod
    def manifest(self) -> PluginManifest:
        """Return the validated v1 PluginManifest for this plugin."""

    @abstractmethod
    async def health_check(self, context: CollectContext) -> HealthCheckResult:
        """Verify read-only connectivity and credentials without mutating external state."""

    @abstractmethod
    async def collect(self, context: CollectContext) -> EvidenceBatch:
        """Collect normalized and redacted raw evidence records."""
