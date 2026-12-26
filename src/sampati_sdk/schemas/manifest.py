"""Frozen v1 Plugin Manifest schema."""

from __future__ import annotations

import re
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from sampati_sdk.constants import PLUGIN_MANIFEST_SCHEMA_VERSION
from sampati_sdk.schemas.common import ConfigFieldType, PluginType

SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$")
PLUGIN_ID_RE = re.compile(r"^[a-z][a-z0-9]*(?:\.[a-z][a-z0-9_-]*)+$")


class PermissionDecl(BaseModel):
    """Declared least-privilege permission required by a platform plugin."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    scope: str = Field(..., min_length=1, max_length=200)
    reason: str = Field(..., min_length=3, max_length=500)
    read_only: bool = Field(default=True)


class ConfigField(BaseModel):
    """Typed configuration field descriptor used to generate UI forms dynamically."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str = Field(..., pattern=r"^[a-z][a-z0-9_]*$", max_length=64)
    label: str = Field(..., min_length=1, max_length=120)
    type: ConfigFieldType
    description: str = Field(default="", max_length=400)
    required: bool = Field(default=False)
    secret: bool = Field(default=False)
    default: Any = None
    placeholder: str | None = Field(default=None, max_length=200)
    options: list[str] = Field(default_factory=list)
    min_value: int | None = None
    max_value: int | None = None

    @model_validator(mode="after")
    def _validate_field_constraints(self) -> ConfigField:
        if self.type == ConfigFieldType.SECRET and not self.secret:
            object.__setattr__(self, "secret", True)
        if self.type == ConfigFieldType.SELECT and not self.options:
            raise ValueError(f"Select field '{self.name}' must declare non-empty options")
        if self.secret and self.default is not None:
            raise ValueError(f"Secret field '{self.name}' must not declare a default value")
        return self


class PluginManifest(BaseModel):
    """Canonical v1 manifest shipped with every Sampati platform or compliance plugin."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: str = Field(default=PLUGIN_MANIFEST_SCHEMA_VERSION, frozen=True)
    id: str = Field(..., max_length=128)
    name: str = Field(..., min_length=2, max_length=120)
    version: str = Field(..., max_length=64)
    plugin_type: PluginType
    sdk_version: str = Field(default=">=0.1.0,<0.2.0", max_length=64)
    entrypoint: str = Field(..., min_length=3, max_length=200)
    description: str = Field(..., min_length=5, max_length=1000)
    author: str = Field(default="Community", max_length=120)
    license: str = Field(default="MIT", max_length=64)
    homepage: str | None = Field(default=None, max_length=300)
    is_reference_fixture: bool = Field(default=False)

    permissions: list[PermissionDecl] = Field(default_factory=list)
    provides_evidence_types: list[str] = Field(default_factory=list)
    requires_evidence_types: list[str] = Field(default_factory=list)
    framework: str | None = Field(default=None, max_length=64)
    framework_version: str | None = Field(default=None, max_length=64)
    config_schema: list[ConfigField] = Field(default_factory=list)

    @field_validator("id")
    @classmethod
    def _validate_id(cls, value: str) -> str:
        if not PLUGIN_ID_RE.match(value):
            raise ValueError(
                "Plugin id must be namespaced dot-lowercase (e.g. 'aws.iam' or 'in.dpdp')"
            )
        return value

    @field_validator("version")
    @classmethod
    def _validate_version(cls, value: str) -> str:
        if not SEMVER_RE.match(value):
            raise ValueError("Plugin version must follow SemVer (e.g. '0.1.0')")
        return value

    @field_validator("schema_version")
    @classmethod
    def _validate_schema_version(cls, value: str) -> str:
        if value != PLUGIN_MANIFEST_SCHEMA_VERSION:
            raise ValueError(
                f"Unsupported manifest schema_version '{value}'; "
                f"expected '{PLUGIN_MANIFEST_SCHEMA_VERSION}'"
            )
        return value

    @model_validator(mode="after")
    def _validate_type_specific(self) -> PluginManifest:
        field_names = [f.name for f in self.config_schema]
        if len(field_names) != len(set(field_names)):
            raise ValueError("Duplicate field names in config_schema")
        if self.plugin_type == PluginType.PLATFORM:
            if not self.provides_evidence_types:
                raise ValueError("Platform plugins must declare provides_evidence_types")
        elif self.plugin_type == PluginType.COMPLIANCE and not self.framework:
            raise ValueError("Compliance plugins must declare a framework identifier")
        return self
