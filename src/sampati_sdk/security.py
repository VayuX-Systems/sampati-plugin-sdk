"""Secret detection and redaction helpers shared by SDK and plugins."""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from typing import Any

REDACTED_VALUE = "[REDACTED]"

SENSITIVE_KEY_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)(password|passwd|pwd)"),
    re.compile(r"(?i)(secret|client_secret|signing_secret)"),
    re.compile(r"(?i)(api[_-]?key|access[_-]?key|private[_-]?key)"),
    re.compile(r"(?i)(^token$|[_-]token$|auth[_-]?token|bearer|session[_-]?id)"),
    re.compile(r"(?i)(authorization|cookie|set-cookie|credential)"),
)

SENSITIVE_VALUE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),  # AWS access key ID pattern
    re.compile(r"\bASIA[0-9A-Z]{16}\b"),  # AWS STS access key ID pattern
    re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b"),  # GitHub tokens
    re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"),  # Common LLM/API secret key prefix
    re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{16,}"),
)


def is_sensitive_key(key: str) -> bool:
    """Return True if a mapping key name looks like a credential or secret."""
    return any(pattern.search(key) for pattern in SENSITIVE_KEY_PATTERNS)


def redact_string(text: str, known_secrets: Iterable[str] = ()) -> str:
    """Scrub known literal secrets and common token formats from a string."""
    result = text
    for secret in known_secrets:
        if secret and len(secret) >= 4:
            result = result.replace(secret, REDACTED_VALUE)
    for pattern in SENSITIVE_VALUE_PATTERNS:
        result = pattern.sub(REDACTED_VALUE, result)
    return result


def redact_secrets(obj: Any, known_secrets: Iterable[str] = ()) -> Any:
    """Recursively redact sensitive keys and secret-like values from JSON-like data."""
    secret_list = tuple(s for s in known_secrets if s and len(s) >= 4)

    def _walk(value: Any) -> Any:
        if isinstance(value, Mapping):
            sanitized: dict[str, Any] = {}
            for k, v in value.items():
                key_str = str(k)
                if is_sensitive_key(key_str):
                    sanitized[key_str] = REDACTED_VALUE
                else:
                    sanitized[key_str] = _walk(v)
            return sanitized
        if isinstance(value, list):
            return [_walk(item) for item in value]
        if isinstance(value, tuple):
            return [_walk(item) for item in value]
        if isinstance(value, str):
            return redact_string(value, secret_list)
        return value

    return _walk(obj)


def find_secret_leaks(obj: Any, known_secrets: Iterable[str] = (), path: str = "$") -> list[str]:
    """Return JSON-like paths where unredacted secret keys or patterns appear."""
    findings: list[str] = []
    secret_list = tuple(s for s in known_secrets if s and len(s) >= 4)

    def _scan(value: Any, current_path: str) -> None:
        if isinstance(value, Mapping):
            for k, v in value.items():
                key_str = str(k)
                child_path = f"{current_path}.{key_str}"
                if is_sensitive_key(key_str) and v not in (None, "", REDACTED_VALUE):
                    findings.append(f"Sensitive key with value at {child_path}")
                else:
                    _scan(v, child_path)
        elif isinstance(value, (list, tuple)):
            for idx, item in enumerate(value):
                _scan(item, f"{current_path}[{idx}]")
        elif isinstance(value, str):
            for secret in secret_list:
                if secret in value:
                    findings.append(f"Known secret literal leaked at {current_path}")
                    return
            for pattern in SENSITIVE_VALUE_PATTERNS:
                if pattern.search(value):
                    findings.append(f"Secret pattern leaked at {current_path}")
                    return

    _scan(obj, path)
    return findings
