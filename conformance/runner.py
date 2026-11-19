# SPDX-License-Identifier: MIT
# SPDX-License-Identifier: MIT
"""Conformance test runner for Sampati plugins."""

from __future__ import annotations

import json
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass
class TestResult:
    name: str
    passed: bool
    message: str = ""


class ConformanceTestRunner:
    """Runs conformance tests against a plugin."""

    def __init__(self, plugin_command: list[str]) -> None:
        self.plugin_command = plugin_command

    def _run(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            self.plugin_command + list(args),
            capture_output=True,
            text=True,
            timeout=60,
        )

    def run_all(self, valid_config: dict[str, Any] | None = None, invalid_config: dict[str, Any] | None = None) -> list[TestResult]:
        """Run all conformance tests."""
        results = []
        results.append(self.test_describe())
        if valid_config:
            results.append(self.test_validate_valid_config(valid_config))
        if invalid_config:
            results.append(self.test_validate_invalid_config(invalid_config))
        return results

    def test_describe(self) -> TestResult:
        result = self._run("describe")
        if result.returncode != 0:
            return TestResult("describe", False, f"exit code {result.returncode}: {result.stderr}")
        try:
            manifest = json.loads(result.stdout)
            return TestResult("describe", True, f"manifest id: {manifest.get('id', 'unknown')}")
        except json.JSONDecodeError as e:
            return TestResult("describe", False, f"invalid JSON: {e}")

    def test_validate_valid_config(self, config: dict[str, Any]) -> TestResult:
        result = self._run("validate", json.dumps(config))
        if result.returncode != 0:
            return TestResult("validate_valid_config", False, f"exit code {result.returncode}: {result.stderr}")
        try:
            response = json.loads(result.stdout)
            if not response.get("valid", False):
                return TestResult("validate_valid_config", False, f"expected valid=true, got: {response}")
            return TestResult("validate_valid_config", True)
        except json.JSONDecodeError as e:
            return TestResult("validate_valid_config", False, f"invalid JSON: {e}")

    def test_validate_invalid_config(self, config: dict[str, Any]) -> TestResult:
        result = self._run("validate", json.dumps(config))
        if result.returncode != 0:
            return TestResult("validate_invalid_config", False, f"exit code {result.returncode}: {result.stderr}")
        try:
            response = json.loads(result.stdout)
            if response.get("valid", True):
                return TestResult("validate_invalid_config", False, f"expected valid=false, got: {response}")
            return TestResult("validate_invalid_config", True)
        except json.JSONDecodeError as e:
            return TestResult("validate_invalid_config", False, f"invalid JSON: {e}")
