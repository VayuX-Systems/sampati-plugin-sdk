# SPDX-License-Identifier: MIT
# SPDX-License-Identifier: MIT
"""Conformance test harness for Sampati plugins."""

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
    """
    Runs conformance tests against a plugin binary.

    The plugin is expected to support:
    - `describe` - outputs manifest JSON
    - `validate <config_json>` - validates config, outputs {"valid": bool, "errors": []}
    - `collect <config_json> <window_start> <window_end>` - streams evidence records as JSON lines
    """

    def __init__(self, plugin_command: list[str], spec_dir: Path | None = None) -> None:
        self.plugin_command = plugin_command
        self.spec_dir = spec_dir or Path(__file__).parent.parent.parent.parent.parent / "spec"

    def _run(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            self.plugin_command + list(args),
            capture_output=True,
            text=True,
            timeout=60,
        )

    def test_describe(self) -> TestResult:
        """Test that the plugin returns a valid manifest."""
        result = self._run("describe")
        if result.returncode != 0:
            return TestResult("describe", False, f"exit code {result.returncode}: {result.stderr}")
        try:
            manifest = json.loads(result.stdout)
            # TODO: validate against manifest.schema.json
            return TestResult("describe", True, f"manifest id: {manifest.get('id', 'unknown')}")
        except json.JSONDecodeError as e:
            return TestResult("describe", False, f"invalid JSON: {e}")

    def test_validate_valid_config(self, config: dict[str, Any]) -> TestResult:
        """Test validation with valid config."""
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
        """Test validation with invalid config."""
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

    def test_collect(self, config: dict[str, Any], window_start: str, window_end: str) -> TestResult:
        """Test that collect streams valid evidence records."""
        result = self._run("collect", json.dumps(config), window_start, window_end)
        if result.returncode != 0:
            return TestResult("collect", False, f"exit code {result.returncode}: {result.stderr}")
        lines = result.stdout.strip().split("\n")
        if not lines or not lines[0]:
            return TestResult("collect", False, "no output")
        record_count = 0
        for line in lines:
            if not line.strip():
                continue
            try:
                record = json.loads(line)
                # TODO: validate against evidence.schema.json
                record_count += 1
            except json.JSONDecodeError as e:
                return TestResult("collect", False, f"line {record_count + 1}: invalid JSON: {e}")
        return TestResult("collect", True, f"received {record_count} evidence record(s)")

    def run_all(self, valid_config: dict[str, Any], invalid_config: dict[str, Any] | None = None) -> list[TestResult]:
        """Run all conformance tests."""
        results = []
        results.append(self.test_describe())
        results.append(self.test_validate_valid_config(valid_config))
        if invalid_config:
            results.append(self.test_validate_invalid_config(invalid_config))
        return results
