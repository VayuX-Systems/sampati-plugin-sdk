"""Contract harness and CLI tests including both reference plugins."""

from __future__ import annotations

from pathlib import Path

from click.testing import CliRunner

from sampati_sdk import CollectContext
from sampati_sdk.cli.main import cli
from sampati_sdk.testing import (
    run_compliance_contract_test,
    run_platform_contract_test,
    validate_plugin_directory,
)

EXAMPLES_DIR = Path(__file__).resolve().parents[1] / "examples"


def test_validate_reference_plugin_directories() -> None:
    platform_report = validate_plugin_directory(EXAMPLES_DIR / "reference-platform")
    assert platform_report.valid, platform_report.errors
    compliance_report = validate_plugin_directory(EXAMPLES_DIR / "reference-compliance")
    assert compliance_report.valid, compliance_report.errors
    assert compliance_report.metadata["control_count"] == 4


async def test_reference_plugins_pass_contract_harness() -> None:
    import sys

    sys.path.insert(0, str(EXAMPLES_DIR / "reference-platform" / "src"))
    sys.path.insert(0, str(EXAMPLES_DIR / "reference-compliance" / "src"))
    from sampati_ref_compliance.plugin import create_plugin as create_comp
    from sampati_ref_platform.plugin import create_plugin as create_plat

    plat = create_plat()
    ctx = CollectContext(
        instance_id="inst-1",
        org_id="org-1",
        entity_id="ent-1",
        config={"org_slug": "acme-test", "api_mode": "mixed"},
        secrets={"api_token": "tok_super_secret_123456"},
    )
    plat_report = await run_platform_contract_test(plat, ctx)
    assert plat_report.valid, plat_report.errors
    assert plat_report.metadata["health_ok"] is True
    assert plat_report.metadata["record_count"] == 5

    comp = create_comp()
    comp_report = run_compliance_contract_test(comp)
    assert comp_report.valid, comp_report.errors
    assert comp_report.metadata["control_count"] == 4


def test_cli_init_and_validate(tmp_path: Path) -> None:
    runner = CliRunner()
    res = runner.invoke(cli, ["init", "platform", "Sample Tool", "--out", str(tmp_path)])
    assert res.exit_code == 0, res.output
    created = tmp_path / "sampati-plugin-sample-tool"
    val = runner.invoke(cli, ["validate", str(created)])
    assert val.exit_code == 0, val.output

    res2 = runner.invoke(cli, ["init", "compliance", "Sample Law", "--out", str(tmp_path)])
    assert res2.exit_code == 0, res2.output
    created2 = tmp_path / "sampati-plugin-sample-law"
    val2 = runner.invoke(cli, ["validate", str(created2)])
    assert val2.exit_code == 0, val2.output
