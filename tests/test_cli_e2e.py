"""End-to-end CLI tests for Specula."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

from typer.testing import CliRunner

from specula.cli import app
from specula.hibp import HibpLookupStats, sha1_hex

runner = CliRunner()


def test_cli_audit_offline_markdown_to_file(unencrypted_export_path: Path, tmp_path: Path) -> None:
    out_md = tmp_path / "assessment.md"
    result = runner.invoke(
        app,
        ["audit", str(unencrypted_export_path), "--offline", "--output", str(out_md)],
    )
    assert result.exit_code == 0
    assert out_md.is_file()
    content = out_md.read_text(encoding="utf-8")
    assert "# Specula Vault Security Assessment" in content
    assert "Example Bank" in content
    assert "password123" not in content


def test_cli_audit_only_breached_json(unencrypted_export_path: Path) -> None:
    fake_stats = HibpLookupStats(
        breach_counts={sha1_hex("password123"): 9999},
        prefixes_queried=3,
        error_count=0,
    )
    with patch("specula.hibp.HibpClient.check_hashes", return_value=fake_stats):
        result = runner.invoke(
            app,
            ["audit", str(unencrypted_export_path), "--only-breached", "--format", "json"],
        )
    assert result.exit_code == 0
    parsed = json.loads(result.stdout)
    assert parsed["summary"]["breached_count"] == 2
    assert parsed["reused"] == []
    assert parsed["weak"] == []
    assert parsed["missing_2fa"] == []
    assert parsed["insecure_uris"] == []


def test_cli_audit_encrypted_export(encrypted_export_path: tuple[Path, str]) -> None:
    path, pw = encrypted_export_path
    result = runner.invoke(
        app,
        ["audit", str(path), "--offline", "--password", pw, "--format", "json"],
    )
    assert result.exit_code == 0
    parsed = json.loads(result.stdout)
    assert parsed["was_encrypted"] is True
    assert parsed["summary"]["logins_checked"] == 5


def test_cli_doctor_no_network() -> None:
    result = runner.invoke(app, ["doctor", "--no-network"])
    assert result.exit_code == 0
    assert "specula" in result.stdout
