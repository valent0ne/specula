"""Tests for BitwardenLoader (unencrypted & password-protected encrypted exports)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from specula.loader import (
    BitwardenLoader,
    InvalidPasswordError,
    PasswordRequiredError,
    UnsupportedExportError,
    VaultLoadError,
)


def test_load_unencrypted_export(unencrypted_export_path: Path) -> None:
    vault = BitwardenLoader().load(unencrypted_export_path)
    assert vault.was_encrypted is False
    assert vault.total_items == 6
    assert vault.total_folders == 5
    assert len(vault.logins) == 5
    bank = next(x for x in vault.logins if x.name == "Example Bank")
    assert bank.folder == "Personal/Finance"
    assert bank.has_totp is False
    sso = next(x for x in vault.logins if x.name == "Corp SSO")
    assert sso.has_totp is True


def test_load_encrypted_password_protected_export(encrypted_export_path: tuple[Path, str]) -> None:
    path, pw = encrypted_export_path
    vault = BitwardenLoader().load(path, password=pw)
    assert vault.was_encrypted is True
    assert vault.total_items == 6
    assert len(vault.logins) == 5


def test_encrypted_export_missing_password_raises(encrypted_export_path: tuple[Path, str]) -> None:
    path, _ = encrypted_export_path
    with pytest.raises(PasswordRequiredError):
        BitwardenLoader().load(path)


def test_encrypted_export_wrong_password_raises(encrypted_export_path: tuple[Path, str]) -> None:
    path, _ = encrypted_export_path
    with pytest.raises(InvalidPasswordError):
        BitwardenLoader().load(path, password="wrong-password")


def test_account_restricted_export_raises(tmp_path: Path) -> None:
    path = tmp_path / "acct_encrypted.json"
    path.write_text(
        json.dumps({"encrypted": True, "passwordProtected": False, "items": []}), encoding="utf-8"
    )
    with pytest.raises(UnsupportedExportError):
        BitwardenLoader().load(path, password="any")


def test_invalid_json_raises(tmp_path: Path) -> None:
    path = tmp_path / "broken.json"
    path.write_text("{not-json", encoding="utf-8")
    with pytest.raises(VaultLoadError):
        BitwardenLoader().load(path)
