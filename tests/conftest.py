"""Shared synthetic Bitwarden vault fixtures for Specula tests (zero real secrets)."""

from __future__ import annotations

import base64
import hmac
import json
import os
from hashlib import pbkdf2_hmac, sha256
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives import hashes, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand


def encrypt_bitwarden_payload(
    payload: dict[str, Any], password: str, iterations: int = 1000
) -> dict[str, Any]:
    """Build a spec-compliant Bitwarden password-protected encrypted JSON envelope."""
    salt = "synthetic-test-salt-value"
    master_key = pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt.encode("utf-8"), iterations, dklen=32
    )
    enc_key = HKDFExpand(algorithm=hashes.SHA256(), length=32, info=b"enc").derive(master_key)
    mac_key = HKDFExpand(algorithm=hashes.SHA256(), length=32, info=b"mac").derive(master_key)

    def enc_string(plaintext: bytes) -> str:
        iv = os.urandom(16)
        padder = padding.PKCS7(128).padder()
        padded = padder.update(plaintext) + padder.finalize()
        cipher = Cipher(algorithms.AES(enc_key), modes.CBC(iv))
        encryptor = cipher.encryptor()
        ct = encryptor.update(padded) + encryptor.finalize()
        mac = hmac.new(mac_key, iv + ct, sha256).digest()
        return (
            "2."
            + base64.b64encode(iv).decode("ascii")
            + "|"
            + base64.b64encode(ct).decode("ascii")
            + "|"
            + base64.b64encode(mac).decode("ascii")
        )

    raw_bytes = json.dumps(payload).encode("utf-8")
    return {
        "encrypted": True,
        "passwordProtected": True,
        "salt": salt,
        "kdfIterations": iterations,
        "kdfType": 0,
        "encKeyValidation_DO_NOT_EDIT": enc_string(b"validation-token"),
        "data": enc_string(raw_bytes),
    }


@pytest.fixture
def synthetic_vault_dict() -> dict[str, Any]:
    """Return a purely synthetic Bitwarden export covering all security check categories."""
    return {
        "encrypted": False,
        "folders": [
            {"id": "f-fin", "name": "Personal/Finance"},
            {"id": "f-work", "name": "Work"},
            {"id": "f-shop", "name": "Shopping"},
            {"id": "f-home", "name": "Self-Hosted"},
            {"id": "f-game", "name": "Gaming"},
        ],
        "items": [
            {
                "id": "i-1",
                "type": 1,
                "folderId": "f-fin",
                "name": "Example Bank",
                "notes": "SUPER_SECRET_NOTE_ALPHA_999",
                "login": {
                    "username": "alice@example.com",
                    "password": "password123",  # weak + reused + breached in tests
                    "totp": None,
                    "uris": [{"uri": "https://bank.example.com"}],
                },
            },
            {
                "id": "i-2",
                "type": 1,
                "folderId": "f-work",
                "name": "Corp SSO",
                "login": {
                    "username": "alice.smith@corp.example",
                    "password": "X9!vQ2#mL8$pR4&nK7*wZ3@tB6",  # strong unique
                    "totp": "JBSWY3DPEHPK3PXP",
                    "uris": [{"uri": "https://sso.corp.example"}],
                },
            },
            {
                "id": "i-3",
                "type": 1,
                "folderId": "f-shop",
                "name": "Legacy Store",
                "login": {
                    "username": "alice@example.com",
                    "password": "password123",  # reused with Example Bank
                    "totp": None,
                    "uris": [{"uri": "http://legacy-shop.example.org/login"}],
                },
            },
            {
                "id": "i-4",
                "type": 1,
                "folderId": "f-home",
                "name": "Home Router",
                "login": {
                    "username": "admin",
                    "password": "StrongLocalRouter!92#kL",
                    "totp": None,
                    "uris": [{"uri": "http://192.168.1.1"}, {"uri": "http://localhost:8080"}],
                },
            },
            {
                "id": "i-5",
                "type": 1,
                "folderId": "f-game",
                "name": "Old Game Forum",
                "login": {
                    "username": "player_one",
                    "password": "dragon99",  # weak + breached
                    "totp": None,
                    "uris": [{"uri": "https://forum.game.example"}],
                },
            },
            {
                "id": "i-6",
                "type": 2,
                "folderId": "f-fin",
                "name": "Recovery Note",
                "notes": "DO_NOT_LEAK_SECURE_NOTE_42",
                "secureNote": {"type": 0},
            },
        ],
    }


@pytest.fixture
def unencrypted_export_path(tmp_path: Path, synthetic_vault_dict: dict[str, Any]) -> Path:
    path = tmp_path / "synthetic_export.json"
    path.write_text(json.dumps(synthetic_vault_dict), encoding="utf-8")
    return path


@pytest.fixture
def encrypted_export_path(tmp_path: Path, synthetic_vault_dict: dict[str, Any]) -> tuple[Path, str]:
    pw = "SyntheticExportPass!2026"
    envelope = encrypt_bitwarden_payload(synthetic_vault_dict, password=pw)
    path = tmp_path / "synthetic_encrypted.json"
    path.write_text(json.dumps(envelope), encoding="utf-8")
    return path, pw
