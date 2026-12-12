"""Bitwarden JSON export loader supporting unencrypted and password-protected exports."""

from __future__ import annotations

import base64
import hmac
import json
from hashlib import pbkdf2_hmac, sha256
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import hashes, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand

from specula.models import (
    UNFOLDERED_NAME,
    BitwardenKdfType,
    ParsedVault,
    RawLoginRecord,
    VaultItemType,
)

ENC_TYPE_AES_CBC_256_HMAC_SHA256 = "2"


class VaultLoadError(Exception):
    """Base error raised when a Bitwarden export cannot be loaded."""


class PasswordRequiredError(VaultLoadError):
    """Raised when an encrypted export requires a decryption password."""


class InvalidPasswordError(VaultLoadError):
    """Raised when the provided export password fails HMAC verification."""


class UnsupportedExportError(VaultLoadError):
    """Raised for unsupported export formats (e.g., account-restricted exports)."""


class BitwardenLoader:
    """Loads unencrypted or password-protected Bitwarden JSON exports into memory."""

    def load(self, path: Path, password: str | None = None) -> ParsedVault:
        """Load and parse a Bitwarden JSON export from disk."""
        if not path.is_file():
            raise VaultLoadError(f"Export file not found: {path}")

        try:
            raw_data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise VaultLoadError(f"Failed to parse JSON export '{path.name}': {exc}") from exc

        if not isinstance(raw_data, dict):
            raise VaultLoadError("Bitwarden export root must be a JSON object.")

        was_encrypted = bool(raw_data.get("encrypted"))
        payload = self._decrypt_export(raw_data, password) if was_encrypted else raw_data

        return self._parse_payload(payload, source_name=path.name, was_encrypted=was_encrypted)

    def _decrypt_export(self, envelope: dict[str, Any], password: str | None) -> dict[str, Any]:
        if not envelope.get("passwordProtected"):
            raise UnsupportedExportError(
                "Account-restricted encrypted Bitwarden exports cannot be decrypted offline. "
                "Export using 'JSON (Encrypted) — Password protected' or temporary plain JSON."
            )

        if password is None or password == "":
            raise PasswordRequiredError(
                "Export is password-protected; provide a password to decrypt."
            )

        kdf_type = envelope.get("kdfType", BitwardenKdfType.PBKDF2_SHA256)
        if kdf_type != BitwardenKdfType.PBKDF2_SHA256:
            raise UnsupportedExportError(
                f"Unsupported KDF type ({kdf_type}). Only PBKDF2-SHA256 (type 0) is supported."
            )

        salt = envelope.get("salt")
        iterations = envelope.get("kdfIterations")
        enc_data = envelope.get("data")
        if (
            not isinstance(salt, str)
            or not isinstance(iterations, int)
            or not isinstance(enc_data, str)
        ):
            raise VaultLoadError(
                "Encrypted Bitwarden export is missing required KDF or data fields."
            )

        enc_key, mac_key = self._derive_keys(password, salt, iterations)

        validation = envelope.get("encKeyValidation_DO_NOT_EDIT")
        if isinstance(validation, str) and validation:
            self._decrypt_enc_string(validation, enc_key, mac_key)

        plaintext = self._decrypt_enc_string(enc_data, enc_key, mac_key)
        try:
            decoded = json.loads(plaintext.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise VaultLoadError("Decrypted export payload is not valid UTF-8 JSON.") from exc

        if not isinstance(decoded, dict):
            raise VaultLoadError("Decrypted Bitwarden payload must be a JSON object.")
        return decoded

    @staticmethod
    def _derive_keys(password: str, salt: str, iterations: int) -> tuple[bytes, bytes]:
        master_key = pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt.encode("utf-8"),
            iterations,
            dklen=32,
        )
        enc_key = HKDFExpand(algorithm=hashes.SHA256(), length=32, info=b"enc").derive(master_key)
        mac_key = HKDFExpand(algorithm=hashes.SHA256(), length=32, info=b"mac").derive(master_key)
        return enc_key, mac_key

    @staticmethod
    def _decrypt_enc_string(enc_str: str, enc_key: bytes, mac_key: bytes) -> bytes:
        if "." not in enc_str:
            raise VaultLoadError("Malformed Bitwarden EncString.")
        enc_type, body = enc_str.split(".", 1)
        if enc_type != ENC_TYPE_AES_CBC_256_HMAC_SHA256:
            raise UnsupportedExportError(f"Unsupported Bitwarden EncString type: {enc_type}")

        parts = body.split("|")
        if len(parts) != 3:
            raise VaultLoadError("Malformed AES-CBC-HMAC EncString (expected iv|ct|mac).")

        try:
            iv = base64.b64decode(parts[0])
            ciphertext = base64.b64decode(parts[1])
            expected_mac = base64.b64decode(parts[2])
        except ValueError as exc:
            raise VaultLoadError("Invalid base64 encoding inside Bitwarden EncString.") from exc

        computed_mac = hmac.new(mac_key, iv + ciphertext, sha256).digest()
        if not hmac.compare_digest(computed_mac, expected_mac):
            raise InvalidPasswordError("Incorrect export password (HMAC verification failed).")

        cipher = Cipher(algorithms.AES(enc_key), modes.CBC(iv))
        decryptor = cipher.decryptor()
        padded = decryptor.update(ciphertext) + decryptor.finalize()

        unpadder = padding.PKCS7(128).unpadder()
        try:
            return unpadder.update(padded) + unpadder.finalize()
        except ValueError as exc:
            raise InvalidPasswordError("Decryption padding check failed.") from exc

    @staticmethod
    def _parse_payload(
        payload: dict[str, Any],
        source_name: str,
        was_encrypted: bool,
    ) -> ParsedVault:
        folders_raw = payload.get("folders") or []
        items_raw = payload.get("items") or []
        if not isinstance(folders_raw, list) or not isinstance(items_raw, list):
            raise VaultLoadError("Bitwarden export must contain 'folders' and 'items' lists.")

        folder_map: dict[str, str] = {}
        for fl in folders_raw:
            if isinstance(fl, dict) and fl.get("id") and fl.get("name"):
                folder_map[str(fl["id"])] = str(fl["name"])

        logins: list[RawLoginRecord] = []
        for idx, item in enumerate(items_raw):
            if not isinstance(item, dict):
                continue
            if item.get("type") != VaultItemType.LOGIN:
                continue
            login_obj = item.get("login")
            if not isinstance(login_obj, dict):
                continue

            folder_id = item.get("folderId")
            folder_name = (
                folder_map.get(str(folder_id), UNFOLDERED_NAME) if folder_id else UNFOLDERED_NAME
            )
            raw_uris = login_obj.get("uris") or []
            uris = tuple(
                str(u.get("uri")).strip() for u in raw_uris if isinstance(u, dict) and u.get("uri")
            )

            logins.append(
                RawLoginRecord(
                    item_id=str(item.get("id") or f"item-{idx}"),
                    name=str(item.get("name") or "(Unnamed Item)"),
                    folder=folder_name,
                    username=str(login_obj.get("username") or ""),
                    password=login_obj.get("password")
                    if isinstance(login_obj.get("password"), str)
                    else None,
                    has_totp=bool(login_obj.get("totp")),
                    uris=uris,
                )
            )

        return ParsedVault(
            source_name=source_name,
            total_items=len(items_raw),
            total_folders=len(folder_map),
            was_encrypted=was_encrypted,
            logins=logins,
        )
