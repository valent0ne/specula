"""Domain models, enums, and configuration schemas for Specula."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import IntEnum, StrEnum

from pydantic import BaseModel, Field


class VaultItemType(IntEnum):
    """Bitwarden vault item type identifiers."""

    LOGIN = 1
    SECURE_NOTE = 2
    CARD = 3
    IDENTITY = 4
    SSH_KEY = 5


class PriorityTier(StrEnum):
    """Risk-based remediation priority tiers (P1 highest, P5 lowest)."""

    P1_CRITICAL = "P1"
    P2_HIGH = "P2"
    P3_MEDIUM = "P3"
    P4_LOW = "P4"
    P5_MINIMAL = "P5"

    @property
    def rank(self) -> int:
        return _PRIORITY_RANK[self]

    @property
    def label(self) -> str:
        return _PRIORITY_LABEL[self]


_PRIORITY_RANK: dict[PriorityTier, int] = {
    PriorityTier.P1_CRITICAL: 1,
    PriorityTier.P2_HIGH: 2,
    PriorityTier.P3_MEDIUM: 3,
    PriorityTier.P4_LOW: 4,
    PriorityTier.P5_MINIMAL: 5,
}

_PRIORITY_LABEL: dict[PriorityTier, str] = {
    PriorityTier.P1_CRITICAL: "P1 — Critical",
    PriorityTier.P2_HIGH: "P2 — High",
    PriorityTier.P3_MEDIUM: "P3 — Medium",
    PriorityTier.P4_LOW: "P4 — Low",
    PriorityTier.P5_MINIMAL: "P5 — Minimal",
}


class ReportFormat(StrEnum):
    """Supported report output formats."""

    TERMINAL = "terminal"
    MARKDOWN = "markdown"
    JSON = "json"


class BitwardenKdfType(IntEnum):
    """Bitwarden KDF identifiers for password-protected exports."""

    PBKDF2_SHA256 = 0
    ARGON2ID = 1


UNFOLDERED_NAME = "(No Folder)"


@dataclass(slots=True)
class RawLoginRecord:
    """In-memory login record held only during analysis; never serialized or logged."""

    item_id: str
    name: str
    folder: str
    username: str
    password: str | None
    has_totp: bool
    uris: tuple[str, ...] = field(default_factory=tuple)


@dataclass(slots=True)
class ParsedVault:
    """Parsed vault metadata and in-memory login records."""

    source_name: str
    total_items: int
    total_folders: int
    was_encrypted: bool
    logins: list[RawLoginRecord]


class BreachedLoginFinding(BaseModel):
    """Sanitized finding for a login whose password appears in HIBP breaches."""

    priority: PriorityTier
    folder: str
    name: str
    username: str
    breach_count: int = Field(ge=1)
    has_totp: bool


class WeakPasswordFinding(BaseModel):
    """Sanitized finding for a login with a low zxcvbn strength score."""

    priority: PriorityTier
    folder: str
    name: str
    username: str
    score: int = Field(ge=0, le=4)
    crack_time_display: str
    feedback: str
    has_totp: bool


class ReusedItemRef(BaseModel):
    """Sanitized reference to an item inside a reused-password group."""

    priority: PriorityTier
    folder: str
    name: str
    username: str
    has_totp: bool


class ReusedPasswordGroup(BaseModel):
    """Anonymous group of logins sharing the same password (no password or hash stored)."""

    group_id: str
    reuse_count: int = Field(ge=2)
    highest_priority: PriorityTier
    is_breached: bool = False
    items: list[ReusedItemRef]


class TwoFactorGapFinding(BaseModel):
    """High-priority login missing TOTP / 2FA configuration."""

    priority: PriorityTier
    folder: str
    name: str
    username: str


class InsecureUriFinding(BaseModel):
    """Login with a non-LAN plaintext http:// URI."""

    priority: PriorityTier
    folder: str
    name: str
    username: str
    insecure_hosts: list[str]


class AuditConfig(BaseModel):
    """Runtime configuration for a Specula security audit."""

    check_hibp: bool = True
    include_weak: bool = True
    include_reused: bool = True
    include_2fa_gaps: bool = True
    include_insecure_uris: bool = True
    weak_score_threshold: int = Field(default=2, ge=0, le=3)
    min_priority: PriorityTier = PriorityTier.P5_MINIMAL
    hibp_workers: int = Field(default=10, ge=1, le=32)
    hibp_timeout_seconds: float = Field(default=15.0, gt=0)
    priority_rules: dict[PriorityTier, list[str]] = Field(
        default_factory=lambda: {
            PriorityTier.P1_CRITICAL: [
                "finance",
                "bank",
                "banking",
                "card",
                "crypto",
                "invest",
                "email",
                "mail",
                "recovery",
                "gov",
                "health",
                "medical",
                "identity",
                "vault",
                "password",
            ],
            PriorityTier.P2_HIGH: [
                "work",
                "career",
                "business",
                "admin",
                "cloud",
                "family",
                "personal",
            ],
            PriorityTier.P3_MEDIUM: [
                "shopping",
                "home",
                "utilities",
                "travel",
                "transport",
                "tech",
                "dev",
                "productivity",
            ],
            PriorityTier.P4_LOW: [
                "social",
                "forum",
                "education",
                "cert",
                "entertainment",
                "media",
                "self-hosted",
                "homelab",
            ],
            PriorityTier.P5_MINIMAL: [
                "gaming",
                "game",
                "download",
                "misc",
                "other",
            ],
        }
    )


class AuditSummary(BaseModel):
    """Aggregate security metrics for the vault."""

    total_items: int
    total_folders: int
    logins_checked: int
    unique_passwords: int
    hibp_checked: bool
    hibp_errors: int
    breached_count: int
    weak_count: int
    reused_group_count: int
    reused_item_count: int
    missing_2fa_high_priority_count: int
    insecure_uri_count: int
    security_score: int = Field(ge=0, le=100)
    grade: str


class AuditReport(BaseModel):
    """Complete, strictly sanitized security assessment report (zero secrets)."""

    generated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    source_name: str
    was_encrypted: bool
    summary: AuditSummary
    breached: list[BreachedLoginFinding] = Field(default_factory=list)
    weak: list[WeakPasswordFinding] = Field(default_factory=list)
    reused: list[ReusedPasswordGroup] = Field(default_factory=list)
    missing_2fa: list[TwoFactorGapFinding] = Field(default_factory=list)
    insecure_uris: list[InsecureUriFinding] = Field(default_factory=list)
