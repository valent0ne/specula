"""Tests for VaultAnalyzer, PriorityClassifier, and zero-secret-leakage guarantees."""

from __future__ import annotations

from pathlib import Path

from specula.analyzer import PriorityClassifier, VaultAnalyzer, is_public_http_uri
from specula.hibp import HibpLookupStats, sha1_hex
from specula.loader import BitwardenLoader
from specula.models import AuditConfig, PriorityTier
from specula.reporters import JsonReporter, MarkdownReporter


class FakeHibpClient:
    """Deterministic in-memory HIBP stub."""

    def __init__(self, breached_map: dict[str, int]) -> None:
        self._map = breached_map

    def check_hashes(self, sha1_hashes: set[str]) -> HibpLookupStats:
        hits = {h: self._map[h] for h in sha1_hashes if h in self._map}
        return HibpLookupStats(breach_counts=hits, prefixes_queried=len(sha1_hashes), error_count=0)


def test_priority_classifier_prefers_leaf_folder() -> None:
    classifier = PriorityClassifier(AuditConfig().priority_rules)
    assert classifier.classify("Personal/Finance", "My Account") == PriorityTier.P1_CRITICAL
    assert classifier.classify("Work", "SSO") == PriorityTier.P2_HIGH
    assert classifier.classify("Personal/Shopping", "Store") == PriorityTier.P3_MEDIUM
    assert classifier.classify("Personal/Gaming", "Forum") == PriorityTier.P5_MINIMAL


def test_public_http_uri_ignores_lan_and_localhost() -> None:
    assert is_public_http_uri("http://192.168.1.1") is None
    assert is_public_http_uri("http://10.0.0.5:8080") is None
    assert is_public_http_uri("http://localhost:3000") is None
    assert is_public_http_uri("https://bank.example.com") is None
    assert is_public_http_uri("http://legacy-shop.example.org/login") == "legacy-shop.example.org"


def test_analyzer_end_to_end_and_zero_secret_leakage(unencrypted_export_path: Path) -> None:
    vault = BitwardenLoader().load(unencrypted_export_path)
    breached_map = {
        sha1_hex("password123"): 120000,
        sha1_hex("dragon99"): 450,
    }
    analyzer = VaultAnalyzer(config=AuditConfig(), hibp_client=FakeHibpClient(breached_map))  # type: ignore[arg-type]
    report = analyzer.analyze(vault)

    # Breached: Example Bank (P1), Legacy Store (P3), Old Game Forum (P5) — strictly priority-ordered
    assert [b.name for b in report.breached] == ["Example Bank", "Legacy Store", "Old Game Forum"]
    assert [b.priority for b in report.breached] == [
        PriorityTier.P1_CRITICAL,
        PriorityTier.P3_MEDIUM,
        PriorityTier.P5_MINIMAL,
    ]

    # Reused: 1 group (Example Bank + Legacy Store)
    assert len(report.reused) == 1
    assert report.reused[0].group_id == "PW-001"
    assert report.reused[0].reuse_count == 2
    assert report.reused[0].is_breached is True

    # Missing 2FA: Example Bank (P1, no TOTP), NOT Corp SSO (has TOTP)
    assert [m.name for m in report.missing_2fa] == ["Example Bank"]

    # Insecure HTTP: Legacy Store ONLY (Home Router LAN/localhost ignored)
    assert [u.name for u in report.insecure_uris] == ["Legacy Store"]

    # STRICT ZERO-SECRET-LEAKAGE CHECK across JSON and Markdown outputs
    json_out = JsonReporter().render(report)
    md_out = MarkdownReporter().render(report)
    combined = json_out + "\n" + md_out

    forbidden_secrets = [
        "password123",
        "X9!vQ2#mL8$pR4&nK7*wZ3@tB6",
        "StrongLocalRouter!92#kL",
        "dragon99",
        "JBSWY3DPEHPK3PXP",
        "SUPER_SECRET_NOTE_ALPHA_999",
        "DO_NOT_LEAK_SECURE_NOTE_42",
        sha1_hex("password123"),
        sha1_hex("dragon99"),
    ]
    for secret in forbidden_secrets:
        assert secret not in combined, f"Secret leaked into report output: {secret}"
