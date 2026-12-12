"""Vault security analyzer: breach triage, strength scoring, reuse, 2FA, and HTTP checks."""

from __future__ import annotations

import ipaddress
from collections import defaultdict
from urllib.parse import urlparse

from zxcvbn import zxcvbn

from specula.hibp import HibpClient, sha1_hex
from specula.models import (
    UNFOLDERED_NAME,
    AuditConfig,
    AuditReport,
    AuditSummary,
    BreachedLoginFinding,
    InsecureUriFinding,
    ParsedVault,
    PriorityTier,
    RawLoginRecord,
    ReusedItemRef,
    ReusedPasswordGroup,
    TwoFactorGapFinding,
    WeakPasswordFinding,
)

HIGH_PRIORITY_TIERS = (PriorityTier.P1_CRITICAL, PriorityTier.P2_HIGH)


def is_public_http_uri(uri: str) -> str | None:
    """Return host string if URI uses plaintext http:// to a non-LAN host, else None."""
    parsed = urlparse(uri.strip())
    if parsed.scheme.lower() != "http":
        return None
    host = (parsed.hostname or "").strip().lower()
    if not host:
        return None
    if host in {"localhost", "routerlogin.net", "tplinkrepeater.net"} or host.endswith(
        (".local", ".lan", ".internal", ".home")
    ):
        return None
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_private or ip.is_loopback or ip.is_link_local:
            return None
    except ValueError:
        pass
    return host


class PriorityClassifier:
    """Assigns risk-based P1-P5 priority tiers based on folder hierarchy and item name."""

    def __init__(self, rules: dict[PriorityTier, list[str]]) -> None:
        self._rules = rules
        self._ordered_tiers = sorted(rules.keys(), key=lambda t: t.rank)

    def classify(self, folder: str, item_name: str) -> PriorityTier:
        """Determine priority tier, checking leaf folder segment before parent segments."""
        segments: list[str] = []
        if folder and folder != UNFOLDERED_NAME:
            parts = [p.strip().lower() for p in folder.split("/") if p.strip()]
            segments.extend(reversed(parts))

        for seg in segments:
            matched = self._match_text(seg)
            if matched is not None:
                return matched

        name_match = self._match_text(item_name.lower())
        if name_match is not None:
            return name_match

        return PriorityTier.P4_LOW

    def _match_text(self, text: str) -> PriorityTier | None:
        for tier in self._ordered_tiers:
            keywords = self._rules.get(tier, [])
            if any(kw.lower() in text for kw in keywords):
                return tier
        return None


class VaultAnalyzer:
    """Runs zero-exposure security checks over a ParsedVault and emits a sanitized AuditReport."""

    def __init__(
        self,
        config: AuditConfig | None = None,
        hibp_client: HibpClient | None = None,
    ) -> None:
        self._config = config or AuditConfig()
        self._hibp = hibp_client or HibpClient(
            max_workers=self._config.hibp_workers,
            timeout_seconds=self._config.hibp_timeout_seconds,
        )
        self._classifier = PriorityClassifier(self._config.priority_rules)

    def analyze(self, vault: ParsedVault) -> AuditReport:
        """Analyze all logins in memory and produce a secret-free AuditReport."""
        priorities: dict[str, PriorityTier] = {
            login.item_id: self._classifier.classify(login.folder, login.name)
            for login in vault.logins
        }

        hash_to_logins: dict[str, list[RawLoginRecord]] = defaultdict(list)
        logins_with_pw: list[RawLoginRecord] = []
        for login in vault.logins:
            if login.password:
                logins_with_pw.append(login)
                hash_to_logins[sha1_hex(login.password)].append(login)

        breach_counts: dict[str, int] = {}
        hibp_errors = 0
        if self._config.check_hibp and hash_to_logins:
            stats = self._hibp.check_hashes(set(hash_to_logins.keys()))
            breach_counts = stats.breach_counts
            hibp_errors = stats.error_count

        min_rank = self._config.min_priority.rank

        # 1. Breached logins
        breached: list[BreachedLoginFinding] = []
        for digest, count in breach_counts.items():
            for login in hash_to_logins[digest]:
                tier = priorities[login.item_id]
                if tier.rank <= min_rank:
                    breached.append(
                        BreachedLoginFinding(
                            priority=tier,
                            folder=login.folder,
                            name=login.name,
                            username=login.username,
                            breach_count=count,
                            has_totp=login.has_totp,
                        )
                    )
        breached.sort(
            key=lambda f: (f.priority.rank, f.folder.lower(), -f.breach_count, f.name.lower())
        )

        # 2. Weak passwords (zxcvbn)
        weak: list[WeakPasswordFinding] = []
        if self._config.include_weak:
            for login in logins_with_pw:
                tier = priorities[login.item_id]
                if tier.rank > min_rank:
                    continue
                user_inputs = [s for s in (login.name, login.username) if s]
                result = zxcvbn(login.password or "", user_inputs=user_inputs)
                score = int(result["score"])
                if score <= self._config.weak_score_threshold:
                    fb = result.get("feedback") or {}
                    warning = fb.get("warning") or ""
                    suggestions = fb.get("suggestions") or []
                    feedback_text = warning or (
                        suggestions[0] if suggestions else "Use a longer unique passphrase."
                    )
                    crack_display = str(
                        (result.get("crack_times_display") or {}).get(
                            "offline_slow_hashing_1e4_per_second", "unknown"
                        )
                    )
                    weak.append(
                        WeakPasswordFinding(
                            priority=tier,
                            folder=login.folder,
                            name=login.name,
                            username=login.username,
                            score=score,
                            crack_time_display=crack_display,
                            feedback=feedback_text,
                            has_totp=login.has_totp,
                        )
                    )
            weak.sort(key=lambda f: (f.priority.rank, f.score, f.folder.lower(), f.name.lower()))

        # 3. Reused passwords (anonymous group IDs only)
        reused: list[ReusedPasswordGroup] = []
        reused_item_count = 0
        if self._config.include_reused:
            reused_digests = [d for d, group in hash_to_logins.items() if len(group) >= 2]
            reused_digests.sort(
                key=lambda d: (
                    min(priorities[x.item_id].rank for x in hash_to_logins[d]),
                    -len(hash_to_logins[d]),
                    0 if d in breach_counts else 1,
                )
            )
            for idx, digest in enumerate(reused_digests, start=1):
                group_logins = hash_to_logins[digest]
                highest = min(
                    (priorities[x.item_id] for x in group_logins),
                    key=lambda t: t.rank,
                )
                if highest.rank > min_rank:
                    continue
                refs = sorted(
                    (
                        ReusedItemRef(
                            priority=priorities[x.item_id],
                            folder=x.folder,
                            name=x.name,
                            username=x.username,
                            has_totp=x.has_totp,
                        )
                        for x in group_logins
                    ),
                    key=lambda r: (r.priority.rank, r.folder.lower(), r.name.lower()),
                )
                reused_item_count += len(refs)
                reused.append(
                    ReusedPasswordGroup(
                        group_id=f"PW-{idx:03d}",
                        reuse_count=len(refs),
                        highest_priority=highest,
                        is_breached=digest in breach_counts,
                        items=refs,
                    )
                )

        # 4. Missing 2FA/TOTP on high-priority logins (P1 & P2)
        missing_2fa: list[TwoFactorGapFinding] = []
        if self._config.include_2fa_gaps:
            for login in logins_with_pw:
                tier = priorities[login.item_id]
                if tier in HIGH_PRIORITY_TIERS and tier.rank <= min_rank and not login.has_totp:
                    missing_2fa.append(
                        TwoFactorGapFinding(
                            priority=tier,
                            folder=login.folder,
                            name=login.name,
                            username=login.username,
                        )
                    )
            missing_2fa.sort(key=lambda f: (f.priority.rank, f.folder.lower(), f.name.lower()))

        # 5. Insecure non-LAN http:// URIs
        insecure_uris: list[InsecureUriFinding] = []
        if self._config.include_insecure_uris:
            for login in vault.logins:
                tier = priorities[login.item_id]
                if tier.rank > min_rank:
                    continue
                hosts = sorted({h for u in login.uris if (h := is_public_http_uri(u))})
                if hosts:
                    insecure_uris.append(
                        InsecureUriFinding(
                            priority=tier,
                            folder=login.folder,
                            name=login.name,
                            username=login.username,
                            insecure_hosts=hosts,
                        )
                    )
            insecure_uris.sort(key=lambda f: (f.priority.rank, f.folder.lower(), f.name.lower()))

        score, grade = self._compute_score(
            total_logins=len(logins_with_pw),
            breached=breached,
            weak=weak,
            reused_items=reused_item_count,
            missing_2fa_p1=sum(1 for g in missing_2fa if g.priority == PriorityTier.P1_CRITICAL),
        )

        summary = AuditSummary(
            total_items=vault.total_items,
            total_folders=vault.total_folders,
            logins_checked=len(logins_with_pw),
            unique_passwords=len(hash_to_logins),
            hibp_checked=self._config.check_hibp,
            hibp_errors=hibp_errors,
            breached_count=len(breached),
            weak_count=len(weak),
            reused_group_count=len(reused),
            reused_item_count=reused_item_count,
            missing_2fa_high_priority_count=len(missing_2fa),
            insecure_uri_count=len(insecure_uris),
            security_score=score,
            grade=grade,
        )

        return AuditReport(
            source_name=vault.source_name,
            was_encrypted=vault.was_encrypted,
            summary=summary,
            breached=breached,
            weak=weak,
            reused=reused,
            missing_2fa=missing_2fa,
            insecure_uris=insecure_uris,
        )

    @staticmethod
    def _compute_score(
        *,
        total_logins: int,
        breached: list[BreachedLoginFinding],
        weak: list[WeakPasswordFinding],
        reused_items: int,
        missing_2fa_p1: int,
    ) -> tuple[int, str]:
        if total_logins == 0:
            return 100, "A"

        penalty = 0.0
        # Weighted breach penalty (P1 breaches hurt most)
        p1_breaches = sum(1 for b in breached if b.priority == PriorityTier.P1_CRITICAL)
        p2_breaches = sum(1 for b in breached if b.priority == PriorityTier.P2_HIGH)
        penalty += min(
            35.0, p1_breaches * 6.0 + p2_breaches * 2.5 + (len(breached) / total_logins) * 40.0
        )
        penalty += min(25.0, (len(weak) / total_logins) * 35.0)
        penalty += min(25.0, (reused_items / total_logins) * 30.0)
        penalty += min(15.0, missing_2fa_p1 * 1.0)

        score = max(0, min(100, round(100.0 - penalty)))
        if score >= 90:
            grade = "A"
        elif score >= 80:
            grade = "B"
        elif score >= 65:
            grade = "C"
        elif score >= 50:
            grade = "D"
        else:
            grade = "F"
        return score, grade
