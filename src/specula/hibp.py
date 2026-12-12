"""Have I Been Pwned (HIBP) Pwned Passwords v2 k-Anonymity client."""

from __future__ import annotations

import hashlib
import urllib.request
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass

from specula import __version__

HIBP_RANGE_API_URL = "https://api.pwnedpasswords.com/range/{prefix}"
HIBP_USER_AGENT = f"specula-vault-audit/{__version__}"
SHA1_PREFIX_LENGTH = 5


@dataclass(slots=True)
class HibpLookupStats:
    """Result of a batch HIBP k-Anonymity check (keyed only by SHA-1 hash in memory)."""

    breach_counts: dict[str, int]
    prefixes_queried: int
    error_count: int


def sha1_hex(password: str) -> str:
    """Return uppercase SHA-1 hex digest for a plaintext password."""
    return hashlib.sha1(password.encode("utf-8")).hexdigest().upper()


class HibpClient:
    """Zero-exposure HIBP k-Anonymity range client with Add-Padding enabled."""

    def __init__(
        self,
        *,
        max_workers: int = 10,
        timeout_seconds: float = 15.0,
        base_url: str = HIBP_RANGE_API_URL,
    ) -> None:
        self._max_workers = max_workers
        self._timeout_seconds = timeout_seconds
        self._base_url = base_url

    def check_hashes(self, sha1_hashes: set[str]) -> HibpLookupStats:
        """Query HIBP k-Anonymity API for a set of uppercase SHA-1 digests.

        Only the 5-character prefix of each digest is transmitted over TLS-verified HTTPS,
        with ``Add-Padding: true`` enabled to prevent response-size correlation.
        """
        prefix_to_suffixes: dict[str, set[str]] = defaultdict(set)
        for digest in sha1_hashes:
            prefix_to_suffixes[digest[:SHA1_PREFIX_LENGTH]].add(digest[SHA1_PREFIX_LENGTH:])

        breach_counts: dict[str, int] = {}
        error_count = 0

        if not prefix_to_suffixes:
            return HibpLookupStats(breach_counts={}, prefixes_queried=0, error_count=0)

        with ThreadPoolExecutor(max_workers=self._max_workers) as executor:
            futures = {
                executor.submit(self._fetch_prefix, prefix, suffixes): prefix
                for prefix, suffixes in prefix_to_suffixes.items()
            }
            for future in as_completed(futures):
                try:
                    breach_counts.update(future.result())
                except Exception:
                    error_count += 1

        return HibpLookupStats(
            breach_counts=breach_counts,
            prefixes_queried=len(prefix_to_suffixes),
            error_count=error_count,
        )

    def _fetch_prefix(self, prefix: str, target_suffixes: set[str]) -> dict[str, int]:
        url = self._base_url.format(prefix=prefix)
        request = urllib.request.Request(
            url,
            headers={
                "User-Agent": HIBP_USER_AGENT,
                "Add-Padding": "true",
            },
        )
        with urllib.request.urlopen(request, timeout=self._timeout_seconds) as response:
            body = response.read().decode("utf-8")

        matches: dict[str, int] = {}
        for line in body.splitlines():
            if ":" not in line:
                continue
            suffix, count_str = line.strip().split(":", 1)
            try:
                count = int(count_str)
            except ValueError:
                continue
            if count > 0 and suffix.upper() in target_suffixes:
                matches[prefix + suffix.upper()] = count
        return matches
