"""Tests for HIBP k-Anonymity client verifying prefix-only queries and padding."""

from __future__ import annotations

from unittest.mock import patch

from specula.hibp import HibpClient, sha1_hex


def test_hibp_sends_only_5_char_prefix_and_add_padding() -> None:
    digest = sha1_hex("password123")
    prefix, suffix = digest[:5], digest[5:]
    fake_response_body = f"{suffix}:42100\n{'A' * 35}:0\n{'B' * 35}:99\n"

    captured_requests = []

    class FakeResp:
        def __enter__(self) -> FakeResp:
            return self

        def __exit__(self, *args: object) -> None:
            return None

        def read(self) -> bytes:
            return fake_response_body.encode("utf-8")

    def fake_urlopen(req, timeout=None):  # type: ignore[no-untyped-def]
        captured_requests.append(req)
        return FakeResp()

    client = HibpClient(max_workers=2)
    with patch("specula.hibp.urllib.request.urlopen", side_effect=fake_urlopen):
        stats = client.check_hashes({digest, prefix + "A" * 35})

    assert len(captured_requests) == 1
    req = captured_requests[0]
    assert req.full_url.endswith(f"/range/{prefix}")
    assert suffix not in req.full_url
    assert req.get_header("Add-padding") == "true"
    assert stats.error_count == 0
    assert stats.prefixes_queried == 1
    assert stats.breach_counts == {digest: 42100}
    assert (prefix + "A" * 35) not in stats.breach_counts  # padded 0-count ignored


def test_hibp_handles_network_error_gracefully() -> None:
    client = HibpClient(max_workers=1)
    with patch("specula.hibp.urllib.request.urlopen", side_effect=OSError("offline")):
        stats = client.check_hashes({sha1_hex("anything")})
    assert stats.error_count == 1
    assert stats.breach_counts == {}
