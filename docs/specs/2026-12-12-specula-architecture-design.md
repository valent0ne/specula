# Specula Architecture Design

- **Date:** 2026-12-12
- **Status:** Implemented (`v0.1.0`)

## Goal

Provide a zero-exposure local CLI (`specula`) that analyzes Bitwarden JSON exports (unencrypted or password-protected encrypted) and produces prioritized, secret-free security assessment reports.

## Pipeline Architecture

```mermaid
flowchart LR
    A["Bitwarden JSON\n(Plain or Encrypted)"] --> B["BitwardenLoader\n(PBKDF2 + AES-256-CBC + HMAC)"]
    B --> C["ParsedVault\n(In-Memory Only)"]
    C --> D["VaultAnalyzer"]
    D --> E["HibpClient\n(5-char SHA-1 k-Anonymity + Padding)"]
    D --> F["zxcvbn + Reuse + 2FA + HTTP Checks"]
    D --> G["PriorityClassifier\n(P1 Critical -> P5 Minimal)"]
    E --> H["AuditReport\n(Pydantic, Zero Secrets)"]
    F --> H
    G --> H
    H --> I["TerminalReporter / MarkdownReporter / JsonReporter"]
```

## Security Invariants

1. `RawLoginRecord.password` is only held in memory during `VaultAnalyzer.analyze()` and is never copied onto `AuditReport` or any finding model.
2. `HibpClient` transmits only the 5-character uppercase SHA-1 prefix over TLS-verified HTTPS with `Add-Padding: true`.
3. Reused password groups use opaque sequential identifiers (`PW-001`, `PW-002`, ...) rather than hashes or password substrings.
4. `BitwardenLoader` verifies HMAC-SHA256 with constant-time comparison before AES-256-CBC decryption.
