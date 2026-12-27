# 🔭 specula

[![Version](https://img.shields.io/github/v/tag/valent0ne/specula?label=version&sort=semver&style=flat)](https://github.com/valent0ne/specula/tags) ![Python](https://img.shields.io/badge/python-3.11%2B-3776AB?style=flat&logo=python&logoColor=white) [![License](https://img.shields.io/github/license/valent0ne/specula?style=flat)](LICENSE) ![Platforms](https://img.shields.io/badge/platform-macOS%20%7C%20Windows%20%7C%20Linux-lightgrey?style=flat) [![Sponsor](https://img.shields.io/badge/Sponsor-valent0ne-EA4AAA?style=flat&logo=githubsponsors&logoColor=white)](https://github.com/sponsors/valent0ne)

Zero-exposure local security assessment CLI for **Bitwarden** vault exports.

## Why *Specula*?

A *specula* was a Roman watchtower built to scan the horizon and spot weak points along a frontier before a breach could spread. **Specula** keeps that same quiet watch over your Bitwarden vault: it runs entirely on your machine, supports **password-protected encrypted Bitwarden JSON exports**, checks passwords against Have I Been Pwned using **k-Anonymity with response padding**, and outputs a prioritized security assessment report—without ever logging, storing, or printing a single password, TOTP seed, note, or full hash.

## Security & Privacy Guarantees

- **Zero plaintext leakage:** Passwords exist only in memory during analysis. Report models (`AuditReport`) structurally contain **no** password, hash, TOTP seed, or note fields.
- **HIBP k-Anonymity (`v2`):** Each unique password is SHA-1 hashed locally; only the **first 5 hex characters** are sent over TLS-verified HTTPS to `https://api.pwnedpasswords.com/range/<prefix>` with `Add-Padding: true` enabled to prevent response-size correlation.
- **Encrypted export support:** Decrypts Bitwarden's official **JSON (Encrypted) — Password protected** (`PBKDF2-SHA256` + `HKDF-SHA256` + `AES-256-CBC` + `HMAC-SHA256`) directly in memory, so you never have to write an unencrypted export to disk.
- **Offline mode (`--offline`):** Run weak-password, reuse, 2FA-gap, and insecure-URI checks with zero network requests.

## Features

- **Breached Password Triage:** Queries HIBP k-Anonymity concurrently and orders findings by risk tier (`P1 Critical` → `P5 Minimal`).
- **Weak Password Scoring:** Local `zxcvbn` strength estimation with context-aware penalties (site name & username) and actionable crack-time feedback.
- **Reused Password Detection:** Groups reused credentials under anonymous IDs (`PW-001`, `PW-002`, …) with breach cross-referencing (disable with `--no-reused`).
- **2FA / TOTP Gap Analysis:** Flags high-priority (`P1` / `P2`) logins that have no TOTP configured.
- **Insecure URI Detection:** Flags plaintext `http://` login URLs while intelligently ignoring local LAN/loopback addresses (`localhost`, `192.168.*`, `10.*`, `*.local`).
- **Folder-Based Risk Prioritization (`P1`–`P5`):** Automatically classifies nested folders (e.g., `Personal/Finance` → `P1`, `Work` → `P2`, `Shopping` → `P3`, `Gaming` → `P5`) with optional TOML overrides via `--config`.
- **Multiple Output Formats:** Rich terminal tables, GitHub-flavored Markdown checklists (`-o report.md`), or sanitized JSON (`--format json`).

## Prerequisites

- **Python 3.11+** and **[uv](https://docs.astral.sh/uv/)**

## Setup

```bash
git clone https://github.com/valent0ne/specula.git
cd specula
uv sync
```

For development (includes `pytest` and `ruff`):

```bash
uv sync --extra dev
```

## Usage

### Verify Environment & HIBP Connectivity

```bash
uv run specula doctor
```

### Full Security Assessment (Terminal)

```bash
uv run specula audit /path/to/bitwarden_export.json
```

> [!TIP]
> For password-protected encrypted exports, Specula prompts securely via `getpass` so your export password never enters shell history.

### Breached Accounts Only, Ordered by Priority (Markdown Report)

```bash
uv run specula audit /path/to/bitwarden_export.json --only-breached -o breached_triage.md
```

### Full Markdown Report Without Reused-Password Noise

```bash
uv run specula audit /path/to/bitwarden_export.json --no-reused -o security_report.md
```

### Local Offline Audit (Zero Network Calls)

```bash
uv run specula audit /path/to/bitwarden_export.json --offline --format json -o audit.json
```

### Custom Priority Rules (`--config`)

Create a `specula.toml` file to customize folder keyword matching:

```toml
[priority_rules]
P1 = ["finance", "banking", "email", "gov", "health"]
P2 = ["work", "family", "cloud"]
P3 = ["shopping", "utilities", "dev"]
P4 = ["social", "education", "self-hosted"]
P5 = ["gaming", "downloads", "misc"]
```

```bash
uv run specula audit /path/to/bitwarden_export.json --config specula.toml -o report.md
```

## Exporting Safely from Bitwarden

1. In Bitwarden Web Vault (`.com` or `.eu`), go to **Tools → Export Vault**.
2. Choose **`.json (Encrypted)`** → **Password protected** (recommended), or temporary **`.json`**.
3. Run `specula audit` on the exported file.
4. Delete any temporary unencrypted export file immediately afterward.

> [!WARNING]
> Prefer **`.json (Encrypted)` — Password protected** so your vault never touches disk in plaintext. If you use a temporary unencrypted `.json` export, delete it permanently right after running `specula audit`.

## Development & Testing

```bash
uv run pytest
uv run ruff check src tests
```

## Support

`specula` is free, open source, and built in my spare time. If it helps you audit and harden your Bitwarden vault safely, a small donation helps support ongoing development:

[![GitHub Sponsors](https://img.shields.io/badge/GitHub%20Sponsors-Support-EA4AAA?logo=githubsponsors&logoColor=white&style=for-the-badge)](https://github.com/sponsors/valent0ne) [![Ko-fi](https://img.shields.io/badge/Ko--fi-Support-FF5E5B?logo=ko-fi&logoColor=white&style=for-the-badge)](https://ko-fi.com/valent0ne) [![Buy Me a Coffee](https://img.shields.io/badge/Buy%20Me%20a%20Coffee-Support-FFDD00?logo=buy-me-a-coffee&logoColor=black&style=for-the-badge)](https://www.buymeacoffee.com/valent0ne)

You can also help without donating: star the repo, report issues, or share `specula` with other Bitwarden users.

## License

AGPL-3.0-or-later — see [LICENSE](LICENSE).
