# AGENTS.md

Project guidelines for AI coding agents working on `specula`.

## Security Non-Negotiables

- **Never leak secrets:** No password, SHA-1 digest, TOTP seed, custom field secret, card detail, or vault note may ever be logged, printed, serialized to a report model, or written to disk.
- **Never commit real vault data:** Keep `.gitignore` blocking `*.json`, `*.csv`, `*.7z`, `*.zip`, and generated report files. All tests must use purely synthetic, generic data (`alice@example.com`, `bank.example.com`, etc.).
- **k-Anonymity only:** Any HIBP integration must transmit only the 5-character SHA-1 prefix over TLS-verified HTTPS with `Add-Padding: true`.

## Documentation & Planning

- Store specification/design files in `docs/specs/` and implementation plans in `docs/plans/` (e.g. `docs/specs/YYYY-MM-DD-<topic>-design.md`).
- Keep `README.md` up to date whenever CLI commands, flags, or installation steps change.

## Engineering Principles

- **OOP:** Model pipeline stages (`BitwardenLoader`, `HibpClient`, `PriorityClassifier`, `VaultAnalyzer`, reporters) as cohesive, single-responsibility classes with clear interfaces.
- **Typed Objects Over Plain Dicts:** Prefer `Pydantic` models and `dataclass`es for domain records, configuration, and report payloads; reserve plain `dict`s for JSON deserialization boundaries and hash lookup maps.
- **No Magic Strings:** Use `Enum`s (`PriorityTier`, `ReportFormat`, `VaultItemType`, `BitwardenKdfType`) and named constants for protocol or config values.
- **KISS / DRY / YAGNI:** Keep implementations straightforward, readable, and strictly scoped to real user needs.

## Cross-Platform & Quality Standards

- Target Python 3.11+ and ensure compatibility across **macOS**, **Linux**, and **Windows** using `pathlib.Path` exclusively for filesystem paths.
- Run `uv run pytest` and `uv run ruff check src tests` before claiming completion.

## Git Workflow, Commits & Versioning

- **Branch Workflow (`main` > `develop` > feature branches):**
  - Maintain `main` as the stable release branch and `develop` as the integration branch.
  - Branch feature/fix branches (`feat/<topic>`, `fix/<topic>`) off `develop` and merge them back into `develop`.
  - Only merge `develop` into `main` for releases.
- **Conventional Commits:** Use Conventional Commits (`feat:`, `fix:`, `refactor:`, `docs:`, `test:`, `chore:`) for all commit messages.
- **No Co-Author Trailers:** Never include `Co-Authored-By:` or similar co-author trailers in commit messages.
- **Semantic Versioning:** Tag releases on `main` using `vMAJOR.MINOR.PATCH` aligned with `pyproject.toml`.
