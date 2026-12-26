# AGENTS.md

Project guidelines for AI coding agents working on `specula`.

## Security Non-Negotiables

- **Never leak secrets:** No password, SHA-1 digest, TOTP seed, custom field secret, card detail, or vault note may ever be logged, printed, serialized to a report model, or written to disk.
- **Never commit real vault data:** Keep `.gitignore` blocking `*.json`, `*.csv`, `*.7z`, `*.zip`, and generated report files. All tests must use purely synthetic, generic data (`alice@example.com`, `bank.example.com`, etc.).
- **k-Anonymity only:** Any HIBP integration must transmit only the 5-character SHA-1 prefix over TLS-verified HTTPS with `Add-Padding: true`.

## Documentation & Planning

- Store all specification/design files in `docs/specs/` and implementation plan files in `docs/plans/` (e.g. `docs/specs/YYYY-MM-DD-<topic>-design.md`, `docs/plans/YYYY-MM-DD-<topic>-plan.md`).
- Keep `README.md` up to date whenever CLI commands, flags, or installation steps change.
- Keep `.gitignore` updated so virtual environments, build artifacts, vault exports, and generated reports are never committed.

## Engineering Principles

- **OOP:** Model pipeline stages and domain concepts (`BitwardenLoader`, `HibpClient`, `PriorityClassifier`, `VaultAnalyzer`, reporters) as cohesive, single-responsibility classes with clear interfaces.
- **Typed Objects Over Plain Dicts:** Prefer structured objects (`Pydantic` models or `dataclass`es) over untyped `dict`s for domain records, configuration, and report payloads; reserve plain `dict`s for dynamic lookup tables or serialization boundaries.
- **No Magic Strings:** Replace repeated, configuration, or protocol-significant string literals with `Enum`s (`PriorityTier`, `ReportFormat`, `VaultItemType`, `BitwardenKdfType`) or named module constants.
- **KISS:** Prefer straightforward, readable implementations over clever abstractions.
- **DRY:** Extract shared helpers instead of duplicating logic.
- **YAGNI:** Build only what is required for the current spec; do not add speculative features, unused config knobs, or premature plugin systems.

## Cross-Platform & Quality Standards

- Target Python 3.11+ and ensure full compatibility across **macOS**, **Linux**, and **Windows** using `pathlib.Path` exclusively for filesystem paths.
- Use `uv run pytest` and `uv run ruff check src tests` before claiming completion.

## Git Workflow, Commits & Versioning

- **Branch Workflow (`main` > `develop` > feature branches):**
  - Maintain `main` as the stable release branch and `develop` as the integration branch.
  - Always branch feature/fix branches (e.g., `feat/<topic>`, `fix/<topic>`) off `develop` and merge them back into `develop`.
  - Never merge feature branches directly into `main`; only `develop` merges into `main`.
- **Conventional Commits:** Use Conventional Commits (`feat:`, `fix:`, `refactor:`, `docs:`, `test:`, `chore:`, with optional scope like `feat(cli): ...`) for all commit messages.
- **No Co-Author Trailers:** Never include co-authoring trailers or messages (such as `Co-Authored-By:`) in commit messages.
- **Semantic Versioning:** Tag releases on `main` using Semantic Versioning (`vMAJOR.MINOR.PATCH`, e.g., `v0.1.0`), aligned with `pyproject.toml` version bumps.
