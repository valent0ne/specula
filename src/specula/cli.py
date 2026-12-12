"""Typer CLI entrypoint for Specula."""

from __future__ import annotations

import getpass
import sys
import tomllib
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console

from specula import __version__
from specula.analyzer import VaultAnalyzer
from specula.hibp import HIBP_RANGE_API_URL, HibpClient
from specula.loader import (
    BitwardenLoader,
    InvalidPasswordError,
    PasswordRequiredError,
    UnsupportedExportError,
    VaultLoadError,
)
from specula.models import AuditConfig, PriorityTier, ReportFormat
from specula.reporters import JsonReporter, MarkdownReporter, TerminalReporter

app = typer.Typer(
    name="specula",
    help="Zero-exposure local security assessment CLI for Bitwarden vault exports.",
    no_args_is_help=True,
)
console = Console()
err_console = Console(stderr=True)


def _load_priority_overrides(config_path: Path) -> dict[PriorityTier, list[str]]:
    raw = tomllib.loads(config_path.read_text(encoding="utf-8"))
    section = raw.get("priority_rules", raw)
    overrides: dict[PriorityTier, list[str]] = {}
    for key, values in section.items():
        tier = PriorityTier(key.upper())
        if not isinstance(values, list) or not all(isinstance(v, str) for v in values):
            raise typer.BadParameter(f"priority_rules.{key} must be a list of strings.")
        overrides[tier] = values
    return overrides


@app.command()
def audit(
    export_path: Annotated[
        Path,
        typer.Argument(
            exists=True,
            dir_okay=False,
            readable=True,
            help="Path to Bitwarden JSON export (unencrypted or password-protected encrypted).",
        ),
    ],
    output_format: Annotated[
        ReportFormat,
        typer.Option("--format", "-f", help="Output format: terminal, markdown, or json."),
    ] = ReportFormat.TERMINAL,
    output: Annotated[
        Path | None,
        typer.Option(
            "--output",
            "-o",
            help="Write report to a file (defaults to Markdown unless --format json).",
        ),
    ] = None,
    only_breached: Annotated[
        bool,
        typer.Option(
            "--only-breached", help="Report only HIBP-breached accounts ordered by priority."
        ),
    ] = False,
    include_reused: Annotated[
        bool,
        typer.Option("--reused/--no-reused", help="Include reused-password group analysis."),
    ] = True,
    include_weak: Annotated[
        bool,
        typer.Option("--weak/--no-weak", help="Include local zxcvbn password strength scoring."),
    ] = True,
    include_2fa: Annotated[
        bool,
        typer.Option("--2fa/--no-2fa", help="Flag high-priority logins missing TOTP/2FA."),
    ] = True,
    include_http: Annotated[
        bool,
        typer.Option("--http/--no-http", help="Flag non-LAN plaintext http:// login URIs."),
    ] = True,
    offline: Annotated[
        bool,
        typer.Option(
            "--offline", help="Skip HIBP k-Anonymity network queries (local checks only)."
        ),
    ] = False,
    min_priority: Annotated[
        PriorityTier,
        typer.Option("--min-priority", help="Lowest priority tier to include (P1..P5)."),
    ] = PriorityTier.P5_MINIMAL,
    weak_threshold: Annotated[
        int,
        typer.Option(
            "--weak-threshold", min=0, max=3, help="Max zxcvbn score (0-3) flagged as weak."
        ),
    ] = 2,
    config_file: Annotated[
        Path | None,
        typer.Option("--config", help="Optional TOML file with custom [priority_rules] keywords."),
    ] = None,
    password: Annotated[
        str | None,
        typer.Option(
            "--password",
            help="Decryption password for encrypted exports (prefer omitting to enter via secure prompt).",
        ),
    ] = None,
) -> None:
    """Run a zero-exposure security assessment on a Bitwarden JSON export."""
    if only_breached and offline:
        err_console.print("[red]Error:[/red] --only-breached cannot be combined with --offline.")
        raise typer.Exit(code=2)

    loader = BitwardenLoader()
    try:
        vault = loader.load(export_path, password=password)
    except PasswordRequiredError:
        prompted = getpass.getpass("Bitwarden export password: ")
        try:
            vault = loader.load(export_path, password=prompted)
        except (InvalidPasswordError, UnsupportedExportError, VaultLoadError) as exc:
            err_console.print(f"[red]Error:[/red] {exc}")
            raise typer.Exit(code=1) from exc
    except (InvalidPasswordError, UnsupportedExportError, VaultLoadError) as exc:
        err_console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    config = AuditConfig(
        check_hibp=not offline,
        include_weak=False if only_breached else include_weak,
        include_reused=False if only_breached else include_reused,
        include_2fa_gaps=False if only_breached else include_2fa,
        include_insecure_uris=False if only_breached else include_http,
        weak_score_threshold=weak_threshold,
        min_priority=min_priority,
    )
    if config_file is not None:
        try:
            overrides = _load_priority_overrides(config_file)
            config.priority_rules.update(overrides)
        except Exception as exc:
            err_console.print(f"[red]Error loading config:[/red] {exc}")
            raise typer.Exit(code=2) from exc

    analyzer = VaultAnalyzer(config=config)
    report = analyzer.analyze(vault)

    effective_format = output_format
    if output is not None and output_format == ReportFormat.TERMINAL:
        effective_format = (
            ReportFormat.JSON if output.suffix.lower() == ".json" else ReportFormat.MARKDOWN
        )

    if effective_format == ReportFormat.MARKDOWN:
        rendered = MarkdownReporter().render(report, only_breached=only_breached)
        if output is not None:
            output.write_text(rendered, encoding="utf-8")
            console.print(f"[green]Markdown report written to[/green] {output}")
        else:
            sys.stdout.write(rendered)
    elif effective_format == ReportFormat.JSON:
        rendered = JsonReporter().render(report)
        if output is not None:
            output.write_text(rendered, encoding="utf-8")
            console.print(f"[green]JSON report written to[/green] {output}")
        else:
            sys.stdout.write(rendered)
    else:
        TerminalReporter(console=console).render(report, only_breached=only_breached)


@app.command()
def doctor(
    check_network: Annotated[
        bool,
        typer.Option("--network/--no-network", help="Verify connectivity to HIBP k-Anonymity API."),
    ] = True,
) -> None:
    """Verify Specula environment, cryptographic dependencies, and HIBP API reachability."""
    console.print(f"[bold cyan]specula[/bold cyan] v{__version__}")
    console.print(f"Python: {sys.version.split()[0]}")
    console.print("Dependencies: cryptography, zxcvbn, pydantic, rich, typer [green]OK[/green]")

    if check_network:
        client = HibpClient(max_workers=1, timeout_seconds=10.0)
        # Query known SHA-1 prefix for "password" (5BAA6) — no user secret involved
        stats = client.check_hashes({"5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8"})
        if stats.error_count == 0 and stats.breach_counts:
            console.print(
                f"HIBP k-Anonymity API ({HIBP_RANGE_API_URL.split('/range')[0]}): [green]OK[/green]"
            )
        else:
            err_console.print(
                "[yellow]HIBP k-Anonymity API unreachable (use --offline for local checks).[/yellow]"
            )
            raise typer.Exit(code=1)


@app.callback()
def main() -> None:
    """Specula — Zero-exposure local security assessment CLI for Bitwarden vault exports."""
